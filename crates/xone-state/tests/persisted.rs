#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]
//! The persisted trie (`--state.disk`): rows flushed after random blocks, unwinds and restarts give
//! the roots of the in-memory trie and of `flat_root`, the row set is exactly that of a trie built
//! from the final state in one go (no stale row, none missing), every node but the root is a stub
//! after each flush, and a row that does not match its hash is refused.

use alloy_primitives::{B256, U256};
use proptest::prelude::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};
use xone_primitives::WideBalance;
use xone_state::{
    changeset::HashedDiff, pathpack, trie::flat_root, Account, FlatRead, Flush, MemFlat, NodeRows,
    StateTrie,
};

#[derive(Default)]
struct MapRows(Mutex<BTreeMap<Vec<u8>, Vec<u8>>>);

impl NodeRows for MapRows {
    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.lock().unwrap().get(key).cloned()
    }
}

impl MapRows {
    fn apply(&self, f: &Flush) {
        let mut m = self.0.lock().unwrap();
        for p in &f.del_prefix {
            m.retain(|k, _| !k.starts_with(p));
        }
        for k in &f.del {
            m.remove(k);
        }
        for (k, v) in &f.put {
            m.insert(k.clone(), v.clone());
        }
    }
    fn all(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.0.lock().unwrap().clone()
    }
}

/// Keys that share long prefixes (so there are extensions, deep branches and collapses).
fn key(a: u8, b: u8, c: u8) -> B256 {
    let mut k = [0u8; 32];
    k[0] = [0x00, 0x01, 0x10, 0x11][usize::from(a % 4)];
    k[1] = [0x00, 0x0f, 0xf0][usize::from(b % 3)];
    k[2] = c;
    k[31] = c.wrapping_mul(37);
    B256::from(k)
}

fn acc(n: u64) -> Account {
    Account {
        nonce: n,
        balance: WideBalance::from(U256::from(n * 1_000_003)),
        ..Account::default()
    }
}

#[derive(Debug, Clone)]
enum Op {
    Block(
        Vec<(u8, u8, u8, Option<u64>)>,
        Vec<(u8, u8, u8, u8, u8)>,
        Vec<u8>,
    ),
    Unwind,
    Restart,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (
            prop::collection::vec((0u8..4, 0u8..3, 0u8..12, prop::option::weighted(0.7, 1u64..4)), 0..8),
            prop::collection::vec((0u8..4, 0u8..3, 0u8..12, 0u8..40, 0u8..3), 0..24),
            prop::collection::vec(any::<u8>(), 0..3),
        ).prop_map(|(a, s, w)| Op::Block(a, s, w)),
        2 => Just(Op::Unwind),
        1 => Just(Op::Restart),
    ]
}

/// The rows of the whole state built in one go on an empty row set.
fn fresh_rows(flat: &MemFlat) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let rows = Arc::new(MapRows::default());
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH);
    let mut accounts = BTreeMap::new();
    let mut storage = BTreeMap::new();
    for (ha, a) in flat.hashed_accounts() {
        for (hs, v) in flat.hashed_slots(ha) {
            storage.insert((ha, hs), v);
        }
        accounts.insert(ha, Some(a));
    }
    t.apply(&accounts, &storage);
    let f = t.collect();
    rows.apply(&f);
    rows.all()
}

fn describe(key: &[u8]) -> String {
    if let Some((prefix, nibs)) = pathpack::unpack_packed(key) {
        format!("packed prefix={prefix:?} nibs={nibs:?}")
    } else if let Some((prefix, nibs)) = pathpack::unpack_legacy(key) {
        format!("legacy prefix={prefix:?} nibs={nibs:?}")
    } else {
        format!("raw {key:?}")
    }
}

fn first_row_diff(have: &BTreeMap<Vec<u8>, Vec<u8>>, want: &BTreeMap<Vec<u8>, Vec<u8>>) -> String {
    let keys: BTreeSet<_> = have.keys().chain(want.keys()).cloned().collect();
    for k in keys {
        let a = have.get(&k);
        let b = want.get(&k);
        if a != b {
            return format!(
                "first differing key {}: have={a:?} want={b:?}",
                describe(&k)
            );
        }
    }
    "rows differ but no key-level difference found".into()
}

/// A packed key and a legacy key of the same position must not both hold a row.
fn assert_no_dual_layout(rows: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let packed: BTreeSet<_> = rows
        .keys()
        .filter_map(|k| pathpack::unpack_packed(k))
        .collect();
    for k in rows.keys() {
        if let Some(pos) = pathpack::unpack_legacy(k) {
            assert!(
                !packed.contains(&pos),
                "packed and legacy rows both present at {}",
                describe(k)
            );
        }
    }
}

fn run(ops: Vec<Op>, depth: usize) {
    let rows = Arc::new(MapRows::default());
    let mut t =
        StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_prune_depth(depth);
    let mut mem = StateTrie::default();
    let mut flat = MemFlat::default();
    let mut stack: Vec<HashedDiff> = Vec::new();
    let mut root = alloy_trie::EMPTY_ROOT_HASH;
    for op in ops {
        match op {
            Op::Block(accounts, slots, wipe) => {
                let mut d = HashedDiff::default();
                for (a, b, c, v) in accounts {
                    d.accounts.insert(key(a, b, c), v.map(acc));
                }
                for (a, b, c, s, v) in slots {
                    d.storage
                        .insert((key(a, b, c), key(s, s / 4, s)), U256::from(v));
                }
                // a slot of an account that does not exist after the block is not part of any root
                let live = |ha: &B256| match d.accounts.get(ha) {
                    Some(a) => a.is_some(),
                    None => flat.hashed_account(*ha).is_some(),
                };
                let dead: Vec<_> = d
                    .storage
                    .keys()
                    .filter(|(a, _)| !live(a))
                    .copied()
                    .collect();
                for k in dead {
                    d.storage.remove(&k);
                }
                // ADR-011: some accounts that end as `Some` are recreations (their old storage is gone)
                let survivors: Vec<B256> = d
                    .accounts
                    .iter()
                    .filter(|(_, a)| a.is_some())
                    .map(|(h, _)| *h)
                    .collect();
                if !survivors.is_empty() {
                    for w in wipe {
                        d.wiped.insert(survivors[usize::from(w) % survivors.len()]);
                    }
                }
                let cs = d.apply(&mut flat).unwrap();
                let (r1, _) = t.apply_with(&d.accounts, &d.storage, &d.wiped);
                let (r2, _) = mem.apply_with(&d.accounts, &d.storage, &d.wiped);
                assert_eq!(r1, r2, "persisted root equals the in-memory root");
                root = r1;
                stack.push(cs);
            }
            Op::Unwind => {
                if let Some(cs) = stack.pop() {
                    cs.revert(&mut flat);
                    let (r1, _) = t.apply(&cs.accounts, &cs.storage);
                    let (r2, _) = mem.apply(&cs.accounts, &cs.storage);
                    assert_eq!(r1, r2);
                    root = r1;
                }
            }
            Op::Restart => {
                t = StateTrie::persisted(rows.clone(), root).with_prune_depth(depth);
            }
        }
        assert_eq!(root, flat_root(&flat), "root equals the whole-table root");
        let f = t.collect();
        rows.apply(&f);
        t.finish();
        assert!(!t.failed());
        let have = rows.all();
        let want = fresh_rows(&flat);
        assert_no_dual_layout(&have);
        assert_eq!(have, want, "{}", first_row_diff(&have, &want));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn persisted_trie_equals_in_memory_trie(ops in prop::collection::vec(op(), 1..20)) {
        run(ops.clone(), 0); // every node but the root is a stub after each flush
        run(ops.clone(), 2);
        run(ops, 5);
    }
}

/// a leftover legacy row at a position that is rewritten or dropped is deleted,
/// a restart from the packed rows keeps the same root, and a packed+legacy pair never remains.
#[test]
fn packed_flush_drops_legacy_rows_and_survives_restart() {
    let rows = Arc::new(MapRows::default());
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_prune_depth(0);
    let mut accounts = BTreeMap::new();
    for i in 0..8u8 {
        accounts.insert(key(i, i, i), Some(acc(u64::from(i) + 1)));
    }
    let (root, _) = t.apply(&accounts, &BTreeMap::new());
    rows.apply(&t.collect());
    t.finish();

    // plant a legacy row at a packed position (the leftover of the packed-key migration)
    let planted = {
        let mut m = rows.0.lock().unwrap();
        let packed = m
            .keys()
            .find(|k| pathpack::is_packed(k) && k.len() > 2)
            .cloned()
            .expect("a packed row below the root");
        let (prefix, nibs) = pathpack::unpack_packed(&packed).expect("packed");
        let legacy = pathpack::legacy_key(&prefix, &nibs);
        let val = m.get(&packed).expect("row").clone();
        m.insert(legacy.clone(), val);
        legacy
    };

    let mut next = BTreeMap::new();
    for i in 0..8u8 {
        next.insert(key(i, i, i), Some(acc(u64::from(i) + 50)));
    }
    let (root2, _) = t.apply(&next, &BTreeMap::new());
    rows.apply(&t.collect());
    t.finish();
    let have = rows.all();
    assert!(
        !have.contains_key(&planted),
        "legacy row {} still present after the flush",
        describe(&planted)
    );
    assert_no_dual_layout(&have);
    assert_eq!(
        have,
        fresh_rows(&{
            let mut flat = MemFlat::default();
            let d = HashedDiff {
                accounts: next.clone(),
                ..HashedDiff::default()
            };
            d.apply(&mut flat).unwrap();
            flat
        })
    );

    let mut restarted = StateTrie::persisted(rows.clone(), root2).with_prune_depth(0);
    let mut third = BTreeMap::new();
    for i in 0..8u8 {
        third.insert(key(i, i, i), Some(acc(u64::from(i) + 90)));
    }
    let (r_disk, _) = restarted.apply(&third, &BTreeMap::new());
    let mut mem = StateTrie::default();
    // rebuild in-memory from the post-second state then apply third
    let mut mem_accounts = BTreeMap::new();
    for i in 0..8u8 {
        mem_accounts.insert(key(i, i, i), Some(acc(u64::from(i) + 50)));
    }
    mem.apply(&mem_accounts, &BTreeMap::new());
    let (r_mem, _) = mem.apply(&third, &BTreeMap::new());
    assert_eq!(r_disk, r_mem, "restarted disk trie matches in-memory");
    rows.apply(&restarted.collect());
    restarted.finish();
    assert_no_dual_layout(&rows.all());
    let _ = root;
}

#[test]
fn a_row_that_does_not_match_its_hash_is_refused() {
    let rows = Arc::new(MapRows::default());
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_prune_depth(0);
    let mut accounts = BTreeMap::new();
    for i in 0..20u8 {
        accounts.insert(key(i, i, i), Some(acc(u64::from(i) + 1)));
    }
    let (root, _) = t.apply(&accounts, &BTreeMap::new());
    rows.apply(&t.collect());
    t.finish();
    // damage one row below the root
    {
        let mut m = rows.0.lock().unwrap();
        let k = m.keys().find(|k| k.len() > 2).unwrap().clone();
        let v = m.get_mut(&k).unwrap();
        let last = v.len() - 1;
        v[last] ^= 1;
    }
    let mut t = StateTrie::persisted(rows, root);
    let mut a2 = BTreeMap::new();
    for i in 0..20u8 {
        a2.insert(key(i, i, i), Some(acc(u64::from(i) + 100)));
    }
    t.apply(&a2, &BTreeMap::new());
    assert!(t.failed());
}

/// a trie over warmed rows gives the same root and the same flush as one over the plain
/// rows, through inserts, a delete and storage; and a damaged row is refused with or without the layer.
#[test]
fn warmed_rows_change_nothing_and_hide_no_error() {
    use xone_state::mpt::Prefetched;
    let rows = Arc::new(MapRows::default());
    let mut base =
        StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_prune_depth(0);
    let (mut accounts, mut slots) = (BTreeMap::new(), BTreeMap::new());
    for i in 0..30u8 {
        accounts.insert(key(i, i, i), Some(acc(u64::from(i) + 1)));
        slots.insert((key(i, i, i), key(i, 1, 2)), U256::from(i + 1));
    }
    let (root, _) = base.apply(&accounts, &slots);
    rows.apply(&base.collect());
    base.finish();

    let mut next = BTreeMap::new();
    for i in (0..30u8).step_by(2) {
        next.insert(key(i, i, i), Some(acc(u64::from(i) + 500)));
    }
    next.insert(key(3, 3, 3), None); // a delete
    let mut nslots = BTreeMap::new();
    nslots.insert((key(4, 4, 4), key(9, 9, 9)), U256::from(77));

    let mut plain = StateTrie::persisted(rows.clone(), root).with_prune_depth(0);
    let (r_plain, _) = plain.apply(&next, &nslots);
    let f_plain = plain.collect();

    let warm = Arc::new(Prefetched::new(rows.clone()));
    let keys: Vec<Vec<u8>> = rows.all().into_keys().collect();
    let n = warm.warm(&keys, 10_000, 1 << 20);
    assert_eq!(n, rows.all().len(), "every row found is kept");
    let mut t = StateTrie::persisted(warm.clone(), root).with_prune_depth(0);
    let (r_warm, _) = t.apply(&next, &nslots);
    assert_eq!(r_warm, r_plain);
    assert_eq!(t.collect(), f_plain);
    assert!(!t.failed());

    // limits: rows and bytes are respected, missing keys are skipped
    let small = Prefetched::new(rows.clone());
    let all: Vec<Vec<u8>> = rows.all().into_keys().collect();
    assert_eq!(small.warm(all.clone(), 3, 1 << 20), 3);
    let tiny = Prefetched::new(rows.clone());
    assert_eq!(tiny.warm(all, 10_000, 1), 0);
    assert_eq!(small.warm(vec![vec![9, 9, 9, 9]], 10, 1 << 20), 0);

    // a damaged row: the warmed layer holds the damaged bytes and the trie still refuses it
    {
        let mut m = rows.0.lock().unwrap();
        let k = m.keys().find(|k| k.len() > 2).unwrap().clone();
        let v = m.get_mut(&k).unwrap();
        let last = v.len() - 1;
        v[last] ^= 1;
    }
    let warm = Arc::new(Prefetched::new(rows.clone()));
    let keys: Vec<Vec<u8>> = rows.all().into_keys().collect();
    warm.warm(&keys, 10_000, 1 << 20);
    let mut t = StateTrie::persisted(warm, root);
    t.apply(&next, &nslots);
    assert!(t.failed());
}

/// a second warm adds to the first; a read after `clear` goes to the inner store; after a
/// committed flush (`finish`) a read returns the new row, not the warmed one.
#[test]
fn warming_accumulates_and_a_flush_clears_it() {
    use xone_state::mpt::Prefetched;
    let rows = Arc::new(MapRows::default());
    {
        let mut m = rows.0.lock().unwrap();
        m.insert(vec![0, 1], vec![0xa]);
        m.insert(vec![0, 2], vec![0xb]);
    }
    let warm = Prefetched::new(rows.clone());
    assert_eq!(warm.warm(vec![vec![0, 1]], 10, 1 << 20), 1);
    assert_eq!(warm.warm(vec![vec![0, 2]], 10, 1 << 20), 1);
    // both key sets are served from the cache: the store no longer has them
    rows.0.lock().unwrap().clear();
    assert_eq!(warm.node(&[0, 1]), Some(vec![0xa]));
    assert_eq!(warm.node(&[0, 2]), Some(vec![0xb]));
    // the limits count the rows already warmed
    rows.0.lock().unwrap().insert(vec![0, 3], vec![0xc]);
    assert_eq!(warm.warm(vec![vec![0, 3]], 2, 1 << 20), 0);
    assert_eq!(warm.warm(vec![vec![0, 3]], 10, 2), 0);
    // after clear: the inner store answers
    warm.clear();
    assert_eq!(warm.node(&[0, 1]), None);
    assert_eq!(warm.node(&[0, 3]), Some(vec![0xc]));

    // through the trie: a row warmed before a committed flush is not served after it
    let rows = Arc::new(MapRows::default());
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_prune_depth(0);
    let mut a1 = BTreeMap::new();
    for i in 0..8u8 {
        a1.insert(key(i, i, i), Some(acc(u64::from(i) + 1)));
    }
    t.apply(&a1, &BTreeMap::new());
    rows.apply(&t.collect());
    t.finish();
    let warmer = t.rows().unwrap();
    let keys: Vec<Vec<u8>> = rows.all().into_keys().collect();
    assert!(warmer.warm(&keys, 10_000, 1 << 20) > 0);
    let mut a2 = BTreeMap::new();
    a2.insert(key(1, 1, 1), Some(acc(900)));
    let (r2, _) = t.apply(&a2, &BTreeMap::new());
    rows.apply(&t.collect());
    t.finish();
    for k in rows.all().keys() {
        assert_eq!(
            warmer.node(k),
            rows.node(k),
            "a read after the flush is the new row"
        );
    }
    let mut fresh = StateTrie::persisted(rows.clone(), r2).with_prune_depth(0);
    let (again, _) = fresh.apply(&BTreeMap::new(), &BTreeMap::new());
    assert_eq!(again, r2);
    assert!(!fresh.failed());
}

/// The flushes after the first settle only the nodes that changed and every 256th walks the whole
/// trie: more than two full-walk periods of blocks keep the rows equal to the whole-state rows
/// (checked by `run` after each flush), at a prune depth that leaves nodes resident.
#[test]
fn incremental_settle_keeps_the_rows_over_many_flushes() {
    let mut x = 0x9e37_79b9_u32;
    let mut next = move || {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        u8::try_from(x >> 24).unwrap_or(0)
    };
    let ops: Vec<Op> = (0..600)
        .map(|i| match i {
            550 => Op::Restart,
            _ => Op::Block(
                (0..3)
                    .map(|_| {
                        (
                            next() % 4,
                            next() % 3,
                            next() % 12,
                            (next() % 4 != 0).then(|| u64::from(next() % 3) + 1),
                        )
                    })
                    .collect(),
                (0..4)
                    .map(|_| (next() % 4, next() % 3, next() % 12, next() % 40, next() % 3))
                    .collect(),
                vec![],
            ),
        })
        .collect();
    run(ops.clone(), 2);
    run(ops, 5);
}

/// `--sync.overlap`: the next block's root is held over the block being committed when its rows
/// are finished. Each flush must still hold only its own block's nodes, as without overlap
/// (it held every node since the last finish, 4.6x the bytes on Hoodi).
#[test]
fn a_held_next_root_does_not_grow_the_flushes() {
    use alloy_primitives::{keccak256, Address};
    use xone_state::{provider::SideRoots, StateDiff, StateProvider, StateRead};
    let diff = |i: u8| {
        let mut d = StateDiff::default();
        for a in [Address::with_last_byte(i), Address::with_last_byte(200)] {
            d.accounts.insert(a, Some(acc(u64::from(i))));
            for s in 0..4u8 {
                d.storage
                    .insert((a, B256::with_last_byte(s)), U256::from(i) + U256::from(s));
            }
        }
        d
    };
    let h = |i: u8| keccak256([i]);
    let run = |overlap: bool| {
        let rows = Arc::new(MapRows::default());
        let trie = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH);
        let mut p = StateProvider::from_head_with(MemFlat::default(), (0, h(0)), vec![], 64, trie);
        let mut flushes = Vec::new();
        for i in 1..=12u8 {
            let (root, f) = p.trie_rows(&diff(i));
            rows.apply(&f);
            flushes.push((root, f.put));
            if overlap {
                let d = diff(i);
                let v = p.at(h(i - 1)).unwrap().child(&d);
                SideRoots(&v).root_with(&diff(i + 1)).unwrap();
            }
            p.commit_block(h(i), h(i - 1), &diff(i)).unwrap();
            p.trie_finish();
        }
        (flushes, rows.all())
    };
    let (plain, plain_rows) = run(false);
    let (over, over_rows) = run(true);
    for (i, (a, b)) in plain.iter().zip(&over).enumerate() {
        assert_eq!(a.0, b.0, "block {}: root", i + 1);
        assert_eq!(a.1.len(), b.1.len(), "block {}: rows written", i + 1);
    }
    assert!(plain_rows == over_rows, "the row sets differ");
}
