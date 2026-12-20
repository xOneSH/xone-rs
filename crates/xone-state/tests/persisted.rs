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

    /// Flips one byte of one row whose key starts with `prefix`.
    fn flip_one(&self, prefix: &[u8]) -> bool {
        let mut m = self.0.lock().unwrap();
        let Some(k) = m.keys().find(|k| k.starts_with(prefix)).cloned() else {
            return false;
        };
        let Some(v) = m.get_mut(&k) else {
            return false;
        };
        let Some(b) = v.first_mut() else {
            return false;
        };
        *b ^= 0xff;
        true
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

fn run(ops: Vec<Op>, depth: usize, cache: usize) {
    let rows = Arc::new(MapRows::default());
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
        .with_prune_depth(depth)
        .with_trie_cache(cache);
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
                t = StateTrie::persisted(rows.clone(), root)
                    .with_prune_depth(depth)
                    .with_trie_cache(cache);
            }
        }
        assert_eq!(root, flat_root(&flat), "root equals the whole-table root");
        let f = t.collect();
        rows.apply(&f);
        t.finish();
        assert!(!t.failed());
        let (bound, walked) = (t.trie_cache().1, t.trie_cache_walked());
        assert!(
            walked <= bound && bound <= cache,
            "the kept tries ({walked} bytes walked, {bound} counted) stay within {cache}"
        );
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
        run(ops.clone(), 0, 0); // every node but the root is a stub after each flush
        run(ops.clone(), 2, 0);
        run(ops.clone(), 5, 0);
        // storage tries kept across flushes: all of them, then a bound that evicts
        run(ops.clone(), 5, usize::MAX);
        run(ops.clone(), 0, usize::MAX);
        run(ops, 5, 2_000);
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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    /// As a property: legacy-layout rows planted at any subset of packed positions are
    /// gone after the next flush, whatever the flush rewrites or drops, and the row set is that
    /// of a trie built in one go.
    #[test]
    fn a_flush_deletes_every_planted_legacy_row(
        first in prop::collection::btree_map((0u8..8, 0u8..8, 0u8..8), 1u64..100, 2..24),
        extra in prop::collection::btree_map((0u8..8, 0u8..8, 0u8..8), 100u64..200, 0..12),
        drop_mask in any::<u32>(),
        plant in prop::collection::vec(any::<prop::sample::Index>(), 1..6),
    ) {
        let rows = Arc::new(MapRows::default());
        let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_prune_depth(0);
        let mut state: BTreeMap<B256, Account> = BTreeMap::new();
        let mut accounts = BTreeMap::new();
        for ((a, b, c), n) in &first {
            accounts.insert(key(*a, *b, *c), Some(acc(*n)));
            state.insert(key(*a, *b, *c), acc(*n));
        }
        t.apply(&accounts, &BTreeMap::new());
        rows.apply(&t.collect());
        t.finish();
        let mut planted = Vec::new();
        {
            let mut m = rows.0.lock().unwrap();
            let packed: Vec<_> = m.keys().filter(|k| pathpack::is_packed(k) && k.len() > 2).cloned().collect();
            prop_assume!(!packed.is_empty());
            for i in &plant {
                let k = &packed[i.index(packed.len())];
                let (prefix, nibs) = pathpack::unpack_packed(k).expect("packed");
                let legacy = pathpack::legacy_key(&prefix, &nibs);
                let val = m.get(k).expect("row").clone();
                m.insert(legacy.clone(), val);
                planted.push(legacy);
            }
        }
        // every first account is rewritten (new value) or dropped, so every position the plant
        // sits on is rewritten or dropped; the legacy row must go with it
        let mut next = BTreeMap::new();
        for (i, ((a, b, c), n)) in first.iter().enumerate() {
            let k = key(*a, *b, *c);
            if drop_mask >> (i % 32) & 1 == 1 {
                next.insert(k, None);
                state.remove(&k);
            } else {
                next.insert(k, Some(acc(n + 500)));
                state.insert(k, acc(n + 500));
            }
        }
        for ((a, b, c), n) in &extra {
            next.insert(key(*a, *b, *c), Some(acc(*n)));
            state.insert(key(*a, *b, *c), acc(*n));
        }
        t.apply(&next, &BTreeMap::new());
        rows.apply(&t.collect());
        t.finish();
        let have = rows.all();
        assert_no_dual_layout(&have);
        let mut flat = MemFlat::default();
        let d = HashedDiff {
            accounts: state.into_iter().map(|(k, v)| (k, Some(v))).collect(),
            ..HashedDiff::default()
        };
        d.apply(&mut flat).unwrap();
        let want = fresh_rows(&flat);
        prop_assert!(
            planted.iter().all(|k| !have.contains_key(k)),
            "a planted legacy row survived the flush"
        );
        prop_assert_eq!(&have, &want);
    }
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
    run(ops.clone(), 2, 0);
    run(ops.clone(), 5, 0);
    run(ops.clone(), 5, usize::MAX);
    run(ops, 5, 3_000);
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

/// With a next block's root held (`--sync.overlap`), finishing a flush keeps the nodes on
/// the held diff's paths, so applying that diff again on the committed trie reads no row back
/// (it read every pruned node on those paths again: the commit thread took 2.2x the time).
#[test]
fn a_held_next_root_is_not_read_back_at_finish() {
    use alloy_primitives::{keccak256, Address};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xone_state::{provider::SideRoots, StateDiff, StateProvider, StateRead};

    #[derive(Default)]
    struct Counted(MapRows, AtomicUsize);
    impl NodeRows for Counted {
        fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.1.fetch_add(1, Ordering::Relaxed);
            self.0.node(key)
        }
    }
    // many accounts and slots so the paths reach below the prune depth, and one contract
    // written in every block
    let diff = |i: u8| {
        let mut d = StateDiff::default();
        for j in 0..40u8 {
            let a = Address::with_last_byte(j.wrapping_mul(7).wrapping_add(i));
            d.accounts.insert(a, Some(acc(u64::from(i) + u64::from(j))));
            for s in 0..6u8 {
                d.storage.insert(
                    (a, B256::with_last_byte(s.wrapping_add(i))),
                    U256::from(i) + U256::from(s) + U256::from(1u8),
                );
            }
        }
        let c = Address::with_last_byte(250);
        d.accounts.insert(c, Some(acc(u64::from(i))));
        for s in 0..64u8 {
            d.storage.insert(
                (c, B256::with_last_byte(s)),
                U256::from(i) * U256::from(1000u32) + U256::from(s),
            );
        }
        d
    };
    let h = |i: u8| keccak256([i]);
    let run = |overlap: bool, cache: usize| {
        let rows = Arc::new(Counted::default());
        let trie = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
            .with_prune_depth(1)
            .with_trie_cache(cache);
        let mut p = StateProvider::from_head_with(MemFlat::default(), (0, h(0)), vec![], 64, trie);
        let mut out = Vec::new();
        let mut finish_reads = 0;
        for i in 1..=10u8 {
            let (root, f) = p.trie_rows(&diff(i));
            rows.0.apply(&f);
            if overlap {
                let d = diff(i);
                let v = p.at(h(i - 1)).unwrap().child(&d);
                SideRoots(&v).root_with(&diff(i + 1)).unwrap();
            }
            p.commit_block(h(i), h(i - 1), &diff(i)).unwrap();
            let before = rows.1.load(Ordering::Relaxed);
            p.trie_finish();
            finish_reads += rows.1.load(Ordering::Relaxed) - before;
            assert!(!p.trie_failed(), "block {i}");
            out.push((root, f.put.len()));
        }
        (out, rows.0.all(), finish_reads)
    };
    for cache in [0, usize::MAX] {
        let (plain, plain_rows, _) = run(false, cache);
        let (over, over_rows, reads) = run(true, cache);
        assert_eq!(
            plain, over,
            "cache {cache}: roots and rows written per block"
        );
        assert!(
            plain_rows == over_rows,
            "cache {cache}: the row sets differ"
        );
        // Undoing a key the held diff added may merge a branch with a sibling no walk loaded yet
        // (one row, before the finish). Nothing the finish prunes is read again: the old path read
        // about 100,000 rows here.
        assert!(
            reads <= 10,
            "cache {cache}: {reads} rows read back while finishing"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// For any blocks: with the next block's root held over each commit, every flush writes
    /// the rows it writes without the held root, the roots agree, the row sets end equal, and
    /// finishing reads back at most the siblings an undo merges (two per held key), never the
    /// held paths it pruned.
    #[test]
    fn a_held_next_root_changes_no_flush_and_reads_nothing_back(
        blocks in prop::collection::vec(
            (
                prop::collection::vec((0u8..48, prop::option::weighted(0.85, 1u64..5)), 1..12),
                prop::collection::vec((0u8..48, 0u8..24, 0u64..4), 0..24),
            ),
            2..9,
        ),
        prune in 1usize..5,
        cache in prop_oneof![Just(0usize), Just(usize::MAX)],
    ) {
        use alloy_primitives::{keccak256, Address};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use xone_state::{provider::SideRoots, StateDiff, StateProvider, StateRead};

        #[derive(Default)]
        struct Counted(MapRows, AtomicUsize);
        impl NodeRows for Counted {
            fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.node(key)
            }
        }
        let diffs: Vec<StateDiff> = blocks
            .iter()
            .map(|(accs, slots)| {
                let mut d = StateDiff::default();
                for (a, n) in accs {
                    d.accounts.insert(Address::with_last_byte(*a), n.map(acc));
                }
                for (a, s, v) in slots {
                    let a = Address::with_last_byte(*a);
                    // a slot of an account the block deletes is not written
                    if !matches!(d.accounts.get(&a), Some(None)) {
                        d.storage.insert((a, B256::with_last_byte(*s)), U256::from(*v));
                    }
                }
                d
            })
            .collect();
        let held_keys: usize = diffs
            .iter()
            .skip(1)
            .map(|d| d.accounts.len() + d.storage.len())
            .sum();
        let h = |i: usize| keccak256(i.to_be_bytes());
        let run = |overlap: bool| {
            let rows = Arc::new(Counted::default());
            let trie = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
                .with_prune_depth(prune)
                .with_trie_cache(cache);
            let mut p =
                StateProvider::from_head_with(MemFlat::default(), (0, h(0)), vec![], 64, trie);
            let mut out = Vec::new();
            let mut reads = 0;
            for (i, d) in diffs.iter().enumerate() {
                let n = i + 1;
                let (root, f) = p.trie_rows(d);
                rows.0.apply(&f);
                if let Some(next) = diffs.get(n).filter(|_| overlap) {
                    let v = p.at(h(n - 1)).unwrap().child(d);
                    SideRoots(&v).root_with(next).unwrap();
                }
                p.commit_block(h(n), h(n - 1), d).unwrap();
                let before = rows.1.load(Ordering::Relaxed);
                p.trie_finish();
                reads += rows.1.load(Ordering::Relaxed) - before;
                assert!(!p.trie_failed(), "block {n}");
                let mut put = f.put.clone();
                put.sort();
                out.push((root, put));
            }
            (out, rows.0.all(), reads)
        };
        let (plain, plain_rows, _) = run(false);
        let (over, over_rows, reads) = run(true);
        prop_assert_eq!(plain, over);
        prop_assert!(plain_rows == over_rows, "the row sets differ");
        prop_assert!(
            reads <= 2 * held_keys,
            "{} rows read back while finishing, {} held keys",
            reads,
            held_keys
        );
    }
}

/// With a trie cache, a contract written in every block is not loaded from the rows
/// again after a flush; the roots are those without the cache, across flushes and an unwind.
#[test]
fn trie_cache_keeps_hot_storage_across_flushes() {
    let contract = key(1, 1, 1);
    let block = |i: u64| {
        let mut accounts = BTreeMap::new();
        accounts.insert(contract, Some(acc(i)));
        let storage: BTreeMap<_, _> = (0..200u32)
            .map(|n| {
                let hs = alloy_primitives::keccak256(n.to_be_bytes());
                ((contract, hs), U256::from(i * 1000 + u64::from(n)))
            })
            .collect();
        (accounts, storage)
    };
    let run = |cache: usize| {
        let rows = Arc::new(MapRows::default());
        let mut t =
            StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_trie_cache(cache);
        let mut roots = Vec::new();
        let mut loads = Vec::new();
        // six blocks, then the last unwound across its flush (its changeset writes block 5's
        // values back), then block 7
        for i in [1, 2, 3, 4, 5, 6, 5, 7] {
            let (a, s) = block(i);
            roots.push(t.apply(&a, &s).0);
            rows.apply(&t.collect());
            t.finish();
            assert!(!t.failed());
            loads.push(t.last_loads());
        }
        let st = t.trie_cache_stats();
        assert_eq!((st.tries, st.bytes), t.trie_cache());
        (roots, loads, (t.trie_cache().0, st.hits))
    };
    let (off, off_loads, off_kept) = run(0);
    let (on, on_loads, on_kept) = run(usize::MAX);
    let (tiny, tiny_loads, tiny_kept) = run(1);
    assert_eq!(off, on, "roots with and without the cache");
    assert_eq!(off, tiny);
    assert_eq!(off_kept.0, 0);
    assert_eq!(tiny_kept.0, 0, "a bound below one trie keeps none");
    assert_eq!(tiny_loads, off_loads);
    assert_eq!(on_kept.0, 1, "the contract's storage trie is kept");
    assert_eq!(off_kept.1, 0, "no hit without a cache");
    assert!(
        on_kept.1 >= 6,
        "each block after the first takes it back: {}",
        on_kept.1
    );
    eprintln!("trie rows loaded per block: off {off_loads:?}, on {on_loads:?}");
    for i in 1..on_loads.len() {
        assert!(off_loads[i] > 100, "{off_loads:?}");
        assert_eq!(
            on_loads[i], 0,
            "the kept trie is loaded again: {on_loads:?}"
        );
    }
}

/// The bytes of the kept tries are an upper bound of what they hold, so the bound holds
/// when tries are loaded a path at a time (a restart, then one slot per contract per block).
#[test]
fn trie_cache_bytes_bound_what_is_held() {
    let contract = |c: u32| alloy_primitives::keccak256((c + 1_000_000).to_be_bytes());
    let slot = |n: u32| alloy_primitives::keccak256(n.to_be_bytes());
    let block = |i: u32, per: std::ops::Range<u32>| {
        let mut accounts = BTreeMap::new();
        let mut storage = BTreeMap::new();
        for c in 0..40 {
            accounts.insert(contract(c), Some(acc(u64::from(i))));
            for n in per.clone() {
                storage.insert((contract(c), slot(n * 7 + i)), U256::from(i + n + 1));
            }
        }
        (accounts, storage)
    };
    let cap = 60_000;
    let run = |cache: usize| {
        let rows = Arc::new(MapRows::default());
        let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH);
        let (a, s) = block(0, 0..200);
        let mut root = t.apply(&a, &s).0;
        rows.apply(&t.collect());
        t.finish();
        // a restart: every trie is a stub, the cache fills a path at a time
        t = StateTrie::persisted(rows.clone(), root).with_trie_cache(cache);
        let mut roots = Vec::new();
        for i in 1..=40 {
            let (a, s) = block(i, 0..1);
            root = t.apply(&a, &s).0;
            roots.push(root);
            rows.apply(&t.collect());
            t.finish();
            assert!(!t.failed());
            let (bound, walked) = (t.trie_cache().1, t.trie_cache_walked());
            assert!(
                walked <= bound && bound <= cache,
                "block {i}: {walked} bytes held, {bound} counted, bound {cache}"
            );
        }
        (roots, t.trie_cache())
    };
    let (off, _) = run(0);
    let (on, kept) = run(cap);
    assert_eq!(off, on, "roots with and without the cache");
    assert!(kept.0 > 0, "some tries are kept: {kept:?}");
}

/// The running total of the kept tries' bytes equals their sum after many flushes that
/// take tries back, delete accounts and evict, and eviction leaves the cache within the bound.
#[test]
fn trie_cache_running_total_is_the_sum() {
    let contract = |c: u32| alloy_primitives::keccak256((c + 2_000_000).to_be_bytes());
    let slot = |n: u32| alloy_primitives::keccak256(n.to_be_bytes());
    let cap = 80_000;
    let run = |cache: usize| {
        let rows = Arc::new(MapRows::default());
        let mut t =
            StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_trie_cache(cache);
        let (mut roots, mut evictions) = (Vec::new(), 0);
        for i in 1..=120u32 {
            let mut accounts = BTreeMap::new();
            let mut storage = BTreeMap::new();
            // a moving window of contracts, so older tries go cold and are evicted
            for c in i..i + 12 {
                accounts.insert(contract(c % 60), Some(acc(u64::from(i))));
                for n in 0..(c % 5 + 1) * 8 {
                    storage.insert((contract(c % 60), slot(n + i)), U256::from(i + n + 1));
                }
            }
            if i % 7 == 0 {
                accounts.insert(contract((i + 3) % 60), None);
            }
            let before = t.trie_cache().0;
            roots.push(t.apply(&accounts, &storage).0);
            rows.apply(&t.collect());
            t.finish();
            assert!(!t.failed());
            let (kept, total) = t.trie_cache();
            assert_eq!(total, t.trie_cache_summed(), "block {i}");
            assert!(total <= cache, "block {i}: {total} over {cache}");
            evictions += usize::from(cache > 0 && kept < before);
        }
        // the counter counts the evictions only (a deleted account's trie goes without one)
        assert_eq!(t.trie_cache_stats().evictions > 0, evictions > 0);
        (roots, evictions)
    };
    let (off, _) = run(0);
    let (on, evictions) = run(cap);
    assert_eq!(off, on, "roots with and without the cache");
    assert!(evictions > 0, "the cache evicted");
}

/// A kept storage trie is settled by what the flush changed, not walked whole each block,
/// and a trie larger than the whole bound is not kept.
#[test]
fn trie_cache_settles_only_what_changed() {
    let contract = key(1, 1, 1);
    let slot = |n: u32| alloy_primitives::keccak256(n.to_be_bytes());
    let block = |i: u64, slots: std::ops::Range<u32>| {
        let mut accounts = BTreeMap::new();
        accounts.insert(contract, Some(acc(i)));
        let storage: BTreeMap<_, _> = slots
            .map(|n| ((contract, slot(n)), U256::from(i * 100_000 + u64::from(n))))
            .collect();
        (accounts, storage)
    };
    let run = |cache: usize| {
        let rows = Arc::new(MapRows::default());
        let mut t =
            StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_trie_cache(cache);
        let mut roots = Vec::new();
        let mut settled = Vec::new();
        // a deep contract, then ten slots a block
        for (i, r) in [(1, 0..5_000), (2, 0..10), (3, 10..20), (4, 20..30)] {
            let (a, s) = block(i, r);
            roots.push(t.apply(&a, &s).0);
            rows.apply(&t.collect());
            t.finish();
            assert!(!t.failed());
            settled.push((t.last_settled(), t.trie_cache()));
        }
        (roots, settled)
    };
    let (off, _) = run(0);
    let (on, settled) = run(usize::MAX);
    assert_eq!(off, on, "roots with and without the cache");
    assert!(
        settled.iter().all(|s| s.1 .0 == 1),
        "the contract's storage trie is kept"
    );
    assert!(settled[0].0 > 4_000, "{settled:?}");
    for s in &settled[1..] {
        assert!(
            s.0 < 200,
            "a flush of ten slots walks the whole kept trie: {settled:?}"
        );
    }
    // a bound below the deep trie does not keep it (the next block reads a few rows again)
    let (small, small_settled) = run(settled[0].1 .1 / 2);
    assert_eq!(off, small);
    assert_eq!(
        small_settled[0].1,
        (0, 0),
        "a trie above the bound is not kept"
    );
}

/// With a trie cache, decoded nodes stay across flushes: a block that touches the same
/// accounts again is served from them, and the roots are those without the cache, across an unwind.
#[test]
fn node_cache_serves_reloads_and_keeps_roots() {
    let run = |cache: usize| {
        let rows = Arc::new(MapRows::default());
        let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
            .with_prune_depth(0)
            .with_trie_cache(cache);
        let mut roots = Vec::new();
        let mut all = BTreeMap::new();
        for i in 0..64u8 {
            all.insert(key(i, i / 3, i), Some(acc(1)));
        }
        roots.push(t.apply(&all, &BTreeMap::new()).0);
        rows.apply(&t.collect());
        t.finish();
        // the last two blocks write back the values of blocks 3 and 2, as an unwind does
        for i in [1u64, 2, 3, 4, 5, 6, 7, 8, 9, 10, 3, 2] {
            let mut d = BTreeMap::new();
            for a in 0..4u8 {
                d.insert(key(a, a / 3, a), Some(acc(i + u64::from(a))));
            }
            roots.push(t.apply(&d, &BTreeMap::new()).0);
            rows.apply(&t.collect());
            t.finish();
            assert!(!t.failed());
        }
        (roots, t.node_cache().map_or(0, |c| c.hits()))
    };
    let (off, off_hits) = run(0);
    let (on, on_hits) = run(1 << 20);
    assert_eq!(off, on, "roots with and without the node cache");
    assert_eq!(off_hits, 0);
    assert!(on_hits > 12, "reloads come from the cache: {on_hits}");
}

/// A restart with an empty kept-trie cache can load one storage trie back from the rows.
/// The account root stays the root of the flush.
#[test]
fn a_restart_reloads_a_kept_storage_trie_without_moving_the_root() {
    let rows = Arc::new(MapRows::default());
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
        .with_prune_depth(0)
        .with_trie_cache(1 << 20);
    let ha = key(1, 1, 1);
    let mut accounts = BTreeMap::new();
    accounts.insert(ha, Some(acc(1)));
    let mut storage = BTreeMap::new();
    for s in 0..8u8 {
        storage.insert((ha, key(s, s, s)), U256::from(u64::from(s) + 1));
    }
    let (root, _) = t.apply(&accounts, &storage);
    rows.apply(&t.collect());
    t.finish();
    assert_eq!(t.kept_tries(10), vec![ha]);
    assert_eq!(t.root(), root);

    let mut again = StateTrie::persisted(rows, root)
        .with_prune_depth(0)
        .with_trie_cache(1 << 20);
    assert!(again.kept_tries(10).is_empty());
    let later = std::time::Instant::now() + std::time::Duration::from_secs(30);
    assert!(again.preload_kept(ha, later));
    assert_eq!(again.kept_tries(10), vec![ha]);
    assert_eq!(again.root(), root);
    assert!(!again.failed());
    let hits = again.trie_cache_stats().hits;
    let mut next = BTreeMap::new();
    next.insert((ha, key(0, 0, 0)), U256::from(9));
    let (root2, _) = again.apply(&BTreeMap::new(), &next);
    assert_ne!(root2, root);
    assert!(again.trie_cache_stats().hits > hits);
    assert!(!again.failed());
}

fn later() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

fn one_storage_trie(rows: &Arc<MapRows>, slots: u8) -> (B256, B256) {
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
        .with_prune_depth(0)
        .with_trie_cache(1 << 20);
    let ha = key(1, 1, slots);
    let mut accounts = BTreeMap::new();
    accounts.insert(ha, Some(acc(1)));
    let mut storage = BTreeMap::new();
    for s in 0..slots {
        storage.insert((ha, key(s, s, s)), U256::from(u64::from(s) + 1));
    }
    let (root, _) = t.apply(&accounts, &storage);
    rows.apply(&t.collect());
    t.finish();
    (root, ha)
}

/// A storage row that does not match its hash is not kept, and the cache stays empty.
/// A trie larger than the cap is not kept either. A deadline that has already passed
/// loads nothing.
#[test]
fn a_bad_row_or_a_trie_over_the_cap_is_not_kept() {
    let rows = Arc::new(MapRows::default());
    let (root, ha) = one_storage_trie(&rows, 8);
    let prefix = {
        let mut p = vec![xone_state::mpt::STORAGE_PREFIX];
        p.extend_from_slice(ha.as_slice());
        p
    };
    assert!(rows.flip_one(&prefix), "no storage row to corrupt");
    let mut bad = StateTrie::persisted(rows.clone(), root)
        .with_prune_depth(0)
        .with_trie_cache(1 << 20);
    let before = bad.trie_cache();
    assert!(!bad.preload_kept(ha, later()));
    assert_eq!(bad.trie_cache(), before);
    assert!(bad.kept_tries(10).is_empty());

    let rows = Arc::new(MapRows::default());
    let (root, ha) = one_storage_trie(&rows, 8);
    let mut small = StateTrie::persisted(rows, root)
        .with_prune_depth(0)
        .with_trie_cache(1);
    assert!(!small.preload_kept(ha, later()));
    assert_eq!(small.trie_cache(), (0, 0));

    let rows = Arc::new(MapRows::default());
    let (root, ha) = one_storage_trie(&rows, 4);
    let mut late = StateTrie::persisted(rows, root)
        .with_prune_depth(0)
        .with_trie_cache(1 << 20);
    let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
    assert!(!late.preload_kept(ha, past));
    assert_eq!(late.trie_cache(), (0, 0));
}

/// Two tries that each fit the cap do not both stay when their bytes together pass it.
#[test]
fn a_second_trie_that_passes_the_running_total_is_refused() {
    let rows = Arc::new(MapRows::default());
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
        .with_prune_depth(0)
        .with_trie_cache(1 << 20);
    let ha = |n: u8| key(n, 1, 1);
    let mut accounts = BTreeMap::new();
    let mut storage = BTreeMap::new();
    for n in 1..=2u8 {
        accounts.insert(ha(n), Some(acc(1)));
        for s in 0..8u8 {
            storage.insert((ha(n), key(s, n, s)), U256::from(u64::from(s) + 1));
        }
    }
    let (root, _) = t.apply(&accounts, &storage);
    rows.apply(&t.collect());
    t.finish();
    let one = {
        let mut probe = StateTrie::persisted(rows.clone(), root)
            .with_prune_depth(0)
            .with_trie_cache(1 << 20);
        assert!(probe.preload_kept(ha(1), later()));
        probe.trie_cache().1
    };
    assert!(one > 0);
    let mut tight = StateTrie::persisted(rows, root)
        .with_prune_depth(0)
        .with_trie_cache(one);
    assert!(tight.preload_kept(ha(1), later()));
    assert_eq!(tight.trie_cache().0, 1);
    assert!(!tight.preload_kept(ha(2), later()));
    assert_eq!(tight.kept_tries(10), vec![ha(1)]);
    assert_eq!(tight.root(), root);
}

struct CountRows {
    rows: MapRows,
    reads: std::sync::atomic::AtomicUsize,
}

impl CountRows {
    fn apply(&self, f: &Flush) {
        self.rows.apply(f);
    }

    fn take_reads(&self) -> usize {
        self.reads.swap(0, std::sync::atomic::Ordering::Relaxed)
    }
}

impl NodeRows for CountRows {
    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.rows.node(key)
    }
}

/// The load stops once the bytes already held leave no room for another trie. A walk that ignores
/// that room, or that uses the whole cap, reads every node of the second trie.
#[test]
fn a_kept_trie_stops_when_the_remaining_room_is_gone() {
    let rows = Arc::new(CountRows {
        rows: MapRows::default(),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let mut built = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
        .with_prune_depth(0)
        .with_trie_cache(1 << 20);
    let ha = |n: u8| key(n, 1, 1);
    let mut accounts = BTreeMap::new();
    let mut storage = BTreeMap::new();
    for n in 1..=2u8 {
        accounts.insert(ha(n), Some(acc(1)));
        for s in 0..8u8 {
            storage.insert((ha(n), key(s, n, s)), U256::from(u64::from(s) + 1));
        }
    }
    let (root, _) = built.apply(&accounts, &storage);
    rows.apply(&built.collect());
    built.finish();
    let full = {
        rows.take_reads();
        let mut probe = StateTrie::persisted(rows.clone(), root)
            .with_prune_depth(0)
            .with_trie_cache(1 << 20);
        assert!(probe.preload_kept(ha(2), later()));
        let n = rows.take_reads();
        assert!(n > 1, "the storage trie is a single node ({n})");
        n
    };
    let held = {
        let mut probe = StateTrie::persisted(rows.clone(), root)
            .with_prune_depth(0)
            .with_trie_cache(1 << 20);
        assert!(probe.preload_kept(ha(1), later()));
        probe.trie_cache().1
    };
    assert!(held > 0);
    let mut tight = StateTrie::persisted(rows.clone(), root)
        .with_prune_depth(0)
        .with_trie_cache(0)
        .with_kept_cap(held);
    assert!(tight.preload_kept(ha(1), later()));
    rows.take_reads();
    assert!(!tight.preload_kept(ha(2), later()));
    let partial = rows.take_reads();
    assert!(
        partial * 2 < full,
        "the second trie was loaded whole ({partial} row reads, a full load is {full})"
    );
    assert_eq!(tight.kept_tries(10), vec![ha(1)]);
}
