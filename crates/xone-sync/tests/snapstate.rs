#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The snap download into the store's own tables (`--state.disk`, `SnapState`): the same download as
//! the in-memory `StateStore`, a kill at several points resumed from the rows and cursors the tables
//! hold, and a pivot that moves.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use alloy_primitives::{keccak256, Bytes, B256, U256};
use xone_db::mdbx::{Env, T};
use xone_snap::{
    client::{sync, Backend, Config, PeerError, StateStore, SyncError},
    server::{Limits, Server, Snapshot},
    testkit::{addr, flat_state, Loopback},
};
use xone_state::{trie::flat_root, FlatRead, FlatWrite, MemFlat};
use xone_sync::mdbx::snapstate::SnapState;

fn dir(tag: &str) -> PathBuf {
    // tests run on threads of one process: the same tag in two tests must not share a store
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("xone-snapstate-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn env(d: &std::path::Path) -> Arc<Env> {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Arc::new(Env::open(d, &names).unwrap())
}

fn server(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>) -> Server {
    Server::new(Snapshot::from_flat(flat, codes.clone()), Limits::default())
}

fn small() -> Config {
    Config {
        request_bytes: 32 * 1024,
        ..Config::default()
    }
}

fn changed(n: usize) -> (MemFlat, BTreeMap<B256, Bytes>) {
    let (mut flat, codes) = flat_state(n);
    for i in (0..2_000).step_by(13) {
        if let Some(mut a) = flat.account(addr(i)) {
            a.nonce += 1;
            flat.set_account(addr(i), Some(a));
        }
    }
    for i in (0..2_000).step_by(1000).skip(1) {
        flat.set_account(addr(i), None);
    }
    let slot = |s: usize| keccak256(format!("slot0-{s}"));
    flat.set_slot(addr(0), slot(5), U256::from(123_456u64));
    flat.set_slot(addr(0), slot(7), U256::ZERO);
    flat.set_slot(addr(0), slot(4000), U256::from(1u8));
    (flat, codes)
}

#[test]
fn the_table_backend_downloads_the_state_the_memory_store_does() {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let mut mem = StateStore::new(want);
    sync(
        &mut mem,
        &mut Loopback::new(server(&flat, &codes)),
        &small(),
    )
    .unwrap();
    let d = dir("same");
    let mut disk = SnapState::open(env(&d), want).unwrap();
    sync(
        &mut disk,
        &mut Loopback::new(server(&flat, &codes)),
        &small(),
    )
    .unwrap();
    assert_eq!(disk.progress().verified, Some(want));
    assert_eq!(disk.root().unwrap(), want);
    assert_eq!(disk.accounts().unwrap(), mem.accounts);
    for (a, slots) in &mem.storage {
        assert_eq!(&disk.slots(a).unwrap(), slots);
    }
    assert_eq!(disk.codes().unwrap(), mem.codes);
    let (accounts, slots, nodes) = disk.counts().unwrap();
    assert_eq!(accounts, mem.accounts.len());
    assert_eq!(
        slots,
        mem.storage.values().map(BTreeMap::len).sum::<usize>()
    );
    assert_eq!(nodes, mem.codes.len());
    assert_eq!(disk.progress().storage_next, mem.progress.storage_next);
    let _ = std::fs::remove_dir_all(&d);
}

/// A kill at several requests: the tables are what the disk holds, a new `SnapState` over them goes on
/// without asking again for a finished range.
#[test]
fn a_killed_table_download_resumes_from_its_cursors() {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let total = {
        let d = dir("fresh");
        let mut p = Loopback::new(server(&flat, &codes));
        sync(
            &mut SnapState::open(env(&d), want).unwrap(),
            &mut p,
            &small(),
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&d);
        p.log.len()
    };
    for kill in [0usize, 1, 2, 5, 13, total / 2, total - 1] {
        let d = dir(&format!("kill{kill}"));
        let mut first = Loopback::new(server(&flat, &codes));
        first.budget = Some(kill);
        let before = {
            let mut s = SnapState::open(env(&d), want).unwrap();
            let r = sync(&mut s, &mut first, &small());
            assert!(
                matches!(r, Err(SyncError::Peer(PeerError::Disconnected))),
                "kill {kill}: {r:?}"
            );
            s.progress().clone()
        }; // the environment is dropped: a restart
        let mut s = SnapState::open(env(&d), want).unwrap();
        assert_eq!(
            s.progress().next_account,
            before.next_account,
            "kill {kill}"
        );
        assert_eq!(
            s.progress().storage_next,
            before.storage_next,
            "kill {kill}"
        );
        let mut second = Loopback::new(server(&flat, &codes));
        sync(&mut s, &mut second, &small()).unwrap_or_else(|e| panic!("kill {kill}: {e}"));
        assert_eq!(s.root().unwrap(), want, "kill {kill}");
        assert_eq!(s.progress().verified, Some(want));
        if let Some(n) = before.next_account {
            for m in &second.log {
                if let xone_snap::codec::Message::GetAccountRange(r) = m {
                    assert!(r.origin >= n, "kill {kill}: account range below the cursor");
                }
            }
        }
        assert!(
            first.log.len() + second.log.len() <= total + 1,
            "kill {kill}: {} + {} > {total} + 1",
            first.log.len(),
            second.log.len()
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The pivot moves while the state downloads (and the process dies once): what came from the old
/// root stays, the rest comes from the new one, the heal pass makes the result exactly the new state.
#[test]
fn a_moved_pivot_is_healed_in_the_tables() {
    let (flat_a, codes_a) = flat_state(2_000);
    let (flat_b, codes_b) = changed(2_300);
    let (root_a, root_b) = (flat_root(&flat_a), flat_root(&flat_b));
    assert_ne!(root_a, root_b);
    let want = Snapshot::from_flat(&flat_b, codes_b.clone());
    for kill in [1usize, 7, 40] {
        let d = dir(&format!("move{kill}"));
        {
            let mut s = SnapState::open(env(&d), root_a).unwrap();
            let mut a = Loopback::new(server(&flat_a, &codes_a));
            a.budget = Some(kill);
            let _ = sync(&mut s, &mut a, &small());
        }
        // a restart with another pivot: the cursors of the old one stay, the pivot is replaced
        let mut s = SnapState::open(env(&d), root_b).unwrap();
        assert!(
            s.progress().stale || s.counts().unwrap().0 == 0,
            "kill {kill}"
        );
        let mut b = Loopback::new(server(&flat_b, &codes_b));
        sync(&mut s, &mut b, &small()).unwrap_or_else(|e| panic!("kill {kill}: {e}"));
        assert_eq!(s.progress().verified, Some(root_b), "kill {kill}");
        assert_eq!(s.root().unwrap(), root_b);
        assert_eq!(s.accounts().unwrap().len(), want.account_count());
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// a pivot that moves over a big account trie and a big storage trie (both past the split
/// size of a heal check) heals to the new root; a slot corrupted in the table before the move, with
/// no root kept, is found and healed too.
#[test]
fn a_moved_pivot_over_big_tries_heals_and_a_corrupted_slot_is_found() {
    let big = |flat: &mut MemFlat, from: u64, n: u64, add: u64| {
        for i in from..from + n {
            flat.set_slot(addr(7), keccak256(format!("big-{i}")), U256::from(i + add));
        }
    };
    let (mut flat_a, codes_a) = flat_state(5_000);
    big(&mut flat_a, 0, 6_000, 1);
    let (mut flat_b, codes_b) = changed(5_000);
    big(&mut flat_b, 0, 6_000, 1);
    big(&mut flat_b, 0, 40, 77); // 40 slots change
    big(&mut flat_b, 6_000, 25, 1); // 25 come
    let root_b = flat_root(&flat_b);
    for corrupt in [false, true] {
        let d = dir(&format!("bigmove{corrupt}"));
        let e = env(&d);
        {
            let mut s = SnapState::open(e.clone(), flat_root(&flat_a)).unwrap();
            sync(
                &mut s,
                &mut Loopback::new(server(&flat_a, &codes_a)),
                &small(),
            )
            .unwrap();
        }
        if corrupt {
            let ha = keccak256(addr(7));
            let k = [ha.as_slice(), keccak256(keccak256("big-3000")).as_slice()].concat();
            let tx = e.write().unwrap();
            assert!(tx.get(T::HashedStorages, &k).unwrap().is_some(), "slot row");
            tx.put(T::HashedStorages, &k, &[0x42]).unwrap();
            tx.del_range(T::SnapProgress, &[6u8], Some(&[7u8])).unwrap();
            tx.commit().unwrap();
        }
        let mut s = SnapState::open(e.clone(), root_b).unwrap();
        sync(
            &mut s,
            &mut Loopback::new(server(&flat_b, &codes_b)),
            &small(),
        )
        .unwrap_or_else(|err| panic!("corrupt {corrupt}: {err}"));
        assert_eq!(s.progress().verified, Some(root_b), "corrupt {corrupt}");
        assert_eq!(s.root().unwrap(), root_b, "corrupt {corrupt}");
        drop(s);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// Responses that answer fewer accounts than were asked (a byte budget of 2 KB): the accounts they
/// leave out are asked for again, and the download ends with every storage range done.
#[test]
fn short_storage_answers_leave_no_account_behind() {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let tiny = Config {
        request_bytes: 2 * 1024,
        storage_accounts: 64,
        ..Config::default()
    };
    let d = dir("short");
    let mut s = SnapState::open(env(&d), want).unwrap();
    sync(&mut s, &mut Loopback::new(server(&flat, &codes)), &tiny).unwrap();
    assert_eq!(s.root().unwrap(), want);
    assert!(s.settled().unwrap());
    let _ = std::fs::remove_dir_all(&d);
}

/// A pivot window that closes after a few node requests still leaves finished work behind: the
/// bounded heal goes depth first, so leaves of the new root are written before the window ends
/// (breadth first spent the window on the upper levels and wrote none, and a large moved state
/// never reached its leaves before the next pivot started it again from the root).
#[test]
fn a_short_pivot_window_still_writes_leaves() {
    let (flat_a, codes_a) = flat_state(2_000);
    let (flat_b, codes_b) = changed(2_300);
    let root_b = flat_root(&flat_b);
    let d = dir("window");
    let mut s = SnapState::open(env(&d), flat_root(&flat_a)).unwrap();
    let cfg = Config {
        nodes: 16,
        ..small()
    };
    sync(&mut s, &mut Loopback::new(server(&flat_a, &codes_a)), &cfg).unwrap();
    let before = s.accounts().unwrap();
    drop(s);
    let mut s = SnapState::open(env(&d), root_b).unwrap();
    let mut b = Loopback::new(server(&flat_b, &codes_b));
    b.budget = Some(10);
    assert!(sync(&mut s, &mut b, &cfg).is_err());
    let after = s.accounts().unwrap();
    let written = after
        .iter()
        .filter(|(h, a)| before.get(*h) != Some(*a))
        .count();
    assert!(written > 0, "a window of 10 node requests wrote no leaf");
    let _ = std::fs::remove_dir_all(&d);
}

// ---- snap/2 catch-up on the tables

mod catch_up {
    use super::*;
    use alloy_primitives::Address;
    use alloy_rlp::RlpEncodable;
    use xone_snap::{
        client::{sync_with, AccessPlan},
        codec::Message,
        testkit::WithLists,
    };

    #[derive(RlpEncodable)]
    struct V {
        index: u32,
        value: U256,
    }
    #[derive(RlpEncodable)]
    struct N {
        index: u32,
        nonce: u64,
    }
    #[derive(RlpEncodable)]
    struct C {
        index: u32,
        code: Bytes,
    }
    #[derive(RlpEncodable)]
    struct S {
        slot: U256,
        changes: Vec<V>,
    }
    #[derive(RlpEncodable)]
    struct A {
        address: Address,
        storage_changes: Vec<S>,
        storage_reads: Vec<U256>,
        balance_changes: Vec<V>,
        nonce_changes: Vec<N>,
        code_changes: Vec<C>,
    }

    fn slot(s: usize) -> B256 {
        keccak256(format!("slot0-{s}"))
    }

    /// One block over `flat_state(n)`: a balance and a nonce, a slot written, a slot cleared and a
    /// new slot of account 0. Returns the list and the state at the head.
    fn block(n: usize) -> (Bytes, MemFlat, BTreeMap<B256, Bytes>) {
        let (mut head, codes) = flat_state(n);
        let a13 = addr(13);
        let mut x = head.account(a13).unwrap();
        x.nonce += 2;
        x.balance = U256::from(777u64).into();
        head.set_account(a13, Some(x.clone()));
        head.set_slot(addr(0), slot(5), U256::from(123_456u64));
        head.set_slot(addr(0), slot(7), U256::ZERO);
        head.set_slot(addr(0), slot(4000), U256::from(1u8));
        let v = |value: U256| vec![V { index: 1, value }];
        let st = |k: usize, value: U256| S {
            slot: U256::from_be_bytes(slot(k).0),
            changes: v(value),
        };
        let list = alloy_rlp::encode(vec![
            A {
                address: a13,
                storage_changes: vec![],
                storage_reads: vec![],
                balance_changes: v(U256::from(777u64)),
                nonce_changes: vec![N {
                    index: 1,
                    nonce: x.nonce,
                }],
                code_changes: vec![],
            },
            A {
                address: addr(0),
                storage_changes: vec![
                    st(5, U256::from(123_456u64)),
                    st(7, U256::ZERO),
                    st(4000, U256::from(1u8)),
                ],
                storage_reads: vec![],
                balance_changes: vec![],
                nonce_changes: vec![],
                code_changes: vec![],
            },
        ]);
        (Bytes::from(list), head, codes)
    }

    /// A download of the pivot state, then the pivot moves to the head root.
    fn stale(n: usize, head_root: B256, tag: &str) -> (SnapState, PathBuf, B256) {
        let (flat, codes) = flat_state(n);
        let d = dir(tag);
        let mut s = SnapState::open(env(&d), flat_root(&flat)).unwrap();
        sync(&mut s, &mut Loopback::new(server(&flat, &codes)), &small()).unwrap();
        let pivot = s.root().unwrap();
        s.set_root(head_root).unwrap();
        (s, d, pivot)
    }

    #[test]
    fn lists_over_the_tables_reach_the_head_root_the_memory_store_does() {
        let (list, head, _) = block(1_500);
        let want = flat_root(&head);
        let (mut s, d, pivot) = stale(1_500, want, "cu-ok");
        assert_ne!(pivot, want);
        assert_eq!(s.catch_up(std::slice::from_ref(&list)).unwrap(), Some(2));
        assert_eq!(s.root().unwrap(), want);
        assert!(!s.progress().stale);
        // the memory store reaches the same rows
        let (flat, codes) = flat_state(1_500);
        let mut mem = StateStore::new(flat_root(&flat));
        sync(
            &mut mem,
            &mut Loopback::new(server(&flat, &codes)),
            &small(),
        )
        .unwrap();
        mem.set_root(want);
        assert_eq!(mem.catch_up(std::slice::from_ref(&list)).unwrap(), Some(2));
        assert_eq!(s.accounts().unwrap(), mem.accounts().unwrap());
        let h0 = keccak256(addr(0));
        assert_eq!(s.slots(&h0).unwrap(), mem.slots(&h0).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(8))]
        /// Invariant 42 (docs/assurance/invariants.tsv): a catch-up writes each account under
        /// `keccak(address)` and each slot under `keccak(address) ++ keccak(slot)`. Any list of nonce and
        /// slot changes reaches the head root, and the rows sit at those keys.
        #[test]
        fn catch_up_rows_sit_at_the_hashed_keys(
            nonces in proptest::collection::btree_map(0usize..300, 1_000u64..2_000, 1..12),
            slots in proptest::collection::btree_map(0usize..50, 0u64..4, 0..8),
        ) {
            // one list entry per address: account 10 carries slots, so it takes no nonce entry
            proptest::prop_assume!(!nonces.contains_key(&10));
            let (mut head, codes) = flat_state(300);
            let mut acc = Vec::new();
            for (i, n) in &nonces {
                let mut x = head.account(addr(*i)).unwrap();
                x.nonce = *n;
                head.set_account(addr(*i), Some(x));
                acc.push(A {
                    address: addr(*i),
                    storage_changes: vec![],
                    storage_reads: vec![],
                    balance_changes: vec![],
                    nonce_changes: vec![N { index: 1, nonce: *n }],
                    code_changes: vec![],
                });
            }
            let mut st = Vec::new();
            for (k, v) in &slots {
                head.set_slot(addr(10), slot(*k), U256::from(*v));
                st.push(S {
                    slot: U256::from_be_bytes(slot(*k).0),
                    changes: vec![V { index: 1, value: U256::from(*v) }],
                });
            }
            if !st.is_empty() {
                acc.push(A {
                    address: addr(10),
                    storage_changes: st,
                    storage_reads: vec![],
                    balance_changes: vec![],
                    nonce_changes: vec![],
                    code_changes: vec![],
                });
            }
            let list = Bytes::from(alloy_rlp::encode(acc));
            let want = flat_root(&head);
            let (flat, _) = flat_state(300);
            let d = dir("cu-prop");
            let e = env(&d);
            let mut s = SnapState::open(e.clone(), flat_root(&flat)).unwrap();
            sync(&mut s, &mut Loopback::new(server(&flat, &codes)), &small()).unwrap();
            s.set_root(want).unwrap();
            proptest::prop_assert!(s.catch_up(&[list]).unwrap().is_some());
            proptest::prop_assert_eq!(s.root().unwrap(), want);
            let rd = e.read().unwrap();
            let accounts = s.accounts().unwrap();
            for (i, n) in &nonces {
                let ha = keccak256(addr(*i));
                proptest::prop_assert!(rd.get(T::HashedAccounts, ha.as_slice()).unwrap().is_some());
                proptest::prop_assert_eq!(accounts[&ha].nonce, *n);
            }
            let ha = keccak256(addr(10));
            for (k, v) in &slots {
                let key = [ha.as_slice(), keccak256(slot(*k)).as_slice()].concat();
                proptest::prop_assert_eq!(
                    rd.get(T::HashedStorages, &key).unwrap().is_some(),
                    *v != 0,
                    "slot {} of {}", k, v
                );
            }
            drop(rd);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_list_that_misses_the_head_root_puts_the_rows_back() {
        let (list, head, _) = block(1_500);
        // a head that has one more change than the list carries
        let mut other = head;
        other.set_slot(addr(0), slot(9), U256::from(42u8));
        let want = flat_root(&other);
        let (mut s, d, pivot) = stale(1_500, want, "cu-bad");
        let before = s.accounts().unwrap();
        let h0 = keccak256(addr(0));
        let slots = s.slots(&h0).unwrap();
        assert_eq!(s.catch_up(&[list]).unwrap(), None);
        assert_eq!(s.accounts().unwrap(), before);
        assert_eq!(s.slots(&h0).unwrap(), slots);
        assert_eq!(
            s.root().unwrap(),
            pivot,
            "the rows are the pivot state again"
        );
        assert!(s.progress().stale, "the heal path still runs");
        // a malformed list changes nothing either
        assert_eq!(s.catch_up(&[Bytes::from_static(&[0xff])]).unwrap(), None);
        assert_eq!(s.accounts().unwrap(), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `sync_with` over the tables (the `--state.disk` path of the driver): the pivot moved over
    /// K = 3 blocks (an empty one, the block, an empty one), and a snap/2 peer of the head world
    /// sends the lists that `sent` gives it.
    fn sync_over_k(tag: &str, sent: impl Fn(usize, &Bytes) -> Option<Bytes>) -> (usize, usize) {
        let (list, head, codes) = block(1_500);
        let want = flat_root(&head);
        let (mut s, d, _) = stale(1_500, want, tag);
        let empty = Bytes::from(alloy_rlp::encode(Vec::<A>::new()));
        let lists = [empty.clone(), list, empty];
        let blocks: Vec<(B256, B256)> = (0..3u8)
            .map(|i| {
                (
                    B256::repeat_byte(0xb1 + i),
                    keccak256(&lists[usize::from(i)]),
                )
            })
            .collect();
        let mut peer = WithLists {
            inner: Loopback::new(server(&head, &codes)),
            lists: blocks
                .iter()
                .zip(&lists)
                .enumerate()
                .filter_map(|(i, ((b, _), l))| sent(i, l).map(|l| (*b, l)))
                .collect(),
            faults: 0,
        };
        sync_with(&mut s, &mut peer, &small(), Some(&AccessPlan { blocks })).unwrap();
        assert_eq!(s.root().unwrap(), want);
        assert_eq!(s.progress().verified, Some(want));
        let heal = peer
            .inner
            .log
            .iter()
            .filter(|m| matches!(m, Message::GetTrieNodes(_) | Message::GetAccountRange(_)))
            .count();
        let _ = std::fs::remove_dir_all(&d);
        (heal, peer.faults)
    }

    #[test]
    fn sync_with_lists_over_the_tables_asks_no_trie_node() {
        assert_eq!(sync_over_k("cu-k", |_, l| Some(l.clone())), (0, 0));
    }

    #[test]
    fn sync_with_a_missing_or_wrong_list_heals_the_tables_to_the_head_root() {
        let (heal, faults) = sync_over_k("cu-miss", |i, l| (i != 1).then(|| l.clone()));
        assert!(heal > 0 && faults > 0, "{heal} {faults}");
        let (heal, faults) = sync_over_k("cu-wrong", |i, l| {
            Some(if i == 1 {
                Bytes::from_static(&[0xc0])
            } else {
                l.clone()
            })
        });
        assert!(heal > 0 && faults > 0, "{heal} {faults}");
    }
}

/// The subtree roots the bounded heal computes are kept in the tables: the pivot moves
/// twice, each heal reuses the roots of the subtrees that did not change, and every write forgets
/// the roots above it, so the final rows are exactly the last state.
#[test]
fn kept_subtree_roots_survive_two_pivot_moves() {
    let (flat_a, codes_a) = flat_state(2_000);
    let (flat_b, codes_b) = changed(2_300);
    let (mut flat_c, codes_c) = changed(2_300);
    for i in (0..2_300).step_by(29) {
        if let Some(mut a) = flat_c.account(addr(i)) {
            a.nonce += 7;
            flat_c.set_account(addr(i), Some(a));
        }
    }
    flat_c.set_slot(addr(0), keccak256("slot0-9"), U256::from(9u8));
    let d = dir("roots");
    for (flat, codes) in [
        (&flat_a, &codes_a),
        (&flat_b, &codes_b),
        (&flat_c, &codes_c),
    ] {
        let root = flat_root(flat);
        let e = env(&d);
        let mut s = SnapState::open(e.clone(), root).unwrap();
        sync(&mut s, &mut Loopback::new(server(flat, codes)), &small()).unwrap();
        assert_eq!(s.progress().verified, Some(root));
        assert_eq!(SnapState::state_root_of(&e).unwrap(), root);
    }
    let kept = env(&d)
        .read()
        .unwrap()
        .prefix(T::SnapProgress, &[6])
        .unwrap()
        .len();
    assert!(kept > 0, "no subtree root was kept");
    let _ = std::fs::remove_dir_all(&d);
}

/// A kept root is forgotten when a leaf below or above it changes, and that holds after a restart:
/// 300 accounts under one 5-nibble path, the roots of that path and two above it kept, then the
/// accounts under a child path changed.
#[test]
fn a_kept_root_is_forgotten_when_its_leaves_change() {
    use xone_snap::client::HealNibbles as N;
    use xone_state::Account;
    let key = |i: u64| {
        let mut k = keccak256(i.to_be_bytes()).0;
        k[0] = 0x12;
        k[1] = 0x34;
        k[2] = (k[2] & 0x0f) | 0x50;
        B256::from(k)
    };
    let acct = |n: u64| Account {
        nonce: n,
        ..Account::default()
    };
    let mut rows: Vec<(B256, Account)> = (0..300).map(|i| (key(i), acct(i))).collect();
    rows.sort_by_key(|r| r.0);
    let want = |e: &Env, depth: usize, path: &N| {
        let (lo, hi) = xone_snap::mpt::key_range(path);
        let rows = e
            .read()
            .unwrap()
            .range(T::HashedAccounts, lo.as_slice(), None)
            .unwrap();
        xone_snap::mpt::suffix_root(
            depth,
            rows.into_iter()
                .filter(|(k, _)| k.as_slice() <= hi.as_slice())
                .map(|(k, v)| (B256::from_slice(&k), v)),
        )
    };
    let p5 = N::from_nibbles([1, 2, 3, 4, 5]);
    let paths = [N::default(), N::from_nibbles([1, 2]), p5];
    let d = dir("forget");
    let root = B256::repeat_byte(7);
    {
        let mut s = SnapState::open(env(&d), root).unwrap();
        s.put_accounts(rows.clone(), None).unwrap();
        for p in &paths {
            s.leaf_root(None, p).unwrap();
        }
        // the accounts under 1234 5x (one child of the kept path) change their nonce, none goes
        let x = rows[0].0[2] & 0x0f;
        let mut q = p5;
        q.push(x);
        let changed = rows
            .iter()
            .filter(|(k, _)| k[2] & 0x0f == x)
            .map(|(k, a)| (*k, acct(a.nonce + 1).rlp()))
            .collect();
        s.set_leaves(None, &q, None, changed).unwrap();
    }
    let e = env(&d);
    let s = SnapState::open(e.clone(), root).unwrap();
    for p in &paths {
        assert_eq!(
            s.leaf_root(None, p).unwrap(),
            want(&e, p.len(), p),
            "path {p:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// a check keeps the branch hashes below the path it hashed; a heal write under one of them
/// forgets those of the paths it changes, so every later check gives the root of the leaves as
/// they are, cached or not.
#[test]
fn kept_branch_hashes_follow_heal_writes() {
    use xone_snap::client::HealNibbles as N;
    use xone_state::Account;
    let acct = |n: u64| Account {
        nonce: n,
        ..Account::default()
    };
    let mut rows: Vec<(B256, Account)> = (0..4_000u64)
        .map(|i| (keccak256(i.to_be_bytes()), acct(i)))
        .collect();
    rows.sort_by_key(|r| r.0);
    let want = |e: &Env, path: &N| {
        let (lo, hi) = xone_snap::mpt::key_range(path);
        let rows = e
            .read()
            .unwrap()
            .range(T::HashedAccounts, lo.as_slice(), None)
            .unwrap();
        xone_snap::mpt::suffix_root(
            path.len(),
            rows.into_iter()
                .filter(|(k, _)| k.as_slice() <= hi.as_slice())
                .map(|(k, v)| (B256::from_slice(&k), v)),
        )
    };
    let d = dir("below");
    let e = env(&d);
    let mut s = SnapState::open(e.clone(), B256::repeat_byte(5)).unwrap();
    s.put_accounts(rows.clone(), None).unwrap();
    s.heal_pass_start();
    // depth 7 is past the cached depth: its children come from the kept branch hashes
    let top = {
        let k = rows[0].0;
        N::from_nibbles(
            (0..7)
                .map(|j| (k[j / 2] >> if j % 2 == 0 { 4 } else { 0 }) & 0x0f)
                .collect::<Vec<u8>>(),
        )
    };
    let p = N::from_nibbles([0x0c]);
    s.leaf_roots(&[(None, p), (None, top)]).unwrap();
    // the accounts under c5 change (one child of p), those under c6 do not
    let mut q = p;
    q.push(5);
    let changed: Vec<(B256, Vec<u8>)> = rows
        .iter()
        .filter(|(k, _)| k[0] == 0xc5)
        .map(|(k, a)| (*k, acct(a.nonce + 7).rlp()))
        .collect();
    assert!(!changed.is_empty());
    s.set_leaves_many(vec![(None, q, None, changed)]).unwrap();
    let mut look: Vec<(Option<B256>, N)> = Vec::new();
    for c in 0..16u8 {
        let mut x = p;
        x.push(c);
        look.push((None, x));
        let mut y = x;
        y.push(3);
        look.push((None, y));
    }
    for c in 0..16u8 {
        let mut x = top;
        x.push(c);
        look.push((None, x));
    }
    let got = s.leaf_roots(&look).unwrap();
    for ((_, path), r) in look.iter().zip(got) {
        assert_eq!(r, want(&e, path), "path {path:?}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// the heal checks of one round, hashed on several threads, give the roots one call per path
/// gives, cached and not, and the cache they leave is the one the single calls leave.
#[test]
fn parallel_heal_checks_match_one_by_one() {
    use xone_snap::client::HealNibbles as N;
    use xone_state::Account;
    let key = |i: u64| keccak256(i.to_be_bytes());
    let rows: Vec<(B256, Account)> = {
        let mut r: Vec<_> = (0..2_000u64)
            .map(|i| {
                (
                    key(i),
                    Account {
                        nonce: i,
                        ..Account::default()
                    },
                )
            })
            .collect();
        r.sort_by_key(|r| r.0);
        r
    };
    // every path of depth 1 and 2, some of depth 3 to 8 (past the cached depth)
    let mut paths: Vec<(Option<B256>, N)> = Vec::new();
    for a in 0..16u8 {
        paths.push((None, N::from_nibbles([a])));
        for b in 0..16u8 {
            paths.push((None, N::from_nibbles([a, b])));
        }
    }
    for (i, (k, _)) in rows.iter().enumerate().take(200) {
        let depth = 3 + i % 6;
        let nib: Vec<u8> = (0..depth)
            .map(|j| (k[j / 2] >> if j % 2 == 0 { 4 } else { 0 }) & 0x0f)
            .collect();
        paths.push((None, N::from_nibbles(nib)));
    }
    let d = dir("leafroots");
    let root = B256::repeat_byte(9);
    let s = {
        let mut s = SnapState::open(env(&d), root).unwrap();
        s.put_accounts(rows, None).unwrap();
        s
    };
    let one: Vec<B256> = paths
        .iter()
        .map(|(a, p)| s.leaf_root(*a, p).unwrap())
        .collect();
    // cached now (depth <= 6) and computed (deeper): both the same
    assert_eq!(s.leaf_roots(&paths).unwrap(), one);
    drop(s);
    let fresh = SnapState::open(env(&d), root).unwrap();
    assert_eq!(fresh.leaf_roots(&paths).unwrap(), one, "from a cold cache");
    drop(fresh);
    let _ = std::fs::remove_dir_all(&d);
}

/// a trie past the split size is checked as its children on several threads and its root
/// joined from their hashes. The joined root is the root of the rows; the children's roots and the
/// node hashes below them (leaf nodes too) answer the next checks; a slot changed through the store
/// re-hashes one child only; a slot corrupted in the table, with no root kept, gives another root
/// (the heal still fetches that node); a trie whose root is not a branch is hashed whole.
#[test]
fn a_big_trie_is_checked_by_its_children_and_a_bad_slot_is_still_caught() {
    use xone_snap::client::HealNibbles as N;
    use xone_state::{trie::storage_root_sorted, Account};
    let nib = |k: &B256, d: usize| {
        N::from_nibbles(
            (0..d)
                .map(|j| (k[j / 2] >> if j % 2 == 0 { 4 } else { 0 }) & 0x0f)
                .collect::<Vec<u8>>(),
        )
    };
    let count = |note: &str, what: &str| -> u64 {
        let at = note
            .find(what)
            .unwrap_or_else(|| panic!("{what} in {note}"));
        let head = &note[..at];
        let n = head.trim_end().rsplit([' ', '(']).next().unwrap();
        n.parse().unwrap_or_else(|_| panic!("{what} in {note}"))
    };
    let owner = keccak256("big contract");
    let one_nibble = keccak256("one nibble contract");
    let slot = |i: u64| keccak256(i.to_be_bytes());
    let mut slots: Vec<(B256, U256)> = (0..30_000u64)
        .map(|i| (slot(i), U256::from(i + 1)))
        .collect();
    slots.sort_by_key(|x| x.0);
    // every key under nibble a: the root is an extension's child, not a branch of 16 parts
    let mut skew: Vec<(B256, U256)> = (0..6_000u64)
        .map(|i| {
            let mut k = slot(1_000_000 + i).0;
            k[0] = 0xa0 | (k[0] & 0x0f);
            (B256::from(k), U256::from(7u8))
        })
        .collect();
    skew.sort_by_key(|x| x.0);
    let mut accounts: Vec<(B256, Account)> = (0..9_000u64)
        .map(|i| {
            (
                keccak256(format!("acct{i}")),
                Account {
                    nonce: i,
                    ..Account::default()
                },
            )
        })
        .collect();
    accounts.sort_by_key(|r| r.0);
    let leaves = |v: &[(B256, U256)]| -> Vec<(B256, Vec<u8>)> {
        v.iter().map(|(k, x)| (*k, alloy_rlp::encode(*x))).collect()
    };
    let want = |e: &Env, acct: Option<B256>, path: &N| -> B256 {
        let (lo, hi) = xone_snap::mpt::key_range(path);
        let rd = e.read().unwrap();
        match acct {
            None => {
                let rows = rd.range(T::HashedAccounts, lo.as_slice(), None).unwrap();
                xone_snap::mpt::suffix_root(
                    path.len(),
                    rows.into_iter()
                        .filter(|(k, _)| k.as_slice() <= hi.as_slice())
                        .map(|(k, v)| (B256::from_slice(&k), v)),
                )
            }
            Some(a) => {
                let rows = rd
                    .range(
                        T::HashedStorages,
                        &[a.as_slice(), lo.as_slice()].concat(),
                        None,
                    )
                    .unwrap();
                let under = rows
                    .into_iter()
                    .filter(|(k, _)| k[..32] == a[..] && k[32..] <= hi[..])
                    .map(|(k, v)| (B256::from_slice(&k[32..]), U256::from_be_slice(&v)));
                if path.is_empty() {
                    storage_root_sorted(under)
                } else {
                    xone_snap::mpt::suffix_root(
                        path.len(),
                        under.map(|(k, v)| (k, alloy_rlp::encode(v))),
                    )
                }
            }
        }
    };
    let d = dir("split");
    let e = env(&d);
    let top = N::default();
    let clean = {
        let mut s = SnapState::open(e.clone(), B256::repeat_byte(3)).unwrap();
        s.put_accounts(accounts.clone(), None).unwrap();
        s.set_leaves_many(vec![
            (Some(owner), top, None, leaves(&slots)),
            (Some(one_nibble), top, None, leaves(&skew)),
        ])
        .unwrap();
        s.heal_pass_start();
        let got = s
            .leaf_roots(&[(Some(owner), top), (None, top), (Some(one_nibble), top)])
            .unwrap();
        assert_eq!(got[0], storage_root_sorted(slots.iter().copied()));
        assert_eq!(got[1], want(&e, None, &top));
        assert_eq!(got[2], storage_root_sorted(skew.iter().copied()));
        let note = s.heal_check_note();
        // the three roots and the skewed trie's nibble a split; the skewed root is hashed whole
        assert_eq!(count(&note, "split into children"), 4, "{note}");
        // the next round: paths 1 to 4 nibbles down the big trie come from the kept hashes
        let look: Vec<(Option<B256>, N)> = slots
            .iter()
            .step_by(211)
            .flat_map(|(k, _)| (1..=4).map(move |dep| (Some(owner), nib(k, dep))))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let hits = count(&note, "checks from kept branch hashes");
        let got = s.leaf_roots(&look).unwrap();
        for ((a, p), r) in look.iter().zip(&got) {
            assert_eq!(*r, want(&e, *a, p), "path {p:?}");
        }
        let note = s.heal_check_note();
        let kept = count(&note, "checks from kept branch hashes") - hits;
        assert!(
            kept * 10 >= u64::try_from(look.len()).unwrap() * 9,
            "{kept} of {} from kept hashes: {note}",
            look.len()
        );
        // one slot changes through the store: the root follows, the other children are kept roots
        let k0 = slots[0].0;
        let under = nib(&k0, 3);
        let (lo, hi) = xone_snap::mpt::key_range(&under);
        let mut part: Vec<(B256, U256)> = slots
            .iter()
            .filter(|(k, _)| *k >= lo && *k <= hi)
            .copied()
            .collect();
        part[0].1 = U256::from(999_999u64);
        let before = count(&note, "kept roots");
        s.set_leaves_many(vec![(Some(owner), under, None, leaves(&part))])
            .unwrap();
        let r = s.leaf_roots(&[(Some(owner), top)]).unwrap()[0];
        assert_eq!(r, want(&e, Some(owner), &top));
        assert_ne!(r, got_root(&slots));
        let note = s.heal_check_note();
        assert!(count(&note, "kept roots") >= before + 15, "{note}");
        r
    };
    // a slot corrupted in the table, no root kept: a cold check gives another root
    {
        let tx = e.write().unwrap();
        let k = [owner.as_slice(), slots[100].0.as_slice()].concat();
        tx.put(T::HashedStorages, &k, &[0x42]).unwrap();
        tx.del_range(T::SnapProgress, &[6u8], Some(&[7u8])).unwrap();
        tx.commit().unwrap();
    }
    let s = SnapState::open(e.clone(), B256::repeat_byte(3)).unwrap();
    let r = s.leaf_roots(&[(Some(owner), top)]).unwrap()[0];
    assert_ne!(r, clean, "the corrupted slot was not seen");
    assert_eq!(r, want(&e, Some(owner), &top));
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

fn got_root(slots: &[(B256, U256)]) -> B256 {
    xone_state::trie::storage_root_sorted(slots.iter().copied())
}

/// batches for requests that overlap are disjoint, skip the accounts a request holds, and
/// a request that failed leaves its accounts to be asked for again.
#[test]
fn storage_batches_are_disjoint_and_a_failed_request_leaves_its_accounts() {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let mut mem = StateStore::new(want);
    sync(
        &mut mem,
        &mut Loopback::new(server(&flat, &codes)),
        &small(),
    )
    .unwrap();
    let d = dir("batches");
    let mut st = SnapState::open(env(&d), want).unwrap();
    st.put_accounts(mem.accounts.clone().into_iter().collect(), None)
        .unwrap();
    let held = std::collections::HashSet::new();
    let b = st.storage_batches(5, 3, &held).unwrap();
    assert_eq!(b.len(), 3);
    let all: Vec<B256> = b
        .iter()
        .flat_map(|(_, v)| v.iter().map(|(a, _)| *a))
        .collect();
    assert_eq!(all.len(), 15);
    assert_eq!(
        all.iter().collect::<std::collections::HashSet<_>>().len(),
        15,
        "no account twice"
    );
    // the first two requests are out: the next batch holds none of their accounts
    let out: std::collections::HashSet<B256> = b[..2]
        .iter()
        .flat_map(|(_, v)| v.iter().map(|(a, _)| *a))
        .collect();
    let next = st.storage_batches(5, 2, &out).unwrap();
    assert_eq!(next.len(), 2);
    assert!(next
        .iter()
        .flat_map(|(_, v)| v.iter().map(|(a, _)| a))
        .all(|a| !out.contains(a)));
    assert_eq!(next[0].1, b[2].1, "the first account not held comes next");
    // both requests failed: nothing was stored, and the first batch is given again
    let again = st.storage_batches(5, 1, &held).unwrap();
    assert_eq!(again[0], b[0]);
    // an account whose slots were stored is not given again
    let (acct, _) = b[0].1[0];
    st.put_slots(vec![(acct, vec![], None)]).unwrap();
    let after = st.storage_batches(5, 1, &held).unwrap();
    assert!(after[0].1.iter().all(|(a, _)| *a != acct));
    let _ = std::fs::remove_dir_all(&d);
}

/// In the storage phase the slots go to the writer thread and `put_slots` returns before they are
/// committed; the cursors move at once, and the next phase, a count or any other write
/// finds every slot written, in order, with its cursor.
#[test]
fn slots_of_the_storage_phase_are_written_behind_and_settled_before_the_next_phase() {
    let d = dir("behind");
    let env = env(&d);
    let mut st = SnapState::open(env.clone(), B256::repeat_byte(0x55)).unwrap();
    st.phase("storage");
    let slot = |i: u8| (B256::repeat_byte(i), U256::from(i));
    let (a, b) = (B256::repeat_byte(0xa1), B256::repeat_byte(0xb2));
    st.put_slots(vec![(
        a,
        vec![slot(1), slot(2)],
        Some(B256::repeat_byte(3)),
    )])
    .unwrap();
    st.put_slots(vec![(a, vec![slot(3)], None), (b, vec![slot(9)], None)])
        .unwrap();
    assert_eq!(st.progress().storage_next.get(&a), Some(&None));
    assert_eq!(st.counts().unwrap().1, 4, "a count settles the writer");
    st.phase("codes");
    let rd = env.read().unwrap();
    let rows = rd.prefix(T::HashedStorages, a.as_slice()).unwrap();
    assert_eq!(rows.len(), 3);
    // values without their leading zeros
    assert!(rows.iter().all(|(_, v)| v.len() == 1));
    assert_eq!(
        rd.get(T::SnapProgress, &[&[1u8][..], a.as_slice()].concat())
            .unwrap()
            .as_deref(),
        Some(&[0u8][..])
    );
    drop(rd);
    let _ = std::fs::remove_dir_all(&d);
}

/// A source with several requests in flight over the table store: answers out of order, one
/// timeout, the same state as the one-at-a-time download.
struct Pipe {
    inner: Loopback,
    queue: std::collections::VecDeque<xone_snap::codec::Message>,
    served: usize,
    timeout_at: usize,
    most: usize,
    /// Storage requests for a chunk of a split account (a limit short of the end).
    chunks: usize,
}

impl xone_snap::client::PeerSource for Pipe {
    fn exchange(
        &mut self,
        req: xone_snap::codec::Message,
    ) -> Result<xone_snap::codec::Message, PeerError> {
        self.inner.exchange(req)
    }
    fn depth(&self) -> usize {
        4
    }
    fn submit(&mut self, req: xone_snap::codec::Message) {
        if let xone_snap::codec::Message::GetStorageRanges(r) = &req {
            if r.limit.len() == 32 && r.limit.iter().any(|b| *b != 0xff) {
                self.chunks += 1;
            }
        }
        self.queue.push_back(req);
        self.most = self.most.max(self.queue.len());
    }
    fn poll(&mut self) -> Option<(u64, Result<xone_snap::codec::Message, PeerError>)> {
        let req = if self.served % 2 == 1 {
            self.queue.pop_back()?
        } else {
            self.queue.pop_front()?
        };
        self.served += 1;
        let id = req.id();
        if self.served == self.timeout_at {
            return Some((id, Err(PeerError::Timeout)));
        }
        Some((id, self.inner.exchange(req)))
    }
    fn cancel(&mut self) {
        self.queue.clear();
    }
}

#[test]
fn overlapping_requests_fill_the_tables_with_the_same_state() {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let mut mem = StateStore::new(want);
    sync(
        &mut mem,
        &mut Loopback::new(server(&flat, &codes)),
        &small(),
    )
    .unwrap();
    let d = dir("pipe");
    let mut disk = SnapState::open(env(&d), want).unwrap();
    let mut p = Pipe {
        inner: Loopback::new(server(&flat, &codes)),
        queue: Default::default(),
        served: 0,
        timeout_at: 5,
        most: 0,
        chunks: 0,
    };
    sync(&mut disk, &mut p, &small()).unwrap();
    assert!(p.most >= 2, "requests overlapped ({})", p.most);
    assert_eq!(disk.progress().verified, Some(want));
    assert_eq!(disk.root().unwrap(), want);
    assert_eq!(disk.accounts().unwrap(), mem.accounts);
    for (a, slots) in &mem.storage {
        assert_eq!(&disk.slots(a).unwrap(), slots);
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// a large account's rest is split into chunks that requests in flight fetch at once; the
/// tables, the prebuilt trie rows and the root are those of the one-cursor download, and a download
/// killed while chunks are part way resumes to the same state.
#[test]
fn a_large_account_is_fetched_in_chunks_with_the_state_of_one_cursor() {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let one = Config {
        request_bytes: 4 * 1024,
        storage_chunks: 1,
        ..Config::default()
    };
    let chunks = Config {
        storage_chunks: 16,
        ..one
    };
    let mut mem = StateStore::new(want);
    sync(&mut mem, &mut Loopback::new(server(&flat, &codes)), &one).unwrap();
    for kill in [None, Some(40usize), Some(90)] {
        let d = dir(&format!("chunks{kill:?}"));
        let env = env(&d);
        if let Some(k) = kill {
            let mut first = Loopback::new(server(&flat, &codes));
            first.budget = Some(k);
            let mut s = SnapState::open_with_prebuild(env.clone(), want).unwrap();
            assert!(sync(&mut s, &mut first, &chunks).is_err(), "kill {k}");
        }
        let mut disk = SnapState::open_with_prebuild(env.clone(), want).unwrap();
        let mut p = Pipe {
            inner: Loopback::new(server(&flat, &codes)),
            queue: Default::default(),
            served: 0,
            timeout_at: 7,
            most: 0,
            chunks: 0,
        };
        sync(&mut disk, &mut p, &chunks).unwrap_or_else(|e| panic!("{kill:?}: {e}"));
        if kill.is_none() {
            assert!(p.chunks > 0, "no chunk was asked for");
        }
        assert_eq!(disk.progress().verified, Some(want), "{kill:?}");
        assert_eq!(disk.accounts().unwrap(), mem.accounts, "{kill:?}");
        for (a, slots) in &mem.storage {
            assert_eq!(&disk.slots(a).unwrap(), slots, "{kill:?}");
        }
        let built = trie_rows(&env);
        let (root, whole) = rebuilt_rows(&env);
        assert_eq!(root, want, "{kill:?}");
        assert!(built == whole, "{kill:?}: the rows differ");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// the verify step builds the trie rows and computes the root in one pass, marks
/// the rows with the root, and answers the root again without a pass; a write to a row of the state
/// takes the mark away.
#[test]
fn verify_marks_the_trie_rows_and_a_state_write_takes_the_mark_away() {
    use xone_sync::mdbx::trierows::TRIEROOT_KEY;
    let (flat, codes) = flat_state(2_500);
    let want = flat_root(&flat);
    let d = dir("marked");
    let env = env(&d);
    let mut disk = SnapState::open(env.clone(), want).unwrap();
    let marker = |env: &Env| env.read().unwrap().get(T::Meta, TRIEROOT_KEY).unwrap();
    assert_eq!(marker(&env), None);
    sync(
        &mut disk,
        &mut Loopback::new(server(&flat, &codes)),
        &small(),
    )
    .unwrap();
    assert_eq!(disk.progress().verified, Some(want));
    assert_eq!(
        marker(&env).as_deref(),
        Some(want.as_slice()),
        "marked at verify"
    );
    // every row was written packed by this node: the start has nothing to migrate
    assert_eq!(
        env.read()
            .unwrap()
            .get(T::Meta, b"triepaths")
            .unwrap()
            .as_deref(),
        Some(&[2u8][..])
    );
    let rows = env.read().unwrap().range(T::TrieNodes, &[], None).unwrap();
    assert!(rows.iter().all(|(k, _)| xone_state::pathpack::is_packed(k)));
    drop(rows);
    let rows = env.read().unwrap().range(T::TrieNodes, &[], None).unwrap();
    assert!(rows.len() > 2_500, "{} trie rows", rows.len());
    // the rows a snap sync wrote are stored packed (a branch of hashes as mask and hashes)
    let (stored, packed, _) = env.read().unwrap().trie_nodes_stored().unwrap();
    assert_eq!(stored, u64::try_from(rows.len()).unwrap());
    assert!(
        packed > 0,
        "{packed} packed branches of {stored} snap-written rows"
    );
    drop(rows);
    assert_eq!(disk.root().unwrap(), want);
    // the cursor write of a pivot move is not a state row, a slot is
    let a = *disk.accounts().unwrap().keys().next().unwrap();
    disk.put_slots(vec![(
        a,
        vec![(B256::repeat_byte(0xee), U256::from(7u8))],
        None,
    )])
    .unwrap();
    assert_eq!(marker(&env), None, "a state write unmarks the rows");
    assert_ne!(disk.root().unwrap(), want, "and the root is computed again");
    let _ = std::fs::remove_dir_all(&d);
}

/// the storage tries of all dirty accounts heal in one queue. A pivot that changed a slot in
/// each of many contracts needs a few requests (they carry the paths of many accounts), not four to six
/// round trips for every account.
#[test]
fn the_storage_of_many_changed_contracts_heals_in_shared_requests() {
    use xone_snap::codec::Message;
    let (flat_a, codes_a) = flat_state(3_000);
    let (mut flat_b, codes_b) = flat_state(3_000);
    let mut changed = 0usize;
    for i in (10..3_000).step_by(10) {
        // accounts with storage: every 10th, `1 + i % 20` slots
        flat_b.set_slot(
            addr(i),
            keccak256(format!("slot{i}-0")),
            U256::from(999_999u64 + u64::try_from(i).unwrap()),
        );
        changed += 1;
    }
    let (root_a, root_b) = (flat_root(&flat_a), flat_root(&flat_b));
    assert_ne!(root_a, root_b);
    let d = dir("shared-heal");
    let mut s = SnapState::open(env(&d), root_a).unwrap();
    sync(
        &mut s,
        &mut Loopback::new(server(&flat_a, &codes_a)),
        &small(),
    )
    .unwrap();
    s.set_root(root_b).unwrap();
    let mut b = Loopback::new(server(&flat_b, &codes_b));
    sync(&mut s, &mut b, &small()).unwrap();
    assert_eq!(s.progress().verified, Some(root_b));
    assert_eq!(s.root().unwrap(), root_b);
    let nodes = b
        .log
        .iter()
        .filter(|m| matches!(m, Message::GetTrieNodes(_)))
        .count();
    assert!(
        nodes * 3 < changed,
        "{nodes} trie-node requests for {changed} changed contracts"
    );
    let _ = std::fs::remove_dir_all(&d);
}

// ---- the trie rows of the verify step; a large storage trie is built in parts

fn trie_rows(env: &Env) -> Vec<(Vec<u8>, Vec<u8>)> {
    env.read().unwrap().range(T::TrieNodes, &[], None).unwrap()
}

/// The rows of the rebuild from the flat tables (every storage trie built whole), and its root.
type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn rebuilt_rows(env: &Arc<Env>) -> (B256, Rows) {
    let root = xone_sync::mdbx::trierows::rebuild_parallel(env, 3).unwrap();
    (root, trie_rows(env))
}

/// A download whose account 0 (3,000 slots) arrives in many answers: the verify step builds that
/// storage trie in parts, and the rows and the root are byte for byte those of the whole build.
#[test]
fn a_large_account_of_the_download_is_built_in_parts_with_the_rows_of_the_whole() {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let d = dir("parts");
    let env = env(&d);
    let mut disk = SnapState::open(env.clone(), want).unwrap();
    // 4 KiB answers: account 0 takes about 50
    let tiny = Config {
        request_bytes: 4 * 1024,
        ..Config::default()
    };
    sync(&mut disk, &mut Loopback::new(server(&flat, &codes)), &tiny).unwrap();
    assert_eq!(disk.progress().verified, Some(want));
    let built = trie_rows(&env);
    let (root, whole) = rebuilt_rows(&env);
    assert_eq!(root, want);
    assert_eq!(built.len(), whole.len());
    assert!(built == whole, "the rows differ");
    let _ = std::fs::remove_dir_all(&d);
}

/// The parts join whatever the shape: slots over every first nibble, slots under one first nibble
/// (the parts are not nodes of the trie: the account is built whole), slots under two, a few slots
/// (empty parts), at 16, 256 and 4,096 parts. Rows and root are those of the whole build.
#[test]
fn parts_of_a_large_storage_trie_join_to_the_rows_of_the_whole_build() {
    use xone_state::Account;
    let big = keccak256("big");
    for (shape, n, depth) in [
        (0u8, 3_000usize, 1usize),
        (0, 3_000, 2),
        (0, 40, 3),
        (1, 2_000, 1),
        (2, 2_000, 2),
        (2, 1, 1),
    ] {
        let d = dir(&format!("join{shape}-{n}-{depth}"));
        let env = env(&d);
        let tx = env.write().unwrap();
        for a in ["a", "big", "z", "q"] {
            tx.put(
                T::HashedAccounts,
                keccak256(a).as_slice(),
                &Account::default().rlp(),
            )
            .unwrap();
        }
        for i in 0..n {
            let mut k = keccak256(format!("s{i}"));
            match shape {
                1 => k.0[0] = 0x50 | (k.0[0] & 0x0f),
                2 => k.0[0] = if i % 2 == 0 { 0x1f } else { 0xe1 },
                _ => {}
            }
            let v = U256::from(u64::try_from(i).unwrap() + 1).to_be_bytes::<32>();
            tx.put(
                T::HashedStorages,
                &[big.as_slice(), k.as_slice()].concat(),
                &v,
            )
            .unwrap();
        }
        for a in ["a", "z"] {
            let ha = keccak256(a);
            for i in 0..20u64 {
                let k = keccak256(format!("{a}{i}"));
                tx.put(
                    T::HashedStorages,
                    &[ha.as_slice(), k.as_slice()].concat(),
                    &U256::from(i + 7).to_be_bytes::<32>(),
                )
                .unwrap();
            }
        }
        tx.commit().unwrap();
        let (root, whole) = rebuilt_rows(&env);
        let large = BTreeMap::from([(big, depth)]);
        let parts =
            xone_sync::mdbx::trierows::rebuild_parallel_with(&env, 3, &large, None).unwrap();
        let case = format!("shape {shape} n {n} depth {depth}");
        assert_eq!(parts, root, "{case}");
        assert!(trie_rows(&env) == whole, "{case}: the rows differ");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// the storage tries built while the slots download (in parts for a large account, the
/// rows written by the slot writer) give the rows and the root of the whole build at the verify step.
#[test]
fn storage_tries_built_during_the_download_are_the_rows_of_the_whole_build() {
    for (accounts, bytes) in [(3_000usize, 4 * 1024u64), (2_000, 32 * 1024)] {
        let (flat, codes) = flat_state(accounts);
        let want = flat_root(&flat);
        let d = dir(&format!("prebuild{accounts}"));
        let env = env(&d);
        let mut disk = SnapState::open_with_prebuild(env.clone(), want).unwrap();
        let cfg = Config {
            request_bytes: bytes,
            ..Config::default()
        };
        sync(&mut disk, &mut Loopback::new(server(&flat, &codes)), &cfg).unwrap();
        assert_eq!(disk.progress().verified, Some(want));
        // the slot writer outlives the verify step: a later settle keeps the mark of the rows
        disk.counts().unwrap();
        disk.set_verified(want).unwrap();
        let mark = env
            .read()
            .unwrap()
            .get(T::Meta, xone_sync::mdbx::trierows::TRIEROOT_KEY)
            .unwrap();
        assert_eq!(
            mark.as_deref(),
            Some(want.as_slice()),
            "{accounts}: rows still marked"
        );
        let built = trie_rows(&env);
        let (root, whole) = rebuilt_rows(&env);
        assert_eq!(root, want);
        assert!(built == whole, "{accounts}: the rows differ");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// A pivot that moves while storage tries are being built: the slots that change void what was built
/// of their accounts, and the verify step gives the rows and the root of the new state.
#[test]
fn prebuilt_storage_tries_of_a_moved_pivot_are_voided_where_the_slots_changed() {
    let (flat_a, codes_a) = flat_state(2_000);
    let (flat_b, codes_b) = changed(2_300);
    let root_b = flat_root(&flat_b);
    for kill in [3usize, 20, 60] {
        let d = dir(&format!("premove{kill}"));
        let env = env(&d);
        let mut s = SnapState::open_with_prebuild(env.clone(), flat_root(&flat_a)).unwrap();
        let mut a = Loopback::new(server(&flat_a, &codes_a));
        a.budget = Some(kill);
        let _ = sync(&mut s, &mut a, &small());
        s.set_root(root_b).unwrap();
        sync(
            &mut s,
            &mut Loopback::new(server(&flat_b, &codes_b)),
            &small(),
        )
        .unwrap_or_else(|e| panic!("kill {kill}: {e}"));
        assert_eq!(s.progress().verified, Some(root_b), "kill {kill}");
        let built = trie_rows(&env);
        let (root, whole) = rebuilt_rows(&env);
        assert_eq!(root, root_b, "kill {kill}");
        assert!(built == whole, "kill {kill}: the rows differ");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// A peer that changes the first storage answer that has a slot in it.
struct Forger {
    inner: Loopback,
    done: bool,
}

impl xone_snap::client::PeerSource for Forger {
    fn exchange(
        &mut self,
        req: xone_snap::codec::Message,
    ) -> Result<xone_snap::codec::Message, PeerError> {
        let mut r = self.inner.exchange(req)?;
        if let xone_snap::codec::Message::StorageRanges(s) = &mut r {
            if !self.done {
                if let Some(set) = s.slots.iter_mut().find(|x| !x.is_empty()) {
                    set[0].body = Bytes::from(alloy_rlp::encode(U256::from(0xdead_beefu64)));
                    self.done = true;
                }
            }
        }
        Ok(r)
    }
}

/// The proof checks are as before: a forged slot is refused, never stored, and never built into a
/// row; the download ends at the exact state.
#[test]
fn a_forged_slot_is_refused_and_never_built() {
    let (flat, codes) = flat_state(2_000);
    let want = flat_root(&flat);
    let d = dir("forged");
    let env = env(&d);
    let mut disk = SnapState::open(env.clone(), want).unwrap();
    let mut p = Forger {
        inner: Loopback::new(server(&flat, &codes)),
        done: false,
    };
    sync(&mut disk, &mut p, &small()).unwrap();
    assert!(p.done, "an answer was forged");
    assert_eq!(disk.progress().verified, Some(want));
    let forged = U256::from(0xdead_beefu64);
    let rd = env.read().unwrap();
    let stored = rd.range(T::HashedStorages, &[], None).unwrap();
    assert!(stored.iter().all(|(_, v)| U256::from_be_slice(v) != forged));
    drop(rd);
    let during = trie_rows(&env);
    let (root, rebuilt) = rebuilt_rows(&env);
    assert_eq!(root, want);
    assert!(during == rebuilt, "the rows differ");
    let _ = std::fs::remove_dir_all(&d);
}

/// the leaves of a whole heal round go in one transaction, with the result of the calls one
/// by one (changed accounts, a new storage root marked dirty, an account that goes, a slot of a
/// built storage trie).
#[test]
fn leaves_set_in_one_batch_equal_leaves_set_one_by_one() {
    use xone_snap::client::{HealNibbles, LeafSet};
    let (flat, codes) = flat_state(1_500);
    let want = flat_root(&flat);
    let make = |tag: &str| {
        let d = dir(tag);
        let env = env(&d);
        let mut s = SnapState::open(env.clone(), want).unwrap();
        sync(&mut s, &mut Loopback::new(server(&flat, &codes)), &small()).unwrap();
        (d, env, s)
    };
    let (d1, env1, mut one) = make("batch-one");
    let (d2, env2, mut many) = make("batch-many");
    let accounts = one.accounts().unwrap();
    let mut sets: Vec<LeafSet> = Vec::new();
    for (i, (h, a)) in accounts.iter().enumerate().take(200) {
        let path = HealNibbles::unpack(h).slice(..60);
        let mut a = a.clone();
        a.nonce += 1000;
        if i % 50 == 7 {
            // a changed storage root: dirty
            a.storage_root = B256::repeat_byte(0x42);
        }
        sets.push((None, path, None, vec![(*h, a.rlp())]));
    }
    // an account that goes (nothing new under its path)
    let (gone, _) = accounts.iter().nth(300).unwrap();
    sets.push((None, HealNibbles::unpack(gone).slice(..60), None, vec![]));
    // a slot of the account with 3,000 slots
    let a0 = keccak256(addr(0));
    let slot = keccak256("slot0-5");
    sets.push((
        Some(a0),
        HealNibbles::unpack(slot).slice(..60),
        None,
        vec![(slot, alloy_rlp::encode(U256::from(77u8)))],
    ));
    for (a, u, k, l) in sets.clone() {
        one.set_leaves(a, &u, k.as_ref(), l).unwrap();
    }
    many.set_leaves_many(sets).unwrap();
    assert_eq!(one.accounts().unwrap(), many.accounts().unwrap());
    assert_eq!(one.dirty().unwrap(), many.dirty().unwrap());
    assert_eq!(one.slots(&a0).unwrap(), many.slots(&a0).unwrap());
    assert_eq!(one.slots(&a0).unwrap()[&slot], U256::from(77u8));
    assert!(!one.accounts().unwrap().contains_key(gone));
    assert!(
        trie_rows(&env1) == trie_rows(&env2),
        "the built rows of the storage trie differ"
    );
    let _ = std::fs::remove_dir_all(&d1);
    let _ = std::fs::remove_dir_all(&d2);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(6))]
    #[test]
    fn a_chunked_account_fills_its_storage_pages_as_one_cursor_does(
        request_kib in 3u64..=5,
        chunk_count in 8usize..=16,
    ) {
        check_chunked_account_page_fill(request_kib, chunk_count);
    }
}

#[test]
fn a_chunked_account_fills_its_pages_at_the_inputs_that_once_failed() {
    for (kib, n) in [(4, 10), (4, 15)] {
        check_chunked_account_page_fill(kib, n);
    }
}

/// the chunks of a large account, fetched by requests in flight and answered out
/// of order, reach the store in key order, so `HashedStorages` fills its pages about as the
/// one-cursor download does (within 5 %: other accounts' interleaving moves it by 1-2 pages). A
/// chunk put below a chunk already stored splits full pages in half (about 20 pages more).
/// The same inputs are pinned as plain cases below.
fn check_chunked_account_page_fill(request_kib: u64, chunk_count: usize) {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let one = Config {
        request_bytes: request_kib * 1024,
        storage_chunks: 1,
        ..Config::default()
    };
    let chunks = Config {
        storage_chunks: chunk_count,
        ..one
    };
    let pages = |cfg: &Config, pipe: bool, tag: &str| -> u64 {
        let d = dir(tag);
        let env = env(&d);
        let mut s = SnapState::open_with_prebuild(env.clone(), want).unwrap();
        if pipe {
            let mut p = Pipe {
                inner: Loopback::new(server(&flat, &codes)),
                queue: Default::default(),
                served: 0,
                timeout_at: usize::MAX,
                most: 0,
                chunks: 0,
            };
            sync(&mut s, &mut p, cfg).unwrap();
            assert!(
                cfg.storage_chunks == 1 || p.chunks > 0,
                "no chunk was asked for"
            );
            assert!(p.most >= 2, "requests overlapped ({})", p.most);
        } else {
            sync(&mut s, &mut Loopback::new(server(&flat, &codes)), cfg).unwrap();
        }
        assert_eq!(s.progress().verified, Some(want), "{tag}");
        drop(s);
        let n = env
            .read()
            .unwrap()
            .stat_in(T::HashedStorages.name())
            .unwrap()
            .leaf_pages;
        drop(env);
        let _ = std::fs::remove_dir_all(&d);
        n
    };
    let serial = pages(&one, false, "fill-one");
    let overlapped = pages(&one, true, "fill-pipe");
    let chunked = pages(&chunks, true, "fill-chunks");
    // 2 parts of about 1,500 slots and a bound of 100 held slots: the lowest open part is cut
    // into narrow parts fetched at once; the root is the same and the pages still fill in key order
    let bounded = Config {
        storage_chunks: 2,
        chunk_early_slots: 100,
        ..chunks
    };
    let narrow = pages(&bounded, true, "fill-bounded");
    eprintln!(
        "leaf pages: one cursor {serial}, overlapped {overlapped}, chunked {chunked}, bounded {narrow}"
    );
    // The page count also depends on how other accounts' writes interleave with the chunks
    // (+-2 pages); a chunk put out of key order moves it by about 20. Allow 5 %.
    let most = overlapped + overlapped / 20;
    assert!(
        chunked <= most,
        "chunked download: {chunked} leaf pages; one cursor of each account: {overlapped}"
    );
    assert!(
        narrow <= most,
        "bounded chunked download: {narrow} leaf pages; one cursor of each account: {overlapped}"
    );
}

/// an extension keeps the subtree it skips to, and the held leaves beside it under its path
/// go. The kept subtree is not read; the result is the same at the low and the high end of the key
/// space (a kept part ending at `ff..` has nothing after it).
#[test]
fn an_extension_keeps_its_subtree_and_drops_the_rest_under_its_path() {
    use xone_snap::client::HealNibbles;
    let (flat, codes) = flat_state(1_500);
    let want = flat_root(&flat);
    let d = dir("ext-keep");
    let env = env(&d);
    let mut s = SnapState::open(env.clone(), want).unwrap();
    sync(&mut s, &mut Loopback::new(server(&flat, &codes)), &small()).unwrap();
    let nib = |k: &B256, i: usize| HealNibbles::unpack(k).get_unchecked(i);
    // the slots of one account: under its root, keep [f] (the last part of the key space)
    let a0 = keccak256(addr(0));
    let slots = s.slots(&a0).unwrap();
    assert!(slots.len() > 100);
    let f = HealNibbles::from_nibbles([0xfu8]);
    s.set_leaves(Some(a0), &HealNibbles::default(), Some(&f), vec![])
        .unwrap();
    let left = s.slots(&a0).unwrap();
    for k in slots.keys() {
        assert_eq!(left.contains_key(k), nib(k, 0) == 0xf, "slot {k}");
    }
    assert!(!left.is_empty() && left.len() < slots.len());
    // the accounts: under [x], keep [x, y]
    let before = s.accounts().unwrap();
    let h = *before.keys().nth(700).unwrap();
    let under = HealNibbles::unpack(h).slice(..1);
    let keep = HealNibbles::unpack(h).slice(..2);
    s.set_leaves(None, &under, Some(&keep), vec![]).unwrap();
    let after = s.accounts().unwrap();
    for k in before.keys() {
        let gone = nib(k, 0) == nib(&h, 0) && nib(k, 1) != nib(&h, 1);
        assert_eq!(after.contains_key(k), !gone, "account {k}");
    }
    assert!(after.len() < before.len() && after.contains_key(&h));
    // the accounts again, keep [f] at the root: nothing after it in the table
    let before = s.accounts().unwrap();
    s.set_leaves(None, &HealNibbles::default(), Some(&f), vec![])
        .unwrap();
    let after = s.accounts().unwrap();
    for k in before.keys() {
        assert_eq!(after.contains_key(k), nib(k, 0) == 0xf, "account {k}");
    }
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}
