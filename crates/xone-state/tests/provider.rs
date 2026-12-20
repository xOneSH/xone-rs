#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report
use alloy_primitives::{keccak256, Address, B256, U256};
use xone_state::{
    Account, CommitError, MemFlat, Missing, StateDiff, StateProvider, StateRead, StateView,
};

fn h(k: u8) -> B256 {
    keccak256([k, 0x77])
}

fn put(n: u64) -> StateDiff {
    let mut d = StateDiff::default();
    d.accounts.insert(
        Address::with_last_byte(1),
        Some(Account {
            nonce: n,
            ..Default::default()
        }),
    );
    d.storage.insert(
        (Address::with_last_byte(1), B256::with_last_byte(1)),
        U256::from(n),
    );
    d
}

fn chain(retention: u64, blocks: u8) -> StateProvider<MemFlat> {
    let mut p = StateProvider::new(MemFlat::default(), 0, h(0), retention);
    for k in 1..=blocks {
        p.commit_block(h(k), h(k - 1), &put(k as u64)).unwrap();
    }
    p
}

#[test]
fn outside_the_retained_window_is_a_typed_missing() {
    let mut p = chain(3, 6); // heads 6; blocks 3..=6 open
    assert_eq!(p.head(), (6, h(6)));
    assert!(matches!(p.at(h(2)), Err(Missing::Block(x)) if x == h(2)));
    assert!(matches!(p.at(h(99)), Err(Missing::Block(_))));
    assert_eq!(
        p.at(h(3))
            .unwrap()
            .account(Address::with_last_byte(1))
            .unwrap()
            .nonce,
        3
    );
    assert_eq!(p.at(h(3)).unwrap().number(), 3);
    assert_eq!(p.unwind_to(2), Err(Missing::Number(2)));
    assert_eq!(p.unwind_to(7), Err(Missing::Number(7)));
    p.unwind_to(4).unwrap();
    assert_eq!(p.head(), (4, h(4)));
    assert!(p.at(h(5)).is_err());
}

#[test]
fn commit_needs_the_head_as_parent_and_a_new_hash() {
    let mut p = chain(8, 2);
    assert_eq!(
        p.commit_block(h(3), h(1), &put(3)),
        Err(CommitError::NotExtending {
            head: h(2),
            parent: h(1)
        })
    );
    assert_eq!(
        p.commit_block(h(2), h(2), &put(3)),
        Err(CommitError::Known(h(2)))
    );
}

#[test]
fn side_branch_stacks_children_on_a_canonical_parent_and_head_does_not_move() {
    let mut p = chain(8, 4);
    let head_before = p.flat().clone();
    // side chain S1 -> S2 on block 2 (the head is block 4)
    let mut s1 = StateDiff::default();
    s1.accounts.insert(Address::with_last_byte(1), None); // delete: storage must read zero
    let mut s2 = StateDiff::default();
    s2.accounts.insert(
        Address::with_last_byte(2),
        Some(Account {
            nonce: 5,
            ..Default::default()
        }),
    );
    let (a1, slot) = (Address::with_last_byte(1), B256::with_last_byte(1));
    let v2 = p.at(h(2)).unwrap().child(&s1).child(&s2);
    assert_eq!(v2.account(a1), None);
    assert_eq!(v2.storage(a1, slot), U256::ZERO);
    assert_eq!(v2.account(Address::with_last_byte(2)).unwrap().nonce, 5);
    // the parent of the side chain and the head are untouched
    assert_eq!(p.at(h(2)).unwrap().storage(a1, slot), U256::from(2));
    assert_eq!(p.at(h(4)).unwrap().storage(a1, slot), U256::from(4));
    assert_eq!(p.flat(), &head_before);
    // unwinding the canonical chain below the side base makes the side chain unopenable
    p.unwind_to(1).unwrap();
    assert!(matches!(p.at(h(2)), Err(Missing::Block(x)) if x == h(2)));
}

#[test]
fn views_are_independent_children_of_one_parent() {
    let p = chain(8, 3);
    let (da, db) = (put(100), put(200));
    let (a, slot) = (Address::with_last_byte(1), B256::with_last_byte(1));
    let va = p.at(h(3)).unwrap().child(&da);
    let vb = p.at(h(3)).unwrap().child(&db);
    assert_eq!(va.account(a).unwrap().nonce, 100);
    assert_eq!(vb.account(a).unwrap().nonce, 200);
    assert_eq!(va.storage(a, slot), U256::from(100));
    assert_eq!(vb.storage(a, slot), U256::from(200));
    assert_eq!(p.at(h(3)).unwrap().storage(a, slot), U256::from(3));
}

#[test]
fn readers_share_a_view_across_threads() {
    fn sync<T: Send + Sync>(_: &T) {}
    let p = chain(8, 5);
    let v: StateView<'_, MemFlat> = p.at(h(2)).unwrap();
    sync(&v);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..100 {
                    assert_eq!(
                        v.storage(Address::with_last_byte(1), B256::with_last_byte(1)),
                        U256::from(2)
                    );
                }
            });
        }
    });
}

/// a leader builds on the highest-QC parent while the uncertified head is still canonical.
/// The parent is in the retained window; `root_with` must not report it as outside that window.
#[test]
fn root_with_on_the_parent_of_the_head_matches_an_unwind() {
    let mut p = chain(8, 2); // head = 2, parent = 1, genesis = 0
    let via_parent = p.at(h(1)).unwrap().root_with(&put(3)).expect("parent root");
    // the same root after taking the head off (the QC-parent becomes the head)
    p.unwind_to(1).unwrap();
    assert_eq!(p.head(), (1, h(1)));
    let after_unwind = p.at(h(1)).unwrap().root_with(&put(3)).expect("head root");
    assert_eq!(via_parent, after_unwind);
    // a block below the retained window is still a typed missing
    let q = chain(3, 6);
    assert!(matches!(q.at(h(2)), Err(Missing::Block(_))));
}

// A chain of mixed blocks, then a sibling built on any retained ancestor of the head. The root
// asked on that ancestor while the head is canonical is the root the same diff gives after an unwind to it.
proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
    #[test]
    fn root_with_on_a_retained_ancestor_matches_an_unwind(
        blocks in 2u8..12,
        back in 1u8..12,
        diff in 0u64..100,
    ) {
        let mut p = StateProvider::new(MemFlat::default(), 0, h(0), 16);
        for k in 1..=blocks {
            p.commit_block(h(k), h(k - 1), &mixed(u64::from(k))).unwrap();
        }
        let base = blocks.saturating_sub(back).max(1);
        let via_ancestor = p.at(h(base)).unwrap().root_with(&mixed(diff));
        p.unwind_to(u64::from(base)).unwrap();
        let after_unwind = p.at(h(base)).unwrap().root_with(&mixed(diff));
        proptest::prop_assert!(after_unwind.is_ok());
        proptest::prop_assert_eq!(via_ancestor, after_unwind);
    }
}

/// Block `k` of a mixed run: balances and nonces of a few accounts, slots set and cleared, an account
/// deleted, and one deleted and recreated with its storage wiped.
fn mixed(k: u64) -> StateDiff {
    let mut d = StateDiff::default();
    for i in 0..6u64 {
        let a = Address::with_last_byte(u8::try_from(i + 1).unwrap());
        if (k + i).is_multiple_of(5) {
            d.accounts.insert(a, None);
            continue;
        }
        d.accounts.insert(
            a,
            Some(Account {
                nonce: k + i,
                balance: U256::from(k * 1000 + i).into(),
                ..Default::default()
            }),
        );
        if (k + i) % 7 == 3 {
            d.wiped.insert(a);
        }
        for s in 0..3u64 {
            let v = if (k + s).is_multiple_of(4) {
                0
            } else {
                k * 10 + s
            };
            d.storage.insert(
                (a, B256::with_last_byte(u8::try_from(s).unwrap())),
                U256::from(v),
            );
        }
    }
    d
}

/// the root of block k+1 asked over block k's diff while k is not committed (the overlapped
/// import) is the root a sequential import computes, block by block, and the commits that follow
/// leave the same head root.
#[test]
fn root_over_an_uncommitted_parent_matches_the_sequential_roots() {
    let mut seq = StateProvider::new(MemFlat::default(), 0, h(0), 64);
    let mut want = Vec::new();
    for k in 1..=40u64 {
        let parent = h(u8::try_from(k - 1).unwrap());
        want.push(seq.at(parent).unwrap().root_with(&mixed(k)).unwrap());
        seq.commit_block(h(u8::try_from(k).unwrap()), parent, &mixed(k))
            .unwrap();
    }
    let mut ov = StateProvider::new(MemFlat::default(), 0, h(0), 64);
    let first = ov.at(h(0)).unwrap().root_with(&mixed(1)).unwrap();
    assert_eq!(first, want[0]);
    for k in 1..40u64 {
        // block k is in flight: k+1 executes over the head (k-1) plus k's diff
        let head = h(u8::try_from(k - 1).unwrap());
        let dk = mixed(k);
        let got = ov
            .at(head)
            .unwrap()
            .child(&dk)
            .root_with_side(&mixed(k + 1))
            .unwrap();
        assert_eq!(got, want[usize::try_from(k).unwrap()], "block {}", k + 1);
        // asked again (a retry) it is the same
        let again = ov
            .at(head)
            .unwrap()
            .child(&dk)
            .root_with_side(&mixed(k + 1));
        assert_eq!(again.unwrap(), got);
        // the commit keeps k+1 held over it: the next block's root starts from there
        ov.commit_block(h(u8::try_from(k).unwrap()), head, &dk)
            .unwrap();
    }
    ov.commit_block(h(40), h(39), &mixed(40)).unwrap();
    assert_eq!(ov.root(), seq.root());
}

/// `proofs_at` at each block of the window (account and slot changes, deletes, wipes) equals the
/// proof at the head of a chain that stops at that block, leaves the head root as it was, and
/// refuses a cancelled call.
#[test]
fn proofs_at_each_window_block_match_a_chain_that_stops_there() {
    use std::sync::atomic::AtomicBool;
    let targets: Vec<(Address, Vec<B256>)> = (1..=7u8)
        .map(|i| {
            (
                Address::with_last_byte(i),
                (0..4u8).map(B256::with_last_byte).collect(),
            )
        })
        .collect();
    let go = AtomicBool::new(false);
    let mut full = StateProvider::new(MemFlat::default(), 0, h(0), 64);
    let mut want = vec![(
        full.root(),
        full.proofs_at(h(0), full.root(), &targets, &go),
    )];
    for k in 1..=12u8 {
        full.commit_block(h(k), h(k - 1), &mixed(k.into())).unwrap();
        let r = full.root();
        want.push((r, full.proofs_at(h(k), r, &targets, &go)));
    }
    let head_root = full.root();
    for (k, (root, at_head)) in want.iter().enumerate() {
        let got = full.proofs_at(h(u8::try_from(k).unwrap()), *root, &targets, &go);
        assert!(matches!(got, Ok(Some(_))), "block {k}: {got:?}");
        assert_eq!(&got, at_head, "block {k}");
        assert_eq!(full.root(), head_root);
    }
    assert_eq!(full.proofs_at(h(99), head_root, &targets, &go), Ok(None));
    let stop = AtomicBool::new(true);
    assert!(full.proofs_at(h(3), want[3].0, &targets, &stop).is_err());
}
