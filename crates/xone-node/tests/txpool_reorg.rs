#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! a branch switch hands the pool the transactions of the blocks it took off; the pool takes back
//! those the new branch does not include, once, through normal admission on the new head
//! (`spec/txpool/canonical-head.md`). Real Apothem blocks 1-17; blocks 16 and 17 carry sign
//! transactions.

mod common;

use std::sync::Arc;

use alloy_primitives::{keccak256, Bytes, B256};
use common::{parts, scratch, vectors};
use xone_builder::txpool::special::Authority;
use xone_chainspec::Network;
use xone_node::services::{
    core::{now, BranchDelta, Core},
    pool::PoolShared,
    producer::reinject,
};
use xone_rpc::api::PoolApi;

#[test]
fn a_branch_switch_reinjects_discarded_minus_included_once() {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch("txpool-reorg");
    let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
    for b in &vectors(17)[1..=17] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let pool = PoolShared::new(core.clone()).unwrap();
    let dropped = core.unwind_to(15).unwrap();
    pool.set_authority(Authority::candidates(
        dropped
            .iter()
            .flat_map(|s| s.signs.iter().map(|t| t.sender)),
    ));
    let discarded: Vec<Bytes> = dropped
        .iter()
        .flat_map(|s| s.body.transactions.iter().cloned())
        .collect();
    assert!(discarded.len() >= 2, "blocks 16 and 17 carry transactions");
    // the new branch included the first one elsewhere
    let shared = keccak256(&discarded[0]);
    let delta = || BranchDelta {
        depth: 2,
        discarded: discarded.clone(),
        included: [shared].into(),
        head: core.head().1,
    };

    // a plain head change takes nothing back: the mutant that only resets survivors
    assert_eq!(pool.reset(), 0);
    assert_eq!(pool.pending_count(), 0);

    core.note_branch(delta());
    let back = pool.reset();
    assert_eq!(back, discarded.len() - 1);
    let (_, raws) = pool.pending_raws(0, false);
    assert!(
        !raws.contains_key(&shared),
        "an included transaction is not resurrected"
    );
    for r in &discarded[1..] {
        assert!(raws.contains_key(&keccak256(r)));
    }
    // the lifecycle says so: reinjected, not pending
    for r in &discarded[1..] {
        let v = pool.lifecycle(keccak256(r)).unwrap();
        assert_eq!(v["status"], "reinjected");
    }
    // a repeated or late notification does nothing
    assert_eq!(pool.reset(), 0);
    assert_eq!(pool.pending_count(), back);
    // the producer's own unwind path offers the same blocks again: the delta's reinjected
    // transactions are refused as known (the delta is the pool service's only reorg mechanism,
    // the old reinjection walk is gone). Only the one this test's new branch "included" can be new: the
    // state is not changed by the fake branch, so it is still valid here.
    let again = reinject(&pool, &dropped);
    assert!(again <= 1, "{again}");
    assert_eq!(pool.pending_count(), back + again);

    // everything the pool holds from one sender, by nonce, for the producer to send again
    let who = dropped
        .iter()
        .flat_map(|s| s.signs.iter().map(|t| t.sender))
        .next()
        .unwrap();
    let own = pool.raws_of(who);
    assert!(!own.is_empty(), "the sender's pooled transactions");
    assert!(own
        .iter()
        .all(|r| pool.pending_raws(0, false).1.contains_key(&keccak256(r))));
    assert!(pool
        .raws_of(alloy_primitives::Address::repeat_byte(0x77))
        .is_empty());

    // the same switch delivered twice before the pool runs is one switch
    core.note_branch(delta());
    core.note_branch(delta());
    assert_eq!(pool.reset(), 0, "already known");
    assert_eq!(pool.pending_count(), back + again);

    let _ = std::fs::remove_dir_all(&dir);
}

/// a lost transaction whose nonce the new branch already used is refused on the new head state,
/// not reinjected (the case `Pool::reset_reorg` had its own test for).
#[test]
fn a_lost_transaction_with_a_used_nonce_is_not_reinjected() {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch("txpool-used-nonce");
    let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
    let mut discarded: Vec<Bytes> = Vec::new();
    for b in &vectors(17)[1..=17] {
        let (h, body) = parts(b);
        discarded.extend(body.transactions.iter().cloned());
        core.import(h, body, now()).unwrap();
    }
    let pool = PoolShared::new(core.clone()).unwrap();
    // the head stays at 17: the nonces of blocks 16 and 17 are used
    assert!(!discarded.is_empty());
    core.note_branch(BranchDelta {
        depth: 1,
        discarded: discarded.clone(),
        included: Default::default(),
        head: core.head().1,
    });
    assert_eq!(pool.reset(), 0);
    assert_eq!(pool.pending_count(), 0);
    assert!(pool
        .lifecycle(keccak256(&discarded[0]))
        .is_none_or(|v| v["status"] != "reinjected"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn merged_switches_follow_the_last_branch_and_stay_bounded() {
    let (a, b, c) = (
        Bytes::from_static(b"\x01"),
        Bytes::from_static(b"\x02"),
        Bytes::from_static(b"\x03"),
    );
    let h = |x: &Bytes| keccak256(x);
    // switch 1: a and b off, c on; switch 2: c off (back), a on
    let mut d = BranchDelta {
        depth: 2,
        discarded: vec![a.clone(), b.clone()],
        included: [h(&c)].into(),
        head: B256::with_last_byte(1),
    };
    d.merge(BranchDelta {
        depth: 1,
        discarded: vec![c.clone(), b.clone()],
        included: [h(&a)].into(),
        head: B256::with_last_byte(2),
    });
    assert_eq!(d.head, B256::with_last_byte(2));
    assert_eq!(d.depth, 3);
    let lost: Vec<&[u8]> = d.lost();
    assert_eq!(
        lost,
        vec![&b[..], &c[..]],
        "a is on the last branch; b once; c back off"
    );
    // a fork storm deeper than the bound drops the lists
    for i in 0..70u8 {
        d.merge(BranchDelta {
            depth: 1,
            discarded: vec![Bytes::from(vec![i, 9])],
            included: Default::default(),
            head: B256::with_last_byte(i),
        });
    }
    assert!(d.depth > 64);
    assert!(d.lost().is_empty());
    assert!(
        d.discarded.is_empty() && d.included.is_empty(),
        "bounded memory"
    );
}

/// `clear` removes what was admitted up to a generation and nothing admitted after it, and
/// leaves the counts and the encodings consistent; without a generation it empties the pool.
#[test]
fn clear_up_to_a_generation_keeps_later_admissions() {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch("txpool-clear");
    let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
    for b in &vectors(17)[1..=17] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let pool = PoolShared::new(core.clone()).unwrap();
    let dropped = core.unwind_to(15).unwrap();
    pool.set_authority(Authority::candidates(
        dropped
            .iter()
            .flat_map(|s| s.signs.iter().map(|t| t.sender)),
    ));
    let txs: Vec<Bytes> = dropped
        .iter()
        .flat_map(|s| s.body.transactions.iter().cloned())
        .collect();
    assert!(txs.len() >= 2);
    assert_eq!(pool.generation(), 0);
    assert!(pool.add_raws(&[&txs[0]])[0].is_ok());
    let g = pool.generation();
    assert_eq!(g, 1);
    for t in &txs[1..] {
        assert!(pool.add_raws(&[t])[0].is_ok());
    }
    let held = |p: &PoolShared| {
        let (a, b) = xone_rpc::api::PoolApi::status(p);
        a + b
    };
    assert_eq!(held(&pool), txs.len());
    assert_eq!(pool.clear(Some(g)).unwrap(), (txs.len() as u64, 1));
    assert_eq!(held(&pool), txs.len() - 1);
    let first = keccak256(&txs[0]);
    assert!(xone_rpc::api::PoolApi::transaction(&pool, first).is_none());
    assert!(xone_rpc::api::PoolApi::transaction(&pool, keccak256(&txs[1])).is_some());
    assert_eq!(pool.clear(None).unwrap().1, txs.len() - 1);
    assert_eq!(held(&pool), 0);
    assert!(pool.pending_raws(0, false).1.is_empty());
    // a later admission is a later generation, kept by a clear up to an earlier one
    assert!(pool.add_raws(&[&txs[0]])[0].is_ok());
    assert_eq!(pool.clear(Some(g)).unwrap().1, 0);
    assert_eq!(held(&pool), 1);
}

/// the build view holds the candidates' encodings only: transactions the pool holds but the block does
/// not offer (here: filtered by the base fee) are not copied into it.
#[test]
fn the_build_view_does_not_copy_transactions_that_are_not_candidates() {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch("txpool-view");
    let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
    for b in &vectors(17)[1..=17] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let pool = PoolShared::new(core.clone()).unwrap();
    let dropped = core.unwind_to(15).unwrap();
    pool.set_authority(Authority::candidates(
        dropped
            .iter()
            .flat_map(|s| s.signs.iter().map(|t| t.sender)),
    ));
    let txs: Vec<Bytes> = dropped
        .iter()
        .flat_map(|s| s.body.transactions.iter().cloned())
        .collect();
    assert!(txs.len() >= 2);
    for t in &txs {
        assert!(pool.add_raws(&[t])[0].is_ok());
    }
    let (held, _) = xone_rpc::api::PoolApi::status(&pool);
    assert_eq!(held, txs.len());
    for base_fee in [0, u128::MAX / 2] {
        let (cands, raws) = pool.pending_raws(base_fee, false);
        let n: usize = cands.values().map(Vec::len).sum();
        assert_eq!(
            raws.len(),
            n,
            "base fee {base_fee}: one encoding per candidate, nothing else"
        );
        for c in cands.values().flatten() {
            assert_eq!(
                raws[&c.tx.hash],
                xone_rpc::api::PoolApi::transaction(&pool, c.tx.hash).unwrap()
            );
        }
    }
}

/// a delta the pool could not apply is put back ahead of a newer one, so a later reset
/// still offers its lost transactions.
#[test]
fn a_restored_branch_delta_keeps_its_lost_transactions() {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch("txpool-restore");
    let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
    let raw = Bytes::from_static(b"lost-tx");
    let older = BranchDelta {
        depth: 1,
        discarded: vec![raw.clone()],
        included: Default::default(),
        head: B256::repeat_byte(1),
    };
    let newer = BranchDelta {
        depth: 1,
        discarded: vec![],
        included: Default::default(),
        head: B256::repeat_byte(2),
    };
    core.note_branch(newer);
    core.restore_branch(older);
    let d = core.take_branch().expect("a delta");
    assert_eq!(d.head, B256::repeat_byte(2), "the newer head wins");
    assert_eq!(d.lost(), vec![&raw[..]]);
    assert!(core.take_branch().is_none());
}

/// CertiK XDC-36 (`legacypool.go:1736`): geth ran the post-processing of a reset (promote, demote, reinject)
/// for the requested head although the state of that head could not be opened. The seam is a head whose state
/// the store cannot open: the store head is set back under the history tip (`Chain::set_head`, as the unwind
/// does before it pops the history), so `PoolShared::reset` asks for the state of a block the store no longer
/// has. The reset must then change nothing in the pool, take nothing back, and keep the branch delta for the
/// next head; the next reset on a consistent chain does the whole job.
#[test]
fn audit_xdc36_a_failed_pool_reset_runs_no_post_processing_for_the_requested_head() {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch("txpool-xdc36");
    let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
    let blocks = vectors(17);
    let import = |range: std::ops::RangeInclusive<usize>| {
        for b in &blocks[range] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
    };
    import(1..=17);
    let pool = PoolShared::new(core.clone()).unwrap();
    let dropped = core.unwind_to(15).unwrap();
    pool.set_authority(Authority::candidates(
        dropped
            .iter()
            .flat_map(|s| s.signs.iter().map(|t| t.sender)),
    ));
    let txs = |n: usize| parts(&blocks[n]).1.transactions;
    let (t16, t17) = (txs(16), txs(17));
    assert!(
        !t16.is_empty() && !t17.is_empty(),
        "blocks 16 and 17 carry sign transactions"
    );
    // valid at head 15; block 16 includes it
    let held = &t16[0];
    assert!(pool.add_raws(&[&held[..]])[0].is_ok());
    assert_eq!(pool.pending_count(), 1);
    assert_eq!(pool.reset(), 0, "head 15: nothing changed");
    assert_eq!(pool.pending_count(), 1);

    // the chain moves to 17 and the new branch included `held`
    import(16..=17);
    let delta = || BranchDelta {
        depth: 2,
        discarded: t17.clone(),
        included: [keccak256(held)].into(),
        head: core.head().1,
    };
    core.note_branch(delta());

    // the state of the requested head cannot be opened: the store is back at 15, the history tip is 17
    core.chain.set_head(15).unwrap();
    assert_eq!((core.head().0, core.hist.read().tip_number()), (15, 17));
    assert_eq!(pool.reset(), 0, "no transaction is taken back");
    assert_eq!(
        pool.pending_count(),
        1,
        "a transaction that the requested head includes is not demoted by a reset that could not read it"
    );
    assert!(pool.pending_raws(0, false).1.contains_key(&keccak256(held)));
    // the branch delta is kept for the next head
    let kept = core
        .take_branch()
        .expect("the delta of the failed reset is restored");
    assert_eq!(kept.head, blocks[17].header.hash());
    assert_eq!(kept.lost(), delta().lost());
    core.restore_branch(kept);

    // a consistent chain again: history popped to the store head, the branch imported once more
    core.hist.inner.write().unwrap().pop_to(15).unwrap();
    import(16..=17);
    core.note_branch(delta());
    let _ = pool.reset();
    assert_eq!(
        pool.pending_count(),
        0,
        "the next reset runs in full: `held` is in block 16 and leaves the pool"
    );
    assert!(core.take_branch().is_none(), "the delta is used once");
    let _ = std::fs::remove_dir_all(&dir);
}
