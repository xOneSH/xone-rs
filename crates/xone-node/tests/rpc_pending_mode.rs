#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--rpc.pending-block`: `full` builds the next block, `empty` only its header (no run), `none`
//! answers `pending` as the head (a null pending block).

mod common;

use std::sync::{atomic::AtomicBool, Arc};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::{
    config::PendingBlock,
    services::{
        core::{now, Core},
        pending,
        pool::PoolShared,
    },
};

#[test]
fn pending_block_modes() {
    let dir = scratch("pendingmode");
    let blocks = vectors(2);
    let net = Network::Apothem;
    let core = Arc::new(
        Core::open_full(
            net.spec(),
            &net.genesis().unwrap(),
            &dir.join("xone"),
            1000,
            false,
            false,
            false,
        )
        .unwrap(),
    );
    let (h, body) = parts(&blocks[1]);
    core.import(h, body, now()).unwrap();
    let head = core.head().0;
    let pool = PoolShared::new(core.clone()).unwrap();
    let cancel = AtomicBool::new(false);

    // full (the default): the next block, run
    let b = pending::pending_block(&core, &pool).unwrap().unwrap();
    assert_eq!(b.header.number, head + 1);
    assert!(pending::snapshot(&core, &pool, &cancel)
        .unwrap()
        .1
        .is_some());

    // empty: the next block's header, nothing run
    pool.set_pending_mode(PendingBlock::Empty);
    let (v, outcome) = pending::snapshot(&core, &pool, &cancel).unwrap();
    assert_eq!(v.header.number, head + 1);
    assert!(v.txs.is_empty() && outcome.is_none());
    // the empty body's roots, never the head's
    let empty: alloy_primitives::B256 =
        "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            .parse()
            .unwrap();
    assert_eq!((v.header.tx_root, v.header.receipt_root), (empty, empty));
    assert_eq!(
        v.header.uncle_hash,
        xone_builder::producer::build::EMPTY_UNCLE_HASH
    );

    // none: no pending block; state reads see the head
    pool.set_pending_mode(PendingBlock::None);
    assert!(pending::pending_block(&core, &pool).unwrap().is_none());
    let (v, outcome) = pending::snapshot(&core, &pool, &cancel).unwrap();
    assert_eq!(v.header.number, head);
    assert!(outcome.is_none());
}
