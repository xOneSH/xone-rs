#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! EIP-8141 txpool: while a block is imported, frame transactions (type `0x06`) that a peer
//! gossiped are held back instead of validated, and admitted when the import ends. Local
//! submissions and other transaction types are not held back.

mod common;

use std::sync::Arc;

use alloy_primitives::Bytes;
use common::scratch;
use xone_chainspec::Network;
use xone_net::eth::Raw;
use xone_net::rlpx::PeerId;
use xone_node::services::{core::Core, pool::PoolShared};

fn pool(name: &str) -> Arc<PoolShared> {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch(name);
    let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
    Arc::new(PoolShared::new(core).unwrap())
}

/// A type `0x06` item; whether it is valid does not matter for holding it back.
fn frame_raw(tag: u8) -> Raw {
    Raw(Bytes::from(vec![0x06, 0xc2, 0x01, tag]))
}

fn legacy_raw(tag: u8) -> Raw {
    Raw(Bytes::from(vec![0xc2, 0x01, tag]))
}

#[test]
fn gossiped_frame_txs_wait_while_a_block_is_imported() {
    let pool = pool("frame-gossip-import-pause");
    let peer = PeerId::from([0x11; 64]);
    let ip = Some("192.0.2.7".parse().unwrap());

    let guard = pool.block_import_guard();
    let (bad, admitted) = pool.add_wire(&peer, ip, &[frame_raw(1), legacy_raw(2), frame_raw(3)]);
    // the legacy item is refused for good; the held frame txs add nothing and earn no credit
    let (bad_legacy, _) = pool.add_wire(&peer, ip, &[legacy_raw(2)]);
    assert_eq!(bad, bad_legacy, "held frame txs are not refused");
    assert!(admitted.is_empty());
    assert_eq!(
        pool.deferred_frames_len(),
        2,
        "both gossiped frame txs wait"
    );

    // a second import overlaps: the first guard ending does not admit yet
    let guard2 = pool.block_import_guard();
    drop(guard);
    assert_eq!(pool.deferred_frames_len(), 2, "still importing");
    drop(guard2);
    assert_eq!(pool.deferred_frames_len(), 0, "admitted after the import");

    // with no import running, gossiped frame txs are validated at once
    pool.add_wire(&peer, ip, &[frame_raw(4)]);
    assert_eq!(pool.deferred_frames_len(), 0);
}

#[test]
fn local_submissions_are_not_held_back_during_a_block_import() {
    let pool = pool("frame-local-import-pause");
    let _guard = pool.block_import_guard();
    let raw = frame_raw(5);
    let out = pool.add_raws(&[&raw.0]);
    assert!(out[0].is_err(), "an invalid frame tx is answered at once");
    assert_eq!(pool.deferred_frames_len(), 0);
}
