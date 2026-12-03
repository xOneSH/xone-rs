#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! A block queued for `newPersistedHeads` under group commit and then unwound is
//! not reported persisted when the store becomes durable.

mod common;

use std::sync::Arc;

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::core::{now, Core, Opts};
use xone_node::services::store::NodeStore;
use xone_rpc::outbox::{Outbox, Overflow};
use xone_rpc::subscriptions::{Hub, Kind};

#[test]
fn unwound_blocks_are_not_reported_persisted() {
    let dir = scratch("persistedreorg");
    let net = Network::Apothem;
    let core = Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        0,
        Opts {
            group_commit: true,
            ..Opts::default()
        },
    )
    .unwrap();
    let hub = Arc::new(Hub::default());
    let (tx, rx) = Outbox::channel(1024, 1 << 24, Overflow::Refuse);
    hub.subscribe(1, Kind::Persisted, tx);
    core.hubs.lock().unwrap().push(Arc::clone(&hub));
    let blocks = vectors(4);
    for b in &blocks[1..=3] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    assert!(
        rx.try_recv().is_err(),
        "group commit queues the notifications"
    );
    let dropped = core.unwind_to(1).unwrap();
    assert_eq!(dropped.len(), 2);
    core.chain.with_store_mut(NodeStore::steady).unwrap();
    core.flush_persisted();
    let mut sent = String::new();
    while let Ok(m) = rx.try_recv() {
        sent.push_str(&m);
    }
    for s in &dropped {
        assert!(
            !sent.contains(&format!("{:#x}", s.hash)),
            "unwound block {} reported persisted",
            s.header.number
        );
    }
    let kept = format!("{:#x}", core.hist.read().tip().hash);
    assert!(sent.contains(&kept), "block 1 is reported: {sent}");
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}
