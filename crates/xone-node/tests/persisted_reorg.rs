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

/// Over any run of imports, unwinds and durable flushes under group commit, a flush
/// reports exactly the blocks imported since the last flush that are still on our chain: an unwound block
/// is never reported, and a block imported again after its unwind is.
#[test]
fn a_flush_reports_only_the_blocks_still_on_our_chain() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};
    let blocks = vectors(4);
    let mut runner = TestRunner::new(Config::with_cases(40));
    runner
        .run(
            &proptest::collection::vec((0u8..3, 0usize..3), 1..16),
            |script| {
                let dir = scratch("persistedreorg-prop");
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
                let (tx, rx) = Outbox::channel(4096, 1 << 24, Overflow::Refuse);
                hub.subscribe(1, Kind::Persisted, tx);
                core.hubs.lock().unwrap().push(Arc::clone(&hub));
                // the `hash` member of a head, not the parent hash of its child
                let hash = |n: usize| format!("\"hash\":\"{:#x}\"", blocks[n].header.hash());
                // numbers queued for the next flush, and our head
                let mut queued: Vec<usize> = vec![];
                let mut head = 0usize;
                let mut script = script;
                script.push((2, 0));
                for (op, at) in script {
                    match op {
                        0 if head < 3 => {
                            head += 1;
                            let (h, body) = parts(&blocks[head]);
                            core.import(h, body, now()).unwrap();
                            queued.push(head);
                        }
                        1 if head > 0 => {
                            let to = at % head;
                            core.unwind_to(to as u64).unwrap();
                            queued.retain(|n| *n <= to);
                            head = to;
                        }
                        2 => {
                            core.chain.with_store_mut(NodeStore::steady).unwrap();
                            core.flush_persisted();
                            let mut sent = String::new();
                            while let Ok(m) = rx.try_recv() {
                                sent.push_str(&m);
                            }
                            for n in 1..=3 {
                                prop_assert_eq!(
                                    sent.matches(&hash(n)).count(),
                                    queued.iter().filter(|q| **q == n).count(),
                                    "block {} after the flush: {}",
                                    n,
                                    sent
                                );
                            }
                            queued.clear();
                        }
                        _ => {}
                    }
                }
                drop(core);
                let _ = std::fs::remove_dir_all(&dir);
                Ok(())
            },
        )
        .unwrap();
}
