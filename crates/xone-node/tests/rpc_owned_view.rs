#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! On memory and on disk state an `eth_call` runs on an owned view of the state, so a block
//! import does not wait for a long call to end.

mod common;

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use alloy_primitives::Bytes;
use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::{
    core::{now, Core},
    rpc::RpcState,
};
use xone_rpc::api::{CallRequest, StateApi};

const IDLE: usize = 10;
const LOADED: usize = 10;

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

#[test]
fn import_is_not_blocked_by_a_long_eth_call() {
    import_under_a_long_call("ownedview", false);
}

#[test]
fn import_on_disk_state_is_not_blocked_by_a_long_eth_call() {
    import_under_a_long_call("ownedview-disk", true);
}

fn import_under_a_long_call(name: &str, disk_state: bool) {
    let dir = scratch(name);
    let blocks = vectors(IDLE + LOADED);
    let net = Network::Apothem;
    let core = Arc::new(
        Core::open_full(
            net.spec(),
            &net.genesis().unwrap(),
            &dir.join("xone"),
            1000,
            false,
            false,
            disk_state,
        )
        .unwrap(),
    );
    let rpc = RpcState::new(core.clone()); // gas cap 0: the call runs until cancelled
    let import = |n: usize| {
        let (h, body) = parts(&blocks[n]);
        let t = Instant::now();
        core.import(h, body, now()).unwrap();
        t.elapsed()
    };
    let idle: Vec<_> = (1..=IDLE).map(import).collect();

    // init code that jumps to itself forever: JUMPDEST PUSH1 0 JUMP
    let req = CallRequest {
        data: Bytes::from_static(&[0x5b, 0x60, 0x00, 0x56]),
        gas: Some(u64::MAX / 4),
        ..CallRequest::default()
    };
    let cancel = AtomicBool::new(false);
    let head = core.head().1;
    let (loaded, ended_early) = std::thread::scope(|s| {
        let call = s.spawn(|| rpc.call(head, &req, &cancel));
        // a watchdog ends the call if the imports below wait for it (the failure being tested)
        s.spawn(|| {
            let t = Instant::now();
            while !cancel.load(Ordering::Relaxed) && t.elapsed() < Duration::from_secs(10) {
                std::thread::park_timeout(Duration::from_millis(20));
            }
            cancel.store(true, Ordering::Relaxed);
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!call.is_finished(), "the call ended before the imports");
        let loaded: Vec<_> = (IDLE + 1..=IDLE + LOADED).map(import).collect();
        let ended_early = cancel.swap(true, Ordering::Relaxed) || call.is_finished();
        let _ = call.join().unwrap();
        (loaded, ended_early)
    });
    let worst = loaded.iter().max().copied().unwrap();
    let (idle, loaded) = (median(idle), median(loaded));
    eprintln!("disk_state {disk_state}: import median: idle {idle:?}, under a looping eth_call {loaded:?} (max {worst:?})");
    assert!(
        !ended_early,
        "the imports waited for the call (slowest import {worst:?})"
    );
    // ponytail: loose bound for a loaded test host; the issue's 1.5x is for the lockbench run
    assert!(
        loaded <= idle * 3 + Duration::from_millis(50),
        "import median {loaded:?} under the call, {idle:?} idle"
    );
    assert_eq!(core.head().0, (IDLE + LOADED) as u64);
    let _ = std::fs::remove_dir_all(&dir);
}
