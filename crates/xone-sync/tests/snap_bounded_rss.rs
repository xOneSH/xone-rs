#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The bounded heal on a disk store keeps the client's memory flat: a 1,000,000-account state is
//! downloaded at one root, the pivot moves to a root where accounts and storage changed, and the
//! reconcile, the storage pass and the heal end at the new root while the anonymous memory the
//! client adds stays under a ceiling (the walk it replaces built the whole account trie in memory).

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use alloy_primitives::{keccak256, Bytes, B256, U256};
use xone_db::mdbx::{Env, T};
use xone_snap::{
    client::{sync, Backend, Config},
    server::{Limits, Server, Snapshot},
    testkit::{addr, flat_state, Loopback},
};
use xone_state::{trie::flat_root, FlatRead, FlatWrite, MemFlat};
use xone_sync::mdbx::snapstate::SnapState;

const ACCOUNTS: usize = 1_000_000;
/// Anonymous memory the client may add over the servers' own (MiB).
const CEILING_MIB: u64 = 256;

fn rss_anon_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("RssAnon:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

fn server(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>) -> Server {
    Server::new(Snapshot::from_flat(flat, codes.clone()), Limits::default())
}

#[test]
#[ignore = "about 4 min in release, over 12 in debug: run with --release -- --ignored"]
fn a_moved_pivot_on_a_million_accounts_heals_in_bounded_memory() {
    let (flat_a, codes) = flat_state(ACCOUNTS);
    let mut flat_b = flat_a.clone();
    for i in (0..ACCOUNTS).step_by(97) {
        if let Some(mut a) = flat_b.account(addr(i)) {
            a.nonce += 1;
            flat_b.set_account(addr(i), Some(a));
        }
    }
    for i in (5..ACCOUNTS).step_by(10_007) {
        flat_b.set_account(addr(i), None);
    }
    for s in 0..50usize {
        flat_b.set_slot(addr(0), keccak256(format!("slot0-{s}")), U256::from(s + 7));
        flat_b.set_slot(
            addr(10 * s + 10),
            keccak256(format!("new-{s}")),
            U256::from(1u8),
        );
    }
    let (root_a, root_b) = (flat_root(&flat_a), flat_root(&flat_b));
    let (srv_a, srv_b) = (server(&flat_a, &codes), server(&flat_b, &codes));
    drop((flat_a, flat_b));

    let d = std::env::temp_dir().join(format!("xone-snap-rss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Arc::new(Env::open(&d, &names).unwrap());
    let cfg = Config::default();
    // memory is sampled from here: the download at root_a, then the move to root_b
    let base = rss_anon_kib();
    let (peak, stop) = (
        Arc::new(AtomicU64::new(base)),
        Arc::new(AtomicBool::new(false)),
    );
    let sampler = {
        let (peak, stop) = (peak.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                peak.fetch_max(rss_anon_kib(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(10));
            }
        })
    };
    sync(
        &mut SnapState::open(env.clone(), root_a).unwrap(),
        &mut Loopback::new(srv_a),
        &cfg,
    )
    .unwrap();
    // the pivot moves: reconcile, storage, heal and verify at root_b
    let mut s = SnapState::open(env, root_b).unwrap();
    assert!(s.progress().stale);
    let t = std::time::Instant::now();
    sync(&mut s, &mut Loopback::new(srv_b), &cfg).unwrap();
    stop.store(true, Ordering::Relaxed);
    sampler.join().unwrap();
    assert_eq!(s.progress().verified, Some(root_b));
    let added = peak.load(Ordering::Relaxed).saturating_sub(base) / 1024;
    eprintln!(
        "bounded heal: {ACCOUNTS} accounts, pivot move healed in {} s, client anon memory +{added} MiB (base {} MiB)",
        t.elapsed().as_secs(),
        base / 1024
    );
    assert!(added < CEILING_MIB, "+{added} MiB");
    let _ = std::fs::remove_dir_all(&d);
}
