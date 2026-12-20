#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--snapshot.background-verify` on the committed Apothem vectors. A full node's snapshot
//! at block 100 is installed into an empty datadir. Replaying blocks 1..=100 on a separate disk-state
//! store reaches the anchor (`xone_snapshot_verified` 1). An anchor whose state root was tampered
//! with ends in a mismatch that fails `/readyz`. A hole in the history stops the pass with
//! no-history. The bootstrapped node's own store (a V1 snapshot carries the bodies below its
//! anchor) also verifies.

mod common;

use std::{path::Path, time::Duration};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_consensus::verify::Body;
use xone_net::eth::Block as WireBlock;
use xone_node::{
    services::core::{now, Core, Opts},
    snapshot::{ensure_empty_datadir, export_datadir, import_datadir, ImportDatadirError},
    snapshot_verify::{self, run, Blocks, Outcome, StoreBlocks, Target},
};
use xone_primitives::Header;

const AT: u64 = 100;
const DAY: u64 = 86_400;

/// History from an outside source (the vectors stand in for era files), with an optional hole.
struct Vectors<'a>(&'a [WireBlock], Option<u64>);

impl Blocks for Vectors<'_> {
    fn block(&self, n: u64) -> Option<(Header, Body)> {
        if self.1 == Some(n) {
            return None;
        }
        self.0.get(usize::try_from(n).ok()?).map(parts)
    }
}

fn verify_core(dir: &Path) -> Core {
    let net = Network::Apothem;
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        dir,
        0,
        Opts {
            disk_state: true,
            ..Opts::default()
        },
    )
    .unwrap()
}

#[test]
fn replay_verifies_the_anchor_a_tampered_anchor_fails_and_missing_history_stops() {
    let blocks = vectors(120);
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let full = scratch("sv-full");
    {
        let core = Core::open(spec.clone(), &genesis, &full.join("xone"), 100).unwrap();
        for b in &blocks[1..=120] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
    }
    let snap = full.join("s.xsnap");
    export_datadir(&spec, &genesis, &full, &snap, Some(AT), now(), DAY).unwrap();
    let pins = full.join("pins.txt");
    std::fs::write(
        &pins,
        format!("{AT} {}\n", blocks[AT as usize].header.hash()),
    )
    .unwrap();
    let min = scratch("sv-min");
    let done = import_datadir(&spec, &min, &snap, Some(&pins), now(), 7 * DAY, None).unwrap();
    // a datadir that holds the imported chain is refused before `--seed` writes a chunk into it;
    // an empty one is not
    assert!(matches!(
        ensure_empty_datadir(&min),
        Err(ImportDatadirError::NotEmpty)
    ));
    ensure_empty_datadir(&scratch("sv-empty")).unwrap();
    let target = Target {
        number: done.anchor.number,
        hash: done.anchor.hash,
        state_root: done.anchor.state_root,
    };
    assert_eq!(target.number, AT);

    // the replay reaches the anchor
    let v1 = scratch("sv-verify");
    let out = run(
        &verify_core(&v1),
        &Vectors(&blocks, None),
        target,
        Duration::ZERO,
    );
    assert_eq!(out, Outcome::Verified);
    assert_eq!(
        snapshot_verify::status(),
        Some((snapshot_verify::VERIFIED, AT))
    );
    assert!(!snapshot_verify::failed());

    // a restart resumes from the verify store's head: nothing is replayed twice
    let out = run(
        &verify_core(&v1),
        &Vectors(&blocks, None),
        target,
        Duration::ZERO,
    );
    assert_eq!(out, Outcome::Verified);

    // a tampered anchor: the replayed root differs; /readyz fails
    let v2 = scratch("sv-tampered");
    let bad = Target {
        state_root: alloy_primitives::B256::repeat_byte(0xee),
        ..target
    };
    let out = run(
        &verify_core(&v2),
        &Vectors(&blocks, None),
        bad,
        Duration::ZERO,
    );
    assert!(matches!(out, Outcome::Mismatch(_)), "{out:?}");
    assert_eq!(
        snapshot_verify::status().map(|s| s.0),
        Some(snapshot_verify::MISMATCH)
    );
    let s = xone_node::observe::metrics::Snapshot {
        head_number: Some(1),
        head_timestamp: 100,
        now: 100,
        ..Default::default()
    };
    assert!(s.not_ready_reasons(60).contains(&"snapshot_verify_failed"));

    // a hole in the history stops the pass at the first missing block
    let v3 = scratch("sv-nohist");
    let out = run(
        &verify_core(&v3),
        &Vectors(&blocks, Some(50)),
        target,
        Duration::ZERO,
    );
    assert_eq!(out, Outcome::NoHistory(50));
    assert_eq!(
        snapshot_verify::status(),
        Some((snapshot_verify::NO_HISTORY, 49))
    );
    assert!(!snapshot_verify::failed());

    // the node's own history: a V1 snapshot carries the bodies below its anchor (for the epoch
    // reward), so the bootstrapped node verifies from its own store with no chain lock
    let node = Core::open_with(spec.clone(), &genesis, &min.join("xone"), 0, true, false).unwrap();
    let v4 = scratch("sv-own");
    let out = run(
        &verify_core(&v4),
        &StoreBlocks::new(&node),
        target,
        Duration::ZERO,
    );
    assert_eq!(out, Outcome::Verified);

    // a verify store that cannot be opened is an I/O fault, not a bad snapshot: /readyz stays up
    let node = std::sync::Arc::new(node);
    std::fs::write(node.dir.join("verify"), b"not a directory").unwrap();
    snapshot_verify::spawn(node.clone(), genesis.clone(), target).unwrap();
    for _ in 0..200 {
        if snapshot_verify::status().map(|s| s.0) == Some(snapshot_verify::OPEN_FAILED) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        snapshot_verify::status().map(|s| s.0),
        Some(snapshot_verify::OPEN_FAILED)
    );
    assert!(!snapshot_verify::failed());
    drop(node);
    for d in [full, min, v1, v2, v3, v4] {
        let _ = std::fs::remove_dir_all(d);
    }
}
