#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--vmtrace supply` (#2310): Apothem blocks 1..=905 (over the epoch switch at 900) imported with
//! the supply tracer on. The sum of the per-block net deltas equals the change of the total balance
//! read back from the state, and every record names its block and parent.

mod common;

use std::path::Path;

use common::{parts, scratch, vectors};
use num_bigint::{BigInt, BigUint};
use xone_chainspec::Network;
use xone_node::services::core::{now, Core, Opts};
use xone_node::supply::{self, SupplyConfig, SupplyTracer};

const HEAD: usize = 905;

fn open(dir: &Path) -> Core {
    let net = Network::Apothem;
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        0,
        Opts {
            archive: true,
            ..Opts::default()
        },
    )
    .unwrap()
}

fn total(core: &Core, n: u64, hash: alloy_primitives::B256) -> BigInt {
    let rows = core
        .history_state_rows(n, hash)
        .unwrap()
        .expect("archive rows");
    rows.accounts
        .iter()
        .map(|(_, a)| BigInt::from(BigUint::from_bytes_be(&a.balance.to_be_bytes())))
        .sum()
}

fn int(s: &str) -> BigInt {
    s.parse().unwrap()
}

#[test]
fn supply_records_reconcile_with_the_state_over_an_epoch() {
    let dir = scratch("supply");
    let out = dir.join("supply.jsonl");
    supply::install(
        SupplyTracer::start(SupplyConfig {
            path: out.clone(),
            max_size: supply::DEFAULT_MAX_SIZE,
        })
        .unwrap(),
    );
    let core = open(&dir);
    let blocks = vectors(HEAD);
    let (g_n, g_hash) = core.head();
    assert_eq!(g_n, 0);
    let before = total(&core, 0, g_hash);
    for b in &blocks[1..] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let (n, head) = core.head();
    assert_eq!(n, HEAD as u64);
    let after = total(&core, n, head);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let lines = loop {
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        if lines.len() >= HEAD {
            break lines;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{} records",
            lines.len()
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(supply::dropped(), 0);
    let mut sum = BigInt::default();
    for (i, r) in lines.iter().enumerate() {
        let want = &blocks[i + 1].header;
        assert_eq!(r["block"], want.number);
        assert_eq!(r["hash"], format!("{:#x}", want.hash()));
        assert_eq!(r["parentHash"], format!("{:#x}", want.parent_hash));
        let minted = int(r["minted"].as_str().unwrap());
        let destroyed = int(r["destroyed"].as_str().unwrap());
        let delta = int(r["delta"].as_str().unwrap());
        assert_eq!(&minted - &destroyed, delta, "block {}", want.number);
        sum += delta;
    }
    // Apothem 1..=905 moves no balance (no transfer, no reward before the first paid epoch): the
    // total is unchanged and every record is zero, so the sum below proves "no phantom supply".
    assert_eq!(before, after, "the vector range must not move the total");
    assert_eq!(sum, after - before, "net deltas against the total balance");
    let _ = std::fs::remove_dir_all(&dir);
}
