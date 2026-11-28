#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Hacken F-2026-19640 (`miner/xdpos_worker.go:1000`, #1472): a block this node sealed got its sign
//! transaction twice, once from the sealing path and once from the chain-head handler that sees the same
//! block arrive. geth records `lastSealedHash` before `InsertChain` and skips it in
//! `maybeBroadcastImportedSignTx`.
//!
//! The harness runs the real producer worker: a `--dev` node (one masternode whose key the node holds, one
//! block per second, built through `services::build_dev`) seals its own blocks, each one reaches the chain-head
//! handler as the new head, and the sign transactions of the sign blocks go to the pool and into later
//! blocks. The test reads the chain back over RPC and counts the sign transactions per signed block.

mod common;

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use common::{call, free_port, scratch};
use serde_json::json;
use xone_node::{datadir, dev, services, Config};

const STAMP: &str = "xOne/v0.0.0-test/linux-x86_64/rustc1";
/// The BlockSigners contract.
const SIGNERS: &str = "0x0000000000000000000000000000000000000089";
/// Sign blocks are every 15th block (`MergeSignRange`).
const RANGE: u64 = 15;

fn head(port: u16) -> u64 {
    let v = call(port, "eth_blockNumber", json!([]));
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn audit_f19640_a_block_sealed_by_this_node_gets_one_sign_transaction() {
    let dir = scratch("sign-once");
    let http = free_port();
    let mut cfg = Config::default();
    cfg.dev.enabled = true;
    cfg.dev.period = 1;
    cfg.datadir = dir.clone();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = http;
    cfg.http.api = vec!["eth".into()];
    cfg.ws.enabled = false;
    cfg.ipc.disabled = true;
    let started = dev::prepare(&mut cfg, true).unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build_dev(&cfg, &marker, spec, &genesis, STAMP, started.key).unwrap();
    built.node.start().unwrap();

    // the first sign block and the blocks that carry its transaction
    let last = RANGE + 5;
    let deadline = Instant::now() + Duration::from_secs(150);
    while head(http) < last {
        assert!(Instant::now() < deadline, "head {}", head(http));
        std::thread::sleep(Duration::from_millis(500));
    }
    let top = head(http);

    // every transaction to BlockSigners in blocks 1..=top, by (signed block number, signed block hash)
    let mut signs: BTreeMap<(u64, String), Vec<u64>> = BTreeMap::new();
    let mut hashes: BTreeMap<u64, String> = BTreeMap::new();
    for n in 0..=top {
        let b = call(
            http,
            "eth_getBlockByNumber",
            json!([format!("{n:#x}"), true]),
        );
        hashes.insert(n, b["hash"].as_str().unwrap().to_owned());
        for t in b["transactions"].as_array().unwrap() {
            if t["to"].as_str().map(str::to_lowercase).as_deref() != Some(SIGNERS) {
                continue;
            }
            let input = t["input"].as_str().unwrap();
            // sign(uint256 blockNumber, bytes32 blockHash): selector, number, hash
            assert_eq!(input.len(), 2 + 8 + 64 + 64, "{t}");
            let number = u64::from_str_radix(&input[10 + 48..10 + 64], 16).unwrap();
            let hash = format!("0x{}", &input[10 + 64..]);
            signs.entry((number, hash)).or_default().push(n);
        }
    }
    built.node.stop().unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !signs.is_empty(),
        "a sign transaction for the sign block {RANGE}: {signs:?}"
    );
    for ((number, hash), at) in &signs {
        assert_eq!(number % RANGE, 0, "only sign blocks are signed");
        assert_eq!(
            hashes.get(number),
            Some(hash),
            "the canonical block {number}"
        );
        assert_eq!(
            at.len(),
            1,
            "block {number} is signed once, included in blocks {at:?}"
        );
    }
}
