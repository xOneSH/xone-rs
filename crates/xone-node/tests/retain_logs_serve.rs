#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--history.retain-logs`: `eth_getLogs` over blocks whose receipts and bodies are pruned
//! returns, for a kept address, exactly what the node returned before the prune; any other
//! filter is refused.

mod common;

use common::{free_port, parts, scratch, vectors};
use serde_json::{json, Value};
use std::io::{Read, Write};
use xone_node::{
    datadir,
    services::{self, core::now},
    Config,
};
use xone_sync::store::Store;

const STAMP: &str = "xOne/v0.0.0-test/linux-x86_64/rustc1";
/// The BlockSigners contract: each sign transaction leaves one log of it.
const SIGNERS: &str = "0x0000000000000000000000000000000000000089";

/// The raw HTTP body of one `eth_getLogs`: kept as text, so equality is byte equality.
fn raw(port: u16, params: Value) -> String {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getLogs", "params": params});
    let body = body.to_string();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.split("\r\n\r\n").nth(1).unwrap().to_owned()
}

#[test]
fn kept_address_logs_survive_the_prune_byte_for_byte() {
    let blocks = vectors(40);
    let dir = scratch("retain-serve");
    let http = free_port();
    let mut cfg = Config::default();
    cfg.set("apothem", "true").unwrap();
    cfg.datadir = dir.clone();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = http;
    cfg.http.api = vec!["eth".into()];
    cfg.ipc.disabled = true;
    cfg.set("history.retain-logs", SIGNERS).unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(&cfg, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    for b in &blocks[1..=40] {
        let (h, body) = parts(b);
        built.core.import(h, body, now()).unwrap();
    }
    let kept = json!([{"fromBlock": "0x1", "toBlock": "0x14", "address": SIGNERS}]);
    let before = raw(http, kept.clone());
    let logs: Value = serde_json::from_str::<Value>(&before).unwrap()["result"].clone();
    assert!(!logs.as_array().unwrap().is_empty(), "{before}");

    // as `prune_history` does once a window passes: store rows first, then the memory copy
    built
        .core
        .chain
        .with_store_mut(|s| s.prune_parts(1, 1, 30))
        .unwrap();
    built.core.hist.write().prune(1, 1, 30, 0);
    // the prune took the bodies and receipts of the range
    let probe = raw(http, json!([{"fromBlock": "0x1", "toBlock": "0x14"}]));
    assert!(
        probe.contains("\"error\""),
        "unfiltered below the floor: {probe}"
    );
    assert_eq!(raw(http, kept), before);
    let other = raw(
        http,
        json!([{"fromBlock": "0x1", "toBlock": "0x14", "address": "0x00000000000000000000000000000000000000aa"}]),
    );
    assert!(other.contains("\"error\""), "{other}");
    let _ = std::fs::remove_dir_all(&dir);
}
