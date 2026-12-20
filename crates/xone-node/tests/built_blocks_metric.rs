#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `xone_built_blocks_total` counts the blocks this node sealed. A `--dev` node (the real producer
//! worker, built through `services::build_dev`) seals its own blocks; the counter on `/metrics` must follow.

mod common;

use std::{
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use common::{call, free_port, scratch};
use serde_json::json;
use xone_node::{datadir, dev, services, Config};

const STAMP: &str = "xOne/v0.0.0-test/linux-x86_64/rustc1";

fn head(port: u16) -> u64 {
    let v = call(port, "eth_blockNumber", json!([]));
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn built(port: u16) -> u64 {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET /metrics HTTP/1.0\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.lines()
        .find_map(|l| l.strip_prefix("xone_built_blocks_total "))
        .unwrap_or_else(|| panic!("no xone_built_blocks_total in {out}"))
        .parse()
        .unwrap()
}

#[test]
fn issue_5032_sealed_blocks_raise_built_blocks_total() {
    let dir = scratch("built-blocks");
    let (http, metrics) = (free_port(), free_port());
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
    cfg.metrics.enabled = true;
    cfg.metrics.addr = "127.0.0.1".into();
    cfg.metrics.port = metrics;
    let started = dev::prepare(&mut cfg, true).unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut node = services::build_dev(&cfg, &marker, spec, &genesis, STAMP, started.key).unwrap();
    node.node.start().unwrap();

    let deadline = Instant::now() + Duration::from_secs(60);
    while head(http) < 3 {
        assert!(Instant::now() < deadline, "head {}", head(http));
        std::thread::sleep(Duration::from_millis(200));
    }
    let n = built(metrics);
    node.node.stop().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(n >= 3, "xone_built_blocks_total {n} after 3 sealed blocks");
}
