#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! P8, memory measure: a counting allocator behind the real node's HTTP port. A request
//! over a configured limit is refused, and refusing costs bytes in the size of the request, not
//! in the size of what it asked for. One property per family: eth state (proof keys), logs
//! (block range), batch (item count), trace/debug (call-many items, trace_filter range) and admin (not served unless named). A control request
//! shows the counter sees real work. Each family runs 256 cases.
//!
//! Where the byte bound bites: the proof family and the batch family (measured with their guard
//! removed, an executed request costs 1.9 MB and more, far over the bound). On a genesis-only node
//! the logs scan and the admin call cost less than the fixed part of the bound, so for those two
//! the code and message checks are the guard; the byte bound there only catches a gross blow-up.
//!
//! This is the only test binary of the P8 group with a `#[global_allocator]`: the crate that
//! holds the RPC server forbids `unsafe`, so the allocator lives here.

mod common;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{Read, Write},
    net::TcpStream,
    sync::atomic::{AtomicUsize, Ordering},
};

use common::{free_port, scratch};
use proptest::prelude::*;
use serde_json::{json, Value};
use xone_node::{datadir, services, services::core::now, Config};

/// Bytes asked from the allocator by every thread since start.
static ASKED: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every call is forwarded to `System`; the counter only observes sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ASKED.fetch_add(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ASKED.fetch_add(n.saturating_sub(l.size()), Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The counter is process-wide, so the tests of this binary take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One POST; the parsed body and the bytes the process allocated meanwhile (the client's own
/// buffers included, so the bound below leaves room for them).
fn post(port: u16, body: &Value) -> (Value, usize) {
    let body = body.to_string();
    let start = ASKED.load(Ordering::Relaxed);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let used = ASKED.load(Ordering::Relaxed) - start;
    let json = out.split("\r\n\r\n").nth(1).unwrap_or_default();
    (serde_json::from_str(json).unwrap_or(Value::Null), used)
}

fn req(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
}

/// The bound: a refusal allocates at most this much for a request of `size` bytes. A few copies
/// of the request (parse, params, log line) plus a fixed part for the connection.
fn bound(size: usize) -> usize {
    16 * size + 256 * 1024
}

/// The call-many families parse each `{}` item into its own map before the count check
/// runs on the parsed array, so they get a wider slope (measured 28 bytes per request byte).
fn bound_for(family: usize, size: usize) -> usize {
    if matches!(family, 4 | 5) {
        64 * size + 256 * 1024
    } else {
        bound(size)
    }
}

fn keys(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{:#066x}", i + 1)).collect()
}

fn node(name: &str) -> (u16, services::Built, std::path::PathBuf) {
    node_with(name, &[], 0)
}

/// A node with `limits` set and `blocks` real Apothem blocks imported: real receipts with logs
/// (BlockSigners) and the real state those blocks wrote.
fn node_with(
    name: &str,
    limits: &[(&str, &str)],
    blocks: usize,
) -> (u16, services::Built, std::path::PathBuf) {
    let dir = scratch(name);
    std::fs::create_dir_all(&dir).unwrap();
    let port = free_port();
    let mut cfg = Config::default();
    cfg.set("apothem", "true").unwrap();
    cfg.datadir = dir.clone();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = port;
    cfg.set("http.api", "eth,net,debug,trace").unwrap();
    // the buckets must not answer first: this test is about the limits behind them
    for k in [
        "rpc.bucket.burst",
        "rpc.bucket.rate",
        "rpc.bucket.global.burst",
        "rpc.bucket.global.rate",
    ] {
        cfg.set(k, "1000000").unwrap();
    }
    for (k, v) in limits {
        cfg.set(k, v).unwrap();
    }
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(
        &cfg,
        &marker,
        spec,
        &genesis,
        "xOne/v0.0.0-test/linux-x86_64/rustc1",
    )
    .unwrap();
    built.node.start().unwrap();
    if blocks > 0 {
        for b in &common::vectors(blocks)[1..] {
            let (h, body) = common::parts(b);
            built.core.import(h, body, now()).unwrap();
        }
    }
    (port, built, dir)
}

#[test]
fn refusals_cost_bytes_in_the_request_not_in_what_it_asked_for() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let (port, mut built, dir) = node("p8alloc");
    // warm the server's lazy state so the first case is not charged for it
    let _ = post(port, &req("eth_chainId", json!([])));
    let addr = format!("{:#042x}", 1);

    // control: the counter sees an answered request
    let (_, control) = post(port, &req("eth_getBalance", json!([addr, "latest"])));
    assert!(control > 0, "the counter saw nothing");

    for family in 0usize..7 {
        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(256));
        runner
            .run(&(1usize..2000, 0u64..1_000_000_000), |(n, wide)| {
                let (body, code, why) = match family {
                    // eth state: more proof keys than the budget (256)
                    0 => (req("eth_getProof", json!([addr, keys(257 + n % 1500)])), -32602, "too many storage keys"),
                    // logs: a range wider than --rpc.rangelimit (10000)
                    1 => (
                        req(
                            "eth_getLogs",
                            json!([{"fromBlock": "0x0", "toBlock": format!("{:#x}", 10_001 + wide)}]),
                        ),
                        -32602,
                        "exceed maximum block range",
                    ),
                    // batch: more items than --rpc.batch-items (100)
                    2 => (
                        Value::Array(
                            (0..101 + n % 400)
                                .map(|_| req("eth_getBalance", json!([addr, "latest"])))
                                .collect(),
                        ),
                        -32600,
                        "batch too large",
                    ),
                    // trace/debug: more items than --rpc.trace.maxitems (1000)
                    4 | 5 => (
                        req(
                            if family == 4 { "debug_traceCallMany" } else { "debug_traceSequence" },
                            json!([vec![json!({}); 1001 + n * 5], "latest"]),
                        ),
                        -32602,
                        "too many items",
                    ),
                    // trace/debug: trace_filter range wider than --rpc.rangelimit (10000)
                    6 => (
                        req(
                            "trace_filter",
                            json!([{"fromBlock": "0x0", "toBlock": format!("{:#x}", 10_001 + wide)}]),
                        ),
                        -32602,
                        "exceed maximum block range",
                    ),
                    // admin: not served unless named
                    _ => (req("admin_peers", json!([keys(n % 200)])), -32601, ""),
                };
                let size = body.to_string().len();
                let (answer, used) = post(port, &body);
                let first = if answer.is_array() { &answer[0] } else { &answer };
                prop_assert_eq!(&first["error"]["code"], &json!(code), "family {}: {}", family, answer);
                let msg = first["error"]["message"].as_str().unwrap_or_default();
                prop_assert!(msg.contains(why), "family {}: {}", family, answer);
                prop_assert!(
                    used <= bound_for(family, size),
                    "family {family}: {used} bytes for a refused {size}-byte request"
                );
                Ok(())
            })
            .unwrap();
    }

    built.node.stop().unwrap();
    drop(built);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The BlockSigners contract: each sign transaction leaves one log of it.
const SIGNERS: &str = "0x0000000000000000000000000000000000000089";

/// The bytes of the whole reply, with no limit in the way, for `eth_getLogs` over blocks `1..=to`.
fn logs_of(port: u16, to: u64) -> Value {
    post(
        port,
        &req(
            "eth_getLogs",
            json!([{"fromBlock": "0x1", "toBlock": format!("{to:#x}")}]),
        ),
    )
    .0
}

/// A node with real receipts: `eth_getLogs` holds `--rpc.logs.maxresults` and
/// `--rpc.batch-response-max-size`. For any range the query is refused with -32000 when the logs
/// that match pass the row limit, else with -32003 when the reply passes the byte limit, else
/// answered with at most that many rows and bytes; and the bytes the process allocates for it stay
/// within the size of what it read (the reply it built, plus a fixed part), never the whole range.
#[test]
fn logs_with_real_receipts_hold_the_row_and_byte_limits() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    const BLOCKS: usize = 60;
    // the reference: no limit in the way, so every row of every range is known
    let (port, mut open, dir0) = node_with("p8logs-ref", &[("rpc.logs.maxresults", "0")], BLOCKS);
    let _ = post(port, &req("eth_chainId", json!([])));
    let answers: Vec<Value> = (1..=BLOCKS as u64)
        .map(|to| logs_of(port, to)["result"].clone())
        .collect();
    let rows: Vec<usize> = answers
        .iter()
        .map(|a| a.as_array().expect("reference answers").len())
        .collect();
    // the exact bytes of each range's reply: what the byte limit is compared with
    let sizes: Vec<usize> = answers.iter().map(|a| a.to_string().len()).collect();
    // what the work for each range costs when nothing stops it (a second run: caches warm)
    let costs: Vec<usize> = (1..=BLOCKS as u64)
        .map(|to| {
            let b = req(
                "eth_getLogs",
                json!([{"fromBlock": "0x1", "toBlock": format!("{to:#x}")}]),
            );
            post(port, &b).1
        })
        .collect();
    let (full, cost_full) = {
        let b = req(
            "eth_getLogs",
            json!([{"fromBlock": "0x1", "toBlock": format!("{BLOCKS:#x}")}]),
        );
        post(port, &b)
    };
    let total = rows[BLOCKS - 1];
    assert!(
        total >= 8,
        "the seeded chain holds too few logs ({total}) for the property"
    );
    let reply = full["result"].to_string().len();
    // a real storage read on the same state
    let (st, _) = post(
        port,
        &req("eth_getStorageAt", json!([SIGNERS, "0x0", "latest"])),
    );
    assert!(st["result"].is_string(), "{st}");
    open.node.stop().unwrap();
    drop(open);
    let _ = std::fs::remove_dir_all(&dir0);
    assert!(
        cost_full > reply,
        "the counter missed the work: {cost_full} bytes for a {reply}-byte reply"
    );

    let row_cap = (total / 2).to_string();
    let byte_cap = (reply / 2).to_string();
    for (case, limits) in [
        ("rows", vec![("rpc.logs.maxresults", row_cap.as_str())]),
        (
            "bytes",
            vec![
                ("rpc.logs.maxresults", "0"),
                ("rpc.batch-response-max-size", byte_cap.as_str()),
            ],
        ),
    ] {
        let (port, mut built, dir) = node_with(&format!("p8logs-{case}"), &limits, BLOCKS);
        let _ = post(port, &req("eth_chainId", json!([])));
        let (max_rows, max_bytes): (usize, usize) = (
            if case == "rows" {
                total / 2
            } else {
                usize::MAX
            },
            if case == "bytes" {
                reply / 2
            } else {
                usize::MAX
            },
        );
        // the reference ran warm too: every range once, so no case pays for a first read
        for to in 1..=BLOCKS as u64 {
            let _ = logs_of(port, to);
        }
        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(256));
        runner
            .run(&(1usize..=BLOCKS), |to| {
                let (answer, used) = post(
                    port,
                    &req(
                        "eth_getLogs",
                        json!([{"fromBlock": "0x1", "toBlock": format!("{to:#x}")}]),
                    ),
                );
                let n = rows[to - 1];
                let size = sizes[to - 1];
                if n > max_rows {
                    prop_assert_eq!(
                        &answer["error"]["code"],
                        &json!(-32000),
                        "to {}: {}",
                        to,
                        answer
                    );
                } else if size > max_bytes {
                    prop_assert_eq!(
                        &answer["error"]["code"],
                        &json!(-32003),
                        "to {}: {}",
                        to,
                        answer
                    );
                } else {
                    let got = answer["result"].as_array().map(Vec::len);
                    prop_assert_eq!(got, Some(n), "to {}: {}", to, answer);
                    prop_assert!(n <= max_rows && answer["result"].to_string().len() <= max_bytes);
                }
                // The scan ends at the first block whose logs pass a limit, so what is spent is
                // what the unlimited scan spends up to that block, never the rest of the range.
                let stop = (1..=to)
                    .find(|&k| rows[k - 1] > max_rows || sizes[k - 1] > max_bytes)
                    .unwrap_or(to);
                prop_assert!(
                    used <= costs[stop - 1] + costs[stop - 1] / 10 + 8 * 1024,
                    "to {to}: {used} bytes, the scan to block {stop} costs {}",
                    costs[stop - 1]
                );
                Ok(())
            })
            .unwrap();
        built.node.stop().unwrap();
        drop(built);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
