#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `debug_getModifiedAccountsByNumber` and `debug_getModifiedAccountsByHash`
//! refuse a span whose `to - from` exceeds `--rpc.rangelimit`, with the same
//! `-32602` wording as `eth_getLogs`. A span equal to the limit is served.
//! The walk stops when the request is cancelled.

mod common;
use common::{ask, header, req, Cons, Net, Pool, RangeChain, St};

use serde_json::json;
use std::sync::{atomic::AtomicBool, Arc};
use xone_rpc::{
    api::Backend,
    server::{Limits, Rpc},
};

fn rpc_with(limits: Limits) -> Arc<Rpc> {
    Rpc::new(
        Backend {
            chain: Arc::new(RangeChain::new(xone_chainspec::apothem())),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    )
}

/// `to - from` may equal the limit; a wider span is `-32602`. Cancel aborts the walk.
#[test]
fn debug_modified_accounts_honours_the_range_limit_and_cancel() {
    assert_eq!(Limits::default().logs_blocks, 10_000);
    let r = rpc_with(Limits {
        logs_blocks: 5,
        ..Limits::default()
    });
    let at = |from: &str, to: &str| {
        ask(
            &r,
            req(1, "debug_getModifiedAccountsByNumber", json!([from, to])),
        )
    };
    assert!(
        at("0x0", "0x5")["result"].is_array(),
        "a span equal to the limit: {}",
        at("0x0", "0x5")
    );
    let e = at("0x0", "0x6");
    assert_eq!(e["error"]["code"], -32602, "{e}");
    assert_eq!(e["error"]["message"], "exceed maximum block range 5", "{e}");

    let from_h = format!("{:#x}", header(0).hash());
    let over_h = format!("{:#x}", header(6).hash());
    let e = ask(
        &r,
        req(
            2,
            "debug_getModifiedAccountsByHash",
            json!([from_h, over_h]),
        ),
    );
    assert_eq!(e["error"]["code"], -32602, "{e}");
    assert_eq!(e["error"]["message"], "exceed maximum block range 5", "{e}");

    let cancelled = AtomicBool::new(true);
    let e = r
        .call(
            "debug_getModifiedAccountsByNumber",
            Some(&json!(["0x1", "0x2"])),
            &cancelled,
        )
        .unwrap_err();
    assert!(e.message.contains("cancelled"), "{}", e.message);
}
