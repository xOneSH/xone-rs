#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `eth_getLogs`, `overlay_getLogs` and `eth_getLogsWithProof` must refuse a
//! `fromBlock`, `toBlock` or `blockHash` that is not a string, with `-32602`.
//! A missing field still means the head; a hex string or a tag is unchanged.

mod common;
use common::{ask, req, Chain, Cons, Net, Pool, St};

use alloy_primitives::Address;
use serde_json::json;
use std::sync::{atomic::Ordering, Arc};
use xone_rpc::{
    api::Backend,
    server::{Limits, Rpc},
};

fn chain() -> Arc<Chain> {
    Arc::new(Chain::new(xone_chainspec::apothem()))
}

fn rpc() -> Arc<Rpc> {
    rpc_on(chain())
}

fn rpc_on(chain: Arc<Chain>) -> Arc<Rpc> {
    let mut r = Rpc::new(
        Backend {
            chain,
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned(), "overlay".to_owned()])
            .expect("known namespace");
    r
}

/// Decimal numbers, a non-string `blockHash`, and a JSON object must be `-32602`,
/// not a silent read of the head. A hex-string range still answers a result.
#[test]
fn get_logs_rejects_a_non_string_from_block_to_block_or_block_hash() {
    let r = rpc();
    let methods = ["eth_getLogs", "overlay_getLogs", "eth_getLogsWithProof"];
    let bad = [
        json!({"fromBlock": 1, "toBlock": 2}),
        json!({"blockHash": 5}),
        json!({"fromBlock": {}}),
    ];
    for method in methods {
        for filter in &bad {
            let o = ask(&r, req(1, method, json!([filter.clone()])));
            assert_eq!(
                o["error"]["code"],
                json!(-32602),
                "{method} {filter} -> {o}"
            );
            assert!(o.get("result").is_none(), "{method} {filter} -> {o}");
        }
        let ok = ask(
            &r,
            req(
                2,
                method,
                json!([json!({"fromBlock": "0x1", "toBlock": "0x2"})]),
            ),
        );
        assert!(
            ok.get("error").is_none(),
            "{method} hex-string bounds -> {ok}"
        );
        assert!(
            ok.get("result").is_some(),
            "{method} hex-string bounds -> {ok}"
        );
    }
}

/// The header bloom rules a block out before its body is read: an address filter over blocks
/// with an empty bloom reads no body at all.
#[test]
fn get_logs_skips_bodies_the_bloom_rules_out() {
    let c = chain();
    let r = rpc_on(c.clone());
    let o = ask(
        &r,
        req(
            1,
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "toBlock": "0x64", "address": format!("{:#x}", Address::repeat_byte(7))}]),
        ),
    );
    assert_eq!(o["result"], json!([]), "{o}");
    assert_eq!(c.bodies.load(Ordering::Relaxed), 0);
}

/// As a property: any non-string, non-null JSON value in `fromBlock`, `toBlock` or
/// `blockHash` is `-32602` on all three log methods, next to a valid other bound.
#[test]
fn a_generated_non_string_bound_is_invalid_params() {
    use proptest::prelude::*;
    let leaf = prop_oneof![
        any::<bool>().prop_map(|b| json!(b)),
        any::<u64>().prop_map(|n| json!(n)),
        any::<i64>().prop_map(|n| json!(n)),
        any::<u8>().prop_map(|n| json!([n])),
        any::<u8>().prop_map(|n| json!({ "n": n })),
    ];
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 96,
        ..ProptestConfig::default()
    });
    let r = rpc();
    runner
        .run(&(leaf, 0usize..3, 0usize..3), |(bad, key, method)| {
            let key = ["fromBlock", "toBlock", "blockHash"][key];
            let method = ["eth_getLogs", "overlay_getLogs", "eth_getLogsWithProof"][method];
            let mut filter = json!({ "fromBlock": "0x1", "toBlock": "0x2" });
            if key == "blockHash" {
                filter = json!({});
            }
            filter[key] = bad;
            let o = ask(&r, req(1, method, json!([filter.clone()])));
            prop_assert_eq!(
                &o["error"]["code"],
                &json!(-32602),
                "{} {} -> {}",
                method,
                filter,
                o
            );
            prop_assert!(o.get("result").is_none());
            Ok(())
        })
        .unwrap();
}
