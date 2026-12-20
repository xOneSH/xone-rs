#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `eth_getPqPrecompiles` lists the PQ verify precompiles a call finds at a block, from the
//! precompile row of the executor: the entries the row executes on a `pq_devnet` chain from its
//! `pqBlock` (QNet also runs the generic 0x0101 `PQ_VERIFY` from `pqVerifyBlock` 1), an empty
//! list on every other row (chains 50 and 51 included).

mod common;
use common::{ask, req, Chain, Cons, Net, Pool, St};

use serde_json::{json, Value};
use std::sync::Arc;
use xone_chainspec::{ChainSpec, Network};
use xone_rpc::{
    api::Backend,
    server::{Limits, Rpc},
};

fn rpc(spec: ChainSpec, head: u64) -> Arc<Rpc> {
    Rpc::new(
        Backend {
            chain: Arc::new(Chain::with_blocks(spec, head, Vec::new())),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    )
}

fn list(r: &Rpc, params: Value) -> Value {
    ask(r, req(1, "eth_getPqPrecompiles", params))
}

fn word(n: u16) -> String {
    format!("0x{n:040x}")
}

/// What the node must say on a row with both verifiers, as literals from `docs/pq/precompile-devnet.md`
/// and `docs/pq/algorithm-ids.md`.
fn both() -> Value {
    json!([
        {
            "name": "VERIFY_MLDSA65",
            "address": word(0x0113),
            "algId": "0x2",
            "publicKeyBytes": "0x7a0",
            "signatureBytes": "0xced",
            "input": "publicKey || signature || message",
            "baseGas": "0x3e80",
            "perWordGas": "0x6",
            "gasIsPlaceholder": true,
        },
        {
            "name": "VERIFY_SLHDSA_SHA2_128S",
            "address": word(0x0115),
            "algId": "0x4",
            "publicKeyBytes": "0x20",
            "signatureBytes": "0x1eb0",
            "input": "publicKey || signature || message",
            "baseGas": "0xea60",
            "perWordGas": "0x6",
            "gasIsPlaceholder": true,
        }
    ])
}

/// QNet from block 5400 (Stage 1): all five PQ verify precompiles in address order.
fn qnet() -> Value {
    json!([
        {
            "name": "VERIFY_MLDSA87",
            "address": word(0x0026),
            "algId": "0x3",
            "publicKeyBytes": "0xa20",
            "signatureBytes": "0x1213",
            "input": "message(32) || signature || publicKey",
            "baseGas": "0x7530",
            "perWordGas": "0x0",
            "gasIsPlaceholder": true,
        },
        {
            "name": "PQ_VERIFY",
            "address": word(0x0101),
            "algId": "0x0",
            "publicKeyBytes": "0x0",
            "signatureBytes": "0x0",
            "input": "abi.encode(uint256 schemeId, bytes publicKey, bytes message, bytes signature)",
            "baseGas": "0x0",
            "perWordGas": "0x6",
            "gasIsPlaceholder": true,
        },
        {
            "name": "VERIFY_MLDSA65",
            "address": word(0x0113),
            "algId": "0x2",
            "publicKeyBytes": "0x7a0",
            "signatureBytes": "0xced",
            "input": "publicKey || signature || message",
            "baseGas": "0x3e80",
            "perWordGas": "0x6",
            "gasIsPlaceholder": true,
        },
        {
            "name": "MLDSA44VERIFY",
            "address": word(0x0114),
            "algId": "0x8",
            "publicKeyBytes": "0x520",
            "signatureBytes": "0x974",
            "input": "publicKey || message(32) || signature",
            "baseGas": "0x32c8",
            "perWordGas": "0x0",
            "gasIsPlaceholder": true,
        },
        {
            "name": "VERIFY_SLHDSA_SHA2_128S",
            "address": word(0x0115),
            "algId": "0x4",
            "publicKeyBytes": "0x20",
            "signatureBytes": "0x1eb0",
            "input": "publicKey || signature || message",
            "baseGas": "0xea60",
            "perWordGas": "0x6",
            "gasIsPlaceholder": true,
        }
    ])
}

#[test]
fn a_pq_devnet_chain_lists_both_verifiers_and_the_executor_finds_each() {
    let mut spec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    let r = rpc(spec.clone(), 100);
    for params in [json!([]), json!(["latest"]), json!(["0x0"]), json!([7])] {
        assert_eq!(list(&r, params.clone())["result"], both(), "{params}");
    }
    let rules = xone_evm::spec::rules(&spec, 100).unwrap();
    let row = xone_evm::precompiles::row(&spec, &rules, 100);
    for e in both().as_array().unwrap() {
        let a = e["address"].as_str().unwrap().parse().unwrap();
        assert!(row.call(&a, &[], 1 << 30).is_some(), "{a}");
    }
}

#[test]
fn every_row_without_the_flag_lists_nothing_and_qnet_lists_from_block_1() {
    for net in Network::ALL.into_iter().filter(|n| !n.spec().pq_devnet()) {
        let r = rpc(net.spec(), 100);
        for params in [json!([]), json!(["0x0"]), json!(["latest"])] {
            assert_eq!(list(&r, params)["result"], json!([]), "{}", net.name());
        }
    }
    // chains 50 and 51
    for net in [Network::Mainnet, Network::Apothem] {
        assert_eq!(list(&rpc(net.spec(), 100), json!([]))["result"], json!([]));
    }
    // the canonical ladder schedules pqBlock at 5,400
    let q = rpc(Network::Qnet.spec(), 6_000);
    assert_eq!(list(&q, json!(["0x0"]))["result"], json!([]));
    assert_eq!(list(&q, json!(["0x1517"]))["result"], json!([]));
    assert_eq!(list(&q, json!(["0x1518"]))["result"], qnet());
    assert_eq!(list(&q, json!(["0x708"]))["result"], json!([]));
    assert_eq!(list(&q, json!(["0x709"]))["result"], json!([]));
    assert_eq!(list(&q, json!([]))["result"], qnet());
}

#[test]
fn a_bad_block_argument_is_refused() {
    let r = rpc(Network::Devnet.spec(), 100);
    assert_eq!(list(&r, json!([{}]))["error"]["code"], -32602);
    assert_eq!(list(&r, json!(["nonsense"]))["error"]["code"], -32602);
}
