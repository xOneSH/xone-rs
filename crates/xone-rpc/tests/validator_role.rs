#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! With `Limits::deny_submission` (`--rpc.validator`) no transaction-submission method
//! runs; reads still do. Without it the same call reaches the pool.

mod common;
use common::{Chain, Cons, Net, St};

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use xone_rpc::{
    api::{Backend, PoolApi},
    server::{Limits, Rpc},
};

struct Pool {
    pending: BTreeMap<Address, Vec<Bytes>>,
}

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (self.pending.values().map(Vec::len).sum(), 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        (self.pending.clone(), BTreeMap::new())
    }
    fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
        Err("nonce too low".into())
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(1u64)
    }
}

fn rpc(deny: bool) -> Arc<Rpc> {
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem())),
            state: Arc::new(St),
            pool: Arc::new(Pool {
                pending: BTreeMap::new(),
            }),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits {
            deny_submission: deny,
            ..Limits::default()
        },
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned(), "txpool".to_owned(), "debug".to_owned()])
            .expect("known namespace");
    r
}

fn error_message(r: &Rpc, method: &str, params: Value) -> String {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let out: Value = serde_json::from_slice(
        &r.handle_bytes(body.to_string().as_bytes())
            .expect("a response"),
    )
    .expect("json");
    out["error"]["message"]
        .as_str()
        .expect("an error message")
        .to_owned()
}

fn raw_response(r: &Rpc, method: &str, params: Value) -> String {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    String::from_utf8(
        r.handle_bytes(body.to_string().as_bytes())
            .expect("a response"),
    )
    .unwrap()
}

#[test]
fn a_validator_role_refuses_every_submission_method() {
    let raw = json!(["0x02c0"]);
    let open = rpc(false);
    let role = rpc(true);
    for m in [
        "eth_sendRawTransaction",
        "eth_sendRawTransactionSync",
        "eth_sendTransaction",
        "personal_sendTransaction",
    ] {
        let msg = error_message(&role, m, raw.clone());
        assert!(
            msg.contains("not available on a validator node"),
            "{m}: {msg}"
        );
    }
    // the debug batch route reaches the pool through the same sender and is refused per row
    let out = raw_response(&role, "debug_batchSendRawTransaction", json!([["0x02c0"]]));
    assert!(out.contains("validator node"), "{out}");
    // the same call without the role is not refused by the role
    assert!(!error_message(&open, "eth_sendRawTransaction", raw).contains("validator node"));
    // reads stay
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []});
    let out = role
        .handle_bytes(body.to_string().as_bytes())
        .expect("a response");
    assert!(String::from_utf8(out).unwrap().contains("result"));
}

/// Listeners get the same cache handles, so one decoded block serves all of them and the
/// `--cache` budget is spent once.
#[test]
fn listeners_can_share_one_fee_cache_and_one_receipt_cache() {
    let a = rpc(false);
    let mut b = rpc(false);
    let bm = Arc::get_mut(&mut b).expect("unshared");
    bm.fee_cache = a.fee_cache.clone();
    bm.receipt_cache = a.receipt_cache.clone();
    let h = alloy_primitives::B256::repeat_byte(7);
    a.fee_cache
        .lock()
        .unwrap()
        .put(h, Arc::new(vec![(alloy_primitives::U256::from(1), 2)]));
    assert!(b.fee_cache.lock().unwrap().get(&h).is_some());
    assert!(Arc::ptr_eq(&a.receipt_cache, &b.receipt_cache));
}
