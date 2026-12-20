#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! EIP-8141 frame transactions in the pool views: `txpool_content`, `txpool_contentFrom` and
//! `txpool_inspect` show a frame transaction under its account nonce, and
//! `eth_getTransactionBySenderAndNonce` finds it. `txpool_inspect` writes a frame transaction's frames, total value, max gas and fee cap per gas.

mod common;
use common::{Chain, Cons, Net, St};

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use xone_evm::frame::{Frame, FrameTx, Mode};
use xone_rpc::{
    api::{Backend, PoolApi},
    server::{Limits, Rpc},
};

const SENDER: Address = Address::repeat_byte(0x11);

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

/// Signed for Apothem's chain ID (51).
fn frame_tx(values: [u64; 3]) -> FrameTx {
    let modes = [Mode::Verify, Mode::Sender, Mode::Sender];
    FrameTx {
        chain_id: 51,
        profile: xone_evm::frame::Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 0,
        sender: SENDER,
        frames: modes
            .iter()
            .zip(values)
            .enumerate()
            .map(|(i, (m, v))| Frame {
                mode: *m,
                flags: if i == 0 { 3 } else { 0 },
                to: (i > 0).then(|| Address::with_last_byte(u8::try_from(i).unwrap())),
                execution_gas: 40_000,
                state_gas: 1_000,
                value: U256::from(v),
                data: Bytes::from_static(&[1, 0, 2]),
            })
            .collect(),
        max_fee: Bytes::from(U256::from(1_000_000_000_000u64).to_be_bytes_trimmed_vec()),
        max_priority_fee: Bytes::from_static(&[2]),
        blob_hashes: vec![],
    }
}

fn rpc(plain: &FrameTx) -> Arc<Rpc> {
    let pending = BTreeMap::from([(SENDER, vec![Bytes::from(plain.encode())])]);
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem())),
            state: Arc::new(St),
            pool: Arc::new(Pool { pending }),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned(), "txpool".to_owned()])
            .expect("known namespace");
    r
}

fn call(r: &Rpc, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let out: Value = serde_json::from_slice(
        &r.handle_bytes(body.to_string().as_bytes())
            .expect("a response"),
    )
    .expect("json");
    assert!(out.get("error").is_none(), "{method}: {out}");
    out["result"].clone()
}

fn hash(f: &FrameTx) -> String {
    format!("{:#x}", f.identifying_hash())
}

/// The entries of `SENDER` in a `txpool_content`-shaped answer, whatever the key spelling.
fn entries(side: &Value) -> &serde_json::Map<String, Value> {
    let by_sender = side.as_object().unwrap();
    assert_eq!(by_sender.len(), 1, "{side}");
    by_sender.values().next().unwrap().as_object().unwrap()
}

#[test]
fn content_shows_a_frame_tx_under_its_account_nonce() {
    let plain = frame_tx([0, 5, 7]);
    let r = rpc(&plain);
    let c = call(&r, "txpool_content", json!([]));
    let from = call(&r, "txpool_contentFrom", json!([format!("{SENDER:#x}")]));
    for side in [entries(&c["pending"]), from["pending"].as_object().unwrap()] {
        assert_eq!(side.len(), 1, "{side:?}");
        assert_eq!(side["0"]["hash"], hash(&plain));
        assert_eq!(side["0"]["type"], "0x6");
        assert!(side["0"].get("nonceKeys").is_none());
        assert_eq!(side["0"]["frames"].as_array().unwrap().len(), 3);
    }
    assert_eq!(
        call(&r, "txpool_status", json!([])),
        json!({"pending": "0x1", "queued": "0x0"})
    );
}

#[test]
fn inspect_writes_frames_value_max_gas_and_fee_cap() {
    let plain = frame_tx([0, 5, 7]);
    let r = rpc(&plain);
    let i = call(&r, "txpool_inspect", json!([]));
    let side = entries(&i["pending"]);
    assert_eq!(side.len(), 1, "{side:?}");
    let gas = plain.max_gas();
    assert!(gas > 120_000, "frame limits are counted: {gas}");
    let price = 1_000_000_000_000u64 / gas;
    assert_eq!(
        side["0"],
        format!("3 frames: 12 wei + {gas} gas \u{d7} {price} wei")
    );
}

#[test]
fn by_sender_and_nonce_and_by_hash_read_the_pool() {
    let plain = frame_tx([0, 5, 7]);
    let r = rpc(&plain);
    let sender = format!("{SENDER:#x}");
    let got = call(
        &r,
        "eth_getTransactionBySenderAndNonce",
        json!([sender, "0x0"]),
    );
    assert_eq!(got["hash"], hash(&plain), "{got}");
    let by_hash = call(&r, "eth_getTransactionByHash", json!([hash(&plain)]));
    assert_eq!(by_hash["hash"], hash(&plain));
    assert_eq!(by_hash["from"], sender);
    assert!(by_hash["blockHash"].is_null());
    assert_eq!(
        call(&r, "eth_getRawTransactionByHash", json!([hash(&plain)])),
        format!("0x{}", alloy_primitives::hex::encode(plain.encode()))
    );
}
