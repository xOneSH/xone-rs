#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! On a forward-only gateway (`--rpc.txforward.local=false`) an exact duplicate the
//! upstream accepted lately is answered from the bounded duplicate cache, without admission checks.

mod common;
use common::{Chain, Cons, Net, St};

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
};
use xone_rpc::{
    api::{Backend, PoolApi},
    historical::Forward,
    server::{Limits, Rpc},
    txforward::TxForward,
};

struct Pool(Arc<AtomicU32>);

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        (BTreeMap::new(), BTreeMap::new())
    }
    fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
        unreachable!("forward-only never adds")
    }
    fn check_raw(&self, _: &[u8]) -> Result<B256, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(B256::ZERO)
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(1u64)
    }
}

struct Up(Arc<AtomicU32>);

impl Forward for Up {
    fn forward(&self, _: &str, _: &Value) -> Result<Value, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(json!({"result": "0x01"}))
    }
}

#[test]
fn a_duplicate_costs_no_admission_check_and_no_second_forward() {
    let (checks, sent) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem())),
            state: Arc::new(St),
            pool: Arc::new(Pool(checks.clone())),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits {
            txforward: TxForward(Some(Arc::new(Up(sent.clone()))), Arc::default()),
            txforward_local: false,
            ..Limits::default()
        },
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned()]).expect("known namespace");
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": ["0x02c0"]});
    for _ in 0..3 {
        let out: Value =
            serde_json::from_slice(&r.handle_bytes(body.to_string().as_bytes()).unwrap()).unwrap();
        assert_eq!(out["result"], "0x01", "{out}");
    }
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    assert_eq!(checks.load(Ordering::SeqCst), 1);
}
