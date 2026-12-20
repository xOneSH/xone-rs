#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `eth_getPqRoleKey` reads the role-key registry predeploy on a `pq_devnet` chain only.

mod common;
use common::{ask, req, Chain, Cons, Net, Pool};

use alloy_primitives::{Address, Bytes, B256};
use serde_json::{json, Value};
use std::sync::{atomic::AtomicBool, Arc};
use xone_chainspec::{ChainSpec, Network};
use xone_primitives::pq_registry::{writes, Role, RoleKey, PQ_ROLE_REGISTRY_ADDRESS};
use xone_rpc::{
    api::{Backend, CallOutput, CallRequest, StateApi, TraceOut, Tracer},
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::{testkit::MemState, StateRead};
use xone_sync::bootstrap::retention::Missing;

const V: Address = Address::repeat_byte(0x42);

/// Node V's vote key: record 0 valid in epochs 3..5, record 1 from 5.
struct Registry(MemState);

impl StateApi for Registry {
    fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        f(&self.0);
        Ok(())
    }
    fn code(&self, _: B256) -> Option<Bytes> {
        None
    }
    fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
        unreachable!()
    }
    fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
        unreachable!()
    }
    fn trace(
        &self,
        _: B256,
        _: Option<usize>,
        _: &Tracer,
        _: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        unreachable!()
    }
}

fn key(n: u8, from: u64, to: u64) -> RoleKey {
    RoleKey {
        alg_id: 2,
        public_key: vec![n; 1_952].into(),
        valid_from_epoch: from,
        valid_to_epoch: to,
    }
}

fn rpc(spec: ChainSpec) -> Arc<Rpc> {
    let slots = [(0, key(1, 3, 5)), (1, key(2, 5, 0))]
        .into_iter()
        .flat_map(|(k, rk)| writes(V, Role::Vote, k, &rk))
        .map(|(s, v)| ((PQ_ROLE_REGISTRY_ADDRESS, s), v));
    Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(spec)),
            state: Arc::new(Registry(MemState::slots(slots))),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    )
}

fn get(r: &Rpc, params: Value) -> Value {
    ask(r, req(1, "eth_getPqRoleKey", params))
}

#[test]
fn reads_the_registry_on_a_pq_devnet_chain_only() {
    let mut spec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    let r = rpc(spec);
    let v = format!("{V:#x}");
    assert_eq!(
        get(&r, json!([v, 1, 2]))["result"],
        json!({"state": "unregistered"})
    );
    let a = &get(&r, json!([v, 1, 4, "latest"]))["result"];
    assert_eq!(a["state"], "active");
    assert_eq!(a["algId"], "0x2");
    assert_eq!(a["validFromEpoch"], "0x3");
    assert_eq!(a["validToEpoch"], "0x5");
    assert_eq!(a["publicKey"].as_str().unwrap().len(), 2 + 2 * 1_952);
    assert!(a["publicKey"].as_str().unwrap().starts_with("0x0101"));
    let b = &get(&r, json!([v, 1, 5]))["result"];
    assert_eq!(
        (&b["state"], &b["validFromEpoch"]),
        (&json!("active"), &json!("0x5"))
    );
    assert_eq!(get(&r, json!([v, 0, 5]))["result"]["state"], "unregistered");
    assert_eq!(get(&r, json!([v, 4, 5]))["error"]["code"], -32602);

    // every named network but a PQ devnet (QNet): refused, nothing read
    for net in Network::ALL.into_iter().filter(|n| !n.spec().pq_devnet()) {
        let e = get(&rpc(net.spec()), json!([v, 1, 4]));
        assert_eq!(e["error"]["code"], -32602, "{}", net.name());
    }
}
