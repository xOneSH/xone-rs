#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `eth_getPqRoleKey` on a chain that schedules `pqV05Stage1Block` reads the candidate key of
//! `PQRegistry` 0x...009b, and never the legacy role-key registry 0x...5051.

mod common;
use common::{ask, req, Chain, Cons, Net, Pool};

use alloy_primitives::{Address, Bytes, U256};
use serde_json::{json, Value};
use std::sync::Arc;
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_consensus::v2::pq_registry_a1::{candidate_genesis_writes, PQ_REGISTRY_A1_ADDRESS};
use xone_primitives::pq_registry::{writes, Role, RoleKey, PQ_ROLE_REGISTRY_ADDRESS};
use xone_rpc::{
    api::{Backend, CallOutput, CallRequest, StateApi, TraceOut, Tracer},
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::{testkit::MemState, StateRead};

const V: Address = Address::repeat_byte(0x42);
const W: Address = Address::repeat_byte(0x43);

struct Registry(MemState);

impl StateApi for Registry {
    fn state(
        &self,
        _: alloy_primitives::B256,
        f: &mut dyn FnMut(&dyn StateRead),
    ) -> Result<(), xone_sync::bootstrap::retention::Missing> {
        f(&self.0);
        Ok(())
    }
    fn code(&self, _: alloy_primitives::B256) -> Option<Bytes> {
        None
    }
    fn call(
        &self,
        _: alloy_primitives::B256,
        _: &CallRequest,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<CallOutput, RpcError> {
        unreachable!()
    }
    fn estimate_gas(
        &self,
        _: alloy_primitives::B256,
        _: &CallRequest,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<u64, RpcError> {
        unreachable!()
    }
    fn trace(
        &self,
        _: alloy_primitives::B256,
        _: Option<usize>,
        _: &Tracer,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        unreachable!()
    }
}

/// V's candidate key (0x...009b) is 0x22..; V and W also have legacy vote keys (0x...5051) of
/// 0x11.. and 0x33...
fn rpc(v05: bool) -> Arc<Rpc> {
    let mut spec: ChainSpec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    if v05 {
        spec.pq_v05_stage1_block = ForkBlock::At(0);
    }
    let mut slots = Vec::new();
    for (slot, v) in candidate_genesis_writes(V, 0x0002, 3, &vec![0x22; 1_952]) {
        slots.push(((PQ_REGISTRY_A1_ADDRESS, slot), v));
    }
    for (who, n) in [(V, 0x11u8), (W, 0x33u8)] {
        let rk = RoleKey {
            alg_id: 2,
            public_key: vec![n; 1_952].into(),
            valid_from_epoch: 0,
            valid_to_epoch: 0,
        };
        for (s, v) in writes(who, Role::Vote, 0, &rk) {
            slots.push(((PQ_ROLE_REGISTRY_ADDRESS, s), v));
        }
    }
    let _ = U256::ZERO;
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
    ask(r, req(1, "eth_getPqRoleKey", params))["result"].clone()
}

#[test]
fn v05_chain_reads_009b_and_never_falls_back_to_5051() {
    let r = rpc(true);
    let (v, w) = (format!("{V:#x}"), format!("{W:#x}"));
    for role in [0, 1, 2] {
        let a = get(&r, json!([v, role, 4]));
        assert_eq!(a["state"], "active", "role {role}");
        assert_eq!(a["algId"], "0x2");
        assert_eq!(a["validFromEpoch"], "0x3");
        let pk = a["publicKey"].as_str().unwrap();
        assert_eq!(pk.len(), 2 + 2 * 1_952);
        assert!(pk.starts_with("0x2222"), "role {role}: {pk:.10}");
    }
    // before activation
    assert_eq!(get(&r, json!([v, 1, 2]))["state"], "unregistered");
    // W is registered only in the legacy registry: not visible on the v0.5 chain
    assert_eq!(get(&r, json!([w, 1, 4]))["state"], "unregistered");
    // SignTx has no v0.5 key
    assert_eq!(get(&r, json!([v, 3, 4]))["state"], "unregistered");
}

#[test]
fn chain_without_stage1_keeps_the_legacy_registry() {
    let r = rpc(false);
    let (v, w) = (format!("{V:#x}"), format!("{W:#x}"));
    let a = get(&r, json!([v, 1, 4]));
    assert!(a["publicKey"].as_str().unwrap().starts_with("0x1111"));
    let b = get(&r, json!([w, 1, 4]));
    assert!(b["publicKey"].as_str().unwrap().starts_with("0x3333"));
}
