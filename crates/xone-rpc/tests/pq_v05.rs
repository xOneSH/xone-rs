#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! The v0.5 `PQRegistry` (`0x…009b`) views: `eth_getPqV05Registry`, `eth_getPqV05Account`,
//! `eth_getPqKeysRoot` and `eth_getPqMigrationStage`.

mod common;
use common::{ask, req, Chain, Cons, Net, Pool};

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{atomic::AtomicBool, Arc},
};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_consensus::v2::pq_registry_a1 as a1;
use xone_rpc::{
    api::{Backend, CallOutput, CallRequest, StateApi, TraceOut, Tracer},
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::{testkit::MemState, StateRead};
use xone_sync::bootstrap::retention::Missing;

const A: Address = Address::repeat_byte(0x42);

struct Reg(MemState);

impl StateApi for Reg {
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

fn put_bytes(store: &mut HashMap<B256, U256>, slot: B256, data: &[u8]) {
    if data.len() <= 31 {
        let mut w = [0u8; 32];
        w[..data.len()].copy_from_slice(data);
        w[31] = u8::try_from(data.len() * 2).unwrap();
        store.insert(slot, U256::from_be_bytes(w));
    } else {
        store.insert(slot, U256::from(data.len() * 2 + 1));
        let base = alloy_primitives::keccak256(slot.as_slice());
        for (i, chunk) in data.chunks(32).enumerate() {
            let mut w = [0u8; 32];
            w[..chunk.len()].copy_from_slice(chunk);
            store.insert(
                a1::struct_field_slot(base, u64::try_from(i).expect("chunk index fits u64")),
                U256::from_be_bytes(w),
            );
        }
    }
}

/// Registry with config (900, 450, freeze 480, deadline 720), owner and voter hashes and a
/// candidate record of `A` (active from epoch 1, pending from epoch 5), nonce 2, a vault,
/// exit nonce 3, roots for epochs 1 and 2, latest committed epoch 2.
fn state() -> MemState {
    let reg = a1::PQ_REGISTRY_A1_ADDRESS;
    let mut m: HashMap<B256, U256> = HashMap::new();
    let cfg = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(480u64) << 128)
        | (U256::from(720u64) << 192);
    m.insert(B256::ZERO, cfg);
    m.insert(
        a1::mapping_address_slot(A, a1::SLOT_OWNER_PQ_HASH),
        U256::from(0xabcdu64),
    );
    m.insert(
        a1::mapping_address_slot(A, a1::SLOT_VOTER_PQ_HASH),
        U256::from(0xdef0u64),
    );
    let base = a1::mapping_address_slot(A, a1::SLOT_CANDIDATE_RECORD);
    m.insert(base, U256::from(2u64) | (U256::from(1u64) << 16));
    m.insert(a1::struct_field_slot(base, 1), U256::from(0x1111u64));
    m.insert(
        a1::struct_field_slot(base, 2),
        U256::from(2u64) | (U256::from(5u64) << 16),
    );
    m.insert(a1::struct_field_slot(base, 3), U256::from(0x2222u64));
    put_bytes(&mut m, a1::struct_field_slot(base, 4), &[0xa1; 40]);
    put_bytes(&mut m, a1::struct_field_slot(base, 5), &[0xb2; 64]);
    m.insert(
        a1::mapping_address_slot(A, a1::SLOT_NONCE),
        U256::from(2u64),
    );
    m.insert(
        a1::mapping_address_slot(A, a1::SLOT_VAULT),
        U256::from_be_slice(Address::repeat_byte(0x77).as_slice()),
    );
    m.insert(
        a1::mapping_address_slot(A, a1::SLOT_EXIT_BRIDGE_NONCE),
        U256::from(3u64),
    );
    m.insert(
        a1::mapping_u64_slot(1, a1::SLOT_PQ_KEYS_ROOT),
        U256::from(0x5151u64),
    );
    m.insert(
        a1::mapping_u64_slot(2, a1::SLOT_PQ_KEYS_ROOT),
        U256::from(0x5252u64),
    );
    m.insert(
        B256::from(U256::from(a1::SLOT_LATEST_COMMITTED_EPOCH)),
        U256::from(2u64),
    );
    let slots = m.into_iter().map(|(s, v)| ((reg, s), v));
    MemState::slots(slots)
}

fn spec_staged() -> ChainSpec {
    let mut s = Network::Devnet.spec();
    s.set_pq_devnet(true);
    // all three rows at or below the fake chain's head (100)
    s.pq_v05_stage1_block = ForkBlock::At(20);
    s.pq_v05_stage2_block = ForkBlock::At(50);
    s.pq_v05_stage3_block = ForkBlock::At(90);
    s
}

fn rpc(spec: ChainSpec, st: MemState) -> Arc<Rpc> {
    Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(spec)),
            state: Arc::new(Reg(st)),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    )
}

fn get(r: &Rpc, method: &str, params: Value) -> Value {
    ask(r, req(1, method, params))
}

#[test]
fn registry_reports_config_and_latest_committed_epoch() {
    let r = rpc(spec_staged(), state());
    let v = get(&r, "eth_getPqV05Registry", json!(["latest"]))["result"].clone();
    assert_eq!(v["address"], format!("{:#x}", a1::PQ_REGISTRY_A1_ADDRESS));
    assert_eq!(v["block"], "0x64");
    assert_eq!(v["epochLen"], "0x384");
    assert_eq!(v["gapLen"], "0x1c2");
    assert_eq!(v["freezeBlock"], "0x1e0");
    assert_eq!(v["deadline1Block"], "0x2d0");
    assert_eq!(v["latestCommittedEpoch"], "0x2");
    // defaults on an empty registry
    let e = rpc(spec_staged(), MemState::default());
    let v = get(&e, "eth_getPqV05Registry", json!([]))["result"].clone();
    assert_eq!(v["epochLen"], "0x384");
    assert_eq!(v["deployed"], false);
    assert_eq!(v["latestCommittedEpoch"], "0x0");
    assert_eq!(
        get(&e, "eth_getPqV05Registry", json!(["0x999"]))["error"]["code"],
        -32000
    );
}

#[test]
fn account_reports_owner_voter_candidate_vault_and_nonces() {
    let r = rpc(spec_staged(), state());
    let a = format!("{A:#x}");
    let v = get(&r, "eth_getPqV05Account", json!([a]))["result"].clone();
    assert_eq!(
        v["ownerPqHash"],
        format!("{:#x}", B256::from(U256::from(0xabcdu64)))
    );
    assert_eq!(
        v["voterPqHash"],
        format!("{:#x}", B256::from(U256::from(0xdef0u64)))
    );
    assert_eq!(v["nonce"], "0x2");
    assert_eq!(v["exitBridgeNonce"], "0x3");
    assert_eq!(v["vault"], format!("{:#x}", Address::repeat_byte(0x77)));
    assert_eq!(v["epoch"], "0x2");
    assert_eq!(v["candidate"]["active"]["schemeId"], "0x2");
    assert_eq!(v["candidate"]["active"]["activationEpoch"], "0x1");
    assert_eq!(
        v["candidate"]["active"]["publicKey"],
        format!("0x{}", "a1".repeat(40))
    );
    assert_eq!(
        v["candidate"]["pending"]["publicKey"],
        format!("0x{}", "b2".repeat(64))
    );
    assert_eq!(v["candidate"]["retired"], false);
    // epoch 2: active; epoch 5: pending rotation is effective
    assert_eq!(
        v["candidate"]["effective"]["keyHash"],
        v["candidate"]["active"]["keyHash"]
    );
    let p = get(&r, "eth_getPqV05Account", json!([a, 5, "latest"]))["result"].clone();
    assert_eq!(p["epoch"], "0x5");
    assert_eq!(
        p["candidate"]["effective"]["keyHash"],
        p["candidate"]["pending"]["keyHash"]
    );
    let h = get(&r, "eth_getPqV05Account", json!([a, "0x5"]))["result"].clone();
    assert_eq!(h["epoch"], "0x5");
    // before activation nothing is effective
    let z = get(&r, "eth_getPqV05Account", json!([a, 0]))["result"].clone();
    assert_eq!(z["candidate"]["effective"], Value::Null);
    // unknown address: empty record, null hashes
    let u = get(
        &r,
        "eth_getPqV05Account",
        json!([format!("{:#x}", Address::repeat_byte(9))]),
    )["result"]
        .clone();
    assert_eq!(u["ownerPqHash"], Value::Null);
    assert_eq!(u["vault"], Value::Null);
    assert_eq!(u["candidate"]["active"], Value::Null);
    // bad arguments
    assert_eq!(
        get(&r, "eth_getPqV05Account", json!(["0x12"]))["error"]["code"],
        -32602
    );
    assert_eq!(
        get(&r, "eth_getPqV05Account", json!([a, "soon"]))["error"]["code"],
        -32602
    );
    assert_eq!(
        get(&r, "eth_getPqV05Account", json!([]))["error"]["code"],
        -32602
    );
}

#[test]
fn keys_root_reads_one_epoch_or_the_latest_committed() {
    let r = rpc(spec_staged(), state());
    let v = get(&r, "eth_getPqKeysRoot", json!([]))["result"].clone();
    assert_eq!(v["epoch"], "0x2");
    assert_eq!(
        v["pqKeysRoot"],
        format!("{:#x}", B256::from(U256::from(0x5252u64)))
    );
    assert_eq!(v["latestCommittedEpoch"], "0x2");
    let one = get(&r, "eth_getPqKeysRoot", json!([1, "latest"]))["result"].clone();
    assert_eq!(
        one["pqKeysRoot"],
        format!("{:#x}", B256::from(U256::from(0x5151u64)))
    );
    let none = get(&r, "eth_getPqKeysRoot", json!(["0x7"]))["result"].clone();
    assert_eq!(none["epoch"], "0x7");
    assert_eq!(none["pqKeysRoot"], Value::Null);
    let tag = get(&r, "eth_getPqKeysRoot", json!(["latest"]))["result"].clone();
    assert_eq!(tag["epoch"], "0x2");
    assert_eq!(
        get(&r, "eth_getPqKeysRoot", json!([-1]))["error"]["code"],
        -32602
    );
}

#[test]
fn migration_stage_follows_the_stage_rows_at_the_block() {
    let r = rpc(spec_staged(), state());
    let at = |b: Value| get(&r, "eth_getPqMigrationStage", json!([b]))["result"].clone();
    assert_eq!(at(json!("0x0"))["stage"], "inactive");
    assert_eq!(at(json!("0x13"))["stage"], "inactive");
    assert_eq!(at(json!("0x14"))["stage"], "stage1Registration");
    assert_eq!(at(json!("0x32"))["stage"], "stage2Hybrid");
    assert_eq!(at(json!("0x59"))["stage"], "stage2Hybrid");
    let s3 = at(json!("latest"));
    assert_eq!(s3["stage"], "stage3EcdsaFreeze");
    assert_eq!(s3["stageIndex"], "0x3");
    assert_eq!(s3["block"], "0x64");
    assert_eq!(s3["stage1Block"], "0x14");
    assert_eq!(s3["stage3Block"], "0x5a");
    assert_eq!(s3["stage4Block"], Value::Null);
    assert_eq!(
        get(&r, "eth_getPqMigrationStage", json!(["pending"]))["result"]["block"],
        "0x65"
    );
    assert_eq!(
        get(&r, "eth_getPqMigrationStage", json!(["0x3e8"]))["error"]["code"],
        -32000
    );
    // a chain without stage rows is inactive, rows null
    let plain = rpc(Network::Devnet.spec(), state());
    let v = get(&plain, "eth_getPqMigrationStage", json!([]))["result"].clone();
    assert_eq!(v["stage"], "inactive");
    assert_eq!(v["stageIndex"], "0x0");
    assert_eq!(v["stage1Block"], Value::Null);
    assert_eq!(v["stage4Block"], Value::Null);
}

#[test]
fn stage_names_and_indexes() {
    use xone_chainspec::PqMigrationStage as S;
    let spec = spec_staged();
    for (n, name, idx) in [
        (0, "inactive", "0x0"),
        (20, "stage1Registration", "0x1"),
        (50, "stage2Hybrid", "0x2"),
        (90, "stage3EcdsaFreeze", "0x3"),
    ] {
        let v = xone_rpc::pq_v05::stage_json(&spec, n);
        assert_eq!(v["stage"], name);
        assert_eq!(v["stageIndex"], idx);
    }
    assert_eq!(
        xone_rpc::pq_v05::stage_name(S::Stage2Hybrid),
        "stage2Hybrid"
    );
    assert_eq!(
        xone_rpc::pq_v05::stage_name(S::Stage4PurePq),
        "stage4PurePq"
    );
}

#[test]
fn stage4_pure_pq_is_named_and_indexed() {
    let mut spec = spec_staged();
    spec.pq_v05_stage4_block = ForkBlock::At(95);
    for (n, name, idx) in [
        (90, "stage3EcdsaFreeze", "0x3"),
        (94, "stage3EcdsaFreeze", "0x3"),
        (95, "stage4PurePq", "0x4"),
        (100, "stage4PurePq", "0x4"),
    ] {
        let v = xone_rpc::pq_v05::stage_json(&spec, n);
        assert_eq!(v["stage"], name, "block {n}");
        assert_eq!(v["stageIndex"], idx, "block {n}");
        assert_eq!(v["stage4Block"], "0x5f", "block {n}");
    }
    let r = rpc(spec, state());
    let v = get(&r, "eth_getPqMigrationStage", json!(["latest"]))["result"].clone();
    assert_eq!(v["stage"], "stage4PurePq");
    assert_eq!(v["stageIndex"], "0x4");
    assert_eq!(v["stage4Block"], "0x5f");
}

#[test]
fn epoch_proof_returns_null_when_unpopulated_and_validates_epoch_arg() {
    let r = rpc(spec_staged(), state());
    assert_eq!(
        get(&r, "eth_getPqEpochProof", json!([]))["result"],
        Value::Null
    );
    assert_eq!(
        get(&r, "eth_getPqEpochProof", json!(["0x3ab"]))["result"],
        Value::Null
    );
    assert_eq!(
        get(&r, "eth_getPqEpochProof", json!([-1]))["error"]["code"],
        -32602
    );
}
