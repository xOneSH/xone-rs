#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `debug_standardTraceBlockToFile` must refuse a block trace that would exceed
//! 16 times `limits.response_bytes`, and must not hand an oversize body to the
//! file writer. A trace that fits is still written and the path is returned.

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{atomic::AtomicBool, Arc, Mutex},
};
use xone_chainspec::ChainSpec;
use xone_consensus::v1::snapshot::Snapshot;
use xone_primitives::Header;
use xone_rpc::{
    api::{
        Backend, BlockView, CallOutput, CallRequest, ChainApi, ConsensusApi, EpochInfo,
        MissedRounds, NetApi, NodeInfo, PoolApi, StateApi, TraceOut, Tracer,
    },
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::{Account, StateRead};
use xone_sync::bootstrap::retention::{Class, Missing};

struct Chain {
    spec: ChainSpec,
}

fn header(n: u64) -> Header {
    Header {
        number: n,
        ..Header::default()
    }
}

impl ChainApi for Chain {
    fn spec(&self) -> &ChainSpec {
        &self.spec
    }
    fn head(&self) -> (u64, B256) {
        (100, header(100).hash())
    }
    fn hash_by_number(&self, n: u64) -> Option<B256> {
        (n <= 100).then(|| header(n).hash())
    }
    fn block(&self, hash: B256) -> Option<BlockView> {
        let header = (0..=100).map(header).find(|h| h.hash() == hash)?;
        Some(BlockView {
            hash,
            header,
            txs: vec![Bytes::from_static(&[0x01])],
            uncles: vec![],
            raw: Bytes::from_static(&[0xc0]),
            td: None,
            withdrawals: None,
        })
    }
    fn header(&self, hash: B256) -> Option<Header> {
        self.block(hash).map(|b| b.header)
    }
    fn receipts(&self, _: B256) -> Option<Vec<Bytes>> {
        Some(Vec::new())
    }
    fn tx_location(&self, _: B256) -> Option<(B256, u64)> {
        None
    }
    fn history(&self, _: Class, _: u64) -> Result<(), Missing> {
        Ok(())
    }
    fn syncing(&self) -> Option<(u64, u64, u64)> {
        None
    }
    fn mining_as(&self) -> Option<Address> {
        None
    }
    fn finalized(&self) -> Option<u64> {
        None
    }
}

struct EmptyState;

impl StateRead for EmptyState {
    fn account(&self, _: Address) -> Option<Account> {
        None
    }
    fn storage(&self, _: Address, _: B256) -> U256 {
        U256::ZERO
    }
}

struct St {
    written: Mutex<Vec<(String, usize)>>,
    payload: usize,
}

impl StateApi for St {
    fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        f(&EmptyState);
        Ok(())
    }
    fn code(&self, _: B256) -> Option<Bytes> {
        None
    }
    fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
        Ok(CallOutput {
            output: Bytes::new(),
            gas_used: 0,
            error: None,
        })
    }
    fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
        Ok(21_000)
    }
    fn trace(
        &self,
        _: B256,
        _: Option<usize>,
        tracer: &Tracer,
        _: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        let _ = tracer;
        Ok(vec![TraceOut::Struct(xone_executor::trace::StructResult {
            gas: 21_000,
            failed: false,
            return_value: Bytes::from(vec![0xaa; self.payload]),
            logs: Vec::new(),
        })])
    }
    fn write_trace_file(&self, stem: &str, body: &str) -> Result<String, RpcError> {
        if stem.contains('/') || stem.contains('\\') || stem.contains("..") {
            return Err(RpcError::invalid_params("invalid trace file stem"));
        }
        self.written
            .lock()
            .unwrap()
            .push((stem.to_string(), body.len()));
        Ok(format!("/data/xone/traces/{stem}.json"))
    }
}

struct Pool;

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        Default::default()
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

struct Net;

impl NetApi for Net {
    fn client_version(&self) -> String {
        "xone/test".into()
    }
    fn network_id(&self) -> u64 {
        51
    }
    fn peer_count(&self) -> usize {
        0
    }
    fn listening(&self) -> bool {
        false
    }
    fn node_info(&self) -> NodeInfo {
        NodeInfo {
            id: String::new(),
            name: String::new(),
            enode: String::new(),
            enr: String::new(),
            ip: String::new(),
            listen_addr: String::new(),
            network: 51,
            genesis: B256::ZERO,
            head: header(100).hash(),
            listener_port: 0,
            discovery_port: 0,
            eth_version: 0,
        }
    }
    fn peers(&self) -> Vec<xone_rpc::api::PeerInfo> {
        Vec::new()
    }
    fn add_peer(&self, _: &str, _: bool) -> Result<bool, RpcError> {
        Ok(false)
    }
    fn remove_peer(&self, _: &str, _: bool) -> Result<bool, RpcError> {
        Ok(false)
    }
}

struct Cons;

impl ConsensusApi for Cons {
    fn snapshot(&self, hash: B256) -> Result<Snapshot, RpcError> {
        Ok(Snapshot::new(1, hash, []))
    }
    fn masternodes(&self, _: B256) -> Result<Vec<Address>, RpcError> {
        Ok(Vec::new())
    }
    fn round(&self, _: B256) -> Result<u64, RpcError> {
        Ok(0)
    }
    fn penalties(&self, _: B256) -> Result<Vec<Address>, RpcError> {
        Ok(Vec::new())
    }
    fn standbynodes(&self, _: B256) -> Result<Vec<Address>, RpcError> {
        Ok(Vec::new())
    }
    fn epoch_info(&self, _: u64) -> Result<EpochInfo, RpcError> {
        Err(RpcError::server("no epoch"))
    }
    fn epoch_switches_between(&self, _: B256, _: B256) -> Result<Vec<u64>, RpcError> {
        Ok(Vec::new())
    }
    fn missed_rounds(&self, _: B256) -> Result<MissedRounds, RpcError> {
        Ok(MissedRounds::default())
    }
}

fn rpc(payload: usize, response_bytes: usize) -> (Arc<Rpc>, Arc<St>) {
    let st = Arc::new(St {
        written: Mutex::new(Vec::new()),
        payload,
    });
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain {
                spec: xone_chainspec::apothem(),
            }),
            state: st.clone(),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits {
            response_bytes,
            ..Limits::default()
        },
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["debug".to_owned()]).expect("known namespace");
    (r, st)
}

fn ask(r: &Rpc, body: Value) -> Value {
    serde_json::from_slice(
        &r.handle_bytes(body.to_string().as_bytes())
            .expect("a response"),
    )
    .expect("json")
}

fn req(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn latest_hash() -> String {
    format!("{:#x}", header(100).hash())
}

/// A 2 KiB return value encoded as hex already exceeds 16 * 64 bytes, so the method
/// must return -32003 and must not call the file writer with that body.
#[test]
fn standard_trace_to_file_refuses_a_trace_larger_than_the_file_cap() {
    let (r, st) = rpc(2048, 64);
    let got = ask(
        &r,
        req(
            1,
            "debug_standardTraceBlockToFile",
            json!([latest_hash(), {"enableReturnData": true}]),
        ),
    );
    assert_eq!(got["error"]["code"], -32003, "{got}");
    let msg = got["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("trace file too large"),
        "unexpected error: {got}"
    );
    let written = st.written.lock().unwrap();
    assert!(
        written.iter().all(|(_, n)| *n <= 64 * 16),
        "file writer saw an oversize body: {written:?}"
    );
    assert!(
        written.is_empty(),
        "file writer must not be invoked for a refused trace: {written:?}"
    );
}

/// A small trace still writes a file and returns its path.
#[test]
fn standard_trace_to_file_writes_a_fitting_trace() {
    let (r, st) = rpc(4, 1024);
    let got = ask(
        &r,
        req(1, "debug_standardTraceBlockToFile", json!([latest_hash()])),
    );
    let path = got["result"][0].as_str().unwrap_or("");
    assert!(path.contains("/traces/"), "{got}");
    assert!(path.ends_with(".json"), "{got}");
    let written = st.written.lock().unwrap();
    assert_eq!(written.len(), 1, "{written:?}");
    assert!(written[0].1 > 2, "expected a JSON array body: {written:?}");
    assert!(written[0].1 <= 1024 * 16, "{written:?}");
}
