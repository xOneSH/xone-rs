#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `debug_getModifiedAccountsByNumber` and `debug_getModifiedAccountsByHash`
//! refuse a span whose `to - from` exceeds `--rpc.rangelimit`, with the same
//! `-32602` wording as `eth_getLogs`. A span equal to the limit is served.
//! The walk stops when the request is cancelled.

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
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
            txs: Vec::new(),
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
    fn modified_accounts(
        &self,
        from: u64,
        to: u64,
        cancel: &AtomicBool,
    ) -> Result<Vec<Address>, RpcError> {
        if from > to {
            return Err(RpcError::invalid_params("start block is above end block"));
        }
        for n in from..=to {
            if cancel.load(Ordering::Relaxed) {
                return Err(RpcError::server("request cancelled"));
            }
            self.history(Class::State, n)?;
        }
        Ok(Vec::new())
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

struct St;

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
        _: &Tracer,
        _: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        Ok(Vec::new())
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

fn rpc_with(limits: Limits) -> Arc<Rpc> {
    Rpc::new(
        Backend {
            chain: Arc::new(Chain {
                spec: xone_chainspec::apothem(),
            }),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    )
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
