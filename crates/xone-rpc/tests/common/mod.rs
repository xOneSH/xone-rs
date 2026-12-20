//! Fakes shared by the `xone-rpc` integration tests: a consensus, net, pool and state backend
//! that answer with empty or fixed values, and the request helpers. Each test binary uses a subset.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use xone_chainspec::ChainSpec;
use xone_consensus::v1::snapshot::Snapshot;
use xone_primitives::Header;
use xone_rpc::{
    api::{
        BlockView, CallOutput, CallRequest, ChainApi, ConsensusApi, EpochInfo, MissedRounds,
        NetApi, NodeInfo, PoolApi, StateApi, TraceOut, Tracer,
    },
    server::Rpc,
    types::RpcError,
};
use xone_state::{testkit::MemState, StateRead};
use xone_sync::bootstrap::retention::{Class, Missing};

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

impl StateApi for St {
    fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        f(&MemState::default());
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

pub fn ask(r: &Rpc, body: Value) -> Value {
    serde_json::from_slice(
        &r.handle_bytes(body.to_string().as_bytes())
            .expect("a response"),
    )
    .expect("json")
}

pub fn header(n: u64) -> Header {
    Header {
        number: n,
        ..Header::default()
    }
}

pub fn req(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

pub struct Cons;

pub struct Net;

pub struct Pool;

pub struct St;

pub struct Chain {
    spec: ChainSpec,
    make_header: fn(u64) -> Header,
    pub bodies: AtomicUsize,
    head: u64,
    txs: Vec<Bytes>,
}

impl Chain {
    pub fn new(spec: ChainSpec) -> Self {
        Self::with_headers(spec, header)
    }

    pub fn with_headers(spec: ChainSpec, make_header: fn(u64) -> Header) -> Self {
        Self {
            spec,
            make_header,
            bodies: AtomicUsize::new(0),
            head: 100,
            txs: Vec::new(),
        }
    }
    pub fn with_blocks(spec: ChainSpec, head: u64, txs: Vec<Bytes>) -> Self {
        Self {
            head,
            txs,
            ..Self::new(spec)
        }
    }
}

impl ChainApi for Chain {
    fn spec(&self) -> &ChainSpec {
        &self.spec
    }
    fn head(&self) -> (u64, B256) {
        (self.head, (self.make_header)(self.head).hash())
    }
    fn hash_by_number(&self, n: u64) -> Option<B256> {
        (n <= self.head).then(|| (self.make_header)(n).hash())
    }
    fn block(&self, hash: B256) -> Option<BlockView> {
        self.bodies.fetch_add(1, Ordering::Relaxed);
        let header = self.header(hash)?;
        Some(BlockView {
            hash,
            header,
            txs: self.txs.clone(),
            uncles: vec![],
            raw: Bytes::from_static(&[0xc0]),
            td: None,
            withdrawals: None,
        })
    }
    fn header(&self, hash: B256) -> Option<Header> {
        (0..=self.head)
            .map(self.make_header)
            .find(|h| h.hash() == hash)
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

pub struct RangeChain {
    spec: ChainSpec,
    /// Block body and receipt reads served.
    pub reads: AtomicUsize,
    /// Blocks the modified-accounts walk visited.
    pub walked: AtomicUsize,
}

impl RangeChain {
    pub fn new(spec: ChainSpec) -> Self {
        Self {
            spec,
            reads: AtomicUsize::new(0),
            walked: AtomicUsize::new(0),
        }
    }
}

impl ChainApi for RangeChain {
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
        self.reads.fetch_add(1, Ordering::Relaxed);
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
        (0..=100).map(header).find(|h| h.hash() == hash)
    }
    fn receipts(&self, _: B256) -> Option<Vec<Bytes>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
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
            self.walked.fetch_add(1, Ordering::Relaxed);
            self.history(Class::State, n)?;
        }
        Ok(Vec::new())
    }
}
