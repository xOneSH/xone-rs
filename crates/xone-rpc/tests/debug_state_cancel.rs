#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `debug_accountRange`, `debug_dumpBlock` and `debug_storageRangeAt` hand the request's cancel
//! flag to the backend, so a cancelled request stops the page walk.

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::json;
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
        AccountPage, Backend, BlockView, CallOutput, CallRequest, ChainApi, ConsensusApi,
        EpochInfo, MissedRounds, NetApi, NodeInfo, PoolApi, StateApi, StoragePage, TraceOut,
        Tracer,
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
    fn account_page(
        &self,
        _block: B256,
        _start: B256,
        _max: usize,
        _no_code: bool,
        _no_storage: bool,
        _incompletes: bool,
        cancel: &AtomicBool,
    ) -> Result<AccountPage, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        Ok(AccountPage {
            root: B256::ZERO,
            accounts: Vec::new(),
            next: None,
        })
    }
    fn storage_page(
        &self,
        _block: B256,
        _tx_index: u64,
        _address: Address,
        _start: B256,
        _max: usize,
        cancel: &AtomicBool,
    ) -> Result<StoragePage, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        Ok(StoragePage {
            storage: Vec::new(),
            next: None,
        })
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

/// A live request is answered; a cancelled one stops in the backend with the cancel error.
#[test]
fn debug_state_pages_pass_the_cancel_flag_to_the_backend() {
    let r = rpc_with(Limits::default());
    let addr = format!("{:#x}", Address::repeat_byte(0x11));
    let cases = [
        ("debug_accountRange", json!(["0x5", "0x", 16])),
        ("debug_dumpBlock", json!(["0x5"])),
        (
            "debug_storageRangeAt",
            json!([format!("{:#x}", header(5).hash()), 0, addr, "0x", 16]),
        ),
    ];
    for (method, params) in cases {
        let live = AtomicBool::new(false);
        let ok = r.call(method, Some(&params), &live);
        assert!(ok.is_ok(), "{method} on a live request: {ok:?}");
        let cancelled = AtomicBool::new(true);
        let e = r.call(method, Some(&params), &cancelled).unwrap_err();
        assert!(
            e.message.contains("cancelled"),
            "{method} on a cancelled request: {}",
            e.message
        );
    }
}
