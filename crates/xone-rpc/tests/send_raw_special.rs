#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `eth_sendRawTransaction` must refuse a transaction whose `to` is the XDC
//! BlockSigners or RandomizeSMC system contract, with the canonical message,
//! before the pool sees it. Any other destination still reaches the pool.

use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::Encodable;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
};
use xone_chainspec::ChainSpec;
use xone_consensus::v1::snapshot::Snapshot;
use xone_evm::route::{BLOCK_SIGNERS, RANDOMIZE, XDCX};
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

const SPECIAL_MSG: &str =
    "don't allow transaction sent to BlockSigners & RandomizeSMC smart contract via API";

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

struct Pool {
    /// Times the pool was asked to admit a raw transaction.
    admitted: AtomicU64,
}

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        Default::default()
    }
    fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
        self.admitted.fetch_add(1, Ordering::SeqCst);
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

/// Replay-protected legacy transaction (EIP-155 `v` for Apothem, chain id 51).
fn legacy_raw(to: Option<Address>) -> String {
    let mut body = Vec::new();
    0u64.encode(&mut body);
    1u64.encode(&mut body); // gas price
    21_000u64.encode(&mut body);
    match to {
        Some(a) => a.encode(&mut body),
        None => Bytes::new().encode(&mut body),
    }
    U256::ZERO.encode(&mut body);
    Bytes::new().encode(&mut body);
    (51u64 * 2 + 35).encode(&mut body);
    U256::from(1u64).encode(&mut body);
    U256::from(1u64).encode(&mut body);
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    format!("0x{}", alloy_primitives::hex::encode(out))
}

fn rpc() -> (Arc<Rpc>, Arc<Pool>) {
    let pool = Arc::new(Pool {
        admitted: AtomicU64::new(0),
    });
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain {
                spec: xone_chainspec::apothem(),
            }),
            state: Arc::new(St),
            pool: pool.clone(),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned()]).expect("known namespace");
    (r, pool)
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

/// A protected legacy transaction to 0x89 or 0x90 must be refused with the
/// canonical string and must not reach the pool. A call to another address,
/// and a contract creation, still reach the pool.
#[test]
fn send_raw_transaction_refuses_a_tx_to_the_block_signers_or_randomize_contracts() {
    let (r, pool) = rpc();
    for to in [BLOCK_SIGNERS, RANDOMIZE] {
        let before = pool.admitted.load(Ordering::SeqCst);
        let o = ask(
            &r,
            req(1, "eth_sendRawTransaction", json!([legacy_raw(Some(to))])),
        );
        assert_eq!(o["error"]["message"], SPECIAL_MSG, "to={to:#x} -> {o}");
        assert!(o.get("result").is_none(), "to={to:#x} -> {o}");
        assert_eq!(
            pool.admitted.load(Ordering::SeqCst),
            before,
            "special destination {to:#x} reached the pool"
        );
    }

    let ordinary = [
        Some(Address::repeat_byte(0x11)),
        Some(XDCX),
        None, // contract creation
    ];
    for (i, to) in ordinary.into_iter().enumerate() {
        let before = pool.admitted.load(Ordering::SeqCst);
        let o = ask(
            &r,
            req(
                10 + u64::try_from(i).unwrap(),
                "eth_sendRawTransaction",
                json!([legacy_raw(to)]),
            ),
        );
        assert_eq!(
            o["error"]["message"], "nonce too low",
            "ordinary {to:?} -> {o}"
        );
        assert_eq!(
            pool.admitted.load(Ordering::SeqCst),
            before + 1,
            "ordinary {to:?} did not reach the pool"
        );
    }
}
