#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "integration test: a panic is the failure report"
)]
//! The PQ transaction type `0x50` through the RPC, end to end on a `pq-devnet` chain with
//! real ML-DSA-65 signatures: `eth_sendRawTransaction` into the real txpool (each refusal with its
//! own text, the unknown type before `pqTxBlock`), a block of three `0x50`s and a type 2 executed by
//! the real executor, and that block read back through every transaction, block and receipt method.
//! A `0x50` object has `mode`, `pqAlg`, `pqPublicKey`, `auth` and `payloadId` and no `v`, `r`, `s`;
//! its receipt is type `0x50` with the block's gas; the RPC receipts give the header's receipts
//! root. `eth_estimateGas` and `eth_call` charge the PQ intrinsic gas, and `XDPoS_getPqSchedule`
//! shows the row.

use alloy_primitives::{hex, keccak256, Address, Bytes, TxKind, B256, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{atomic::AtomicBool, Arc, Mutex},
};
use xone_builder::txpool::{special::Authority, Config, Pool as TxPool};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::v1::snapshot::Snapshot;
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, test_env::MemEnv};
use xone_primitives::pq_tx::{
    registry_writes, PqAccessItem, PqTx, MODE_HYBRID, MODE_REGISTER, PQ_REGISTRY_ADDRESS,
};
use xone_primitives::{Header, WideBalance};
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

/// `pqTxBlock`, and the block the test executes and serves.
const P: u64 = 5;
const CHAIN: u64 = 551;
const ML_DSA_65: u16 = 0x0002;
/// 100 gwei: the fee of a mode 0 at its gas is about 0.18, under the RPC's default fee cap of 1.
/// The same five-byte encoding as the 1,000 gwei of the executor's test, so the same gas.
const FEE: u128 = 100_000_000_000;
const TO: Address = Address::with_last_byte(0x99);
const GAS_LIMIT: u64 = 30_000_000;
/// The block's gas for a bare transfer at 68 gas per calldata byte (`xone-executor`
/// `pq_tx_exec.rs`, `xone-builder` `pq_tx_pool.rs`).
const MODE0_GAS: u64 = 1_791_858;
const MODE1_GAS: u64 = 396_650;
const NOW: u64 = 1_700_000_000;

struct Key {
    ec: SigningKey,
    sk: ml_dsa_65::PrivateKey,
    pk: Vec<u8>,
    from: Address,
}

fn key(i: u8) -> Key {
    let ec = SigningKey::from_slice(&[i; 32]).unwrap();
    let p = ec.verifying_key().to_encoded_point(false);
    let from = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i; 32]);
    Key {
        ec,
        sk,
        pk: pk.into_bytes().to_vec(),
        from,
    }
}

fn spec() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.chain_id = CHAIN;
    s.pq_block = ForkBlock::At(1);
    s.pq_tx_block = ForkBlock::At(P);
    s.eip1559 = ForkBlock::At(0);
    s
}

fn unsigned(k: &Key, nonce: u64, mode: u8, to: Address, gas: u64) -> PqTx {
    PqTx {
        chain_id: CHAIN,
        nonce,
        max_priority_fee: U256::from(1),
        max_fee: U256::from(FEE),
        gas,
        to: TxKind::Call(to),
        value: U256::from(5),
        data: Bytes::new(),
        access_list: vec![],
        mode,
        pq_alg: ML_DSA_65,
        pq_public_key: if mode == MODE_REGISTER {
            k.pk.clone().into()
        } else {
            Bytes::new()
        },
        auth: Bytes::new(),
    }
}

/// `r || s || v` over `keccak256(M_c)`, then ML-DSA-65 over `M'` with the signing seed `seed`
/// (a second seed is a re-signed envelope of the same payload).
fn sign_with(k: &Key, mut t: PqTx, seed: u8) -> PqTx {
    let (sig, id) =
        k.ec.sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
            .unwrap();
    let mut auth = sig.to_bytes().to_vec();
    auth.push(id.to_byte());
    auth.extend_from_slice(
        &k.sk
            .try_sign_with_seed(&[seed; 32], &t.pq_message(k.from), &[])
            .unwrap(),
    );
    t.auth = auth.into();
    t
}

fn pq(k: &Key, nonce: u64, mode: u8, gas: u64) -> Vec<u8> {
    sign_with(k, unsigned(k, nonce, mode, TO, gas), 9).encode()
}

/// A type 2 transfer of 7 wei, priced as the `0x50`s.
fn type2(k: &Key, nonce: u64) -> Vec<u8> {
    #[derive(alloy_rlp::RlpEncodable)]
    struct Unsigned {
        chain_id: u64,
        nonce: u64,
        tip: U256,
        cap: U256,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        access_list: Vec<PqAccessItem>,
    }
    #[derive(alloy_rlp::RlpEncodable)]
    struct Signed {
        chain_id: u64,
        nonce: u64,
        tip: U256,
        cap: U256,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        access_list: Vec<PqAccessItem>,
        y: u8,
        r: U256,
        s: U256,
    }
    let u = Unsigned {
        chain_id: CHAIN,
        nonce,
        tip: U256::from(1),
        cap: U256::from(FEE),
        gas: 21_000,
        to: TO,
        value: U256::from(7),
        data: Bytes::new(),
        access_list: vec![],
    };
    let mut pre = vec![2u8];
    alloy_rlp::Encodable::encode(&u, &mut pre);
    let (sig, id) =
        k.ec.sign_prehash_recoverable(keccak256(&pre).as_slice())
            .unwrap();
    let b = sig.to_bytes();
    let s = Signed {
        chain_id: u.chain_id,
        nonce: u.nonce,
        tip: u.tip,
        cap: u.cap,
        gas: u.gas,
        to: u.to,
        value: u.value,
        data: u.data,
        access_list: u.access_list,
        y: id.to_byte(),
        r: U256::from_be_slice(&b[..32]),
        s: U256::from_be_slice(&b[32..]),
    };
    let mut out = vec![2u8];
    alloy_rlp::Encodable::encode(&s, &mut out);
    out
}

/// `a` and `c` funded, `b` funded and registered (as a mode 0 leaves it).
fn world(a: &Key, b: &Key, c: &Key) -> MemEnv {
    let mut w = MemEnv::default();
    for k in [a, b, c] {
        w.accounts.insert(
            k.from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(24))),
                ..Account::default()
            },
        );
    }
    w.accounts.insert(
        PQ_REGISTRY_ADDRESS,
        Account {
            nonce: 1,
            ..Account::default()
        },
    );
    for (s, v) in registry_writes(b.from, ML_DSA_65, &b.pk) {
        w.slots.insert((PQ_REGISTRY_ADDRESS, s), v);
    }
    w
}

fn headers(spec: &ChainSpec) -> Vec<Header> {
    let mut out: Vec<Header> = Vec::new();
    for n in 0..=P {
        out.push(Header {
            parent_hash: out.last().map_or(B256::ZERO, Header::hash),
            number: n,
            gas_limit: GAS_LIMIT,
            timestamp: n,
            base_fee: xone_evm::basefee::base_fee_for_block(spec, n).map(U256::from),
            ..Header::default()
        });
    }
    out
}

/// The real txpool behind [`PoolApi`], over the state `env`, its head at `head`.
struct RealPool {
    pool: Mutex<TxPool>,
    env: Arc<MemEnv>,
    raws: Mutex<BTreeMap<B256, Bytes>>,
}

impl RealPool {
    fn new(head: u64, env: Arc<MemEnv>) -> Self {
        Self {
            pool: Mutex::new(
                TxPool::new(
                    spec(),
                    &Config::default(),
                    Authority::Syncing,
                    head,
                    GAS_LIMIT,
                )
                .unwrap(),
            ),
            env,
            raws: Mutex::default(),
        }
    }
}

impl PoolApi for RealPool {
    fn status(&self) -> (usize, usize) {
        let (p, q) = self.content();
        (
            p.values().map(Vec::len).sum(),
            q.values().map(Vec::len).sum(),
        )
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        let (p, q) = self.pool.lock().unwrap().content();
        let raws = self.raws.lock().unwrap();
        let conv = |m: BTreeMap<Address, Vec<Arc<xone_builder::txpool::PoolTx>>>| {
            m.into_iter()
                .map(|(a, v)| {
                    (
                        a,
                        v.iter()
                            .filter_map(|t| raws.get(&t.hash).cloned())
                            .collect(),
                    )
                })
                .collect()
        };
        (conv(p), conv(q))
    }
    fn add_raw(&self, raw: &[u8]) -> Result<B256, String> {
        let r = self
            .pool
            .lock()
            .unwrap()
            .add_raw(&*self.env, NOW, &[raw])
            .remove(0);
        r.map_err(|e| e.to_string())?;
        let h = keccak256(raw);
        self.raws
            .lock()
            .unwrap()
            .insert(h, Bytes::copy_from_slice(raw));
        Ok(h)
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(1u64)
    }
}

/// Blocks `0..=P`; block `P` holds `txs` with `receipts`.
struct Chain {
    spec: ChainSpec,
    headers: Vec<Header>,
    txs: Vec<Bytes>,
    receipts: Vec<Bytes>,
}

impl ChainApi for Chain {
    fn spec(&self) -> &ChainSpec {
        &self.spec
    }
    fn head(&self) -> (u64, B256) {
        (P, self.headers[usize::try_from(P).unwrap()].hash())
    }
    fn hash_by_number(&self, n: u64) -> Option<B256> {
        self.headers.get(usize::try_from(n).ok()?).map(Header::hash)
    }
    fn block(&self, hash: B256) -> Option<BlockView> {
        let header = self.header(hash)?;
        let txs = if header.number == P {
            self.txs.clone()
        } else {
            vec![]
        };
        Some(BlockView {
            hash,
            header,
            txs,
            uncles: vec![],
            raw: Bytes::from_static(&[0xc0]),
            td: None,
            withdrawals: None,
        })
    }
    fn header(&self, hash: B256) -> Option<Header> {
        self.headers.iter().find(|h| h.hash() == hash).cloned()
    }
    fn receipts(&self, hash: B256) -> Option<Vec<Bytes>> {
        let h = self.header(hash)?;
        Some(if h.number == P {
            self.receipts.clone()
        } else {
            vec![]
        })
    }
    fn tx_location(&self, hash: B256) -> Option<(B256, u64)> {
        let i = self.txs.iter().position(|t| keccak256(t) == hash)?;
        Some((self.head().1, u64::try_from(i).unwrap()))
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

/// The state `env` at every block; calls and estimates run on the executor over it.
struct State {
    env: Arc<MemEnv>,
    headers: Vec<Header>,
}

impl State {
    fn at(&self, block: B256) -> Result<&Header, RpcError> {
        self.headers
            .iter()
            .find(|h| h.hash() == block)
            .ok_or_else(|| RpcError::server("unknown block"))
    }
}

impl StateApi for State {
    fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        f(&*self.env);
        Ok(())
    }
    fn code(&self, _: B256) -> Option<Bytes> {
        None
    }
    fn call(&self, block: B256, req: &CallRequest, c: &AtomicBool) -> Result<CallOutput, RpcError> {
        xone_rpc::exec::call(&spec(), &*self.env, self.at(block)?, &*self.env, req, c)
    }
    fn estimate_gas(
        &self,
        block: B256,
        req: &CallRequest,
        c: &AtomicBool,
    ) -> Result<u64, RpcError> {
        xone_rpc::exec::estimate_gas(&spec(), &*self.env, self.at(block)?, &*self.env, req, 0, c)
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

struct Net;
impl NetApi for Net {
    fn client_version(&self) -> String {
        "xone/test".into()
    }
    fn network_id(&self) -> u64 {
        CHAIN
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
            network: CHAIN,
            genesis: B256::ZERO,
            head: B256::ZERO,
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

struct Node {
    rpc: Arc<Rpc>,
    pool: Arc<RealPool>,
    header: Header,
    a: Key,
    b: Key,
    c: Key,
    /// Block `P`: mode 0 of `a`, type 2 of `c`, mode 1 of `a` (registered earlier in the block), mode 1 of `b`.
    txs: Vec<Vec<u8>>,
}

/// The node with its pool head at `pool_head`.
fn node(pool_head: u64) -> Node {
    let (a, b, c) = (key(1), key(2), key(3));
    let spec = spec();
    let env = Arc::new(world(&a, &b, &c));
    let mut hs = headers(&spec);
    let txs = vec![
        pq(&a, 0, MODE_REGISTER, MODE0_GAS),
        type2(&c, 0),
        pq(&a, 1, MODE_HYBRID, MODE1_GAS),
        pq(&b, 0, MODE_HYBRID, MODE1_GAS),
    ];
    let p = usize::try_from(P).unwrap();
    let body = Body {
        transactions: txs.iter().cloned().map(Bytes::from).collect(),
        uncles: vec![],
        withdrawals: None,
    };
    let out = execute_unsealed(
        &spec,
        &*env,
        &hs[p],
        Address::ZERO,
        &body,
        &hs[p - 1],
        &*env,
    )
    .unwrap();
    assert!(out.receipts.iter().all(|r| r.success), "{:?}", out.receipts);
    hs[p].receipt_root = out.receipt_root;
    hs[p].gas_used = out.gas_used;
    let chain = Chain {
        spec,
        headers: hs.clone(),
        txs: body.transactions.clone(),
        receipts: out.receipt_encodings.clone(),
    };
    let pool = Arc::new(RealPool::new(pool_head, env.clone()));
    let rpc = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(State {
                env,
                headers: hs.clone(),
            }),
            pool: pool.clone(),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Node {
        rpc,
        pool,
        header: hs[p].clone(),
        a,
        b,
        c,
        txs,
    }
}

fn ask(n: &Node, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    serde_json::from_slice(&n.rpc.handle_bytes(body.to_string().as_bytes()).unwrap()).unwrap()
}

fn ok(n: &Node, method: &str, params: Value) -> Value {
    let r = ask(n, method, params);
    assert!(r.get("error").is_none(), "{method}: {r}");
    r["result"].clone()
}

fn err(n: &Node, method: &str, params: Value) -> String {
    let r = ask(n, method, params);
    r["error"]["message"]
        .as_str()
        .unwrap_or_else(|| panic!("{method}: no error in {r}"))
        .to_owned()
}

fn x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn h(raw: &[u8]) -> String {
    format!("{:#x}", keccak256(raw))
}

/// `keccak256(sender || keccak256(preimage))` from the field definition, not the RPC's code.
fn payload_id(raw: &[u8], sender: Address) -> String {
    let t = PqTx::decode(raw).unwrap();
    let mut m = sender.to_vec();
    m.extend_from_slice(keccak256(t.preimage()).as_slice());
    format!("{:#x}", keccak256(m))
}

fn q(n: u64) -> Value {
    Value::String(format!("{n:#x}"))
}

/// The PQ fields and the missing signature fields of a `0x50` object `v` for `raw` from `from`.
fn assert_pq_object(v: &Value, raw: &[u8], from: Address) {
    let t = PqTx::decode(raw).unwrap();
    assert_eq!(v["type"], "0x50", "{v}");
    assert_eq!(v["hash"], h(raw));
    assert_eq!(v["from"], format!("{from:#x}"));
    assert_eq!(v["nonce"], q(t.nonce));
    assert_eq!(v["gas"], q(t.gas));
    assert_eq!(v["chainId"], q(CHAIN));
    assert_eq!(v["maxFeePerGas"], format!("{:#x}", t.max_fee));
    assert_eq!(v["maxPriorityFeePerGas"], "0x1");
    assert_eq!(v["accessList"], json!([]));
    assert_eq!(v["mode"], q(u64::from(t.mode)));
    assert_eq!(v["pqAlg"], "0x2");
    assert_eq!(v["pqPublicKey"], x(&t.pq_public_key));
    assert_eq!(v["auth"], x(&t.auth));
    assert_eq!(v["auth"].as_str().unwrap().len(), 2 + 2 * (65 + 3_309));
    assert_eq!(v["payloadId"], payload_id(raw, from));
    for k in ["v", "r", "s", "yParity"] {
        assert!(v.get(k).is_none(), "{k} in {v}");
    }
}

#[test]
fn before_pq_tx_block_a_0x50_is_an_unknown_type() {
    let n = node(P - 2);
    let raw = pq(&n.a, 0, MODE_REGISTER, MODE0_GAS);
    let e = err(&n, "eth_sendRawTransaction", json!([x(&raw)]));
    assert_eq!(
        e,
        "transaction type not supported: type 80 rejected, pool not yet at pqTxBlock"
    );
    assert_eq!(n.pool.status(), (0, 0));
}

#[test]
fn each_refusal_of_a_sent_0x50_has_its_own_text() {
    let n = node(P - 1);
    let send = |raw: Vec<u8>| err(&n, "eth_sendRawTransaction", json!([x(&raw)]));
    // the RPC's own check of a special receiver, before the pool
    let sign = sign_with(
        &n.a,
        unsigned(
            &n.a,
            0,
            MODE_REGISTER,
            Address::with_last_byte(0x89),
            MODE0_GAS,
        ),
        9,
    );
    assert_eq!(
        send(sign.encode()),
        "don't allow transaction sent to BlockSigners & RandomizeSMC smart contract via API"
    );
    assert_eq!(
        send(pq(&n.a, 0, MODE_REGISTER, MODE0_GAS - 1)),
        format!(
            "intrinsic gas too low: gas {}, minimum needed {MODE0_GAS}",
            MODE0_GAS - 1
        )
    );
    let mut other = unsigned(&n.a, 0, MODE_REGISTER, TO, MODE0_GAS);
    other.chain_id = CHAIN + 1;
    assert!(
        send(sign_with(&n.a, other, 9).encode()).starts_with("invalid sender: "),
        "chain id"
    );
    assert!(
        send(pq(&n.a, 0, MODE_HYBRID, MODE1_GAS)).starts_with("type 0x50 registry: "),
        "mode 1 of an unregistered account"
    );
    assert!(
        send(pq(&n.b, 0, MODE_REGISTER, MODE0_GAS)).starts_with("type 0x50 registry: "),
        "mode 0 of a registered account"
    );
    let mut bad = sign_with(&n.b, unsigned(&n.b, 0, MODE_HYBRID, TO, MODE1_GAS), 9);
    let mut a = bad.auth.to_vec();
    a[100] ^= 1;
    bad.auth = a.into();
    assert!(
        send(bad.encode()).starts_with("invalid type 0x50 signature: "),
        "bad PQ signature"
    );
    // a longer value is a longer message to verify: more gas
    let mut poor = unsigned(&n.b, 0, MODE_HYBRID, TO, MODE1_GAS + 1_000);
    poor.value = U256::from(10u128.pow(25));
    assert_eq!(
        send(sign_with(&n.b, poor, 9).encode()),
        "insufficient funds for gas * price + value"
    );
    assert_eq!(n.pool.status(), (0, 0));
}

#[test]
fn a_sent_0x50_is_pending_and_reads_back_from_the_pool() {
    let n = node(P - 1);
    // one gas more than the block's transactions: other hashes, not in block `P`
    let mode0 = pq(&n.a, 0, MODE_REGISTER, MODE0_GAS + 1);
    let mode1 = pq(&n.b, 0, MODE_HYBRID, MODE1_GAS + 1);
    for raw in [&mode0, &mode1] {
        assert_eq!(ok(&n, "eth_sendRawTransaction", json!([x(raw)])), h(raw));
    }
    assert_eq!(n.pool.status(), (2, 0));
    let v = ok(&n, "eth_getTransactionByHash", json!([h(&mode0)]));
    assert_pq_object(&v, &mode0, n.a.from);
    assert_eq!(v["blockHash"], Value::Null);
    assert_eq!(v["gasPrice"], format!("{FEE:#x}"));
    let content = ok(&n, "txpool_content", json!([]));
    let mine = &content["pending"][format!("{:#x}", n.b.from)]["0"];
    assert_pq_object(mine, &mode1, n.b.from);
}

#[test]
fn a_block_with_0x50s_and_a_type_2_reads_back_through_every_method() {
    let n = node(P - 1);
    let senders = [n.a.from, n.c.from, n.a.from, n.b.from];
    let block_hash = format!("{:#x}", n.header.hash());
    let base = n.header.base_fee.unwrap();
    let effective = format!("{:#x}", (U256::from(1) + base).min(U256::from(FEE)));
    let full = ok(&n, "eth_getBlockByNumber", json!([q(P), true]));
    assert_eq!(
        full,
        ok(&n, "eth_getBlockByHash", json!([block_hash, true]))
    );
    let listed = full["transactions"].as_array().unwrap();
    assert_eq!(listed.len(), 4);
    for (i, raw) in n.txs.iter().enumerate() {
        let by_hash = ok(&n, "eth_getTransactionByHash", json!([h(raw)]));
        assert_eq!(by_hash, listed[i]);
        assert_eq!(
            by_hash,
            ok(
                &n,
                "eth_getTransactionByBlockNumberAndIndex",
                json!([q(P), q(u64::try_from(i).unwrap())])
            )
        );
        assert_eq!(
            by_hash,
            ok(
                &n,
                "eth_getTransactionByBlockHashAndIndex",
                json!([block_hash, q(u64::try_from(i).unwrap())])
            )
        );
        assert_eq!(by_hash["blockHash"], block_hash);
        assert_eq!(by_hash["gasPrice"], effective, "{by_hash}");
        if i == 1 {
            assert_eq!(by_hash["type"], "0x2");
            assert!(by_hash.get("v").is_some() && by_hash.get("yParity").is_some());
            assert!(by_hash.get("auth").is_none() && by_hash.get("payloadId").is_none());
        } else {
            assert_pq_object(&by_hash, raw, senders[i]);
        }
    }
    // receipts: the type, the block's gas, the price and the payload id, the same in both methods
    let all = ok(&n, "eth_getBlockReceipts", json!([q(P)]));
    let gas = [MODE0_GAS, 21_000, MODE1_GAS, MODE1_GAS];
    let mut encodings = vec![];
    let mut cumulative = 0;
    for (i, raw) in n.txs.iter().enumerate() {
        let r = ok(&n, "eth_getTransactionReceipt", json!([h(raw)]));
        assert_eq!(r, all[i]);
        assert_eq!(r["status"], "0x1");
        assert_eq!(r["gasUsed"], q(gas[i]), "{r}");
        cumulative += gas[i];
        assert_eq!(r["cumulativeGasUsed"], q(cumulative));
        assert_eq!(r["effectiveGasPrice"], effective);
        assert_eq!(r["logs"], json!([]));
        assert_eq!(r["from"], format!("{:#x}", senders[i]));
        if i == 1 {
            assert_eq!(r["type"], "0x2");
            assert!(r.get("payloadId").is_none());
        } else {
            assert_eq!(r["type"], "0x50");
            assert_eq!(r["payloadId"], payload_id(raw, senders[i]));
        }
        // the consensus encoding again, from the JSON only: type || rlp([status, cumulative, bloom, logs])
        let bloom = hex::decode(r["logsBloom"].as_str().unwrap()).unwrap();
        let fields: [&dyn alloy_rlp::Encodable; 4] = [
            &1u8,
            &cumulative,
            &bloom.as_slice(),
            &Vec::<alloy_primitives::Log>::new(),
        ];
        let mut e = vec![u8::from_str_radix(&r["type"].as_str().unwrap()[2..], 16).unwrap()];
        alloy_rlp::encode_list::<_, dyn alloy_rlp::Encodable>(&fields, &mut e);
        encodings.push(e);
    }
    assert_eq!(
        alloy_trie::root::ordered_trie_root_encoded(&encodings),
        n.header.receipt_root,
        "the RPC receipts give the header's receipts root"
    );
}

#[test]
fn the_payload_id_holds_across_re_signing_and_differs_by_sender() {
    let n = node(P - 1);
    let t = unsigned(&n.b, 0, MODE_HYBRID, TO, MODE1_GAS);
    let one = sign_with(&n.b, t.clone(), 9).encode();
    let two = sign_with(&n.b, t, 10).encode();
    assert_ne!(one, two, "hedged: two envelopes");
    // `one` is in block `P`; `two` is read as the pool would serve it
    let first = ok(&n, "eth_getTransactionByHash", json!([h(&one)]));
    let render = |raw: &[u8]| xone_rpc::json::tx_json(raw, CHAIN, None).unwrap();
    assert_eq!(first["payloadId"], render(&one)["payloadId"]);
    assert_ne!(render(&one)["hash"], render(&two)["hash"]);
    assert_eq!(render(&one)["payloadId"], render(&two)["payloadId"]);
    // the same fields from another sender: another id
    let third = sign_with(&n.a, unsigned(&n.a, 0, MODE_HYBRID, TO, MODE1_GAS), 9).encode();
    assert_ne!(render(&third)["payloadId"], render(&one)["payloadId"]);
}

#[test]
fn estimate_gas_and_call_charge_the_pq_gas() {
    let n = node(P - 1);
    let call = |from: Address, mode: Option<u64>, gas: Option<u64>| {
        let mut o = json!({
            "from": format!("{from:#x}"),
            "to": format!("{TO:#x}"),
            "value": "0x5",
            "maxFeePerGas": format!("{FEE:#x}"),
            "maxPriorityFeePerGas": "0x1",
        });
        if let Some(m) = mode {
            o["type"] = json!("0x50");
            o["mode"] = q(m);
            o["pqAlg"] = json!("0x2");
        }
        if let Some(g) = gas {
            o["gas"] = q(g);
        }
        o
    };
    let num = |v: Value| u64::from_str_radix(&v.as_str().unwrap()[2..], 16).unwrap();
    // a type 2 transfer, then the same as a 0x50: the PQ gas is on top, within the estimator's
    // 1.5 % (the exact search is `xone-executor` `pq_tx_call.rs`)
    assert_eq!(
        num(ok(
            &n,
            "eth_estimateGas",
            json!([call(n.b.from, None, None), "latest"])
        )),
        21_000
    );
    for (who, mode, want) in [(n.b.from, 1, MODE1_GAS), (n.a.from, 0, MODE0_GAS)] {
        let got = num(ok(
            &n,
            "eth_estimateGas",
            json!([call(who, Some(mode), None), "latest"]),
        ));
        assert!(
            got >= want && got <= want + want * 15 / 1000,
            "mode {mode}: {got} for {want}"
        );
    }
    // `eth_call` with one gas less than the block charges is refused as the pool refuses it
    let e = err(
        &n,
        "eth_call",
        json!([call(n.b.from, Some(1), Some(MODE1_GAS - 1)), "latest"]),
    );
    assert!(e.contains("intrinsic gas too low"), "{e}");
    ok(
        &n,
        "eth_call",
        json!([call(n.b.from, Some(1), Some(MODE1_GAS)), "latest"]),
    );
    // a 0x50 call at a block before the row is refused; so is a call object that names no mode
    let e = err(
        &n,
        "eth_estimateGas",
        json!([call(n.b.from, Some(1), None), q(P - 1)]),
    );
    assert!(e.contains("type 0x50 is not active at this block"), "{e}");
    let mut no_mode = call(n.b.from, Some(1), None);
    no_mode.as_object_mut().unwrap().remove("mode");
    assert_eq!(
        err(&n, "eth_estimateGas", json!([no_mode, "latest"])),
        "invalid argument 0: a type 0x50 call needs mode (0 or 1)"
    );
}

#[test]
fn the_pq_views_show_the_row_and_the_registry() {
    let n = node(P - 1);
    assert_eq!(
        ok(&n, "XDPoS_getPqSchedule", json!([])),
        json!({
            "chainId": q(CHAIN),
            "pqBlock": "0x1",
            "pqConsensusBlock": null,
            "pqBackupSwitchBlock": null,
            "pqStrictBlock": null,
            "pqTxBlock": q(P),
            "pqFixedVerifyBlock": null,
            "pqDevnetBuild": true,
            "head": q(P),
            "pqTxActiveNext": true,
        })
    );
    assert_eq!(
        ok(
            &n,
            "eth_getPqAccount",
            json!([format!("{:#x}", n.b.from), "latest"])
        ),
        json!({
            "address": format!("{:#x}", n.b.from),
            "state": "hybrid",
            "pqAlg": "0x2",
            "pqPublicKey": x(&n.b.pk),
        })
    );
    assert_eq!(
        ok(&n, "eth_getPqAccount", json!([format!("{:#x}", n.c.from)]))["state"],
        "classical"
    );
}
