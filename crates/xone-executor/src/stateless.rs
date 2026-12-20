//! Stateless execution from a geth witness: geth `core.ExecuteStateless` behind
//! `engine_executeStatelessPayloadV*`. The block runs on a state that holds only the witness:
//! trie nodes by hash, contract codes and ancestor headers (`stateless.ExtWitness`, the encoding
//! `newPayloadWithWitness*` answers). Nothing is read from or written to the node's stores.
//!
//! The witness nodes are served by hash as [`NodeRows`], so reads and the post-state root go through the persisted [`Trie`] /
//! [`StateTrie`] code the node uses. That code checks each node it loads against its parent's
//! hash, so a forged node is refused, and a node the witness lacks fails the run rather than
//! reading as an empty account.

use crate::witness::XdposInputs;
use crate::{execute_unsealed, BlockOutcome, Env, ExecError};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use alloy_trie::EMPTY_ROOT_HASH;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use xone_chainspec::ChainSpec;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_consensus::verify::Body;
use xone_primitives::{Header, WideBalance};
use xone_state::mpt::{ACCOUNT_PREFIX, STORAGE_PREFIX};
use xone_state::{Account, Missing, NodeRows, StateDiff, StateRead, StateTrie, Trie};

/// geth `stateless.ExtWitness`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtWitness {
    /// Oldest first; the newest is the parent of the block.
    pub headers: Vec<Header>,
    pub codes: Vec<Bytes>,
    pub state: Vec<Bytes>,
    /// The XDPoS inputs of an XDC block (the `xdpos` object of `debug_executionWitness`). `None`
    /// under Ethereum rules, which read none.
    pub xdpos: Option<XdposInputs>,
}

impl ExtWitness {
    /// The `debug_executionWitness` answer (`state`, `codes`, `headers`, optional `xdpos`).
    /// `ethereum_layout` is the header layout of the chain the witness is of.
    pub fn from_rpc(v: &serde_json::Value, ethereum_layout: bool) -> Result<Self, String> {
        let list = |k: &str| -> Result<Vec<Bytes>, String> {
            let mut out = Vec::new();
            for x in v
                .get(k)
                .and_then(|x| x.as_array())
                .ok_or(format!("witness: no {k}"))?
            {
                let s = x.as_str().ok_or(format!("witness: bad {k}"))?;
                let hex = s.strip_prefix("0x").unwrap_or(s);
                out.push(Bytes::from(
                    alloy_primitives::hex::decode(hex).map_err(|e| format!("witness: {e}"))?,
                ));
            }
            Ok(out)
        };
        let layout = if ethereum_layout {
            xone_primitives::HeaderLayout::Ethereum
        } else {
            xone_primitives::HeaderLayout::Xdc
        };
        // geth-XDC answers `headers` as JSON header objects, geth as hex RLP strings.
        let mut headers = Vec::new();
        for x in v
            .get("headers")
            .and_then(|x| x.as_array())
            .ok_or("witness: no headers")?
        {
            headers.push(if x.is_object() {
                header_from_object(x, layout)?
            } else {
                let s = x.as_str().ok_or("witness: bad headers")?;
                let raw = alloy_primitives::hex::decode(s.strip_prefix("0x").unwrap_or(s))
                    .map_err(|e| format!("witness: {e}"))?;
                Header::decode_as(&mut &raw[..], layout).map_err(|e| format!("witness: {e}"))?
            });
        }
        headers.reverse();
        let xdpos = v
            .get("xdpos")
            .map(XdposInputs::from_value)
            .transpose()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            headers,
            codes: list("codes")?,
            state: list("state")?,
            xdpos,
        })
    }
}

/// A header from the JSON object of `eth_getBlockByNumber` (geth `Header.UnmarshalJSON` keys, XDC
/// `validators`/`validator`/`penalties` included). The `hash` the object names, when present,
/// must be the hash of the decoded header.
fn header_from_object(
    v: &serde_json::Value,
    layout: xone_primitives::HeaderLayout,
) -> Result<Header, String> {
    use alloy_primitives::U64;
    fn get<T: serde::de::DeserializeOwned>(
        v: &serde_json::Value,
        k: &str,
    ) -> Result<Option<T>, String> {
        v.get(k)
            .filter(|x| !x.is_null())
            .map(|x| serde_json::from_value(x.clone()))
            .transpose()
            .map_err(|e| format!("witness: header {k}: {e}"))
    }
    fn req<T: serde::de::DeserializeOwned>(v: &serde_json::Value, k: &str) -> Result<T, String> {
        get(v, k)?.ok_or(format!("witness: header lacks {k}"))
    }
    let qty = |k: &str| -> Result<u64, String> { Ok(req::<U64>(v, k)?.to()) };
    let optq = |k: &str| -> Result<Option<u64>, String> { Ok(get::<U64>(v, k)?.map(|x| x.to())) };
    // the XDC tail is required of an XDC header; an Ethereum header has none
    let xdc = |k: &str| -> Result<alloy_primitives::Bytes, String> {
        if layout == xone_primitives::HeaderLayout::Ethereum {
            Ok(alloy_primitives::Bytes::new())
        } else {
            req(v, k)
        }
    };
    let h = Header {
        parent_hash: req(v, "parentHash")?,
        uncle_hash: req(v, "sha3Uncles")?,
        coinbase: req(v, "miner")?,
        state_root: req(v, "stateRoot")?,
        tx_root: req(v, "transactionsRoot")?,
        receipt_root: req(v, "receiptsRoot")?,
        bloom: req(v, "logsBloom")?,
        difficulty: req(v, "difficulty")?,
        number: qty("number")?,
        gas_limit: qty("gasLimit")?,
        gas_used: qty("gasUsed")?,
        timestamp: qty("timestamp")?,
        extra_data: req(v, "extraData")?,
        mix_digest: req(v, "mixHash")?,
        nonce: xone_primitives::BlockNonce(req(v, "nonce")?),
        validators: xdc("validators")?,
        validator: xdc("validator")?,
        penalties: xdc("penalties")?,
        base_fee: get(v, "baseFeePerGas")?,
        withdrawals_hash: get(v, "withdrawalsRoot")?,
        blob_gas_used: optq("blobGasUsed")?,
        excess_blob_gas: optq("excessBlobGas")?,
        parent_beacon_root: get(v, "parentBeaconBlockRoot")?,
        requests_hash: get(v, "requestsHash")?,
        block_access_list_hash: get(v, "blockAccessListHash")?,
        slot_number: optq("slotNumber")?,
        layout,
        ..Header::default()
    };
    if let Some(named) = get::<B256>(v, "hash")? {
        if named != h.hash() {
            return Err(format!(
                "witness: header {} hash {named} is not the hash {} of its fields",
                h.number,
                h.hash()
            ));
        }
    }
    Ok(h)
}

/// RLP `[[header..], [code..], [node..]]`, headers in the Ethereum layout.
pub fn decode(raw: &[u8]) -> Result<ExtWitness, String> {
    let e = |e: alloy_rlp::Error| format!("witness: {e}");
    let mut buf = raw;
    let outer = alloy_rlp::Header::decode(&mut buf).map_err(e)?;
    if !outer.list || outer.payload_length != buf.len() {
        return Err("witness: not one RLP list".into());
    }
    let hl = alloy_rlp::Header::decode(&mut buf).map_err(e)?;
    if !hl.list || hl.payload_length > buf.len() {
        return Err("witness: headers are not a list".into());
    }
    let (mut hs, rest) = buf.split_at(hl.payload_length);
    let mut headers = Vec::new();
    while !hs.is_empty() {
        headers
            .push(Header::decode_as(&mut hs, xone_primitives::HeaderLayout::Ethereum).map_err(e)?);
    }
    buf = rest;
    let codes = Vec::<Bytes>::decode(&mut buf).map_err(e)?;
    let state = Vec::<Bytes>::decode(&mut buf).map_err(e)?;
    if !buf.is_empty() {
        return Err("witness: trailing bytes".into());
    }
    Ok(ExtWitness {
        headers,
        codes,
        state,
        xdpos: None,
    })
}

/// The witness nodes by hash. The trie asks for each node by the hash its parent names and
/// checks it, so a node shared by many positions (or many storage tries) is stored and read once:
/// no walk places it per position.
struct Rows(HashMap<B256, Bytes>);

impl NodeRows for Rows {
    fn node(&self, _key: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn node_by_hash(&self, hash: B256) -> Option<Vec<u8>> {
        self.0.get(&hash).map(|b| b.to_vec())
    }
}

fn storage_prefix(hashed: B256) -> Vec<u8> {
    let mut p = Vec::with_capacity(33);
    p.push(STORAGE_PREFIX);
    p.extend_from_slice(hashed.as_slice());
    p
}

/// What a stateless run found missing, read from the message of its error (the wording is
/// `View`'s below). A prover that builds a witness from `eth_getProof` fetches what is named and
/// runs again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Miss {
    Account(Address),
    Slot(Address, B256),
    Code(B256),
    /// A header of this number is needed (`BLOCKHASH`).
    Header(u64),
    /// A trie node that no key names: the post-state root needs a node that a deletion exposes.
    PostState,
    /// XDPoS inputs (masternodes, standby pool, burn, header facts, sign transactions).
    Xdpos(String),
}

impl Miss {
    /// `e` is the error of [`execute`]; `None` when it is not a missing-witness error.
    pub fn parse(e: &str) -> Option<Self> {
        let m = e.strip_prefix("missing witness data: ")?;
        if let Some(a) = m.strip_prefix("trie node on the path of account ") {
            return a.parse().ok().map(Miss::Account);
        }
        if let Some(r) = m.strip_prefix("trie node on the path of slot ") {
            let (slot, addr) = r.split_once(" of ")?;
            return Some(Miss::Slot(addr.parse().ok()?, slot.parse().ok()?));
        }
        if let Some(h) = m.strip_prefix("code ") {
            return h.parse().ok().map(Miss::Code);
        }
        if let Some(n) = m.strip_prefix("header of block ") {
            return n.parse().ok().map(Miss::Header);
        }
        if m == "trie node needed for the post-state root" {
            return Some(Miss::PostState);
        }
        Some(Miss::Xdpos(m.to_owned()))
    }
}

/// The parent state as the witness gives it, and the ancestors for `BLOCKHASH`.
struct View {
    rows: Arc<Rows>,
    root: B256,
    accounts: RefCell<Trie>,
    storage: RefCell<HashMap<Address, Trie>>,
    codes: HashMap<B256, Bytes>,
    hashes: BTreeMap<u64, B256>,
    xdpos: Option<XdposInputs>,
    missing: RefCell<Option<String>>,
}

impl View {
    fn new(w: &ExtWitness, root: B256, hashes: BTreeMap<u64, B256>) -> Self {
        let rows = Arc::new(Rows(
            w.state.iter().map(|n| (keccak256(n), n.clone())).collect(),
        ));
        View {
            accounts: RefCell::new(Trie::persisted(rows.clone(), vec![ACCOUNT_PREFIX], root)),
            rows,
            root,
            storage: RefCell::new(HashMap::new()),
            codes: w.codes.iter().map(|c| (keccak256(c), c.clone())).collect(),
            hashes,
            xdpos: w.xdpos.clone(),
            missing: RefCell::new(None),
        }
    }
    fn miss(&self, what: String) {
        let mut m = self.missing.borrow_mut();
        if m.is_none() {
            *m = Some(what);
        }
    }
}

impl BlockReader for View {
    fn header(&self, hash: B256, _: u64) -> Option<HeaderView> {
        let x = self.xdpos.as_ref()?;
        let v = x.headers.get(&hash).copied();
        if v.is_none() {
            self.miss(format!("header facts of {hash}"));
        }
        v.flatten()
    }
    fn sign_txs(&self, hash: B256, _: u64) -> Option<Vec<SignTx>> {
        let x = self.xdpos.as_ref()?;
        let v = x.signs.get(&hash).cloned();
        if v.is_none() {
            self.miss(format!("sign transactions of {hash}"));
        }
        v.flatten()
    }
}

impl StateRead for View {
    /// A witness lacks nodes that execution never reads (an empty block never touches the author),
    /// so a read-ahead of them must not fail the block.
    fn read_ahead(&self) -> bool {
        false
    }
    fn account(&self, address: Address) -> Option<Account> {
        let mut t = self.accounts.borrow_mut();
        let raw = t.get(keccak256(address));
        if t.failed() {
            self.miss(format!("trie node on the path of account {address}"));
            return None;
        }
        raw.and_then(|r| alloy_rlp::decode_exact(&r).ok())
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        let Some(acc) = self.account(address) else {
            return U256::ZERO;
        };
        if acc.storage_root == EMPTY_ROOT_HASH {
            return U256::ZERO;
        }
        let mut tries = self.storage.borrow_mut();
        let rows: Arc<dyn NodeRows> = self.rows.clone();
        let t = tries.entry(address).or_insert_with(|| {
            Trie::persisted(rows, storage_prefix(keccak256(address)), acc.storage_root)
        });
        let raw = t.get(keccak256(slot));
        if t.failed() {
            self.miss(format!("trie node on the path of slot {slot} of {address}"));
            return U256::ZERO;
        }
        raw.and_then(|r| alloy_rlp::decode_exact::<U256>(&r).ok())
            .unwrap_or(U256::ZERO)
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        let mut t = StateTrie::persisted(self.rows.clone(), self.root);
        let h = diff.hashed();
        let (root, _) = t.apply_with(&h.accounts, &h.storage, &h.wiped);
        if t.failed() {
            self.miss("trie node needed for the post-state root".into());
            return Err(Missing::ReadFailed);
        }
        Ok(root)
    }
}

impl Env for View {
    fn hash_of(&self, number: u64) -> Option<B256> {
        let h = self.hashes.get(&number).copied();
        if h.is_none() {
            self.miss(format!("header of block {number}"));
        }
        h
    }
    fn masternodes_at(&self, n: u64) -> Option<Vec<Address>> {
        let x = self.xdpos.as_ref()?;
        let v = x.masternodes.get(&n).cloned();
        if v.is_none() {
            self.miss(format!("masternodes at {n}"));
        }
        v.flatten()
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        let Some(x) = &self.xdpos else {
            return Vec::new();
        };
        x.wide.iter().map(|(a, b)| (*a, b.clone())).collect()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        let c = self.codes.get(&hash).cloned();
        if c.is_none() {
            self.miss(format!("code {hash}"));
        }
        c
    }
    fn standby_pool(&self, n: u64) -> Option<Vec<Address>> {
        let x = self.xdpos.as_ref()?;
        let v = x.standbys.get(&n).cloned();
        if v.is_none() {
            self.miss(format!("standby pool at {n}"));
        }
        v.flatten()
    }
    fn burn(&self, n: u64) -> Option<U256> {
        let x = self.xdpos.as_ref()?;
        let v = x.burns.get(&n).copied();
        if v.is_none() {
            self.miss(format!("burn of block {n}"));
        }
        v.flatten()
    }
}

/// geth `ExecuteStateless`: run `header`/`body` on the witness and check what geth's stateless
/// `ValidateState` checks (gas used, bloom, the requests hash). The state and receipts roots are
/// returned for the caller to compare, not checked against the header.
pub fn execute(
    spec: &ChainSpec,
    header: &Header,
    body: &Body,
    w: &ExtWitness,
) -> Result<BlockOutcome, String> {
    let mut headers: Vec<&Header> = w.headers.iter().collect();
    headers.sort_by_key(|h| std::cmp::Reverse(h.number));
    let parent = *headers
        .first()
        .ok_or("witness must contain at least one header")?;
    if parent.hash() != header.parent_hash {
        return Err(format!(
            "witness parent {} is not the block's parent {}",
            parent.hash(),
            header.parent_hash
        ));
    }
    // BLOCKHASH: the chain of witness headers that links back from the parent
    let by_hash: HashMap<B256, &Header> = headers.iter().map(|h| (h.hash(), *h)).collect();
    let mut hashes = BTreeMap::new();
    let mut cur = Some(parent);
    while let Some(h) = cur {
        hashes.insert(h.number, h.hash());
        cur = by_hash.get(&h.parent_hash).copied();
    }
    let view = View::new(w, parent.state_root, hashes);
    // the EVM coinbase is the block's creator: the seal signer on XDC, the coinbase on Ethereum
    // (the coinbase field when the seal does not recover; the roots then show the difference)
    let author = xone_evm::fees::block_author(spec, header).unwrap_or(header.coinbase);
    let out = execute_unsealed(spec, &view, header, author, body, parent, &view);
    if let Some(m) = view.missing.into_inner() {
        return Err(format!("missing witness data: {m}"));
    }
    let out = out.map_err(|e: ExecError| e.to_string())?;
    if out.gas_used != header.gas_used {
        return Err(format!(
            "invalid gas used (remote: {} local: {})",
            header.gas_used, out.gas_used
        ));
    }
    if out.bloom != header.bloom {
        return Err("invalid bloom (remote vs local)".into());
    }
    if header.block_access_list_hash.is_some() && out.bal_hash != header.block_access_list_hash {
        return Err("invalid block access list hash (remote vs local)".into());
    }
    if let Some(r) = &out.requests {
        let got = crate::requests::requests_hash(r);
        if Some(got) != header.requests_hash {
            return Err(format!(
                "invalid requests hash (remote: {:?} local: {got})",
                header.requests_hash
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use xone_state::{trie::root_after, FlatRead, FlatWrite, MemFlat};

    #[derive(Default)]
    struct MapRows(Mutex<HashMap<Vec<u8>, Vec<u8>>>);
    impl NodeRows for MapRows {
        fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.0.lock().unwrap().get(key).cloned()
        }
    }

    /// A witness whose nodes form a DAG (each branch names one child 16 times, eight levels:
    /// 16^8 positions from 9 nodes) loads in time linear in its size, and reads find each node by
    /// hash. A walk that placed every node per position never finished.
    #[test]
    fn a_dag_witness_is_read_by_hash_not_walked_per_position() {
        use alloy_rlp::Encodable;
        let list = |payload: Vec<u8>| {
            let mut out = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: payload.len(),
            }
            .encode(&mut out);
            out.extend(payload);
            Bytes::from(out)
        };
        let mut leaf = Vec::new();
        [&[0x20u8][..], &[0u8; 28]]
            .concat()
            .as_slice()
            .encode(&mut leaf);
        [1u8; 32].as_slice().encode(&mut leaf);
        let mut state = vec![list(leaf)];
        for _ in 0..8 {
            let child = keccak256(state.last().unwrap());
            let mut br = Vec::new();
            for _ in 0..16 {
                child.encode(&mut br);
            }
            br.push(alloy_rlp::EMPTY_STRING_CODE);
            state.push(list(br));
        }
        let root = keccak256(state.last().unwrap());
        let w = ExtWitness {
            headers: vec![],
            codes: vec![],
            state,
            xdpos: None,
        };
        let t = std::time::Instant::now();
        let view = View::new(&w, root, BTreeMap::new());
        assert_eq!(view.account(Address::ZERO), None);
        assert!(
            view.missing.borrow().is_none(),
            "every node on the path is found by hash"
        );
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 24,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        /// A witness DAG of any depth, any set of branch slots naming the one child, loads in
        /// bounded time and any account lookup finds every node on its path by hash.
        #[test]
        fn a_generated_dag_witness_is_read_by_hash(
            depth in 1usize..=8,
            slots in proptest::collection::btree_set(0usize..16, 2..=16),
            addr in proptest::prelude::any::<[u8; 20]>(),
        ) {
            use alloy_rlp::Encodable;
            let list = |payload: Vec<u8>| {
                let mut out = Vec::new();
                alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
                out.extend(payload);
                Bytes::from(out)
            };
            let mut leaf = Vec::new();
            [&[0x20u8][..], &[0u8; 28]].concat().as_slice().encode(&mut leaf);
            [1u8; 32].as_slice().encode(&mut leaf);
            let mut state = vec![list(leaf)];
            for _ in 0..depth {
                let child = keccak256(state.last().unwrap());
                let mut br = Vec::new();
                for i in 0..16 {
                    if slots.contains(&i) {
                        child.encode(&mut br);
                    } else {
                        br.push(alloy_rlp::EMPTY_STRING_CODE);
                    }
                }
                br.push(alloy_rlp::EMPTY_STRING_CODE);
                state.push(list(br));
            }
            let root = keccak256(state.last().unwrap());
            let w = ExtWitness { headers: vec![], codes: vec![], state, xdpos: None };
            let t = std::time::Instant::now();
            let view = View::new(&w, root, BTreeMap::new());
            let _ = view.account(Address::from(addr));
            proptest::prop_assert!(view.missing.borrow().is_none());
            proptest::prop_assert!(t.elapsed() < std::time::Duration::from_secs(2));
        }
    }

    fn spec() -> ChainSpec {
        ChainSpec::from_ethereum_genesis_json(
            &serde_json::json!({
                "config": {"chainId": 31337, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
                    "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0,
                    "petersburgBlock": 0, "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0,
                    "mergeNetsplitBlock": 0, "terminalTotalDifficulty": 0, "shanghaiTime": 0},
                "nonce": "0x0", "timestamp": "0x0", "mixHash": format!("0x{}", "00".repeat(32)),
                "coinbase": format!("0x{}", "00".repeat(20)),
                "gasLimit": "0x1c9c380", "difficulty": "0x0", "extraData": "0x",
                "baseFeePerGas": "0x3b9aca00", "alloc": {}
            })
            .to_string(),
        )
        .unwrap()
    }

    fn acc(i: u64) -> Account {
        Account {
            nonce: i,
            balance: WideBalance::from(U256::from(i * 1_000_000_007)),
            ..Account::default()
        }
    }

    fn withdrawal(address: Address, gwei: u64) -> Bytes {
        #[derive(alloy_rlp::RlpEncodable)]
        struct W {
            index: u64,
            validator: u64,
            address: Address,
            amount: u64,
        }
        Bytes::from(alloy_rlp::encode(W {
            index: 0,
            validator: 7,
            address,
            amount: gwei,
        }))
    }

    /// A parent state of 64 accounts (every eighth with storage), every node of it, and a block
    /// that pays one withdrawal to an existing account with storage and one to a new account.
    fn fixture() -> (MemFlat, Header, Header, Body, Vec<Bytes>) {
        let mut flat = MemFlat::default();
        let mut diff = StateDiff::default();
        for i in 1..=64u64 {
            let a = Address::with_last_byte(u8::try_from(i).unwrap());
            if i % 8 == 0 {
                for s in 1..4u64 {
                    let slot = B256::from(U256::from(s));
                    diff.storage.insert((a, slot), U256::from(s * i));
                    flat.set_slot(a, slot, U256::from(s * i));
                }
            }
            diff.accounts.insert(a, Some(acc(i)));
            flat.set_account(a, Some(acc(i)));
        }
        let rows = Arc::new(MapRows::default());
        let mut t = StateTrie::persisted(rows.clone(), EMPTY_ROOT_HASH);
        let h = diff.hashed();
        let (root, _) = t.apply_with(&h.accounts, &h.storage, &h.wiped);
        let nodes: Vec<Bytes> = t
            .collect()
            .put
            .into_iter()
            .map(|(_, v)| Bytes::from(v))
            .collect();
        assert_eq!(root, xone_state::trie::flat_root(&flat));
        let parent = Header {
            number: 30,
            state_root: root,
            gas_limit: 30_000_000,
            timestamp: 100,
            base_fee: Some(U256::from(1_000_000_000u64)),
            layout: xone_primitives::HeaderLayout::Ethereum,
            withdrawals_hash: Some(EMPTY_ROOT_HASH),
            ..Header::default()
        };
        let body = Body {
            transactions: vec![],
            uncles: vec![],
            withdrawals: Some(vec![
                withdrawal(Address::with_last_byte(8), 3),
                withdrawal(Address::repeat_byte(0xee), 9),
            ]),
        };
        let header = Header {
            parent_hash: parent.hash(),
            number: 11,
            gas_limit: 30_000_000,
            timestamp: 112,
            base_fee: Some(U256::from(875_000_000u64)),
            layout: xone_primitives::HeaderLayout::Ethereum,
            withdrawals_hash: Some(B256::ZERO),
            ..Header::default()
        };
        (flat, parent, header, body, nodes)
    }

    #[test]
    fn misses_are_read_back_from_the_error_text() {
        let a = Address::repeat_byte(0xab);
        let s = B256::repeat_byte(3);
        let e = |m: String| format!("missing witness data: {m}");
        assert_eq!(
            Miss::parse(&e(format!("trie node on the path of account {a}"))),
            Some(Miss::Account(a))
        );
        assert_eq!(
            Miss::parse(&e(format!("trie node on the path of slot {s} of {a}"))),
            Some(Miss::Slot(a, s))
        );
        assert_eq!(Miss::parse(&e(format!("code {s}"))), Some(Miss::Code(s)));
        assert_eq!(
            Miss::parse(&e("header of block 77".into())),
            Some(Miss::Header(77))
        );
        assert_eq!(
            Miss::parse(&e("trie node needed for the post-state root".into())),
            Some(Miss::PostState)
        );
        assert!(matches!(
            Miss::parse(&e("masternodes at 9".into())),
            Some(Miss::Xdpos(_))
        ));
        assert_eq!(Miss::parse("invalid gas used (remote: 1 local: 2)"), None);
    }

    /// A witness holds the paths of the keys the block reads, not the block author's when the
    /// block never reads it (geth-XDC pays the fees to the 0x88 owner, and an empty block pays
    /// nothing). The executor's read-ahead of the author must not make such a witness fail.
    #[test]
    fn a_witness_without_the_unread_author_path_runs() {
        let (flat, parent, mut header, mut body, nodes) = fixture();
        // only address 8 is paid: its path is all the block reads or writes
        body.withdrawals = Some(vec![withdrawal(Address::with_last_byte(8), 3)]);
        let paid = Address::with_last_byte(8);
        let author = Address::repeat_byte(0xcb);
        header.coinbase = author;
        let reads = |state: &[Bytes], a: Address| {
            let w = ExtWitness {
                state: state.to_vec(),
                ..Default::default()
            };
            let v = View::new(&w, parent.state_root, BTreeMap::new());
            let _ = v.account(a);
            let found = v.missing.borrow().is_none();
            found
        };
        // a node on the author's path that the paid account's path does not hold
        let short: Vec<Bytes> = (0..nodes.len())
            .map(|skip| {
                let mut s = nodes.clone();
                s.remove(skip);
                s
            })
            .find(|s| reads(s, paid) && !reads(s, author))
            .expect("a node only the author's path holds");
        let w = ExtWitness {
            headers: vec![parent],
            codes: vec![],
            state: short,
            ..Default::default()
        };
        let out = execute(&spec(), &header, &body, &w).unwrap();
        assert_eq!(out.state_root, root_after(&flat, &out.diff));
        assert!(!out.diff.accounts.contains_key(&author));
    }

    /// The text `View` writes is what `Miss::parse` reads: an empty witness misses the parent's
    /// account first.
    #[test]
    fn an_empty_witness_misses_an_account_that_parse_names() {
        let (_, parent, header, body, _) = fixture();
        let w = ExtWitness {
            headers: vec![parent],
            ..Default::default()
        };
        let e = execute(&spec(), &header, &body, &w).unwrap_err();
        assert!(matches!(Miss::parse(&e), Some(Miss::Account(_))), "{e}");
    }

    /// An empty block reads no account, so a witness that holds only the root node is enough: the
    /// read-ahead of the block author (a geth-XDC witness leaves it out) must not fail the block.
    #[test]
    fn an_empty_block_does_not_need_the_author_in_the_witness() {
        let (_, parent, mut header, _, nodes) = fixture();
        let root = nodes
            .into_iter()
            .find(|n| keccak256(n) == parent.state_root);
        header.state_root = parent.state_root;
        let w = ExtWitness {
            headers: vec![parent],
            state: root.into_iter().collect(),
            ..Default::default()
        };
        let author = xone_evm::fees::block_author(&spec(), &header).unwrap_or(header.coinbase);
        let r = execute(&spec(), &header, &Body::default(), &w);
        assert!(
            !r.as_ref().is_err_and(|e| e.contains(&author.to_string())),
            "{r:?}"
        );
    }

    #[test]
    fn stateless_roots_equal_the_flat_reference() {
        let (flat, parent, header, body, nodes) = fixture();
        let w = ExtWitness {
            headers: vec![parent],
            codes: vec![],
            state: nodes,
            ..Default::default()
        };
        let out = execute(&spec(), &header, &body, &w).unwrap();
        assert_eq!(out.state_root, root_after(&flat, &out.diff));
        // address 8 holds storage: its storage root comes through the balance update
        let paid = out.diff.accounts[&Address::with_last_byte(8)]
            .as_ref()
            .unwrap()
            .balance
            .to_u256()
            .unwrap();
        assert_eq!(
            paid,
            U256::from(8 * 1_000_000_007u64) + U256::from(3_000_000_000u64)
        );
        assert!(out.diff.accounts.contains_key(&Address::repeat_byte(0xee)));
        // the witness round-trips through geth's encoding
        let raw = {
            let mut hs = Vec::new();
            for h in &w.headers {
                alloy_rlp::Encodable::encode(h, &mut hs);
            }
            let mut parts = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: hs.len(),
            }
            .encode(&mut parts);
            parts.extend(hs);
            alloy_rlp::Encodable::encode(&w.codes, &mut parts);
            alloy_rlp::Encodable::encode(&w.state, &mut parts);
            let mut out = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: parts.len(),
            }
            .encode(&mut out);
            out.extend(parts);
            out
        };
        assert_eq!(decode(&raw).unwrap(), w);
    }

    #[test]
    fn a_missing_or_forged_node_fails_instead_of_reading_empty() {
        let (_, parent, header, body, nodes) = fixture();
        let root = parent.state_root;
        let without_root: Vec<Bytes> = nodes
            .iter()
            .filter(|n| keccak256(n) != root)
            .cloned()
            .collect();
        assert_eq!(without_root.len() + 1, nodes.len());
        let w = ExtWitness {
            headers: vec![parent.clone()],
            codes: vec![],
            state: without_root,
            ..Default::default()
        };
        let e = execute(&spec(), &header, &body, &w).unwrap_err();
        assert!(e.contains("missing witness data"), "{e}");
        // a witness for another parent is refused before anything runs
        let mut other = parent;
        other.number = 9;
        let w = ExtWitness {
            headers: vec![other],
            codes: vec![],
            state: nodes,
            ..Default::default()
        };
        assert!(execute(&spec(), &header, &body, &w)
            .unwrap_err()
            .contains("not the block's parent"));
    }
    /// Deletions that collapse branches (accounts removed, storage wiped or zeroed) give the flat
    /// reference root; with any one node taken out of the witness the root is that same value or
    /// an error, never another root.
    #[test]
    fn deletions_collapse_branches_and_a_short_witness_never_gives_a_wrong_root() {
        let (flat, parent, _, _, nodes) = fixture();
        let mut diff = StateDiff::default();
        for i in (1..=64u64).filter(|i| i % 5 != 0) {
            diff.accounts
                .insert(Address::with_last_byte(u8::try_from(i).unwrap()), None);
        }
        // 40 keeps its account and loses its storage; 15 is untouched by the loop (multiple of 5)
        let forty = Address::with_last_byte(40);
        diff.accounts.insert(forty, Some(acc(40)));
        diff.wiped.insert(forty);
        let want = root_after(&flat, &diff);
        let w = ExtWitness {
            headers: vec![],
            codes: vec![],
            state: nodes.clone(),
            ..Default::default()
        };
        let full = View::new(&w, parent.state_root, BTreeMap::new());
        assert_eq!(full.root_with(&diff).unwrap(), want);
        assert_ne!(want, parent.state_root);
        for skip in 0..nodes.len() {
            let mut short = nodes.clone();
            short.remove(skip);
            let w = ExtWitness {
                headers: vec![],
                codes: vec![],
                state: short,
                ..Default::default()
            };
            if let Ok(root) = View::new(&w, parent.state_root, BTreeMap::new()).root_with(&diff) {
                assert_eq!(root, want, "node {skip} left out");
            }
        }
    }

    /// A parent state and a V1 reward checkpoint on top of it: epoch and reward period 15, so block
    /// 30 pays the blocks 1..=15, listed by the masternodes of block 0.
    struct XdcChain {
        flat: MemFlat,
        /// the block whose masternode list pays the window: 0 for V1, the epoch switch for V2
        checkpoint: u64,
        masternodes: Vec<Address>,
        heads: BTreeMap<B256, HeaderView>,
        signs: BTreeMap<B256, Vec<SignTx>>,
        codes: BTreeMap<B256, Bytes>,
    }
    impl BlockReader for XdcChain {
        fn header(&self, hash: B256, _: u64) -> Option<HeaderView> {
            self.heads.get(&hash).copied()
        }
        fn sign_txs(&self, hash: B256, _: u64) -> Option<Vec<SignTx>> {
            self.signs.get(&hash).cloned()
        }
    }
    impl StateRead for XdcChain {
        fn account(&self, a: Address) -> Option<Account> {
            self.flat.account(a)
        }
        fn storage(&self, a: Address, s: B256) -> U256 {
            self.flat.storage(a, s)
        }
        fn root_with(&self, d: &StateDiff) -> Result<B256, Missing> {
            Ok(root_after(&self.flat, d))
        }
    }
    impl Env for XdcChain {
        fn hash_of(&self, _: u64) -> Option<B256> {
            None
        }
        fn masternodes_at(&self, n: u64) -> Option<Vec<Address>> {
            (n == self.checkpoint).then(|| self.masternodes.clone())
        }
        fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
            Vec::new()
        }
        fn code(&self, h: B256) -> Option<Bytes> {
            self.codes.get(&h).cloned()
        }
        fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn burn(&self, _: u64) -> Option<U256> {
            None
        }
    }

    fn xdc_reward_block() -> (ChainSpec, XdcChain, Header, Header, Vec<Bytes>) {
        let (flat, fx_parent, _, _, nodes) = fixture();
        let mut spec = xone_chainspec::devnet();
        spec.xdpos.epoch = 15;
        spec.xdpos.reward_checkpoint = 15;
        spec.xdpos.v2 = None;
        spec.xdpos.reward = 250;
        spec.xdpos.foundation_wallet = Address::repeat_byte(0xf0);
        let miner = Address::repeat_byte(0xaa);
        let parent = Header {
            number: 29,
            state_root: fx_parent.state_root,
            gas_limit: 30_000_000,
            timestamp: 100,
            ..Header::default()
        };
        let header = Header {
            parent_hash: parent.hash(),
            number: 30,
            gas_limit: 30_000_000,
            timestamp: 110,
            coinbase: miner,
            ..Header::default()
        };
        // blocks 1..=29 of the window walk; block 29 is the real parent
        let hash = |n: u64| {
            if n == 29 {
                parent.hash()
            } else {
                B256::from(U256::from(0x1000 + n))
            }
        };
        let (mut heads, mut signs) = (BTreeMap::new(), BTreeMap::new());
        for n in 1..=29u64 {
            heads.insert(
                hash(n),
                HeaderView {
                    number: n,
                    hash: hash(n),
                    parent_hash: if n == 1 { B256::ZERO } else { hash(n - 1) },
                    miner,
                    epoch_switch: false,
                },
            );
            // the masternode signs block 15 (a multiple of 15, the only kind TIP2019 counts) inside block 20
            let list = if n == 20 {
                vec![SignTx {
                    sender: miner,
                    signed: hash(15),
                    ok: true,
                }]
            } else {
                vec![]
            };
            signs.insert(hash(n), list);
        }
        let chain = XdcChain {
            flat,
            checkpoint: 0,
            masternodes: vec![miner],
            heads,
            signs,
            codes: BTreeMap::new(),
        };
        (spec, chain, parent, header, nodes)
    }

    /// A V2 epoch switch on top of the same parent state: epoch 15, V2 from block 15, so the switch
    /// at round 60 (block 61) pays the window 32..=45 between the switches at blocks 31 and 46, from
    /// the masternodes of block 31 (`reward_v2::locate`, geth `engine_v2_hooks.go:60-305`).
    fn xdc_v2_epoch_switch_block() -> (ChainSpec, XdcChain, Header, Header, Vec<Bytes>) {
        let (flat, fx_parent, _, _, nodes) = fixture();
        let mut spec = xone_chainspec::devnet();
        spec.xdpos.epoch = 15;
        spec.xdpos.reward_checkpoint = 15;
        spec.xdpos.reward = 250;
        spec.xdpos.foundation_wallet = Address::repeat_byte(0xf0);
        spec.tip_fixed_reward = xone_chainspec::ForkBlock::Never;
        spec.tip_proportional_reward = xone_chainspec::ForkBlock::Never;
        let v2 = spec.xdpos.v2.as_mut().unwrap();
        v2.switch_block = 15;
        v2.switch_epoch = 1;
        let miner = Address::repeat_byte(0xaa);
        let v2_extra = |round: u64, parent: B256, parent_round: u64, parent_number: u64| {
            xone_primitives::ExtraFieldsV2 {
                round,
                quorum_cert: xone_primitives::QuorumCert {
                    proposed_block_info: xone_primitives::BlockInfo {
                        hash: parent,
                        round: parent_round,
                        number: parent_number,
                    },
                    signatures: vec![],
                    gap_number: 0,
                },
            }
            .encode_extra()
            .into()
        };
        let parent = Header {
            number: 60,
            state_root: fx_parent.state_root,
            gas_limit: 30_000_000,
            timestamp: 100,
            extra_data: v2_extra(59, B256::repeat_byte(0x59), 58, 59),
            ..Header::default()
        };
        let header = Header {
            parent_hash: parent.hash(),
            number: 61,
            gas_limit: 30_000_000,
            timestamp: 110,
            coinbase: miner,
            extra_data: v2_extra(60, parent.hash(), 59, 60),
            ..Header::default()
        };
        let (switch, _) = xone_consensus::v2::epoch_switch::of_header(
            spec.xdpos.v2.as_ref().unwrap(),
            spec.xdpos.epoch,
            &header,
        )
        .unwrap();
        assert!(switch, "block 61 at round 60 must open an epoch");
        let hash = |n: u64| {
            if n == 60 {
                parent.hash()
            } else {
                B256::from(U256::from(0x2000 + n))
            }
        };
        let (mut heads, mut signs) = (BTreeMap::new(), BTreeMap::new());
        for n in 1..=60u64 {
            heads.insert(
                hash(n),
                HeaderView {
                    number: n,
                    hash: hash(n),
                    parent_hash: if n == 1 { B256::ZERO } else { hash(n - 1) },
                    miner,
                    epoch_switch: matches!(n, 16 | 31 | 46),
                },
            );
            // the masternode signs block 45 (a multiple of 15) inside block 50
            let list = if n == 50 {
                vec![SignTx {
                    sender: miner,
                    signed: hash(45),
                    ok: true,
                }]
            } else {
                vec![]
            };
            signs.insert(hash(n), list);
        }
        let chain = XdcChain {
            flat,
            checkpoint: 31,
            masternodes: vec![miner],
            heads,
            signs,
            codes: BTreeMap::new(),
        };
        (spec, chain, parent, header, nodes)
    }

    /// geth-XDC answers `headers` as JSON header objects: the object and the hex RLP of
    /// the same header read the same, and an object whose `hash` is not its header's is refused.
    #[test]
    fn witness_headers_read_as_json_objects_or_hex_rlp() {
        let (_, _, parent, _, _) = xdc_v2_epoch_switch_block();
        let q = |n: u64| format!("{n:#x}");
        let mut obj = serde_json::json!({
            "hash": format!("{:#x}", parent.hash()),
            "parentHash": format!("{:#x}", parent.parent_hash),
            "sha3Uncles": format!("{:#x}", parent.uncle_hash),
            "miner": format!("{:#x}", parent.coinbase),
            "stateRoot": format!("{:#x}", parent.state_root),
            "transactionsRoot": format!("{:#x}", parent.tx_root),
            "receiptsRoot": format!("{:#x}", parent.receipt_root),
            "logsBloom": format!("{:#x}", parent.bloom),
            "difficulty": format!("{:#x}", parent.difficulty),
            "number": q(parent.number),
            "gasLimit": q(parent.gas_limit),
            "gasUsed": q(parent.gas_used),
            "timestamp": q(parent.timestamp),
            "extraData": format!("{:#x}", parent.extra_data),
            "mixHash": format!("{:#x}", parent.mix_digest),
            "nonce": format!("{:#x}", parent.nonce.0),
            "validators": format!("{:#x}", parent.validators),
            "validator": format!("{:#x}", parent.validator),
            "penalties": format!("{:#x}", parent.penalties),
        });
        if let Some(b) = parent.base_fee {
            obj["baseFeePerGas"] = format!("{b:#x}").into();
        }
        let with =
            |h: serde_json::Value| serde_json::json!({"state": [], "codes": [], "headers": [h]});
        let hex = format!(
            "0x{}",
            alloy_primitives::hex::encode(alloy_rlp::encode(&parent))
        );
        let a = ExtWitness::from_rpc(&with(hex.into()), false).unwrap();
        let b = ExtWitness::from_rpc(&with(obj.clone()), false).unwrap();
        assert_eq!(a, b);
        assert_eq!(b.headers[0].hash(), parent.hash());
        obj["gasUsed"] = q(parent.gas_used + 1).into();
        let e = ExtWitness::from_rpc(&with(obj), false).unwrap_err();
        assert!(e.contains("is not the hash"), "{e}");
    }

    /// a V2 epoch-switch block replays from the witness alone to the node's own state and
    /// receipts roots; the witness carries the masternodes of the switch at block 31, and without
    /// them the replay fails with a typed missing-input error.
    #[test]
    fn an_xdc_v2_epoch_switch_replays_from_the_witness_with_the_xdpos_inputs() {
        let (spec, chain, parent, header, nodes) = xdc_v2_epoch_switch_block();
        let body = Body::default();
        let (wit, want) = crate::witness::export(
            &spec,
            &chain,
            &header,
            header.coinbase,
            &body,
            &parent,
            &chain,
        )
        .unwrap();
        assert_eq!(wit.masternodes.keys().copied().collect::<Vec<_>>(), [31]);
        assert!(
            want.diff.accounts.len() > 1,
            "the epoch switch must pay somebody"
        );
        assert_eq!(want.state_root, root_after(&chain.flat, &want.diff));
        let hex =
            |b: &[u8]| serde_json::Value::String(format!("0x{}", alloy_primitives::hex::encode(b)));
        let rpc = serde_json::json!({
            "state": nodes.iter().map(|n| hex(n)).collect::<Vec<_>>(),
            "codes": [],
            "keys": [],
            "headers": [hex(&alloy_rlp::encode(&parent))],
            "xdpos": XdposInputs::from(&wit).to_value(),
        });
        let w = ExtWitness::from_rpc(&rpc, false).unwrap();
        let out = execute(&spec, &header, &body, &w).unwrap();
        assert_eq!(out.state_root, want.state_root);
        assert_eq!(out.receipt_root, want.receipt_root);
        let mut cut = w;
        cut.xdpos.as_mut().unwrap().masternodes.remove(&31);
        let e = execute(&spec, &header, &body, &cut).unwrap_err();
        assert!(e.contains("missing witness data: masternodes at 31"), "{e}");
    }

    /// a V1 reward checkpoint block replays from the witness alone (the geth fields plus the
    /// `xdpos` object, through its JSON form) to the state root of the node's own run, and a witness
    /// that lacks one XDPoS input fails with a typed missing-input error.
    #[test]
    fn an_xdc_reward_block_replays_from_the_witness_with_the_xdpos_inputs() {
        let (spec, chain, parent, header, nodes) = xdc_reward_block();
        let body = Body::default();
        let (wit, want) = crate::witness::export(
            &spec,
            &chain,
            &header,
            header.coinbase,
            &body,
            &parent,
            &chain,
        )
        .unwrap();
        assert_eq!(wit.masternodes.keys().copied().collect::<Vec<_>>(), [0]);
        assert_eq!(wit.signs.len(), 29);
        assert!(
            want.diff.accounts.len() > 1,
            "the reward block must pay somebody"
        );
        assert_eq!(want.state_root, root_after(&chain.flat, &want.diff));
        // what `debug_executionWitness` serves: geth fields and the `xdpos` object
        let hex =
            |b: &[u8]| serde_json::Value::String(format!("0x{}", alloy_primitives::hex::encode(b)));
        let rpc = serde_json::json!({
            "state": nodes.iter().map(|n| hex(n)).collect::<Vec<_>>(),
            "codes": [],
            "keys": [],
            "headers": [hex(&alloy_rlp::encode(&parent))],
            "xdpos": XdposInputs::from(&wit).to_value(),
        });
        let w = ExtWitness::from_rpc(&rpc, false).unwrap();
        let out = execute(&spec, &header, &body, &w).unwrap();
        assert_eq!(out.state_root, want.state_root);
        assert_eq!(out.receipt_root, want.receipt_root);
        // without the xdpos object the block cannot be re-run
        let mut bare = w.clone();
        bare.xdpos = None;
        assert!(execute(&spec, &header, &body, &bare).is_err());
        // one masternode entry removed: a typed missing-input error, never a wrong root
        let mut cut = w.clone();
        cut.xdpos.as_mut().unwrap().masternodes.remove(&0);
        let e = execute(&spec, &header, &body, &cut).unwrap_err();
        assert!(e.contains("missing witness data: masternodes at 0"), "{e}");
        // the same for a sign-transaction list
        let mut cut = w;
        let k = *cut.xdpos.as_ref().unwrap().signs.keys().next().unwrap();
        cut.xdpos.as_mut().unwrap().signs.remove(&k);
        let e = execute(&spec, &header, &body, &cut).unwrap_err();
        assert!(e.contains("missing witness data"), "{e}");
    }

    /// A block that sets 20 of a contract's 40 slots to zero, run statelessly from the witness the
    /// node exports (`debug_executionWitness`: proofs of the touched keys plus
    /// [`xone_state::trie::StateView::collapse_nodes`]), gives the post-state root of the full
    /// state. The key proofs alone miss the bodies of the children that collapsed branches merge.
    #[test]
    fn sstore_to_zero_runs_statelessly_from_the_exported_witness() {
        use alloy_rlp::Encodable;
        use xone_state::trie::{Gone, StateView};
        let key = k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let from = Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..]);
        let to = Address::repeat_byte(0xc0);
        // PUSH1 0 PUSH1 i SSTORE, for i in 1..=20, then STOP
        let code: Bytes = (1..=20u8)
            .flat_map(|i| [0x60, 0x00, 0x60, i, 0x55])
            .chain([0x00])
            .collect();
        let mut flat = MemFlat::default();
        flat.set_account(
            from,
            Some(Account {
                balance: WideBalance::from(U256::from(10u128.pow(20))),
                ..Account::default()
            }),
        );
        flat.set_account(
            to,
            Some(Account {
                nonce: 1,
                code_hash: keccak256(&code),
                ..Account::default()
            }),
        );
        for s in 1..=40u64 {
            flat.set_slot(to, B256::from(U256::from(s)), U256::from(s));
        }
        for i in 1..=30u8 {
            flat.set_account(Address::with_last_byte(i), Some(acc(u64::from(i))));
        }
        let spec = spec();
        let parent = Header {
            number: 30,
            state_root: xone_state::trie::flat_root(&flat),
            gas_limit: 30_000_000,
            timestamp: 100,
            base_fee: Some(U256::from(1_000_000_000u64)),
            layout: xone_primitives::HeaderLayout::Ethereum,
            withdrawals_hash: Some(EMPTY_ROOT_HASH),
            ..Header::default()
        };
        // an EIP-155 legacy call of the contract
        let (chain_id, gas_price, gas) =
            (spec.chain_id, U256::from(2_000_000_000u64), 1_000_000u64);
        let fields = |p: &mut Vec<u8>| {
            0u64.encode(p);
            gas_price.encode(p);
            gas.encode(p);
            to.encode(p);
            U256::ZERO.encode(p);
            Bytes::new().encode(p);
        };
        let wrap = |payload: Vec<u8>| {
            let mut out = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: payload.len(),
            }
            .encode(&mut out);
            out.extend(payload);
            out
        };
        let mut unsigned = Vec::new();
        fields(&mut unsigned);
        chain_id.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        let (sig, id) = key
            .sign_prehash_recoverable(keccak256(wrap(unsigned)).as_slice())
            .unwrap();
        let b = sig.to_bytes();
        let mut signed = Vec::new();
        fields(&mut signed);
        (u64::from(id.to_byte()) + chain_id * 2 + 35).encode(&mut signed);
        U256::from_be_slice(&b[..32]).encode(&mut signed);
        U256::from_be_slice(&b[32..]).encode(&mut signed);
        let body = Body {
            transactions: vec![Bytes::from(wrap(signed))],
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let mut header = Header {
            parent_hash: parent.hash(),
            number: 31,
            gas_limit: 30_000_000,
            timestamp: 112,
            coinbase: Address::repeat_byte(0xcb),
            base_fee: Some(U256::from(875_000_000u64)),
            layout: xone_primitives::HeaderLayout::Ethereum,
            withdrawals_hash: Some(EMPTY_ROOT_HASH),
            ..Header::default()
        };
        let chain = XdcChain {
            flat,
            checkpoint: 0,
            masternodes: vec![],
            heads: BTreeMap::new(),
            signs: BTreeMap::new(),
            codes: [(keccak256(&code), code.clone())].into(),
        };
        let (w, out) = crate::witness::export(
            &spec,
            &chain,
            &header,
            header.coinbase,
            &body,
            &parent,
            &chain,
        )
        .unwrap();
        header.gas_used = out.gas_used;
        header.bloom = out.bloom;
        let gone = Gone::of(&out.diff);
        assert_eq!(
            gone.slots,
            vec![(to, (1..=20u64).map(|s| B256::from(U256::from(s))).collect())]
        );
        // the export's proof targets: every key read or written
        let mut targets: BTreeMap<Address, Vec<B256>> = BTreeMap::new();
        for a in w.accounts.keys().chain(out.diff.accounts.keys()) {
            targets.entry(*a).or_default();
        }
        for (a, s) in w.storage.keys().chain(out.diff.storage.keys()) {
            targets.entry(*a).or_default().push(*s);
        }
        let targets: Vec<(Address, Vec<B256>)> = targets.into_iter().collect();
        let f = &chain.flat;
        let view = StateView::new(
            f.hashed_accounts(),
            f.hashed_accounts()
                .flat_map(|(ha, _)| f.hashed_slots(ha).map(move |(hs, v)| (ha, hs, v))),
        );
        let mut state: Vec<Bytes> = Vec::new();
        for (_, p) in view.proofs_many(parent.state_root, &targets).unwrap() {
            state.extend(p.account_proof);
            state.extend(p.storage.into_iter().flat_map(|(_, _, n)| n));
        }
        let run = |state: Vec<Bytes>| {
            let w = ExtWitness {
                headers: vec![parent.clone()],
                codes: vec![code.clone()],
                state,
                xdpos: None,
            };
            execute(&spec, &header, &body, &w)
        };
        let e = run(state.clone()).unwrap_err();
        assert_eq!(Miss::parse(&e), Some(Miss::PostState), "{e}");
        state.extend(view.collapse_nodes(&gone));
        state.sort();
        state.dedup();
        let got = run(state).unwrap();
        assert_eq!(got.state_root, out.state_root);
        assert_eq!(out.state_root, root_after(&chain.flat, &out.diff));
    }
}
