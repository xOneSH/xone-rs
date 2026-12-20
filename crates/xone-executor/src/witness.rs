//! Block execution witnesses: the parent-state and ancestor inputs a block
//! touched, so the same block can be replayed without the original database.
//!
//! Version `XEW1`. Persistent files are JSON; headers and accounts are RLP hex.
//! A missing required item is a typed error, not a silent empty read.

use crate::{execute_unsealed, Env, ExecError};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::{Decodable, Encodable};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use xone_chainspec::ChainSpec;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_consensus::verify::Body;
use xone_primitives::{Header, WideBalance};
use xone_state::{trie::root_after, Account, FlatWrite, MemFlat, Missing, StateDiff, StateRead};

/// File and in-memory version tag of this witness format.
pub const VERSION: &str = "XEW1";

/// A bounded witness of one block's pre-state and ancestor inputs.
#[derive(Debug, Clone)]
pub struct Witness {
    pub version: String,
    pub chain_id: u64,
    pub parent: Header,
    pub header: Header,
    pub author: Address,
    pub transactions: Vec<Bytes>,
    pub ancestors: BTreeMap<u64, Option<B256>>,
    pub masternodes: BTreeMap<u64, Option<Vec<Address>>>,
    pub standbys: BTreeMap<u64, Option<Vec<Address>>>,
    pub burns: BTreeMap<u64, Option<U256>>,
    pub accounts: BTreeMap<Address, Option<Account>>,
    pub storage: BTreeMap<(Address, B256), U256>,
    pub codes: BTreeMap<B256, Bytes>,
    /// Every wide parent balance (`Env::wide_balances`), not a truncated U256.
    pub wide: BTreeMap<Address, WideBalance>,
    /// Header facts the reward walk read (`BlockReader::header`), by block hash.
    pub headers: BTreeMap<B256, Option<HeaderView>>,
    /// Sign transactions of the blocks the reward walk read (`BlockReader::sign_txs`).
    pub signs: BTreeMap<B256, Option<Vec<SignTx>>>,
}

#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("unsupported witness version {0}")]
    Version(String),
    #[error("witness: {0}")]
    Decode(String),
    #[error("witness is missing {0}")]
    Missing(String),
    #[error(transparent)]
    Exec(#[from] ExecError),
}

#[derive(Default)]
struct Log {
    ancestors: BTreeMap<u64, Option<B256>>,
    masternodes: BTreeMap<u64, Option<Vec<Address>>>,
    standbys: BTreeMap<u64, Option<Vec<Address>>>,
    burns: BTreeMap<u64, Option<U256>>,
    accounts: BTreeMap<Address, Option<Account>>,
    storage: BTreeMap<(Address, B256), U256>,
    codes: BTreeMap<B256, Bytes>,
    wide: BTreeMap<Address, WideBalance>,
    headers: BTreeMap<B256, Option<HeaderView>>,
    signs: BTreeMap<B256, Option<Vec<SignTx>>>,
}

/// Execute `header`/`body` on `parent_view` and collect every parent-state and
/// ancestor input the block reads.
pub fn export<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    author: Address,
    body: &Body,
    parent: &Header,
    env: &E,
) -> Result<(Witness, crate::BlockOutcome), ExecError> {
    let mut seeded = Log::default();
    for (a, w) in env.wide_balances() {
        seeded.wide.insert(a, w);
        seeded
            .accounts
            .entry(a)
            .or_insert_with(|| parent_view.account(a));
    }
    let log = Rc::new(RefCell::new(seeded));
    let state = SpyState {
        inner: parent_view,
        log: log.clone(),
    };
    let ev = SpyEnv {
        inner: env,
        log: log.clone(),
    };
    let out = execute_unsealed(spec, &state, header, author, body, parent, &ev)?;
    drop(state);
    drop(ev);
    let g = Rc::try_unwrap(log)
        .unwrap_or_else(|c| RefCell::new(c.borrow().clone()))
        .into_inner();
    Ok((
        Witness {
            version: VERSION.into(),
            chain_id: spec.chain_id,
            parent: parent.clone(),
            header: header.clone(),
            author,
            transactions: body.transactions.clone(),
            ancestors: g.ancestors,
            masternodes: g.masternodes,
            standbys: g.standbys,
            burns: g.burns,
            accounts: g.accounts,
            storage: g.storage,
            codes: g.codes,
            wide: g.wide,
            headers: g.headers,
            signs: g.signs,
        },
        out,
    ))
}

/// What one call read from its block's post-state and history (`proof_call`).
#[derive(Debug, Clone, Default)]
pub struct CallReads {
    /// Every account the call read, with every slot it read under it (possibly none).
    pub accounts: BTreeMap<Address, Vec<B256>>,
    /// Bytecode the call loaded.
    pub codes: BTreeMap<B256, Bytes>,
    /// Block numbers whose hash the call read (BLOCKHASH).
    pub ancestors: Vec<u64>,
}

/// Runs `msg` as `eth_call` does on `view` under `header`, recording every state, code and
/// ancestor read.
pub fn spy_call<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    msg: &crate::call::CallMsg,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<(crate::call::CallResult, CallReads), crate::call::CallError> {
    let log = Rc::new(RefCell::new(Log::default()));
    let state = SpyState {
        inner: view,
        log: log.clone(),
    };
    let ev = SpyEnv {
        inner: env,
        log: log.clone(),
    };
    let res = crate::call::call_cancellable(spec, &state, header, &ev, msg, cancel)?;
    drop(state);
    drop(ev);
    let g = log.borrow();
    let mut accounts: BTreeMap<Address, Vec<B256>> =
        g.accounts.keys().map(|a| (*a, Vec::new())).collect();
    for (a, slot) in g.storage.keys() {
        accounts.entry(*a).or_default().push(*slot);
    }
    Ok((
        res,
        CallReads {
            accounts,
            codes: g.codes.clone(),
            ancestors: g.ancestors.keys().copied().collect(),
        },
    ))
}

/// Replay a witness with no other state. Roots and receipts come from execution.
pub fn replay(spec: &ChainSpec, w: &Witness) -> Result<crate::BlockOutcome, WitnessError> {
    if w.version != VERSION {
        return Err(WitnessError::Version(w.version.clone()));
    }
    if spec.chain_id != w.chain_id {
        return Err(WitnessError::Decode(format!(
            "chain id {} does not match the witness ({})",
            spec.chain_id, w.chain_id
        )));
    }
    let view = WitnessView {
        w,
        missing: RefCell::new(None),
    };
    let body = Body {
        transactions: w.transactions.clone(),
        uncles: vec![],
        withdrawals: None,
    };
    let out = execute_unsealed(spec, &view, &w.header, w.author, &body, &w.parent, &view);
    if let Some(m) = view.missing.into_inner() {
        return Err(WitnessError::Missing(m));
    }
    Ok(out?)
}

struct SpyState<'a, V> {
    inner: &'a V,
    log: Rc<RefCell<Log>>,
}

impl<V: StateRead> StateRead for SpyState<'_, V> {
    fn account(&self, address: Address) -> Option<Account> {
        let a = self.inner.account(address);
        self.log
            .borrow_mut()
            .accounts
            .entry(address)
            .or_insert_with(|| a.clone());
        a
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        let v = self.inner.storage(address, slot);
        self.log
            .borrow_mut()
            .storage
            .entry((address, slot))
            .or_insert(v);
        v
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        self.inner.root_with(diff)
    }
}

struct SpyEnv<'a, E> {
    inner: &'a E,
    log: Rc<RefCell<Log>>,
}

impl<E: BlockReader> BlockReader for SpyEnv<'_, E> {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        let v = self.inner.header(hash, number);
        self.log.borrow_mut().headers.entry(hash).or_insert(v);
        v
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        let v = self.inner.sign_txs(hash, number);
        self.log
            .borrow_mut()
            .signs
            .entry(hash)
            .or_insert_with(|| v.clone());
        v
    }
}

impl<E: Env> Env for SpyEnv<'_, E> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        let h = self.inner.hash_of(number);
        self.log.borrow_mut().ancestors.entry(number).or_insert(h);
        h
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        let v = self.inner.masternodes_at(checkpoint);
        self.log
            .borrow_mut()
            .masternodes
            .entry(checkpoint)
            .or_insert_with(|| v.clone());
        v
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        let v = self.inner.wide_balances();
        self.log.borrow_mut().wide.extend(v.iter().cloned());
        v
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        let c = self.inner.code(hash);
        if let Some(b) = c.clone() {
            self.log.borrow_mut().codes.entry(hash).or_insert(b);
        }
        c
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        let v = self.inner.standby_pool(switch);
        self.log
            .borrow_mut()
            .standbys
            .entry(switch)
            .or_insert_with(|| v.clone());
        v
    }
    fn burn(&self, number: u64) -> Option<U256> {
        let v = self.inner.burn(number);
        self.log.borrow_mut().burns.entry(number).or_insert(v);
        v
    }
}

struct WitnessView<'a> {
    w: &'a Witness,
    missing: RefCell<Option<String>>,
}

impl WitnessView<'_> {
    fn miss(&self, item: String) {
        if self.missing.borrow().is_none() {
            *self.missing.borrow_mut() = Some(item);
        }
    }
}

impl BlockReader for WitnessView<'_> {
    fn header(&self, hash: B256, _: u64) -> Option<HeaderView> {
        match self.w.headers.get(&hash) {
            Some(v) => *v,
            None => {
                self.miss(format!("header {hash}"));
                None
            }
        }
    }
    fn sign_txs(&self, hash: B256, _: u64) -> Option<Vec<SignTx>> {
        match self.w.signs.get(&hash) {
            Some(v) => v.clone(),
            None => {
                self.miss(format!("sign transactions of {hash}"));
                None
            }
        }
    }
}

impl StateRead for WitnessView<'_> {
    fn account(&self, address: Address) -> Option<Account> {
        match self.w.accounts.get(&address) {
            Some(a) => a.clone(),
            None => {
                self.miss(format!("account {address}"));
                None
            }
        }
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        match self.w.storage.get(&(address, slot)) {
            Some(v) => *v,
            None => {
                self.miss(format!("storage {address} {slot}"));
                U256::ZERO
            }
        }
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        let mut flat = MemFlat::default();
        for (a, acc) in &self.w.accounts {
            flat.set_account(*a, acc.clone());
        }
        for ((a, s), v) in &self.w.storage {
            flat.set_slot(*a, *s, *v);
        }
        Ok(root_after(&flat, diff))
    }
}

impl Env for WitnessView<'_> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        match self.w.ancestors.get(&number) {
            Some(h) => *h,
            None => {
                self.miss(format!("block hash {number}"));
                None
            }
        }
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        match self.w.masternodes.get(&checkpoint) {
            Some(v) => v.clone(),
            None => {
                self.miss(format!("masternodes at {checkpoint}"));
                None
            }
        }
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.w.wide.iter().map(|(a, b)| (*a, b.clone())).collect()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        match self.w.codes.get(&hash) {
            Some(c) => Some(c.clone()),
            None => {
                self.miss(format!("code {hash}"));
                None
            }
        }
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        match self.w.standbys.get(&switch) {
            Some(v) => v.clone(),
            None => {
                self.miss(format!("standby pool at {switch}"));
                None
            }
        }
    }
    fn burn(&self, number: u64) -> Option<U256> {
        match self.w.burns.get(&number) {
            Some(v) => *v,
            None => {
                self.miss(format!("burn of block {number}"));
                None
            }
        }
    }
}

impl Clone for Log {
    fn clone(&self) -> Self {
        Self {
            ancestors: self.ancestors.clone(),
            masternodes: self.masternodes.clone(),
            standbys: self.standbys.clone(),
            burns: self.burns.clone(),
            accounts: self.accounts.clone(),
            storage: self.storage.clone(),
            codes: self.codes.clone(),
            wide: self.wide.clone(),
            headers: self.headers.clone(),
            signs: self.signs.clone(),
        }
    }
}

fn rlp_hex<T: Encodable>(v: &T) -> String {
    format!("0x{}", alloy_primitives::hex::encode(alloy_rlp::encode(v)))
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, WitnessError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    alloy_primitives::hex::decode(s).map_err(|e| WitnessError::Decode(e.to_string()))
}

fn rlp_of<T: Decodable>(s: &str) -> Result<T, WitnessError> {
    let b = hex_bytes(s)?;
    let mut buf = b.as_slice();
    T::decode(&mut buf).map_err(|e| WitnessError::Decode(e.to_string()))
}

fn header_rlp(s: &str) -> Result<Header, WitnessError> {
    let b = hex_bytes(s)?;
    let mut buf = b.as_slice();
    Header::decode_as(&mut buf, xone_primitives::HeaderLayout::Xdc)
        .map_err(|e| WitnessError::Decode(e.to_string()))
}

fn parse_addr(s: &str) -> Result<Address, WitnessError> {
    s.parse()
        .map_err(|e: alloy_primitives::hex::FromHexError| WitnessError::Decode(e.to_string()))
}

fn parse_b256(s: &str) -> Result<B256, WitnessError> {
    s.parse()
        .map_err(|e: alloy_primitives::hex::FromHexError| WitnessError::Decode(e.to_string()))
}

fn u_hex(u: &U256) -> String {
    format!("{u:#x}")
}

fn u_from(s: &str) -> Result<U256, WitnessError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    U256::from_str_radix(s, 16).map_err(|e| WitnessError::Decode(e.to_string()))
}

/// The XDPoS inputs of a block that the geth witness shape has no field for: the masternode and
/// standby lists, the burnt fees, the wide balances, and the headers and sign transactions of the
/// reward window. Keys of the number maps are block numbers. `debug_executionWitness` serves it as
/// the `xdpos` object on XDC chains; `XEW1` carries the same keys at its top level.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XdposInputs {
    pub masternodes: BTreeMap<u64, Option<Vec<Address>>>,
    pub standbys: BTreeMap<u64, Option<Vec<Address>>>,
    pub burns: BTreeMap<u64, Option<U256>>,
    pub wide: BTreeMap<Address, WideBalance>,
    pub headers: BTreeMap<B256, Option<HeaderView>>,
    pub signs: BTreeMap<B256, Option<Vec<SignTx>>>,
}

impl From<&Witness> for XdposInputs {
    fn from(w: &Witness) -> Self {
        Self {
            masternodes: w.masternodes.clone(),
            standbys: w.standbys.clone(),
            burns: w.burns.clone(),
            wide: w.wide.clone(),
            headers: w.headers.clone(),
            signs: w.signs.clone(),
        }
    }
}

fn addrs_json(v: &Option<Vec<Address>>) -> Value {
    match v {
        None => Value::Null,
        Some(a) => json!(a.iter().map(|x| format!("{x:#x}")).collect::<Vec<_>>()),
    }
}

impl XdposInputs {
    /// The JSON object (`masternodes`, `standbys`, `burns`, `wide`, `headers`, `signs`).
    pub fn to_value(&self) -> Value {
        let lists = |m: &BTreeMap<u64, Option<Vec<Address>>>| {
            Value::Object(
                m.iter()
                    .map(|(n, v)| (n.to_string(), addrs_json(v)))
                    .collect::<Map<_, _>>(),
            )
        };
        let burns: Map<String, Value> = self
            .burns
            .iter()
            .map(|(n, v)| {
                let x = v.map(|x| Value::String(u_hex(&x)));
                (n.to_string(), x.unwrap_or(Value::Null))
            })
            .collect();
        let wide: Map<String, Value> = self
            .wide
            .iter()
            .map(|(a, b)| {
                let hex = alloy_primitives::hex::encode(b.to_be_bytes());
                (format!("{a:#x}"), Value::String(format!("0x{hex}")))
            })
            .collect();
        let headers: Map<String, Value> = self
            .headers
            .iter()
            .map(|(h, v)| {
                let x = v.map(|v| {
                    json!({
                        "number": v.number,
                        "parentHash": format!("{:#x}", v.parent_hash),
                        "miner": format!("{:#x}", v.miner),
                        "epochSwitch": v.epoch_switch,
                    })
                });
                (format!("{h:#x}"), x.unwrap_or(Value::Null))
            })
            .collect();
        let signs: Map<String, Value> = self
            .signs
            .iter()
            .map(|(h, v)| {
                let x = v.as_ref().map(|v| {
                    json!(v
                        .iter()
                        .map(|t| json!({
                            "sender": format!("{:#x}", t.sender),
                            "signed": format!("{:#x}", t.signed),
                            "ok": t.ok,
                        }))
                        .collect::<Vec<_>>())
                });
                (format!("{h:#x}"), x.unwrap_or(Value::Null))
            })
            .collect();
        json!({
            "masternodes": lists(&self.masternodes),
            "standbys": lists(&self.standbys),
            "burns": burns,
            "wide": wide,
            "headers": headers,
            "signs": signs,
        })
    }

    /// Decode what [`Self::to_value`] wrote. An absent key is an empty map.
    pub fn from_value(v: &Value) -> Result<Self, WitnessError> {
        let bad = |k: &str| WitnessError::Decode(k.to_owned());
        let obj = |name: &str| v.get(name).and_then(Value::as_object);
        let num = |k: &String| k.parse::<u64>().map_err(|_| bad(k));
        let addrs = |x: &Value, k: &str| -> Result<Option<Vec<Address>>, WitnessError> {
            if x.is_null() {
                return Ok(None);
            }
            let arr = x.as_array().ok_or_else(|| bad(k))?;
            let mut out = Vec::new();
            for a in arr {
                out.push(parse_addr(a.as_str().ok_or_else(|| bad(k))?)?);
            }
            Ok(Some(out))
        };
        let mut r = Self::default();
        for (k, x) in obj("masternodes").into_iter().flatten() {
            r.masternodes.insert(num(k)?, addrs(x, k)?);
        }
        for (k, x) in obj("standbys").into_iter().flatten() {
            r.standbys.insert(num(k)?, addrs(x, k)?);
        }
        for (k, x) in obj("burns").into_iter().flatten() {
            let b = if x.is_null() {
                None
            } else {
                Some(u_from(x.as_str().ok_or_else(|| bad(k))?)?)
            };
            r.burns.insert(num(k)?, b);
        }
        for (k, x) in obj("wide").into_iter().flatten() {
            let raw = hex_bytes(x.as_str().ok_or_else(|| bad(k))?)?;
            r.wide
                .insert(parse_addr(k)?, WideBalance::from_be_bytes(&raw));
        }
        for (k, x) in obj("headers").into_iter().flatten() {
            let hash = parse_b256(k)?;
            let hv = if x.is_null() {
                None
            } else {
                let s = |f: &str| x.get(f).and_then(Value::as_str).ok_or_else(|| bad(f));
                Some(HeaderView {
                    number: x
                        .get("number")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| bad("number"))?,
                    hash,
                    parent_hash: parse_b256(s("parentHash")?)?,
                    miner: parse_addr(s("miner")?)?,
                    epoch_switch: x
                        .get("epochSwitch")
                        .and_then(Value::as_bool)
                        .ok_or_else(|| bad("epochSwitch"))?,
                })
            };
            r.headers.insert(hash, hv);
        }
        for (k, x) in obj("signs").into_iter().flatten() {
            let list = if x.is_null() {
                None
            } else {
                let mut out = Vec::new();
                for t in x.as_array().ok_or_else(|| bad(k))? {
                    let s = |f: &str| t.get(f).and_then(Value::as_str).ok_or_else(|| bad(f));
                    out.push(SignTx {
                        sender: parse_addr(s("sender")?)?,
                        signed: parse_b256(s("signed")?)?,
                        ok: t
                            .get("ok")
                            .and_then(Value::as_bool)
                            .ok_or_else(|| bad("ok"))?,
                    });
                }
                Some(out)
            };
            r.signs.insert(parse_b256(k)?, list);
        }
        Ok(r)
    }
}

impl Witness {
    /// Encode as versioned JSON (`XEW1`).
    pub fn to_json(&self) -> Result<String, WitnessError> {
        let mut ancestors = Map::new();
        for (n, h) in &self.ancestors {
            ancestors.insert(
                n.to_string(),
                h.map(|x| Value::String(format!("{x:#x}")))
                    .unwrap_or(Value::Null),
            );
        }
        let x = XdposInputs::from(self).to_value();
        let mut accounts = Map::new();
        for (a, acc) in &self.accounts {
            accounts.insert(
                format!("{a:#x}"),
                acc.as_ref()
                    .map(|x| Value::String(rlp_hex(x)))
                    .unwrap_or(Value::Null),
            );
        }
        let mut storage = Map::new();
        for ((a, s), v) in &self.storage {
            storage.insert(format!("{a:#x}:{s:#x}"), Value::String(u_hex(v)));
        }
        let mut codes = Map::new();
        for (h, c) in &self.codes {
            codes.insert(
                format!("{h:#x}"),
                Value::String(format!("0x{}", alloy_primitives::hex::encode(c))),
            );
        }
        let v = json!({
            "version": self.version,
            "chainId": self.chain_id,
            "parent": rlp_hex(&self.parent),
            "header": rlp_hex(&self.header),
            "author": format!("{:#x}", self.author),
            "transactions": self.transactions.iter().map(|t| format!("0x{}", alloy_primitives::hex::encode(t))).collect::<Vec<_>>(),
            "ancestors": ancestors,
            "masternodes": x["masternodes"],
            "standbys": x["standbys"],
            "burns": x["burns"],
            "wide": x["wide"],
            "headers": x["headers"],
            "signs": x["signs"],
            "accounts": accounts,
            "storage": storage,
            "codes": codes,
        });
        serde_json::to_string_pretty(&v).map_err(|e| WitnessError::Decode(e.to_string()))
    }

    /// Decode versioned JSON.
    pub fn from_json(s: &str) -> Result<Self, WitnessError> {
        let v: Value = serde_json::from_str(s).map_err(|e| WitnessError::Decode(e.to_string()))?;
        let get = |k: &str| {
            v.get(k)
                .ok_or_else(|| WitnessError::Decode(format!("missing {k}")))
        };
        let version = get("version")?
            .as_str()
            .ok_or_else(|| WitnessError::Decode("version".into()))?
            .to_owned();
        if version != VERSION {
            return Err(WitnessError::Version(version));
        }
        let chain_id = get("chainId")?
            .as_u64()
            .ok_or_else(|| WitnessError::Decode("chainId".into()))?;
        let parent = header_rlp(
            get("parent")?
                .as_str()
                .ok_or_else(|| WitnessError::Decode("parent".into()))?,
        )?;
        let header = header_rlp(
            get("header")?
                .as_str()
                .ok_or_else(|| WitnessError::Decode("header".into()))?,
        )?;
        let author = parse_addr(
            get("author")?
                .as_str()
                .ok_or_else(|| WitnessError::Decode("author".into()))?,
        )?;
        let mut transactions = Vec::new();
        for t in get("transactions")?
            .as_array()
            .ok_or_else(|| WitnessError::Decode("transactions".into()))?
        {
            transactions.push(Bytes::from(hex_bytes(
                t.as_str()
                    .ok_or_else(|| WitnessError::Decode("tx".into()))?,
            )?));
        }
        let mut ancestors = BTreeMap::new();
        if let Some(m) = v.get("ancestors").and_then(Value::as_object) {
            for (k, h) in m {
                let n = k.parse().map_err(|_| WitnessError::Decode(k.clone()))?;
                let h = if h.is_null() {
                    None
                } else {
                    Some(parse_b256(
                        h.as_str().ok_or_else(|| WitnessError::Decode(k.clone()))?,
                    )?)
                };
                ancestors.insert(n, h);
            }
        }
        let x = XdposInputs::from_value(&v)?;
        let mut accounts = BTreeMap::new();
        if let Some(m) = v.get("accounts").and_then(Value::as_object) {
            for (k, x) in m {
                let a = parse_addr(k)?;
                let acc = if x.is_null() {
                    None
                } else {
                    Some(rlp_of(
                        x.as_str().ok_or_else(|| WitnessError::Decode(k.clone()))?,
                    )?)
                };
                accounts.insert(a, acc);
            }
        }
        let mut storage = BTreeMap::new();
        if let Some(m) = v.get("storage").and_then(Value::as_object) {
            for (k, x) in m {
                let (a, s) = k
                    .split_once(':')
                    .ok_or_else(|| WitnessError::Decode(k.clone()))?;
                storage.insert(
                    (parse_addr(a)?, parse_b256(s)?),
                    u_from(x.as_str().ok_or_else(|| WitnessError::Decode(k.clone()))?)?,
                );
            }
        }
        let mut codes = BTreeMap::new();
        if let Some(m) = v.get("codes").and_then(Value::as_object) {
            for (k, x) in m {
                codes.insert(
                    parse_b256(k)?,
                    Bytes::from(hex_bytes(
                        x.as_str().ok_or_else(|| WitnessError::Decode(k.clone()))?,
                    )?),
                );
            }
        }
        Ok(Self {
            version,
            chain_id,
            parent,
            header,
            author,
            transactions,
            ancestors,
            masternodes: x.masternodes,
            standbys: x.standbys,
            burns: x.burns,
            accounts,
            storage,
            codes,
            wide: x.wide,
            headers: x.headers,
            signs: x.signs,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;
    use k256::ecdsa::SigningKey;

    fn test_key() -> SigningKey {
        SigningKey::from_slice(&[1u8; 32]).unwrap()
    }

    fn addr_of(key: &SigningKey) -> Address {
        let pk = key.verifying_key().to_encoded_point(false);
        let bytes = pk.as_bytes();
        Address::from_slice(&keccak256(&bytes[1..])[12..])
    }

    #[derive(Default)]
    struct World {
        accounts: BTreeMap<Address, Account>,
        storage: BTreeMap<(Address, B256), U256>,
        codes: BTreeMap<B256, Bytes>,
        hashes: BTreeMap<u64, B256>,
        wide: BTreeMap<Address, WideBalance>,
    }

    impl StateRead for World {
        fn account(&self, a: Address) -> Option<Account> {
            self.accounts.get(&a).cloned()
        }
        fn storage(&self, a: Address, s: B256) -> U256 {
            self.storage.get(&(a, s)).copied().unwrap_or(U256::ZERO)
        }
        fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
            let mut flat = MemFlat::default();
            for (a, acc) in &self.accounts {
                flat.set_account(*a, Some(acc.clone()));
            }
            for ((a, s), v) in &self.storage {
                flat.set_slot(*a, *s, *v);
            }
            Ok(root_after(&flat, diff))
        }
    }

    impl BlockReader for World {
        fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
            None
        }
        fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
            None
        }
    }

    impl Env for World {
        fn hash_of(&self, n: u64) -> Option<B256> {
            self.hashes.get(&n).copied()
        }
        fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
            self.wide.iter().map(|(a, b)| (*a, b.clone())).collect()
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

    fn spec() -> ChainSpec {
        xone_chainspec::devnet()
    }

    fn headers() -> (Header, Header, Address) {
        let author = Address::repeat_byte(0x42);
        let parent = Header {
            number: 0,
            gas_limit: 30_000_000,
            ..Header::default()
        };
        let header = Header {
            parent_hash: parent.hash(),
            coinbase: author,
            number: 1,
            gas_limit: 30_000_000,
            timestamp: 1,
            ..Header::default()
        };
        (parent, header, author)
    }

    fn signed_legacy(to: Address, value: U256, nonce: u64, chain_id: u64) -> Bytes {
        signed_legacy_gas(to, value, nonce, chain_id, 21_000)
    }

    fn signed_legacy_gas(to: Address, value: U256, nonce: u64, chain_id: u64, gas: u64) -> Bytes {
        let key = test_key();
        #[derive(alloy_rlp::RlpEncodable)]
        struct Sign {
            nonce: u64,
            gas_price: u128,
            gas: u64,
            to: Address,
            value: U256,
            data: Bytes,
            chain_id: u64,
            r: u8,
            s: u8,
        }
        let payload = Sign {
            nonce,
            gas_price: 1,
            gas,
            to,
            value,
            data: Bytes::new(),
            chain_id,
            r: 0,
            s: 0,
        };
        let hash = keccak256(alloy_rlp::encode(&payload));
        let (sig, rec) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let v = U256::from(u64::from(rec.to_byte()) + 35 + chain_id.saturating_mul(2));
        #[derive(alloy_rlp::RlpEncodable)]
        struct Sent {
            nonce: u64,
            gas_price: u128,
            gas: u64,
            to: Address,
            value: U256,
            data: Bytes,
            v: U256,
            r: U256,
            s: U256,
        }
        let bytes = sig.to_bytes();
        let tx = Sent {
            nonce,
            gas_price: 1,
            gas,
            to,
            value,
            data: Bytes::new(),
            v,
            r: U256::from_be_slice(&bytes[..32]),
            s: U256::from_be_slice(&bytes[32..]),
        };
        Bytes::from(alloy_rlp::encode(&tx))
    }

    fn funded() -> World {
        let one = U256::from(1_000_000_000_000_000_000u64);
        let mut w = World::default();
        w.accounts.insert(
            addr_of(&test_key()),
            Account {
                nonce: 0,
                balance: WideBalance::from(one),
                ..Account::default()
            },
        );
        w
    }

    #[test]
    fn replay_without_the_original_db_matches_roots_and_receipts() {
        let spec = spec();
        let (parent, header, author) = headers();
        let to = Address::repeat_byte(0x11);
        let tx = signed_legacy(to, U256::from(1u64), 0, spec.chain_id);
        let body = Body {
            transactions: vec![tx],
            uncles: vec![],
            withdrawals: None,
        };
        let world = funded();
        let (wit, first) = export(&spec, &world, &header, author, &body, &parent, &world).unwrap();
        assert_eq!(wit.wide.len(), 0);
        let second = replay(&spec, &wit).unwrap();
        assert_eq!(second.state_root, first.state_root);
        assert_eq!(second.receipt_root, first.receipt_root);
        assert_eq!(second.receipts, first.receipts);
        let json = wit.to_json().unwrap();
        let round = Witness::from_json(&json).unwrap();
        let third = replay(&spec, &round).unwrap();
        assert_eq!(third.state_root, first.state_root);
    }

    #[test]
    fn removing_a_required_account_fails_clearly() {
        let spec = spec();
        let (parent, header, author) = headers();
        let to = Address::repeat_byte(0x11);
        let tx = signed_legacy(to, U256::from(1u64), 0, spec.chain_id);
        let body = Body {
            transactions: vec![tx],
            uncles: vec![],
            withdrawals: None,
        };
        let world = funded();
        let (mut wit, _) = export(&spec, &world, &header, author, &body, &parent, &world).unwrap();
        wit.accounts.remove(&addr_of(&test_key()));
        match replay(&spec, &wit) {
            Err(WitnessError::Missing(m)) => assert!(m.contains("account"), "{m}"),
            other => panic!("expected a missing-item error, got {other:?}"),
        }
    }

    #[test]
    fn witness_keeps_wide_balances() {
        let spec = spec();
        let (parent, header, author) = headers();
        let body = Body {
            transactions: vec![],
            uncles: vec![],
            withdrawals: None,
        };
        let mut world = World::default();
        let mut bytes = vec![1u8; 40];
        bytes[0] = 1;
        let wide = WideBalance::from_be_bytes(&bytes);
        let who = Address::repeat_byte(0x77);
        world.accounts.insert(
            who,
            Account {
                nonce: 0,
                balance: wide.clone(),
                ..Account::default()
            },
        );
        world.wide.insert(who, wide.clone());
        let (wit, _) = export(&spec, &world, &header, author, &body, &parent, &world).unwrap();
        assert_eq!(wit.wide.get(&who), Some(&wide));
        assert_eq!(
            wit.accounts
                .get(&who)
                .and_then(|a| a.as_ref())
                .map(|a| &a.balance),
            Some(&wide)
        );
        let _ = replay(&spec, &wit).unwrap();
    }

    /// `overlay_getLogs`: the overridden code runs in place of the stored one and its log is
    /// returned; without the override the stored code emits none. `overlay_callConstructor`: a
    /// creation call returns the runtime code of the init code.
    #[test]
    fn overridden_code_emits_its_logs_and_a_constructor_returns_runtime_code() {
        let spec = spec();
        let (parent, mut header, _) = headers();
        header.layout = xone_primitives::HeaderLayout::Ethereum;
        let c = Address::repeat_byte(0xc0);
        let mut world = funded();
        let stop = Bytes::from_static(&[0x00]);
        world.codes.insert(keccak256(&stop), stop.clone());
        world.accounts.insert(
            c,
            Account {
                code_hash: keccak256(&stop),
                ..Account::default()
            },
        );
        let tx = signed_legacy_gas(c, U256::ZERO, 0, spec.chain_id, 100_000);
        let body = Body {
            transactions: vec![tx],
            uncles: vec![],
            withdrawals: None,
        };
        let run = |o| crate::execute_overridden(&spec, &world, &header, &body, &parent, &world, o);
        assert_eq!(run(BTreeMap::new()).unwrap(), vec![vec![]]);
        // LOG1(0, 0, 0xaa); STOP
        let emit = Bytes::from_static(&[0x60, 0xaa, 0x60, 0x00, 0x60, 0x00, 0xa1, 0x00]);
        let o = crate::call::AccountOverride {
            code: Some(emit.clone()),
            ..Default::default()
        };
        let logs = run(BTreeMap::from([(c, o)])).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].len(), 1);
        assert_eq!(logs[0][0].address, c);
        assert_eq!(logs[0][0].data.topics(), &[B256::with_last_byte(0xaa)]);
        // the override is gone after the run
        assert_eq!(run(BTreeMap::new()).unwrap(), vec![vec![]]);

        // init code: CODECOPY(0, 12, 8); RETURN(0, 8), then the 8 runtime bytes
        let mut init = vec![
            0x60, 0x08, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x08, 0x60, 0x00, 0xf3,
        ];
        init.extend_from_slice(&emit);
        let m = crate::call::CallMsg {
            from: addr_of(&test_key()),
            gas: 1_000_000,
            data: Bytes::from(init),
            ..Default::default()
        };
        let out = crate::call::call(&spec, &world, &header, &world, &m).unwrap();
        assert_eq!(out.output, emit);
    }
}
