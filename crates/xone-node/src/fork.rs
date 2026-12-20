//! `--dev.fork`: an isolated development chain that pins a remote block and lazily
//! fetches proven account, storage and code from that block. The source is contacted only
//! with read methods; no transaction is sent to it. Repeated starts reuse the pinned block
//! written in `<datadir>/dev/fork.json`.
//!
//! `--dev.fork-tx <hash>` pins the parent of the transaction's block and, at start, runs
//! the block's transactions before it (and the transaction itself with `--dev.fork-tx-after`) on
//! the pinned state with the XDC executor and the block's own environment. Each receipt is
//! compared with the source's; the first difference stops the start. The resulting writes overlay
//! the pin, so RPC reads and `eth_call` see the state in the middle of the block.

use std::{
    collections::{HashMap, VecDeque},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use xone_primitives::WideBalance;
use xone_snap::rpcproof::{verify_account, verify_slot};
use xone_state::{Account, Missing, StateDiff, StateRead};

use crate::observe::wire;
use crate::services::gaprpc::{http_json, read_answer, ANSWER_DEADLINE};

/// Methods a fork source may be asked. Anything else, including `eth_send*`, is refused.
const READ_METHODS: &[&str] = &[
    "eth_getBlockByNumber",
    "eth_chainId",
    "eth_getProof",
    "eth_getCode",
    "eth_getBalance",
    "eth_getTransactionCount",
    "eth_getStorageAt",
    "web3_clientVersion",
    "eth_getTransactionByHash",
    "eth_getTransactionReceipt",
    "debug_getRawBlock",
    "debug_getBlockRlp",
];

const ACCOUNT_CAP: usize = 4096;
const SLOT_CAP: usize = 16_384;
const CODE_CAP: usize = 512;
/// The proven-read cache file: format version, size bound, and flush interval.
const CACHE_VERSION: u32 = 1;
const CACHE_MAX_BYTES: u64 = 256 << 20;
const CACHE_FLUSH_EVERY: usize = 256;

/// On-disk pin (`dev/fork.json`, version 1). The block is stored as a number and hash so a
/// later start that still says `latest` does not move the pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub version: u32,
    pub url: String,
    pub block: u64,
    pub hash: B256,
    pub state_root: B256,
    pub parent_hash: B256,
    /// Chain id reported by the source; the local `--dev` chain id stays 1337.
    pub source_chain_id: u64,
    /// `--dev.fork-tx`: the transaction whose block follows the pinned block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<PinTx>,
}

/// The transaction of `--dev.fork-tx`: the pin is the parent of `block`; the overlay is the state
/// after transactions `0..index` of it, or `0..=index` when `after`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinTx {
    pub hash: B256,
    pub block: u64,
    pub block_hash: B256,
    pub index: u64,
    pub after: bool,
}

impl PinTx {
    /// How many transactions of the block run before the fork point.
    pub fn count(&self) -> usize {
        usize::try_from(self.index)
            .unwrap_or(usize::MAX)
            .saturating_add(usize::from(self.after))
    }
}

/// `--dev.fork-tx`: a 32-byte transaction hash.
pub fn parse_tx_hash(s: &str) -> Result<B256, String> {
    hash_of(&Value::String(s.to_owned())).map_err(|_| format!("invalid transaction hash {s}"))
}

impl Pin {
    pub fn path(datadir: &Path) -> PathBuf {
        datadir.join("dev/fork.json")
    }

    pub fn load(datadir: &Path) -> Result<Self, String> {
        let p = Self::path(datadir);
        let s = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let pin: Self = serde_json::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))?;
        if pin.version != 1 {
            return Err(format!(
                "{}: unsupported fork metadata version",
                p.display()
            ));
        }
        Ok(pin)
    }

    pub fn store(&self, datadir: &Path) -> Result<(), String> {
        let p = Self::path(datadir);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let mut t = p.clone();
        t.set_extension("json.tmp");
        // the URL can carry a provider API key: owner-only, as dev.rs and netgen.rs
        let body = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let write = || -> std::io::Result<()> {
            use std::io::Write as _;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(&t)?;
            // a temporary file left by an older run keeps its mode: narrow it too
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(&body)?;
            f.sync_all()
        };
        write().map_err(|e| format!("{}: {e}", t.display()))?;
        std::fs::rename(&t, &p).map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(())
    }
}

/// `--dev.fork-block`: `latest` (default), `finalized`, `earliest`, or a quantity.
pub fn parse_block_spec(s: &str) -> Result<String, String> {
    match s {
        "latest" | "finalized" | "earliest" | "pending" | "safe" => Ok(s.to_owned()),
        other => {
            if let Some(h) = other
                .strip_prefix("0x")
                .or_else(|| other.strip_prefix("0X"))
            {
                u64::from_str_radix(h, 16).map_err(|_| format!("invalid fork block {other}"))?;
                return Ok(other.to_owned());
            }
            other
                .parse::<u64>()
                .map_err(|_| format!("invalid fork block {other}"))?;
            Ok(format!("0x{:x}", other.parse::<u64>().unwrap()))
        }
    }
}

/// The largest fork source answer read.
const MAX_ANSWER: u64 = 64 << 20;

/// A JSON-RPC URL for `--dev.fork`: http(s), no credentials.
pub fn parse_fork_url(url: &str) -> Result<String, String> {
    let t = wire::parse_target(url, ["https", "http"], "/")?;
    let scheme = if t.tls { "https" } else { "http" };
    let path = if t.path.is_empty() { "/" } else { &t.path };
    // an IPv6 host keeps its brackets, so the URL parses again
    Ok(format!("{scheme}://{}:{}{path}", t.url_host(), t.port))
}

/// Resolve a pin against the source, or reuse a stored one so "latest" does not move.
/// `spec` is the operator's `--dev.fork-block` (None means `latest`).
pub fn resolve(url: &str, spec: Option<&str>, datadir: &Path, resume: bool) -> Result<Pin, String> {
    resolve_at(url, spec, None, datadir, resume)
}

/// [`resolve`], or with `tx` (`--dev.fork-tx` hash and `--dev.fork-tx-after`) the parent of the
/// transaction's block. A stored pin for another transaction is refused.
pub fn resolve_at(
    url: &str,
    spec: Option<&str>,
    tx: Option<(&str, bool)>,
    datadir: &Path,
    resume: bool,
) -> Result<Pin, String> {
    let url = parse_fork_url(url)?;
    let tx = tx
        .map(|(h, a)| parse_tx_hash(h).map(|h| (h, a)))
        .transpose()?;
    let spec = match spec {
        None | Some("") => "latest".to_owned(),
        Some(s) => parse_block_spec(s)?,
    };
    if resume {
        if let Ok(existing) = Pin::load(datadir) {
            if existing.url != url {
                return Err(
                    "the datadir is already forked from another URL; use an empty datadir".into(),
                );
            }
            if existing.tx.as_ref().map(|t| (t.hash, t.after)) != tx {
                return Err(
                    "the datadir is forked at another transaction; use an empty datadir".into(),
                );
            }
            // An explicit number or hash must match the stored pin; `latest` keeps it.
            if spec != "latest" && spec != "pending" && spec != "safe" && spec != "finalized" {
                let want = if let Some(h) = spec.strip_prefix("0x") {
                    u64::from_str_radix(h, 16).unwrap_or(u64::MAX)
                } else {
                    u64::MAX
                };
                if want != existing.block {
                    return Err(format!(
                        "the datadir is pinned at block {}, not {spec}",
                        existing.block
                    ));
                }
            }
            return Ok(existing);
        }
    }
    let mut rpc = Rpc::new(&url)?;
    let chain_id = quantity(&rpc.call("eth_chainId", json!([]))?)?.saturating_to::<u64>();
    let mut pin_tx = None;
    let block_id = if let Some((hash, after)) = tx {
        let t = rpc.call("eth_getTransactionByHash", json!([format!("{hash:#x}")]))?;
        if t.is_null() {
            return Err(format!("source has no transaction {hash:#x}"));
        }
        if t["blockNumber"].is_null() {
            return Err(format!("transaction {hash:#x} is not in a block yet"));
        }
        let block = quantity(&t["blockNumber"])?.saturating_to::<u64>();
        if block == 0 {
            return Err("a transaction of the genesis block has no parent to pin".into());
        }
        pin_tx = Some(PinTx {
            hash,
            block,
            block_hash: hash_of(&t["blockHash"])?,
            index: quantity(&t["transactionIndex"])?.saturating_to::<u64>(),
            after,
        });
        format!("0x{:x}", block - 1)
    } else if spec.chars().all(|c| c.is_ascii_digit()) {
        format!("0x{:x}", spec.parse::<u64>().unwrap())
    } else {
        spec.clone()
    };
    let b = rpc.call("eth_getBlockByNumber", json!([block_id, false]))?;
    if b.is_null() {
        return Err(format!("source has no block {spec}"));
    }
    let pin = Pin {
        version: 1,
        url,
        block: quantity(&b["number"])?.saturating_to::<u64>(),
        hash: hash_of(&b["hash"])?,
        state_root: hash_of(&b["stateRoot"])?,
        parent_hash: hash_of(&b["parentHash"])?,
        source_chain_id: chain_id,
        tx: pin_tx,
    };
    pin.store(datadir)?;
    Ok(pin)
}

/// Live fork source: proven reads at the pinned block, with a bounded cache.
pub struct Fork {
    pub pin: Pin,
    rpc: Mutex<Rpc>,
    accounts: Mutex<Lru<Address, Option<Account>>>,
    slots: Mutex<Lru<(Address, B256), U256>>,
    codes: Mutex<Lru<B256, Bytes>>,
    /// Proof requests sent to the source.
    pub requests: AtomicU64,
    /// Reads answered by the on-disk cache.
    pub hits: AtomicU64,
    disk: Option<Mutex<Disk>>,
    /// `--dev.fork-tx`: the writes of the replayed transactions, read before the pin.
    overlay: std::sync::OnceLock<Replayed>,
}

/// The state the replayed transactions of `--dev.fork-tx` wrote.
#[derive(Debug, Default)]
pub struct Replayed {
    pub diff: StateDiff,
    pub codes: std::collections::BTreeMap<B256, Bytes>,
    /// Transactions run.
    pub txs: usize,
    pub gas_used: u64,
}

/// `<dir>/fork/<source chain id>/<block hash>.json`: proven values (not the proofs) of one
/// pin, shared by every dev datadir that forks the same block.
#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    version: u32,
    chain_id: u64,
    block_hash: B256,
    accounts: Vec<(Address, Option<CachedAccount>)>,
    slots: Vec<(Address, B256, U256)>,
    codes: Vec<(B256, Bytes)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedAccount {
    nonce: u64,
    balance: U256,
    storage_root: B256,
    code_hash: B256,
}

/// The loaded cache: no eviction, bounded by [`CACHE_MAX_BYTES`] (an estimate of the encoding).
struct Disk {
    path: PathBuf,
    accounts: HashMap<Address, Option<Account>>,
    slots: HashMap<(Address, B256), U256>,
    codes: HashMap<B256, Bytes>,
    bytes: u64,
    fresh: usize,
}

impl Disk {
    fn path(dir: &Path, pin: &Pin) -> PathBuf {
        dir.join("fork")
            .join(pin.source_chain_id.to_string())
            .join(format!("{:#x}.json", pin.hash))
    }

    /// The file of `pin`, or an empty cache when it is missing, too large, unreadable, or made
    /// for another pin or format.
    fn open(dir: &Path, pin: &Pin) -> Self {
        let path = Self::path(dir, pin);
        let mut d = Self {
            path,
            accounts: HashMap::new(),
            slots: HashMap::new(),
            codes: HashMap::new(),
            bytes: 0,
            fresh: 0,
        };
        let Ok(meta) = std::fs::metadata(&d.path) else {
            return d;
        };
        if meta.len() > 2 * CACHE_MAX_BYTES + 4096 {
            eprintln!("dev.fork: {} is too large; ignored", d.path.display());
            return d;
        }
        let file: CacheFile = match std::fs::read(&d.path)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        {
            Ok(f) => f,
            Err(e) => {
                eprintln!("dev.fork: {}: {e}; ignored", d.path.display());
                return d;
            }
        };
        if file.version != CACHE_VERSION
            || file.chain_id != pin.source_chain_id
            || file.block_hash != pin.hash
        {
            eprintln!(
                "dev.fork: {} is for another pin or format; ignored",
                d.path.display()
            );
            return d;
        }
        for (a, acc) in file.accounts {
            let acc = acc.map(|c| Account {
                nonce: c.nonce,
                balance: WideBalance::from(c.balance),
                storage_root: c.storage_root,
                code_hash: c.code_hash,
            });
            d.add_account(a, acc);
        }
        for (a, k, v) in file.slots {
            d.add_slot((a, k), v);
        }
        for (h, c) in file.codes {
            d.add_code(h, c);
        }
        d.fresh = 0;
        d
    }

    fn room(&mut self, n: u64) -> bool {
        if self.bytes + n > CACHE_MAX_BYTES {
            return false;
        }
        self.bytes += n;
        self.fresh += 1;
        true
    }

    fn add_account(&mut self, a: Address, acc: Option<Account>) {
        // only a balance that fits the file's U256 is kept
        if acc.as_ref().is_some_and(|x| x.balance.to_u256().is_none())
            || self.accounts.contains_key(&a)
        {
            return;
        }
        if self.room(260) {
            self.accounts.insert(a, acc);
        }
    }

    fn add_slot(&mut self, k: (Address, B256), v: U256) {
        if !self.slots.contains_key(&k) && self.room(220) {
            self.slots.insert(k, v);
        }
    }

    fn add_code(&mut self, h: B256, c: Bytes) {
        if !self.codes.contains_key(&h) && self.room(2 * c.len() as u64 + 80) {
            self.codes.insert(h, c);
        }
    }

    /// Writes the cache with a temporary file and a rename.
    fn flush(&mut self, pin: &Pin) -> Result<(), String> {
        let file = CacheFile {
            version: CACHE_VERSION,
            chain_id: pin.source_chain_id,
            block_hash: pin.hash,
            accounts: self
                .accounts
                .iter()
                .map(|(a, acc)| {
                    let c = acc.as_ref().and_then(|x| {
                        Some(CachedAccount {
                            nonce: x.nonce,
                            balance: x.balance.to_u256()?,
                            storage_root: x.storage_root,
                            code_hash: x.code_hash,
                        })
                    });
                    (*a, c)
                })
                .collect(),
            slots: self.slots.iter().map(|((a, k), v)| (*a, *k, *v)).collect(),
            codes: self.codes.iter().map(|(h, c)| (*h, c.clone())).collect(),
        };
        let dir = self.path.parent().ok_or("no cache directory")?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let tmp = self.path.with_extension("json.tmp");
        let body = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, body).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        self.fresh = 0;
        Ok(())
    }
}

/// `--dev.fork-cache`: `off`, a directory, or unset for `$XDG_CACHE_HOME/xone` (else
/// `$HOME/.cache/xone`); `None` when there is no such directory.
pub fn cache_dir(flag: Option<&str>) -> Option<PathBuf> {
    match flag {
        Some("off") => None,
        Some(d) if !d.is_empty() => Some(PathBuf::from(d)),
        _ => std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .map(|d| d.join("xone")),
    }
}

impl Drop for Fork {
    fn drop(&mut self) {
        if let Some(d) = &self.disk {
            let mut d = d.lock().unwrap_or_else(|e| e.into_inner());
            if d.fresh > 0 {
                if let Err(e) = d.flush(&self.pin) {
                    eprintln!("dev.fork: the read cache is not written: {e}");
                }
            }
            eprintln!(
                "dev.fork: {} proof requests, {} cache hits ({})",
                self.requests.load(Ordering::Relaxed),
                self.hits.load(Ordering::Relaxed),
                d.path.display()
            );
        }
    }
}

impl Fork {
    pub fn new(pin: Pin) -> Result<Self, String> {
        Self::with_cache(pin, None)
    }

    /// With `cache`, proven reads are loaded from and kept in the pin's file under it.
    pub fn with_cache(pin: Pin, cache: Option<&Path>) -> Result<Self, String> {
        Ok(Self {
            rpc: Mutex::new(Rpc::new(&pin.url)?),
            disk: cache.map(|c| Mutex::new(Disk::open(c, &pin))),
            pin,
            accounts: Mutex::new(Lru::new(ACCOUNT_CAP)),
            slots: Mutex::new(Lru::new(SLOT_CAP)),
            codes: Mutex::new(Lru::new(CODE_CAP)),
            requests: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            overlay: std::sync::OnceLock::new(),
        })
    }

    /// The replayed writes of `--dev.fork-tx`, once [`Self::replay`] ran.
    pub fn replayed(&self) -> Option<&Replayed> {
        self.overlay.get()
    }

    /// `--dev.fork-tx`: fetch the transaction's block and its parent from the source
    /// (`debug_getRawBlock`, else `debug_getBlockRlp`; each checked against its hash), run the
    /// transactions before the fork point on the pinned state with the source chain's rules, and
    /// compare each receipt with `eth_getTransactionReceipt`. On success the writes overlay the pin.
    pub fn replay(&self) -> Result<&Replayed, String> {
        let Some(t) = self.pin.tx.clone() else {
            return Err("no --dev.fork-tx in the pin".into());
        };
        if let Some(r) = self.overlay.get() {
            return Ok(r);
        }
        let spec = source_spec(self.pin.source_chain_id)?;
        let (header, body) = self.raw_block(t.block, t.block_hash)?;
        let (parent, _) = self.raw_block(self.pin.block, self.pin.hash)?;
        let n = t.count();
        if body.transactions.len() < n {
            return Err(format!(
                "block {} has {} transactions, not {n}",
                t.block,
                body.transactions.len()
            ));
        }
        let b = self.call(
            "eth_getBlockByNumber",
            json!([format!("0x{:x}", t.block), false]),
        )?;
        let mut hashes = b["transactions"]
            .as_array()
            .ok_or("the source block has no transaction list")?
            .iter()
            .map(hash_of)
            .collect::<Result<Vec<_>, _>>()?;
        if hashes.get(usize::try_from(t.index).unwrap_or(usize::MAX)) != Some(&t.hash) {
            return Err(format!(
                "transaction {:#x} is not at index {} of block {}",
                t.hash, t.index, t.block
            ));
        }
        hashes.truncate(n);
        let mut expected = Vec::with_capacity(n);
        for h in &hashes {
            expected.push(self.call("eth_getTransactionReceipt", json!([format!("{h:#x}")]))?);
        }
        let fail = AtomicBool::new(false);
        let view = Pinned {
            fork: self,
            fail: &fail,
        };
        let env = ReplayEnv {
            fork: self,
            hashes: Mutex::new(HashMap::new()),
        };
        let r = replay_prefix(
            &spec, &view, &header, &body, n, &parent, &env, &hashes, &expected,
        );
        if fail.load(Ordering::Relaxed) {
            return Err("a pinned state read failed during the replay".into());
        }
        let r = r?;
        let _ = self.overlay.set(r);
        self.overlay.get().ok_or_else(|| "no replay".into())
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.rpc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .call(method, params)
    }

    /// Block `number` from the source as RLP, checked against `hash`.
    fn raw_block(
        &self,
        number: u64,
        hash: B256,
    ) -> Result<(xone_primitives::Header, xone_consensus::verify::Body), String> {
        let q = format!("0x{number:x}");
        let v = self
            .call("debug_getRawBlock", json!([q]))
            .or_else(|_| self.call("debug_getBlockRlp", json!([number])))
            .map_err(|e| format!("block {number} as RLP: {e}"))?;
        let raw = hex::decode(v.as_str().ok_or("raw block is not hex")?)
            .map_err(|e| format!("raw block {number}: {e}"))?;
        let (h, b) = xone_sync::import::decode_block(&raw)
            .map_err(|e| format!("raw block {number}: {e}"))?;
        if h.hash() != hash {
            return Err(format!(
                "raw block {number} hashes to {:#x}, not {hash:#x}",
                h.hash()
            ));
        }
        Ok((h, b))
    }

    /// Runs `f` on the disk cache and flushes it every [`CACHE_FLUSH_EVERY`] new entries.
    fn disk<T>(&self, f: impl FnOnce(&mut Disk) -> T) -> Option<T> {
        let d = self.disk.as_ref()?;
        let mut d = d.lock().unwrap_or_else(|e| e.into_inner());
        let out = f(&mut d);
        if d.fresh >= CACHE_FLUSH_EVERY {
            if let Err(e) = d.flush(&self.pin) {
                eprintln!("dev.fork: the read cache is not written: {e}");
            }
        }
        Some(out)
    }

    fn hit<T>(&self, v: Option<T>) -> Option<T> {
        if v.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        v
    }

    /// The account after the replayed transactions, else at the pin.
    pub fn account(&self, address: Address) -> Result<Option<Account>, String> {
        if let Some(a) = self
            .overlay
            .get()
            .and_then(|o| o.diff.accounts.get(&address))
        {
            return Ok(a.clone());
        }
        self.pinned_account(address)
    }

    /// The slot after the replayed transactions, else at the pin.
    pub fn storage(&self, address: Address, slot: B256) -> Result<U256, String> {
        if let Some(o) = self.overlay.get() {
            if let Some(v) = o.diff.storage.get(&(address, slot)) {
                return Ok(*v);
            }
            if o.diff.wiped.contains(&address)
                || matches!(o.diff.accounts.get(&address), Some(None))
            {
                return Ok(U256::ZERO);
            }
        }
        self.pinned_storage(address, slot)
    }

    fn pinned_account(&self, address: Address) -> Result<Option<Account>, String> {
        if let Some(v) = self.hit(self.disk(|d| d.accounts.get(&address).cloned()).flatten()) {
            return Ok(v);
        }
        if let Some(v) = self
            .accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&address)
        {
            return Ok(v.clone());
        }
        let (acc, _) = self.proof(address, &[])?;
        self.disk(|d| d.add_account(address, acc.clone()));
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put(address, acc.clone());
        if let Some(ref a) = acc {
            if a.code_hash != KECCAK256_EMPTY {
                let _ = self.code_of(address, a.code_hash);
            }
        }
        Ok(acc)
    }

    fn pinned_storage(&self, address: Address, slot: B256) -> Result<U256, String> {
        let k = (address, slot);
        if let Some(v) = self.hit(self.disk(|d| d.slots.get(&k).copied()).flatten()) {
            return Ok(v);
        }
        if let Some(v) = self.slots.lock().unwrap_or_else(|e| e.into_inner()).get(&k) {
            return Ok(*v);
        }
        let (acc, slots) = self.proof(address, &[slot])?;
        self.disk(|d| d.add_account(address, acc.clone()));
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put(address, acc);
        let v = slots.into_iter().next().unwrap_or(U256::ZERO);
        self.disk(|d| d.add_slot(k, v));
        self.slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put(k, v);
        Ok(v)
    }

    pub fn code(&self, hash: B256) -> Option<Bytes> {
        if let Some(c) = self.overlay.get().and_then(|o| o.codes.get(&hash)) {
            return Some(c.clone());
        }
        if let Some(c) = self.hit(self.disk(|d| d.codes.get(&hash).cloned()).flatten()) {
            return Some(c);
        }
        self.codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&hash)
            .cloned()
    }

    fn code_of(&self, address: Address, hash: B256) -> Result<Bytes, String> {
        if let Some(c) = self.code(hash) {
            return Ok(c);
        }
        let v = self.rpc.lock().unwrap_or_else(|e| e.into_inner()).call(
            "eth_getCode",
            json!([format!("{address:#x}"), format!("0x{:x}", self.pin.block)]),
        )?;
        let raw = hex::decode(v.as_str().ok_or("code is not hex")?).map_err(|e| e.to_string())?;
        let bytes = Bytes::from(raw);
        if keccak256(&bytes) != hash {
            return Err("source code does not match the proven code hash".into());
        }
        self.codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put(hash, bytes.clone());
        self.disk(|d| d.add_code(hash, bytes.clone()));
        Ok(bytes)
    }

    fn proof(
        &self,
        address: Address,
        slots: &[B256],
    ) -> Result<(Option<Account>, Vec<U256>), String> {
        let keys: Vec<String> = slots.iter().map(|s| format!("{s:#x}")).collect();
        let r = self.rpc.lock().unwrap_or_else(|e| e.into_inner()).call(
            "eth_getProof",
            json!([
                format!("{address:#x}"),
                keys,
                format!("0x{:x}", self.pin.block)
            ]),
        )?;
        self.requests.fetch_add(1, Ordering::Relaxed);
        let balance = quantity(&r["balance"])?;
        let acc = Account {
            nonce: quantity(&r["nonce"])?.saturating_to::<u64>(),
            balance: WideBalance::from_be_bytes(&balance.to_be_bytes_trimmed_vec()),
            storage_root: hash_of(&r["storageHash"])?,
            code_hash: hash_of(&r["codeHash"])?,
        };
        let empty = acc.nonce == 0
            && balance.is_zero()
            && acc.storage_root == Account::default().storage_root
            && acc.code_hash == KECCAK256_EMPTY;
        let account = (!empty).then_some(acc);
        verify_account(
            self.pin.state_root,
            address,
            account.as_ref(),
            &nodes(&r["accountProof"])?,
        )
        .map_err(|e| format!("unavailable historical state: {e}"))?;
        let sp = r["storageProof"].as_array().ok_or("no storageProof")?;
        if sp.len() != slots.len() {
            return Err("the answer holds another number of slots than asked".into());
        }
        let mut out = Vec::with_capacity(slots.len());
        if let Some(ref a) = account {
            for (slot, s) in slots.iter().zip(sp) {
                let v = quantity(&s["value"])?;
                verify_slot(a.storage_root, *slot, v, &nodes(&s["proof"])?)
                    .map_err(|e| format!("unavailable historical state: {e}"))?;
                out.push(v);
            }
        } else if !slots.is_empty() {
            // no account: every slot is zero; still check length
            out.resize(slots.len(), U256::ZERO);
        }
        Ok((account, out))
    }
}

/// Local `--dev` state first, then the pinned remote state. A failed source read is reported
/// through `fail` as [`Missing::ReadFailed`] (never as an invented zero or absent account).
pub struct ForkView<'a> {
    pub local: &'a dyn StateRead,
    pub fork: &'a Fork,
    pub fail: &'a AtomicBool,
}

impl StateRead for ForkView<'_> {
    fn account(&self, address: Address) -> Option<Account> {
        if let Some(a) = self.local.account(address) {
            return Some(a);
        }
        match self.fork.account(address) {
            Ok(v) => v,
            Err(_) => {
                self.fail.store(true, Ordering::Relaxed);
                None
            }
        }
    }

    fn storage(&self, address: Address, slot: B256) -> U256 {
        if self.local.account(address).is_some() {
            return self.local.storage(address, slot);
        }
        match self.fork.storage(address, slot) {
            Ok(v) => v,
            Err(_) => {
                self.fail.store(true, Ordering::Relaxed);
                U256::ZERO
            }
        }
    }

    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        self.local.root_with(diff)
    }
}

/// The built-in chain spec of the source chain, for the `--dev.fork-tx` replay.
fn source_spec(chain_id: u64) -> Result<xone_chainspec::ChainSpec, String> {
    use xone_chainspec::{EthereumNetwork as E, Network};
    if let Some(s) = Network::ALL
        .iter()
        .map(|n| n.spec())
        .find(|s| s.chain_id == chain_id)
    {
        return Ok(s);
    }
    if let Some(n) = [E::Mainnet, E::Sepolia, E::Hoodi]
        .into_iter()
        .find(|n| n.chain_id() == chain_id)
    {
        return n.spec().map_err(|e| e.to_string());
    }
    Err(format!(
        "--dev.fork-tx: no built-in chain spec for source chain {chain_id}"
    ))
}

/// Run the first `n` transactions of `header` on `view` and compare each receipt with the
/// source's `expected` answer: status (from Byzantium), gas used, cumulative gas and logs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn replay_prefix<V: StateRead, E: xone_executor::Env>(
    spec: &xone_chainspec::ChainSpec,
    view: &V,
    header: &xone_primitives::Header,
    body: &xone_consensus::verify::Body,
    n: usize,
    parent: &xone_primitives::Header,
    env: &E,
    hashes: &[B256],
    expected: &[Value],
) -> Result<Replayed, String> {
    let out = xone_executor::execute_prefix(spec, view, header, body, n, parent, env)
        .map_err(|e| format!("replay of block {}: {e}", header.number))?;
    for (i, (r, want)) in out.receipts.iter().zip(expected).enumerate() {
        let tx = hashes
            .get(i)
            .map_or(String::new(), |h| format!(" ({h:#x})"));
        let differ = |what: &str, ours: String, theirs: String| {
            format!(
                "replayed transaction {i}{tx} of block {} differs from the source: {what} {ours} here, {theirs} at the source",
                header.number
            )
        };
        if let Some(st) = want.get("status").filter(|v| !v.is_null()) {
            let ok = quantity(st)? == U256::from(1);
            if ok != r.success {
                return Err(differ("status", r.success.to_string(), ok.to_string()));
            }
        }
        let cumulative = json_cumulative(spec, header.timestamp, &out.receipts, i);
        for (what, ours, field) in [
            ("gasUsed", r.gas_used, "gasUsed"),
            ("cumulativeGasUsed", cumulative, "cumulativeGasUsed"),
        ] {
            let theirs = quantity(&want[field])?.saturating_to::<u64>();
            if theirs != ours {
                return Err(differ(what, ours.to_string(), theirs.to_string()));
            }
        }
        let logs = want["logs"].as_array().map_or(&[][..], Vec::as_slice);
        if logs.len() != r.logs.len() {
            return Err(differ(
                "log count",
                r.logs.len().to_string(),
                logs.len().to_string(),
            ));
        }
        for (j, (l, w)) in r.logs.iter().zip(logs).enumerate() {
            let topics: Vec<B256> = w["topics"]
                .as_array()
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .map(hash_of)
                .collect::<Result<_, _>>()?;
            let data =
                hex::decode(w["data"].as_str().unwrap_or("0x")).map_err(|e| e.to_string())?;
            let addr: Address = w["address"]
                .as_str()
                .and_then(|a| a.parse().ok())
                .ok_or("log without address")?;
            if l.address != addr || l.topics() != topics.as_slice() || l.data.data[..] != data[..] {
                return Err(differ(&format!("log {j}"), format!("{l:?}"), w.to_string()));
            }
        }
    }
    Ok(Replayed {
        txs: out.receipts.len(),
        gas_used: json_cumulative(
            spec,
            header.timestamp,
            &out.receipts,
            out.receipts.len().saturating_sub(1),
        ),
        diff: out.diff,
        codes: out.codes,
    })
}

/// The source's `cumulativeGasUsed` for receipt `i`. Under EIP-8116 each stored field is that
/// transaction's gas, so the JSON value is the sum through `i`. Otherwise the stored field is
/// already the running sum.
fn json_cumulative(
    spec: &xone_chainspec::ChainSpec,
    time: u64,
    receipts: &[xone_evm::special::Receipt],
    i: usize,
) -> u64 {
    let Some(r) = receipts.get(i) else {
        return 0;
    };
    if spec.is_eip8116_at(time) {
        receipts[..=i]
            .iter()
            .fold(0, |sum, r| sum.saturating_add(r.cumulative_gas_used))
    } else {
        r.cumulative_gas_used
    }
}

/// The pinned state with no replay overlay: what the replay starts from.
struct Pinned<'a> {
    fork: &'a Fork,
    fail: &'a AtomicBool,
}

impl StateRead for Pinned<'_> {
    fn account(&self, address: Address) -> Option<Account> {
        self.fork.pinned_account(address).unwrap_or_else(|_| {
            self.fail.store(true, Ordering::Relaxed);
            None
        })
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        self.fork.pinned_storage(address, slot).unwrap_or_else(|_| {
            self.fail.store(true, Ordering::Relaxed);
            U256::ZERO
        })
    }
    /// The replay keeps writes, not a trie: no root is computed (pre-Byzantium receipts carry zero).
    fn root_with(&self, _: &StateDiff) -> Result<B256, Missing> {
        Ok(B256::ZERO)
    }
}

/// The block environment of the replay: BLOCKHASH from the source, code from the pin.
struct ReplayEnv<'a> {
    fork: &'a Fork,
    hashes: Mutex<HashMap<u64, Option<B256>>>,
}

impl xone_consensus::chain::BlockReader for ReplayEnv<'_> {
    fn header(&self, _: B256, _: u64) -> Option<xone_consensus::chain::HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<xone_consensus::chain::SignTx>> {
        None
    }
}

impl xone_executor::Env for ReplayEnv<'_> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        let mut m = self.hashes.lock().unwrap_or_else(|e| e.into_inner());
        *m.entry(number).or_insert_with(|| {
            let b = self
                .fork
                .call(
                    "eth_getBlockByNumber",
                    json!([format!("0x{number:x}"), false]),
                )
                .ok()?;
            hash_of(&b["hash"]).ok()
        })
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        self.fork.code(hash)
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

struct Rpc {
    target: wire::Target,
}

impl Rpc {
    fn new(url: &str) -> Result<Self, String> {
        Ok(Self {
            target: wire::parse_target(url, ["https", "http"], "/")?,
        })
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        if !READ_METHODS.contains(&method) {
            return Err(format!(
                "fork source refuses {method}: only read methods are sent to the remote node"
            ));
        }
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
        let t = &self.target;
        let (mut s, _) =
            wire::connect(t, true, Duration::from_secs(15)).map_err(|e| e.to_string())?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            t.path,
            t.authority(),
            body.len()
        );
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        // bounded in size and in time: a source that keeps sending, or drips, cannot hold the call
        let raw = read_answer(&mut s, MAX_ANSWER, ANSWER_DEADLINE)
            .map_err(|e| format!("fork source: {e}"))?;
        let v = http_json(&raw)?;
        if let Some(e) = v.get("error") {
            let msg = e
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or(&e.to_string())
                .to_owned();
            return Err(format!("unavailable historical state: {msg}"));
        }
        v.get("result").cloned().ok_or_else(|| "no result".into())
    }
}

fn quantity(v: &Value) -> Result<U256, String> {
    let s = v.as_str().ok_or("not a quantity")?;
    let h = s.strip_prefix("0x").ok_or("quantity without 0x")?;
    if h.is_empty() {
        return Err("empty quantity".into());
    }
    U256::from_str_radix(h, 16).map_err(|e| e.to_string())
}

fn hash_of(v: &Value) -> Result<B256, String> {
    let b = hex::decode(v.as_str().ok_or("not hex")?).map_err(|e| e.to_string())?;
    (b.len() == 32)
        .then(|| B256::from_slice(&b))
        .ok_or_else(|| "not 32 bytes".into())
}

fn nodes(v: &Value) -> Result<Vec<Bytes>, String> {
    v.as_array()
        .ok_or("proof is not a list")?
        .iter()
        .map(|n| {
            hex::decode(n.as_str().ok_or("node is not hex")?)
                .map(Bytes::from)
                .map_err(|e| e.to_string())
        })
        .collect()
}

struct Lru<K, V> {
    cap: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Clone + Eq + std::hash::Hash, V> Lru<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }
    fn get(&mut self, k: &K) -> Option<&V> {
        self.map.get(k)
    }
    fn put(&mut self, k: K, v: V) {
        if self.map.insert(k.clone(), v).is_none() {
            self.order.push_back(k);
        }
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn tmp() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "xone-fork-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn fork_url_refuses_credentials_and_accepts_http() {
        assert!(parse_fork_url("http://user:pass@127.0.0.1:8545").is_err());
        assert!(parse_fork_url("http://127.0.0.1:8545").is_ok());
    }

    /// an IPv6 fork URL keeps its brackets and opens; Host carries the port; the answer
    /// read is bounded.
    #[test]
    fn ipv6_fork_url_round_trips_and_host_has_the_port() {
        let u = parse_fork_url("http://[::1]:8545").unwrap();
        assert_eq!(u, "http://[::1]:8545/");
        assert!(Rpc::new(&u).is_ok());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(String::new()));
        let seen2 = seen.clone();
        thread::spawn(move || {
            if let Some(mut s) = l.incoming().flatten().next() {
                let mut buf = vec![0; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                *seen2.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n"
                );
                // a source that keeps sending
                let chunk = vec![b' '; 1 << 20];
                for _ in 0..80 {
                    if s.write_all(&chunk).is_err() {
                        break;
                    }
                }
            }
        });
        let mut rpc = Rpc::new(&format!("http://{addr}/")).unwrap();
        let e = rpc.call("eth_chainId", json!([])).unwrap_err();
        assert!(e.contains("answer larger than"), "{e}");
        let req = seen.lock().unwrap().clone();
        assert!(req.contains(&format!("Host: {addr}\r\n")), "{req}");
    }

    #[test]
    fn block_spec_normalises_decimal() {
        assert_eq!(parse_block_spec("100").unwrap(), "0x64");
        assert_eq!(parse_block_spec("latest").unwrap(), "latest");
        assert!(parse_block_spec("nope").is_err());
    }

    /// A read-only stub: answers one pin, counts methods, and refuses unknown ones.
    fn serve(
        replies: Arc<Mutex<HashMap<String, Value>>>,
        calls: Arc<Mutex<Vec<String>>>,
    ) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = vec![0; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let v: Value =
                    serde_json::from_str(body.trim_end_matches('\0')).unwrap_or(json!({}));
                let method = v["method"].as_str().unwrap_or("").to_owned();
                calls.lock().unwrap().push(method.clone());
                let result = replies
                    .lock()
                    .unwrap()
                    .get(&method)
                    .cloned()
                    .unwrap_or(Value::Null);
                let payload = json!({"jsonrpc":"2.0","id":1,"result":result}).to_string();
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
            }
        });
        format!("http://{addr}/")
    }

    #[test]
    fn resolve_pins_latest_once_and_reuses_the_file() {
        let replies = Arc::new(Mutex::new(HashMap::from([
            ("eth_chainId".into(), json!("0x33")),
            (
                "eth_getBlockByNumber".into(),
                json!({
                    "number": "0x64",
                    "hash": format!("{:#x}", B256::repeat_byte(0x11)),
                    "stateRoot": format!("{:#x}", B256::repeat_byte(0x22)),
                    "parentHash": format!("{:#x}", B256::repeat_byte(0x33)),
                }),
            ),
        ])));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let url = serve(replies, calls.clone());
        let dir = tmp();
        let a = resolve(&url, Some("latest"), &dir, false).unwrap();
        assert_eq!(a.block, 100);
        assert_eq!(a.source_chain_id, 0x33);
        let first = calls.lock().unwrap().len();
        let b = resolve(&url, Some("latest"), &dir, true).unwrap();
        assert_eq!(a, b);
        assert_eq!(
            calls.lock().unwrap().len(),
            first,
            "resume must not re-resolve latest"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rpc_refuses_to_send_a_transaction_to_the_source() {
        let mut rpc = Rpc {
            target: wire::parse_target("http://127.0.0.1:1", ["https", "http"], "/").unwrap(),
        };
        let e = rpc
            .call("eth_sendRawTransaction", json!(["0x00"]))
            .unwrap_err();
        assert!(e.contains("refuses"), "{e}");
    }

    #[test]
    fn pin_roundtrip_is_stable() {
        let dir = tmp();
        let pin = Pin {
            version: 1,
            url: "http://127.0.0.1:8545/".into(),
            block: 7,
            hash: B256::repeat_byte(1),
            state_root: B256::repeat_byte(2),
            parent_hash: B256::repeat_byte(3),
            source_chain_id: 51,
            tx: None,
        };
        pin.store(&dir).unwrap();
        assert_eq!(Pin::load(&dir).unwrap(), pin);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let m = std::fs::metadata(Pin::path(&dir)).unwrap();
            assert_eq!(
                m.permissions().mode() & 0o777,
                0o600,
                "fork.json is owner-only"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// a second fork on the same pin answers from the cache file and sends no proof
    /// request; a file for another pin is ignored; `off` disables the cache.
    #[test]
    fn proven_reads_persist_per_pin_and_a_foreign_file_is_ignored() {
        let empty_root = Account::default().storage_root;
        let replies = Arc::new(Mutex::new(HashMap::from([(
            "eth_getProof".into(),
            json!({"nonce": "0x0", "balance": "0x0", "storageHash": format!("{empty_root:#x}"),
                "codeHash": format!("{KECCAK256_EMPTY:#x}"), "accountProof": [], "storageProof": []}),
        )])));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let url = serve(replies, calls.clone());
        let pin = Pin {
            version: 1,
            url,
            block: 100,
            hash: B256::repeat_byte(0x11),
            state_root: empty_root,
            parent_hash: B256::ZERO,
            source_chain_id: 51,
            tx: None,
        };
        let dir = tmp();
        let a = Address::repeat_byte(0xab);
        let proofs = || {
            calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| *m == "eth_getProof")
                .count()
        };
        {
            let f = Fork::with_cache(pin.clone(), Some(&dir)).unwrap();
            assert_eq!(f.account(a).unwrap(), None);
            assert_eq!(f.requests.load(Ordering::Relaxed), 1);
        }
        assert!(dir
            .join("fork/51")
            .join(format!("{:#x}.json", pin.hash))
            .exists());
        let before = proofs();
        {
            let f = Fork::with_cache(pin.clone(), Some(&dir)).unwrap();
            assert_eq!(f.account(a).unwrap(), None);
            assert_eq!(f.requests.load(Ordering::Relaxed), 0);
            assert_eq!(f.hits.load(Ordering::Relaxed), 1);
        }
        assert_eq!(proofs(), before, "a cached read sent a proof request");
        // the same file renamed for another pin is refused by its header
        let other = Pin {
            hash: B256::repeat_byte(0x12),
            ..pin.clone()
        };
        std::fs::copy(Disk::path(&dir, &pin), Disk::path(&dir, &other)).unwrap();
        {
            let f = Fork::with_cache(other, Some(&dir)).unwrap();
            f.account(a).unwrap();
            assert_eq!(f.hits.load(Ordering::Relaxed), 0);
            assert_eq!(f.requests.load(Ordering::Relaxed), 1);
        }
        assert_eq!(cache_dir(Some("off")), None);
        assert_eq!(cache_dir(Some("/x")), Some(PathBuf::from("/x")));
        let _ = std::fs::remove_dir_all(dir);
    }
    /// An EIP-155 transfer of `value` wei to 0x..01 at 2 gwei, signed by `k`.
    fn transfer(k: &secp256k1::SecretKey, chain: u64, nonce: u64, value: u64) -> Bytes {
        use alloy_rlp::Encodable;
        let fields = |v: u64, r: U256, s: U256| {
            let mut p = vec![];
            nonce.encode(&mut p);
            2_000_000_000u64.encode(&mut p);
            21_000u64.encode(&mut p);
            Address::repeat_byte(1).encode(&mut p);
            U256::from(value).encode(&mut p);
            Bytes::new().encode(&mut p);
            v.encode(&mut p);
            r.encode(&mut p);
            s.encode(&mut p);
            let mut out = vec![];
            alloy_rlp::Header {
                list: true,
                payload_length: p.len(),
            }
            .encode(&mut out);
            out.extend_from_slice(&p);
            out
        };
        let digest = keccak256(fields(chain, U256::ZERO, U256::ZERO));
        let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
            secp256k1::Message::from_digest(digest.0),
            k,
        );
        let (id, rs) = sig.serialize_compact();
        let id = u64::from(u8::from(id));
        Bytes::from(fields(
            35 + 2 * chain + id,
            U256::from_be_slice(&rs[..32]),
            U256::from_be_slice(&rs[32..]),
        ))
    }

    /// the first transaction of a two-transfer block runs alone (the second does not), the
    /// receipt matches the source's, and a source receipt with other gas stops the replay.
    #[test]
    fn replay_runs_the_prefix_and_stops_on_a_receipt_difference() {
        let spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        let k = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
        let pk = k.public_key().serialize_uncompressed();
        let from = Address::from_slice(&keccak256(&pk[1..])[12..]);
        let mut state = xone_executor::test_env::MemEnv::default();
        state.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u64).pow(U256::from(18u64))),
                ..Account::default()
            },
        );
        // Before Hoodi amsterdamTime (1_797_361_944): a post-Amsterdam header needs a
        // block access list, and a plain 21_000 transfer then fails.
        let parent = xone_primitives::Header {
            number: 9,
            timestamp: 1_797_361_931,
            gas_limit: 30_000_000,
            base_fee: Some(U256::from(1_000_000_000u64)),
            layout: xone_primitives::HeaderLayout::Ethereum,
            excess_blob_gas: Some(0),
            blob_gas_used: Some(0),
            ..Default::default()
        };
        let header = xone_primitives::Header {
            number: 10,
            timestamp: 1_797_361_943,
            parent_hash: parent.hash(),
            coinbase: Address::repeat_byte(0xfe),
            parent_beacon_root: Some(B256::ZERO),
            ..parent.clone()
        };
        let body = xone_consensus::verify::Body {
            transactions: vec![
                transfer(&k, spec.chain_id, 0, 5),
                transfer(&k, spec.chain_id, 1, 7),
            ],
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let ok = json!({"status": "0x1", "gasUsed": "0x5208", "cumulativeGasUsed": "0x5208", "logs": []});
        let r = replay_prefix(
            &spec,
            &state,
            &header,
            &body,
            1,
            &parent,
            &state,
            &[],
            std::slice::from_ref(&ok),
        )
        .unwrap();
        assert_eq!(r.txs, 1);
        assert_eq!(r.gas_used, 21_000);
        let to = r.diff.accounts[&Address::repeat_byte(1)].clone().unwrap();
        assert_eq!(
            to.balance,
            WideBalance::from(U256::from(5u64)),
            "only the first transfer ran"
        );
        assert_eq!(r.diff.accounts[&from].as_ref().unwrap().nonce, 1);
        let mut bad = ok;
        bad["gasUsed"] = json!("0x5209");
        let e = replay_prefix(
            &spec,
            &state,
            &header,
            &body,
            1,
            &parent,
            &state,
            &[B256::repeat_byte(9)],
            &[bad],
        )
        .unwrap_err();
        assert!(e.contains("gasUsed") && e.contains("transaction 0"), "{e}");
    }

    /// With EIP-8116 the stored receipt field is the transaction's own gas. The source still
    /// reports a running `cumulativeGasUsed`, and the replay's block gas is that sum.
    #[test]
    fn replay_sums_eip8116_per_tx_gas_against_the_source_cumulative() {
        let mut spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        let k = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
        let pk = k.public_key().serialize_uncompressed();
        let from = Address::from_slice(&keccak256(&pk[1..])[12..]);
        let mut state = xone_executor::test_env::MemEnv::default();
        state.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u64).pow(U256::from(18u64))),
                ..Account::default()
            },
        );
        let parent = xone_primitives::Header {
            number: 9,
            timestamp: 1_797_361_931,
            gas_limit: 30_000_000,
            base_fee: Some(U256::from(1_000_000_000u64)),
            layout: xone_primitives::HeaderLayout::Ethereum,
            excess_blob_gas: Some(0),
            blob_gas_used: Some(0),
            ..Default::default()
        };
        let header = xone_primitives::Header {
            number: 10,
            timestamp: 1_797_361_943,
            parent_hash: parent.hash(),
            coinbase: Address::repeat_byte(0xfe),
            parent_beacon_root: Some(B256::ZERO),
            ..parent.clone()
        };
        spec.eip8116_time = Some(header.timestamp);
        assert!(spec.is_eip8116_at(header.timestamp));
        let body = xone_consensus::verify::Body {
            transactions: vec![
                transfer(&k, spec.chain_id, 0, 5),
                transfer(&k, spec.chain_id, 1, 7),
            ],
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let one = json!({"status": "0x1", "gasUsed": "0x5208", "cumulativeGasUsed": "0x5208", "logs": []});
        let two = json!({"status": "0x1", "gasUsed": "0x5208", "cumulativeGasUsed": "0xa410", "logs": []});
        let r = replay_prefix(
            &spec,
            &state,
            &header,
            &body,
            2,
            &parent,
            &state,
            &[],
            &[one, two],
        )
        .unwrap();
        assert_eq!(r.txs, 2);
        assert_eq!(r.gas_used, 42_000);
    }

    /// `--dev.fork-tx` pins the parent of the transaction's block and stores the
    /// transaction; a restart for another transaction is refused; the overlay is read first.
    #[test]
    fn fork_tx_pins_the_parent_and_the_overlay_is_read_first() {
        let tx = B256::repeat_byte(0x44);
        let replies = Arc::new(Mutex::new(HashMap::from([
            ("eth_chainId".into(), json!("0x33")),
            (
                "eth_getTransactionByHash".into(),
                json!({"blockNumber": "0x65", "blockHash": format!("{:#x}", B256::repeat_byte(0x55)), "transactionIndex": "0x2"}),
            ),
            (
                "eth_getBlockByNumber".into(),
                json!({
                    "number": "0x64",
                    "hash": format!("{:#x}", B256::repeat_byte(0x11)),
                    "stateRoot": format!("{:#x}", B256::repeat_byte(0x22)),
                    "parentHash": format!("{:#x}", B256::repeat_byte(0x33)),
                }),
            ),
        ])));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let url = serve(replies, calls.clone());
        let dir = tmp();
        let h = format!("{tx:#x}");
        let pin = resolve_at(&url, None, Some((&h, false)), &dir, false).unwrap();
        assert_eq!(pin.block, 100);
        let t = pin.tx.clone().unwrap();
        assert_eq!((t.block, t.index, t.count()), (101, 2, 2));
        assert!(calls
            .lock()
            .unwrap()
            .contains(&"eth_getTransactionByHash".to_owned()));
        assert_eq!(
            resolve_at(&url, None, Some((&h, false)), &dir, true).unwrap(),
            pin
        );
        let e = resolve_at(&url, None, Some((&h, true)), &dir, true).unwrap_err();
        assert!(e.contains("another transaction"), "{e}");
        assert!(parse_tx_hash("0x12").is_err());

        let fork = Fork::new(pin).unwrap();
        let a = Address::repeat_byte(0xaa);
        let mut diff = StateDiff::default();
        diff.accounts.insert(
            a,
            Some(Account {
                nonce: 3,
                ..Account::default()
            }),
        );
        diff.storage.insert((a, B256::ZERO), U256::from(9u64));
        fork.overlay
            .set(Replayed {
                diff,
                ..Replayed::default()
            })
            .unwrap();
        assert_eq!(fork.account(a).unwrap().unwrap().nonce, 3);
        assert_eq!(fork.storage(a, B256::ZERO).unwrap(), U256::from(9u64));
        let _ = std::fs::remove_dir_all(dir);
    }
}
