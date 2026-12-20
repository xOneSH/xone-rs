//! The `pool` service: `xone_builder::txpool::Pool` fed from gossip and `eth_sendRawTransaction`,
//! reset on every new head of the chain, serving the RPC `PoolApi`.
//!
//! Newly executable transactions are packed with [`crate::services::txgossip`] and sent to peers
//! (`Transactions` 0x02); [`PropStats`] records the effects. The default authority is
//! [`Authority::Syncing`] until the producer sets it.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use serde_json::{json, Value};
use tokio::{runtime::Handle, task::JoinHandle};
use xone_builder::{
    producer::build::Cand,
    txpool::{
        frame::PrefixSimulator,
        lifecycle::{Event as LifeEvent, Status},
        pq::{Origin, PqTicket},
        prop_stats::PropStats,
        special::Authority,
        validate::min_gas_price,
        ApplyProber, Config, Error as TxError, Pool, PoolTx,
    },
};
use xone_net::eth::Raw;
use xone_rpc::api::PoolApi;
use xone_sync::chain::ChainRead;

use super::{
    core::{now, Core, Dyn},
    from_wire,
};
use crate::lifecycle::{Service, ServiceError};

mod locals;
pub use locals::LocalCfg;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The hash of the consensus encoding ([`xone_executor::tx::tx_hash`]): a type-3 blob tx may
/// arrive wrapped as `0x03 || rlp([payload, blobs, commitments, proofs])`. Hive send-blob-tx
/// expects this hash, not keccak of the wrapper.
fn consensus_hash(raw: &[u8]) -> B256 {
    match xone_executor::tx::consensus_encoding(raw) {
        Ok(c) => xone_executor::tx::tx_hash(&c),
        Err(_) => keccak256(raw),
    }
}

fn lifecycle_json(ev: &LifeEvent) -> Value {
    let mut m = json!({"hash": format!("{:#x}", ev.hash()), "event": ev.status().as_str()});
    if let LifeEvent::Replaced { old, .. } = ev {
        m["oldHash"] = json!(format!("{old:#x}"));
    }
    m
}

struct Inner {
    pool: Pool,
    /// Consensus encodings of what the pool holds: the pool keeps decoded transactions only.
    /// [`Inner::release`] keeps it to the pool's live transactions after every mutation.
    raws: super::blob_store::Raws,
    /// Arrival order of what the pool holds (`--dev.order fifo`): a counter value per hash,
    /// kept to the live transactions with `raws`.
    arrivals: HashMap<B256, u64>,
    next_arrival: u64,
    /// hashes of transactions refused for a reason no later state can change.
    invalid: Invalid,
    /// blob versioned hash to the hash of the pooled transaction whose sidecar carries it.
    /// Kept to the live transactions with `raws`.
    blob_ix: HashMap<B256, B256>,
    /// the pooled blob transactions (sender, nonce, sidecar bytes) and their byte total,
    /// kept to the live transactions with `raws`.
    blobs: HashMap<B256, BlobHeld>,
    blob_bytes: u64,
    /// nonce-gapped blob transactions waiting for the missing nonce (geth `gapped`):
    /// hash to (arrival second, consensus encoding), at most [`MAX_GAPPED`], [`GAPPED_LIFETIME`] s.
    gapped: HashMap<B256, (u64, Bytes)>,
    /// geth `limbo`: the network wrapper of each blob transaction a block included, with
    /// that block's number, kept until the block is finalized so a reorg can put it back.
    limbo: HashMap<B256, (u64, Bytes)>,
    limbo_bytes: u64,
}

/// EIP-8141 frame transaction type.
const FRAME_TX_TYPE: u8 = 6;
/// Gossiped frame transactions held back during block imports, at most.
const MAX_DEFERRED_FRAMES: usize = 4096;
/// Deferred frame transactions admitted per batch, so a new import waits for one batch at most.
const DEFERRED_FRAME_BATCH: usize = 64;

/// Held from the start to the end of a block import ([`PoolShared::block_import_guard`]).
pub struct BlockImportGuard {
    pool: Arc<PoolShared>,
}

impl Drop for BlockImportGuard {
    fn drop(&mut self) {
        if self
            .pool
            .imports
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.pool.admit_deferred_frames();
        }
    }
}

/// geth `maxGapped` and `gappedLifetime` (`blobpool.go`).
const MAX_GAPPED: usize = 128;
const GAPPED_LIFETIME: u64 = 60;
/// geth `txpool.ErrAlreadyReserved`.
const ALREADY_RESERVED: &str = "address already reserved";

/// one pooled blob transaction.
#[derive(Clone, Copy)]
struct BlobHeld {
    from: Address,
    nonce: u64,
    bytes: u64,
    fee_cap: u128,
    blob_fee_cap: u128,
}

/// geth `blobpool/priority.go`: `log1.125(x)`, the "fee jump" of a fee.
fn jumps(x: u128) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let x = x.max(1) as f64;
    x.ln() / 1.125f64.ln()
}

/// geth `evictheap.go`: the priority of one sender, its lowest fee caps over its blob
/// transactions in fee jumps above the next base fee and blob base fee; lower is evicted first.
fn priority<'a>(txs: impl Iterator<Item = &'a BlobHeld>, base: u128, blob_base: u128) -> f64 {
    let (f, b) = txs.fold((u128::MAX, u128::MAX), |(f, b), t| {
        (f.min(t.fee_cap), b.min(t.blob_fee_cap))
    });
    (jumps(f) - jumps(base)).min(jumps(b) - jumps(blob_base))
}

/// `--blobpool.datacap` and `--blobpool.maxperaccount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobLimits {
    /// Sidecar bytes the pool may hold; 0 is no cap.
    pub datacap: u64,
    /// Blob transactions one sender may hold; 0 is no limit.
    pub per_account: u64,
}

impl Default for BlobLimits {
    /// 1 GiB of sidecars (on disk under Ethereum rules), 16 per sender (geth `maxTxsPerAccount`, reth).
    fn default() -> Self {
        Self {
            datacap: 1 << 30,
            per_account: 16,
        }
    }
}

/// The bytes of the sidecar of a type-3 network wrapper (blobs, commitments and proofs).
fn sidecar_bytes(raw: &[u8]) -> Option<u64> {
    let (b, c, p) = xone_executor::tx::blob_sidecar(raw)?;
    let n: usize = b.iter().chain(&c).chain(&p).map(Vec::len).sum();
    Some(u64::try_from(n).unwrap_or(u64::MAX))
}

impl Inner {
    /// keep the wrapper of a blob transaction block `number` included. The limbo holds at
    /// most `cap` bytes (0: no cap); the oldest blocks go first.
    fn limbo_push(&mut self, h: B256, number: u64, raw: Bytes, cap: u64) {
        self.limbo_bytes += raw.len() as u64;
        if let Some((_, old)) = self.limbo.insert(h, (number, raw)) {
            self.limbo_bytes -= old.len() as u64;
        }
        while cap > 0 && self.limbo_bytes > cap {
            let Some(oldest) = self
                .limbo
                .iter()
                .min_by_key(|(_, (n, _))| *n)
                .map(|(h, _)| *h)
            else {
                break;
            };
            self.limbo_take(&oldest);
        }
    }

    fn limbo_take(&mut self, h: &B256) -> Option<Bytes> {
        let (_, raw) = self.limbo.remove(h)?;
        self.limbo_bytes -= raw.len() as u64;
        Some(raw)
    }

    /// Keep the wire form of an admitted transaction; a type-3 one keeps its sidecar.
    fn keep(&mut self, h: B256, raw: &[u8]) {
        if let Some((_, commitments, _)) = xone_executor::tx::blob_sidecar(raw) {
            for c in &commitments {
                self.blob_ix.insert(xone_evm::kzg::versioned_hash(c), h);
            }
        }
        self.raws.insert(h, Bytes::copy_from_slice(raw));
    }

    /// count an admitted blob transaction against the limits.
    fn keep_blob(&mut self, h: B256, held: BlobHeld) {
        if let Some(old) = self.blobs.insert(h, held) {
            self.blob_bytes = self.blob_bytes.saturating_sub(old.bytes);
        }
        self.blob_bytes = self.blob_bytes.saturating_add(held.bytes);
    }

    /// why `held` may not enter, given what the pool holds and `pending` (blob transactions
    /// of the same batch that passed this check). A replacement of a pooled sender and nonce is
    /// always let through to the pool's own replacement rules: it frees the bytes it replaces.
    fn blob_refusal(
        &self,
        lim: BlobLimits,
        held: BlobHeld,
        pending: &[BlobHeld],
    ) -> Option<String> {
        let all = || self.blobs.values().chain(pending);
        if all().any(|b| b.from == held.from && b.nonce == held.nonce) {
            return None;
        }
        let bytes = all().fold(0u64, |s, b| s.saturating_add(b.bytes));
        if lim.datacap > 0 && bytes.saturating_add(held.bytes) > lim.datacap {
            return Some(format!(
                "blob pool full: {bytes} of {} sidecar bytes held (--blobpool.datacap)",
                lim.datacap
            ));
        }
        let mine = all().filter(|b| b.from == held.from).count();
        if lim.per_account > 0 && u64::try_from(mine).unwrap_or(u64::MAX) >= lim.per_account {
            return Some(format!(
                "too many blob transactions from {:#x}: {mine} held (--blobpool.maxperaccount)",
                held.from
            ));
        }
        None
    }

    /// when `held` does not fit, the pooled blob transaction to evict for it: the highest
    /// nonce of the sender with the lowest priority, if that priority is below the newcomer's
    /// (its own pooled transactions counted). `fees` is the next base fee and blob base fee.
    fn blob_victim(&self, held: BlobHeld, fees: (u128, u128)) -> Option<B256> {
        let mut by: HashMap<Address, Vec<(&B256, &BlobHeld)>> = HashMap::new();
        for (h, b) in &self.blobs {
            by.entry(b.from).or_default().push((h, b));
        }
        let mine = by.remove(&held.from).unwrap_or_default();
        let mine = priority(mine.iter().map(|(_, b)| *b).chain([&held]), fees.0, fees.1);
        let (worst, p) = by
            .into_values()
            .map(|v| {
                let p = priority(v.iter().map(|(_, b)| *b), fees.0, fees.1);
                (v, p)
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))?;
        if p < mine {
            worst.iter().max_by_key(|(_, b)| b.nonce).map(|(h, _)| **h)
        } else {
            None
        }
    }
}

/// a bounded negative cache of transactions whose refusal does not depend on the chain state
/// (undecodable, bad signature or chain id, unsupported type, oversized, under the intrinsic or
/// floor gas, tip above fee cap, nonce at its maximum). A repeat is answered from here without a
/// signature recovery. Balance, nonce, price, pool-capacity and gas-limit refusals are never
/// kept: the same transaction can be admitted once the state changes. Two generations of
/// [`INVALID_GEN`] hashes bound it.
#[derive(Default)]
struct Invalid {
    cur: HashMap<B256, String>,
    old: HashMap<B256, String>,
}

/// Hashes per generation of [`Invalid`].
const INVALID_GEN: usize = 4096;

impl Invalid {
    fn get(&mut self, h: &B256) -> Option<String> {
        if let Some(e) = self.cur.get(h) {
            return Some(e.clone());
        }
        let e = self.old.remove(h)?;
        self.insert(*h, e.clone());
        Some(e)
    }

    fn insert(&mut self, h: B256, e: String) {
        if self.cur.len() >= INVALID_GEN {
            self.old = std::mem::take(&mut self.cur);
        }
        self.cur.insert(h, e);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.cur.len() + self.old.len()
    }
}

/// Whether a pool refusal holds whatever the state: what [`Invalid`] keeps and what a gossiping
/// peer is charged for. Fork-gated refusals (`TypeNotSupported` before Berlin, London, EIP-1559,
/// Cancun or Prague; `MaxInitCodeSize` from Shanghai) depend on the pool head and are valid
/// once it passes the fork, so they are neither cached nor charged.
fn permanent(e: &TxError) -> bool {
    matches!(
        e,
        TxError::Decode(_)
            | TxError::InvalidSender(_)
            | TxError::Oversized { .. }
            | TxError::IntrinsicGas { .. }
            | TxError::FloorDataGas { .. }
            | TxError::TipAboveFeeCap
            | TxError::NonceMax
            | TxError::PqSignature(_)
            | TxError::PqRoute
    )
}

impl Inner {
    /// Drops the encodings of transactions the pool no longer holds: replaced, evicted for price
    /// or space, expired or made stale by a reset. Each admitted transaction adds exactly one
    /// entry, so the map can only outgrow the pool when the pool removed something; the scan runs
    /// only then, and is bounded by the pool size plus one batch.
    fn release(&mut self, stats: &PropStats) {
        if self.raws.len() > self.pool.len().0 {
            let pool = &self.pool;
            self.raws.retain(|h| pool.has(h));
            let raws = &self.raws;
            self.blob_ix.retain(|_, h| raws.contains_key(h));
            self.blobs.retain(|h, _| raws.contains_key(h));
            self.blob_bytes = self
                .blobs
                .values()
                .fold(0, |s, b| s.saturating_add(b.bytes));
            let dropped: Vec<B256> = self
                .arrivals
                .keys()
                .copied()
                .filter(|h| !pool.has(h))
                .collect();
            self.arrivals.retain(|h, _| pool.has(h));
            for h in dropped {
                stats.remove(h);
            }
        }
    }
}

pub struct PoolShared {
    inner: Mutex<Inner>,
    core: Arc<Core>,
    /// first-seen and gossip outcomes for `txpool_propagationStats`.
    stats: PropStats,
    /// The pool lifetime (`--txpool.lifetime`): a backup older than this is expired.
    lifetime_secs: u64,
    /// Outbound gossip; set once the net service is up.
    gossip: Mutex<Option<std::sync::Arc<super::txgossip::TxGossip>>>,
    /// Shared with [`crate::devctl::DevControl`] on `--dev` so admission can impersonate.
    impersonate: Mutex<Option<Arc<crate::impersonate::Impersonation>>>,
    /// admission refusals and lifecycle drops, for `xone_txpool_dropped_total`.
    pub drops: crate::observe::metrics::DropTallies,
    /// `--permissions.accounts`, the senders the pool admits. None: everyone.
    allowlist: Mutex<Option<Arc<crate::permissions::AccountAllowlist>>>,
    /// `--txpool.filter`.
    filter: Mutex<Option<Arc<crate::txfilter::AddressFilter>>>,
    /// local transactions; None with `--txpool.nolocals` (and until set).
    locals: Mutex<Option<locals::Locals>>,
    /// `--txpool.censor.detect`; None: off.
    censor: Mutex<Option<xone_builder::txpool::censor::Detector>>,
    /// the blob transaction limits.
    blob_limits: Mutex<BlobLimits>,
    /// blob wrappers a previous run left in the blob store, admitted again at start.
    blob_left: Mutex<Vec<Bytes>>,
    /// `--cache.prewarm-pool`.
    prewarm: std::sync::atomic::AtomicBool,
    /// pool transactions the warming ran in the EVM (all heads).
    prewarm_runs: std::sync::atomic::AtomicU64,
    /// Block imports in progress (`BlockImportGuard`): while non-zero, frame transactions a
    /// peer gossiped wait in `deferred_frames` instead of being validated.
    imports: std::sync::atomic::AtomicUsize,
    /// Gossiped frame transactions held back during a block import, with the sender's address.
    deferred_frames: Mutex<std::collections::VecDeque<(Option<std::net::IpAddr>, Bytes)>>,
    /// Deferred frame transactions dropped because the queue was full.
    deferred_frames_dropped: std::sync::atomic::AtomicU64,
    /// the last pending view, per head and admission generation (`pending::cached`).
    pub(super) pending: super::pending::PendingCache,
}

/// transactions and wall time one head may spend on warming.
const PREWARM_TXS: usize = 256;
const PREWARM_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);

/// Besu `TX_SENDER_NOT_AUTHORIZED`.
const NOT_AUTHORIZED: &str = "Sender account not authorized to send transactions";

/// EIP-8141: simulates the validation prefix of a frame transaction on the pool's state with the
/// node's code store, for the public mempool trace rules.
struct CoreSim {
    core: Arc<Core>,
}

impl PrefixSimulator for CoreSim {
    fn simulate(
        &self,
        state: &dyn xone_state::StateRead,
        head: &xone_executor::frame_sim::SimHead,
        f: &xone_evm::frame::FrameTx,
        len: usize,
        deploy: Option<usize>,
    ) -> Result<(), String> {
        let hist = read_hist(&self.core)?;
        xone_executor::frame_sim::simulate_prefix(
            &self.core.spec,
            &xone_executor::frame_sim::DynView(state),
            &*hist,
            head,
            f,
            len,
            deploy,
        )
    }
}

/// The chain history for a pool callback. The pool may be called from a thread that already
/// reads the history: wait a little, never queue behind a writer.
fn read_hist(
    core: &Core,
) -> Result<std::sync::RwLockReadGuard<'_, super::hist::HistInner>, String> {
    let mut tries = 0;
    loop {
        match core.hist.inner.try_read() {
            Ok(g) => return Ok(g),
            Err(std::sync::TryLockError::Poisoned(p)) => return Ok(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err("chain history busy".to_owned());
            }
        }
    }
}

/// The apply-token probes of the pool (geth `legacypool.validateTx`): on the pool's head state,
/// called with the chain's current header.
struct CoreApplyProber {
    core: Arc<Core>,
}

impl ApplyProber for CoreApplyProber {
    fn probe(
        &self,
        state: &dyn xone_state::StateRead,
        tx: &xone_executor::tx::Tx,
    ) -> Result<(), String> {
        let hist = read_hist(&self.core)?;
        let head = hist.tip().header.clone();
        xone_executor::apply_token::check_at_head(
            &self.core.spec,
            &xone_executor::frame_sim::DynView(state),
            &*hist,
            &head,
            tx,
        )
    }
}

/// The node's code store for the pool's sender-code checks.
struct CoreCode {
    core: Arc<Core>,
}

impl xone_builder::txpool::CodeReader for CoreCode {
    fn code(&self, hash: alloy_primitives::B256) -> Option<alloy_primitives::Bytes> {
        let hist = read_hist(&self.core).ok()?;
        xone_executor::Env::code(&*hist, hash)
    }
}

impl PoolShared {
    pub fn new(core: Arc<Core>) -> Result<Self, String> {
        Self::with_config(core, &Config::default())
    }

    /// A pool with the operator's `[txpool]` limits.
    pub fn with_config(core: Arc<Core>, cfg: &Config) -> Result<Self, String> {
        let (number, _) = core.head();
        let (gas, time, next_base) = {
            let h = core.hist.read();
            let t = &h.tip().header;
            (t.gas_limit, t.timestamp, pending_base_fee(&core.spec, t))
        };
        let mut pool = Pool::new(core.spec.clone(), cfg, Authority::Syncing, number, gas)
            .map_err(|e| e.to_string())?;
        // the time forks of the head from the start, not from the first new block
        pool.start_at(time, next_base).map_err(|e| e.to_string())?;
        pool.set_prefix_simulator(Arc::new(CoreSim { core: core.clone() }));
        pool.set_apply_prober(Arc::new(CoreApplyProber { core: core.clone() }));
        pool.set_code_reader(Arc::new(CoreCode { core: core.clone() }));
        Ok(Self {
            inner: Mutex::new(Inner {
                pool,
                raws: Default::default(),
                arrivals: HashMap::new(),
                next_arrival: 0,
                invalid: Invalid::default(),
                blob_ix: HashMap::new(),
                blobs: HashMap::new(),
                blob_bytes: 0,
                gapped: HashMap::new(),
                limbo: HashMap::new(),
                limbo_bytes: 0,
            }),
            core,
            stats: PropStats::new(),
            lifetime_secs: cfg.sanitized().lifetime_secs,
            gossip: Mutex::new(None),
            impersonate: Mutex::new(None),
            drops: crate::observe::metrics::DropTallies::default(),
            allowlist: Mutex::new(None),
            filter: Mutex::new(None),
            locals: Mutex::new(None),
            censor: Mutex::new(None),
            blob_limits: Mutex::new(BlobLimits::default()),
            blob_left: Mutex::new(Vec::new()),
            prewarm: std::sync::atomic::AtomicBool::new(false),
            prewarm_runs: std::sync::atomic::AtomicU64::new(0),
            imports: std::sync::atomic::AtomicUsize::new(0),
            deferred_frames: Mutex::new(std::collections::VecDeque::new()),
            deferred_frames_dropped: std::sync::atomic::AtomicU64::new(0),
            pending: Default::default(),
        })
    }

    /// `--rpc.pending-block`: what the `pending` tag returns.
    pub fn set_pending_mode(&self, m: crate::config::PendingBlock) {
        self.pending.set_mode(m);
    }

    /// turn pool warming on (`--cache.prewarm-pool`). Off by default.
    pub fn set_prewarm(&self, on: bool) {
        self.prewarm.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// pool transactions the warming has run in the EVM so far.
    pub fn prewarm_runs(&self) -> u64 {
        self.prewarm_runs.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// between payloads, read the state that the best pending transactions name, so the disk
    /// caches are warm for the next block, then run each of them in the EVM on the head state as a
    /// call (nothing is written), so the slots their code reads are warm too. Best tip first.
    /// Stops at a new head or after `PREWARM_BUDGET`. Returns the number of keys read; 0 when off,
    /// on XDC rules, or when the store is busy.
    pub fn prewarm_pool(&self) -> usize {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.prewarm.load(Relaxed) || !self.core.spec.ethereum_rules {
            return 0;
        }
        let (_, head) = self.core.head();
        let Some(base_fee) = pending_base_fee(&self.core.spec, &self.core.hist.read().tip().header)
        else {
            return 0;
        };
        let (pending, _) = self.pending_raws(base_fee, false);
        let mut txs: Vec<_> = pending
            .values()
            .flatten()
            .map(|c| c.tx.tx.clone())
            .collect();
        // the best tip first: the transactions the next block most likely holds
        let tip = |t: &xone_executor::tx::Tx| {
            let over = t.gas_price.saturating_sub(U256::from(base_fee));
            t.priority_fee.map_or(over, |p| p.min(over))
        };
        txs.sort_by_key(|t| std::cmp::Reverse(tip(t)));
        txs.truncate(PREWARM_TXS);
        let keys = xone_executor::pending_keys(&txs, xone_executor::PREFETCH_MAX);
        let deadline = std::time::Instant::now() + PREWARM_BUDGET;
        let mut done = 0;
        for chunk in keys.chunks(64) {
            // a new head or the budget ends it; a busy store (a block commits) is not waited for
            if self.core.head().1 != head || std::time::Instant::now() >= deadline {
                break;
            }
            let ok = self
                .core
                .chain
                .try_with_store(|s| match xone_sync::store::Store::state_at(s, head) {
                    Ok(v) => {
                        xone_executor::warm_keys(&*v, chunk);
                        true
                    }
                    Err(_) => false,
                })
                .unwrap_or(false);
            if !ok {
                break;
            }
            done += chunk.len();
        }
        // the slots the code reads: each transaction as a call on the head state, one store borrow
        // each, so a commit is not held up for longer than one call
        let header = self.core.hist.read().tip().header.clone();
        for t in &txs {
            if self.core.head().1 != head || std::time::Instant::now() >= deadline {
                break;
            }
            let m = xone_executor::call::CallMsg {
                from: t.from,
                to: t.to,
                gas: t.gas,
                value: t.value,
                data: t.data.clone(),
                access_list: t
                    .access_list
                    .iter()
                    .map(|i| (i.address, i.keys.clone()))
                    .collect(),
                authorizations: t.authorizations.clone(),
                ..Default::default()
            };
            let ran = self
                .core
                .chain
                .try_with_store(|s| match xone_sync::store::Store::state_at(s, head) {
                    Ok(v) => {
                        let hist = self.core.hist.read();
                        let view = crate::services::core::Dyn(&*v);
                        let _ =
                            xone_executor::call::call(&self.core.spec, &view, &header, &*hist, &m);
                        true
                    }
                    Err(_) => false,
                })
                .unwrap_or(false);
            if !ran {
                break;
            }
            self.prewarm_runs
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        done
    }

    /// `--blobpool.datacap` and `--blobpool.maxperaccount`.
    /// keep the sidecars of pooled blob transactions in `dir`, not in memory. The wrappers a
    /// previous run left there are added back by [`Self::load_blob_store`].
    pub fn set_blob_store(&self, dir: &std::path::Path) -> std::io::Result<()> {
        let left = self.lock().raws.open_disk(dir)?;
        *self
            .blob_left
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = left;
        Ok(())
    }

    /// admit the wrappers the blob store kept over a restart, each revalidated on the head
    /// state (KZG included) like an RPC submission, in nonce order. Returns (read, added).
    pub fn load_blob_store(&self) -> (usize, usize) {
        let left = std::mem::take(
            &mut *self
                .blob_left
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let chain = self.core.spec.chain_id;
        let profile = self.frame_profile();
        let mut by_nonce: Vec<(u64, &Bytes)> = left
            .iter()
            .filter_map(|r| {
                let t = xone_executor::tx::decode_in(r, chain, None, true, profile).ok()?;
                Some((t.nonce, r))
            })
            .collect();
        by_nonce.sort_by_key(|(n, _)| *n);
        let refs: Vec<&[u8]> = by_nonce.iter().map(|(_, r)| r.as_ref()).collect();
        let ok = self.add_raws(&refs).iter().filter(|r| r.is_ok()).count();
        (left.len(), ok)
    }

    /// bytes and count of the blob wrappers held on disk.
    pub fn blob_store_usage(&self) -> (u64, usize) {
        self.lock().raws.disk_usage()
    }

    pub fn set_blob_limits(&self, l: BlobLimits) {
        *self
            .blob_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = l;
    }

    /// `xone_txpool_blob_bytes`: sidecar bytes of the pooled blob transactions.
    pub fn blob_bytes(&self) -> u64 {
        self.lock().blob_bytes
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The frame-transaction profile at the pool head (`proofFramesTime`), for decoding what a
    /// peer or the backup hands the pool.
    pub fn frame_profile(&self) -> xone_evm::frame::Profile {
        self.lock().pool.frame_profile()
    }

    /// Whether the pool head is at Bogota, where a frame transaction (type 6) exists.
    pub fn frame_txs_on(&self) -> bool {
        self.lock().pool.frame_txs_on()
    }

    /// Whether the chain schedules Bogota at all (`bogotaTime`), so a frame transaction (type 6)
    /// is a known type even while the pool head is still before the fork.
    pub fn frame_txs_scheduled(&self) -> bool {
        self.core.spec.time_fork("bogota").is_some()
    }

    /// EIP-8077 fetch scheduling: `(account nonce at the head, pending nonce)` of each of `who`,
    /// read under one lock and one head state. Empty when the head state cannot be read.
    pub fn nonce_window(&self, who: &[Address]) -> HashMap<Address, (u64, u64)> {
        if who.is_empty() {
            return HashMap::new();
        }
        let mut g = self.lock();
        self.on_head(|st| {
            who.iter()
                .map(|a| {
                    let account = xone_state::StateRead::account(st, *a).map_or(0, |x| x.nonce);
                    (*a, (account, g.pool.nonce(st, *a)))
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// EIP-8077 `(source, nonce)` of a delivered transaction (consensus or network-wrapper
    /// encoding), decoded with sender recovery at the pool head
    /// ([`xone_builder::txpool::propagate::announced_origin`]); `None` when it does not decode.
    pub fn announced_origin(&self, raw: &[u8]) -> Option<(Address, u64)> {
        let profile = self.frame_profile();
        PoolTx::decode_in(raw, self.core.spec.chain_id, profile)
            .ok()
            .map(|t| xone_builder::txpool::propagate::announced_origin(&t))
    }

    /// geth `ValidateTxBasics` for one network-wrapper delivery, at the pool head and without
    /// state: the sidecar rules of [`Self::admit`] without KZG, decoding with sender recovery,
    /// the blob count of the head's fork ([`xone_evm::spec::max_blobs_per_tx`], geth
    /// `MaxBlobCount`) and [`xone_builder::txpool::validate::basics`].
    pub fn check_basics(&self, raw: &[u8]) -> Result<(), String> {
        let (forks, profile) = {
            let g = self.lock();
            (g.pool.time_forks(), g.pool.frame_profile())
        };
        let blobs = self.core.spec.ethereum_rules && forks[0];
        if blobs {
            xone_executor::tx::check_sidecar_in(raw, forks[2], false, profile)
                .map_err(|e| e.to_string())?;
        }
        let t =
            PoolTx::decode_in(raw, self.core.spec.chain_id, profile).map_err(|e| e.to_string())?;
        if blobs {
            use xone_evm::spec::SpecId;
            let fork = if forks[2] {
                SpecId::OSAKA
            } else if forks[1] {
                SpecId::PRAGUE
            } else {
                SpecId::CANCUN
            };
            let n = u64::try_from(t.tx.blob_hashes.len()).unwrap_or(u64::MAX);
            if let Some(max) = xone_evm::spec::max_blobs_per_tx(fork).filter(|&m| n > m) {
                return Err(format!("blob count {n}, limit {max}"));
            }
        }
        xone_builder::txpool::validate::basics(&self.lock().pool, &t).map_err(|e| e.to_string())
    }

    /// Runs `f` on the state of the chain head.
    fn on_head<R>(&self, f: impl FnOnce(&Dyn<'_>) -> R) -> Result<R, String> {
        self.on_state(self.core.head().1, f)
    }

    /// Runs `f` on the state of block `hash`.
    fn on_state<R>(&self, hash: B256, f: impl FnOnce(&Dyn<'_>) -> R) -> Result<R, String> {
        let (mut f, mut out) = (Some(f), None);
        self.core
            .chain
            .reader()
            .with_state(hash, &mut |s| {
                if let Some(f) = f.take() {
                    out = Some(f(&Dyn(s)));
                }
            })
            .map_err(|e| e.to_string())?;
        out.ok_or_else(|| "no head state".to_owned())
    }

    /// Consensus encodings in, one result per transaction (geth's error text on a refusal).
    /// Executable transactions in the pool (the stats board's pending count).
    pub fn pending_count(&self) -> usize {
        self.lock().pool.stats().0
    }

    /// `--dev` only: drops one pool transaction; `Ok(false)` when the pool does not hold it.
    /// Drops one pending or queued transaction by hash. Production admin RPC and `--dev`
    /// `anvil_dropTransaction` share this path.
    pub fn remove_pending(&self, hash: B256) -> Result<bool, String> {
        let mut g = self.lock();
        let r = self.on_head(|st| g.pool.drop_tx(st, hash))?;
        if r {
            self.stats.remove(hash);
        }
        g.release(&self.stats);
        Ok(r)
    }

    /// set the minimum tip; `revalidate` drops already held transactions below it.
    pub fn set_min_tip(&self, tip: u64, revalidate: bool) -> Result<u64, String> {
        let mut g = self.lock();
        self.on_head(|st| g.pool.set_min_tip(st, u128::from(tip), revalidate))?;
        g.release(&self.stats);
        Ok(tip)
    }

    /// `--dev` only: drops one pool transaction; `Ok(false)` when the pool does not hold it.
    pub fn dev_drop(&self, hash: B256) -> Result<bool, String> {
        self.remove_pending(hash)
    }

    /// `--dev` only: empties the pool; returns how many transactions went.
    pub fn dev_drop_all(&self) -> Result<usize, String> {
        let mut g = self.lock();
        let n = self.on_head(|st| g.pool.drop_all(st))?;
        g.release(&self.stats);
        Ok(n)
    }

    /// how many transactions the pool has admitted since the start: the generation an
    /// operator clears up to (`admin_clearTxPool`).
    pub fn generation(&self) -> u64 {
        self.lock().next_arrival
    }

    /// removes the transactions admitted up to generation `upto` (all held now when
    /// `None`) in one step under the pool lock; a transaction admitted after it stays.
    /// Later transactions of an affected sender go back to the queue, as for any removal. Returns
    /// the generation at the call and how many transactions went. The pool has no journal, so
    /// nothing comes back on a restart.
    pub fn clear(&self, upto: Option<u64>) -> Result<(u64, usize), String> {
        let mut g = self.lock();
        let generation = g.next_arrival;
        let upto = upto.unwrap_or(generation);
        let mut doomed: Vec<(u64, B256)> = g
            .arrivals
            .iter()
            .filter(|(_, a)| **a <= upto)
            .map(|(h, a)| (*a, *h))
            .collect();
        doomed.sort_unstable();
        let Inner { pool, .. } = &mut *g;
        let n = self.on_head(|st| doomed.iter().filter(|(_, h)| pool.drop_tx(st, *h)).count())?;
        g.release(&self.stats);
        Ok((generation, n))
    }

    /// Attach the live peer set so new transactions are packed and sent.
    pub fn set_gossip(&self, g: Arc<super::txgossip::TxGossip>) {
        *self.gossip.lock().unwrap_or_else(PoisonError::into_inner) = Some(g);
    }

    /// The sending peer already holds these hashes; do not bounce them back. `delivered`: it sent the
    /// transactions, not only an announcement ([`super::txgossip::TxGossip::note_known`]).
    pub fn gossip_known(&self, peer: &xone_net::rlpx::PeerId, hashes: &[B256], delivered: bool) {
        if let Some(g) = self
            .gossip
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            g.note_known(peer, hashes, delivered);
        }
    }

    /// A peer just connected: send it the pending transactions (geth `syncTransactions`).
    pub fn sync_new_peer(&self, peer: &xone_net::rlpx::PeerId, version: u64) {
        let Some(g) = self.gossip_handle() else {
            return;
        };
        let (pending, raws) = self.pending_raws(0, false);
        let txs: Vec<_> = pending.into_values().flatten().map(|c| c.tx).collect();
        g.sync_new_peer(peer, version, &txs, &raws, &self.stats);
    }

    /// Wire the shared impersonation set used by `eth_sendTransaction`.
    pub fn set_impersonation(&self, imp: Arc<crate::impersonate::Impersonation>) {
        *self
            .impersonate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(imp);
    }

    /// Admit a transaction as `from` after [`crate::impersonate::admit`]. The raw bytes may
    /// carry a dummy signature; sender recovery is skipped.
    pub fn add_impersonated(&self, from: Address, raw: &[u8]) -> Result<B256, String> {
        let imp = self
            .impersonate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| "account impersonation is not active".to_string())?;
        crate::impersonate::admit(&imp, from, false, None)?;
        // execution answers the dummy signature with `from`
        let sighash = xone_executor::tx::legacy_sighash(raw)
            .ok_or_else(|| "an impersonated transaction must be legacy EIP-155".to_string())?;
        xone_executor::dev_patch::impersonate(sighash, from);
        let head = self.core.head().1;
        let h = consensus_hash(raw);
        {
            let mut g = self.lock();
            if g.raws.contains_key(&h) {
                return Err(TxError::AlreadyKnown.to_string());
            }
            if let Some(e) = g.invalid.get(&h) {
                return Err(e);
            }
        }
        let chain = self.core.spec.chain_id;
        let profile = self.frame_profile();
        let decoded = PoolTx::decode_from(raw, chain, from, profile);
        let mut g = self.lock();
        let res = self.on_state(head, |st| g.pool.add_decoded(st, now(), vec![decoded]))?;
        let r = res
            .into_iter()
            .next()
            .ok_or_else(|| "no admission result".to_string())?;
        match r {
            Ok(()) => {
                g.keep(h, raw);
                if !g.arrivals.contains_key(&h) {
                    g.next_arrival += 1;
                    let n = g.next_arrival;
                    g.arrivals.insert(h, n);
                }
                self.stats.seen(h, now_unix());
                g.release(&self.stats);
                let (txs, new) = Self::take_new(&mut g);
                let life = Self::take_lifecycle(&mut g);
                drop(g);
                self.publish(&new, &txs);
                self.publish_lifecycle(&life);
                Ok(h)
            }
            Err(e) => {
                let p = permanent(&e);
                if p {
                    g.invalid.insert(h, e.to_string());
                }
                g.pool.emit_invalid(h);
                let life = Self::take_lifecycle(&mut g);
                drop(g);
                self.publish_lifecycle(&life);
                Err(e.to_string())
            }
        }
    }

    /// Admission of transactions this node took before (journal, backup, reinjection) or builds
    /// itself: [`Origin::Internal`], no PQ verify budget. RPC submissions use
    /// [`Self::add_local_raws`].
    pub fn add_raws(&self, raws: &[&[u8]]) -> Vec<Result<B256, String>> {
        self.add_raws_at(self.core.head().1, raws)
    }

    fn add_raws_at(&self, head: B256, raws: &[&[u8]]) -> Vec<Result<B256, String>> {
        self.add_raws_from(head, raws, Origin::Internal)
    }

    fn add_raws_from(
        &self,
        head: B256,
        raws: &[&[u8]],
        origin: Origin,
    ) -> Vec<Result<B256, String>> {
        let out: Vec<_> = self
            .admit(head, raws, true, origin)
            .into_iter()
            .map(|(r, _)| r)
            .collect();
        self.count_rejected(&out);
        out
    }

    /// admission refusals other than "already known" count as `rejected` drops.
    fn count_rejected(&self, out: &[Result<B256, String>]) {
        let known = TxError::AlreadyKnown.to_string();
        let n = out
            .iter()
            .filter(|r| r.as_ref().is_err_and(|e| *e != known))
            .count();
        if n > 0 {
            self.drops
                .add("rejected", u64::try_from(n).unwrap_or(u64::MAX));
        }
    }

    /// Admission with, per input, whether its refusal is [`permanent`].
    /// `kzg`: verify blob proofs (false for p2p deliveries, which the chain service verified).
    fn admit(
        &self,
        head: B256,
        raws: &[&[u8]],
        kzg: bool,
        origin: Origin,
    ) -> Vec<(Result<B256, String>, bool)> {
        self.admit_from(head, raws, kzg, origin)
    }

    /// [`Self::admit`] for transactions `origin` handed in (a peer's spend its PQ verify budget).
    fn admit_from(
        &self,
        head: B256,
        raws: &[&[u8]],
        kzg: bool,
        origin: Origin,
    ) -> Vec<(Result<B256, String>, bool)> {
        let out = self.admit_or_check(head, raws, kzg, false, origin);
        self.promote_gapped(head);
        out
    }

    /// offer the buffered gapped blob transactions again, dropping the ones older than
    /// [`GAPPED_LIFETIME`]; one that is still gapped keeps its arrival time.
    /// ponytail: re-decodes the whole buffer (at most 128) per admission and head; index by
    /// sender if that shows in a profile.
    fn promote_gapped(&self, head: B256) {
        let t = now_unix();
        let old: Vec<(B256, u64, Bytes)> = {
            let mut g = self.lock();
            let all = std::mem::take(&mut g.gapped);
            all.into_iter()
                .filter(|(_, (at, _))| t.saturating_sub(*at) <= GAPPED_LIFETIME)
                .map(|(h, (at, raw))| (h, at, raw))
                .collect()
        };
        if old.is_empty() {
            return;
        }
        let raws: Vec<&[u8]> = old.iter().map(|(_, _, r)| &r[..]).collect();
        self.admit_or_check(head, &raws, false, false, Origin::Internal);
        let mut g = self.lock();
        for (h, at, _) in &old {
            if let Some(e) = g.gapped.get_mut(h) {
                e.0 = *at;
            }
        }
    }

    /// The type `0x50` transactions of `decoded` that passed the cheap admission checks and have
    /// a PQ verify to spend, each one a ticket for [`PqTicket::verify`] outside the pool lock.
    fn pq_tickets(
        &self,
        head: B256,
        decoded: &[Result<std::sync::Arc<PoolTx>, TxError>],
        origin: Origin,
    ) -> Vec<PqTicket> {
        let txs: Vec<std::sync::Arc<PoolTx>> = decoded
            .iter()
            .filter_map(|d| d.as_ref().ok())
            .filter(|t| t.pq.is_some())
            .cloned()
            .collect();
        if txs.is_empty() {
            return Vec::new();
        }
        let mut g = self.lock();
        self.on_state(head, |st| g.pool.pq_prepare(st, now(), &txs, origin))
            .unwrap_or_default()
    }

    /// [`Self::admit`], or with `check_only` the same checks without adding.
    fn admit_or_check(
        &self,
        head: B256,
        raws: &[&[u8]],
        kzg: bool,
        check_only: bool,
        origin: Origin,
    ) -> Vec<(Result<B256, String>, bool)> {
        let hashes: Vec<B256> = raws.iter().map(|r| consensus_hash(r)).collect();
        // what the pool already holds, and what it refused for good, costs no recovery
        let (mut out, forks, profile) = {
            let mut g = self.lock();
            let out: Vec<Option<(Result<B256, String>, bool)>> = hashes
                .iter()
                .map(|h| {
                    if g.raws.contains_key(h) {
                        Some((Err(TxError::AlreadyKnown.to_string()), false))
                    } else {
                        g.invalid.get(h).map(|e| (Err(e), true))
                    }
                })
                .collect();
            (out, g.pool.time_forks(), g.pool.frame_profile())
        };
        // the blob sidecar by the head's fork, KZG-verified unless a p2p delivery already
        // was. Not cached as invalid: the same hash can come again with a good sidecar.
        if self.core.spec.ethereum_rules && forks[0] {
            for (i, raw) in raws.iter().enumerate() {
                if out[i].is_none() {
                    if let Err(e) = xone_executor::tx::check_sidecar_in(raw, forks[2], kzg, profile)
                    {
                        out[i] = Some((Err(e.to_string()), false));
                    }
                }
            }
        }
        let todo: Vec<usize> = (0..raws.len()).filter(|i| out[*i].is_none()).collect();
        // decoding and sender recovery (the expensive part) run before the pool lock
        let chain = self.core.spec.chain_id;
        let decoded: Vec<_> = todo
            .iter()
            .map(|i| PoolTx::decode_in(raws[*i], chain, profile))
            .collect();
        // Besu's account allowlist, a local admission policy (never a peer's fault).
        let allow = self
            .allowlist
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let (todo, decoded): (Vec<usize>, Vec<_>) = match allow {
            None => (todo, decoded),
            Some(l) => todo
                .into_iter()
                .zip(decoded)
                .filter_map(|(i, d)| {
                    if let Ok(t) = &d {
                        if !l.permits(t.tx.from, t.tx.to) {
                            out[i] = Some((Err(NOT_AUTHORIZED.to_owned()), false));
                            return None;
                        }
                    }
                    Some((i, d))
                })
                .unzip(),
        };
        // the operator's address filter, also a local admission policy
        let filter = self
            .filter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let (todo, decoded): (Vec<usize>, Vec<_>) = match filter {
            None => (todo, decoded),
            Some(f) => todo
                .into_iter()
                .zip(decoded)
                .filter_map(|(i, d)| {
                    if let Ok(t) = &d {
                        let named = xone_builder::txpool::validate::named_addresses(&t.tx);
                        if let Some(a) = f.blocks(&named) {
                            out[i] = Some((
                                Err(format!("address {a} is refused by --txpool.filter")),
                                false,
                            ));
                            return None;
                        }
                    }
                    Some((i, d))
                })
                .unzip(),
        };
        // The PQ signatures are verified here, with no pool lock: the cheap checks and the
        // origin's budget run under it first, and the verdicts go back in under it below.
        // A check that does not admit (`check_only`, forward-only) uses the same path and keeps
        // the charge, so repeating it spends the budget instead of verifying under the lock.
        let verdicts: Vec<_> = self
            .pq_tickets(head, &decoded, origin)
            .into_iter()
            .map(|t| {
                let r = t.verify();
                (t, r)
            })
            .collect();
        let mut g = self.lock();
        if !verdicts.is_empty() {
            if check_only {
                g.pool.pq_record_keep(now(), origin, verdicts);
            } else {
                g.pool.pq_record(now(), origin, verdicts);
            }
        }
        if check_only {
            let res = self.on_state(head, |st| {
                decoded
                    .into_iter()
                    .map(|d| d.and_then(|t| g.pool.check_decoded(st, &t)))
                    .collect::<Vec<_>>()
            });
            for (k, i) in todo.iter().enumerate() {
                out[*i] = Some(match &res {
                    Ok(r) => match &r[k] {
                        Ok(()) => (Ok(hashes[*i]), false),
                        Err(e) => (Err(e.to_string()), false),
                    },
                    Err(e) => (Err(e.clone()), false),
                });
            }
            return out.into_iter().flatten().collect();
        }
        // the blob sidecar limits, before the pool sees the transaction
        let lim = *self
            .blob_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut held: HashMap<usize, BlobHeld> = HashMap::new();
        let mut pending: Vec<BlobHeld> = Vec::new();
        let fees = {
            let h = self.core.hist.read();
            let t = &h.tip().header;
            let blob = xone_rpc::json::blob_base_fee(
                &self.core.spec,
                t.timestamp,
                t.excess_blob_gas.unwrap_or(0),
            );
            (
                pending_base_fee(&self.core.spec, t).unwrap_or(0),
                u128::from(blob),
            )
        };
        let eth = self.core.spec.ethereum_rules;
        let (todo, decoded): (Vec<usize>, Vec<_>) = todo
            .into_iter()
            .zip(decoded)
            .filter_map(|(i, d)| {
                let Ok(t) = &d else { return Some((i, d)) };
                let from = t.tx.from;
                let own = g
                    .blobs
                    .values()
                    .chain(&pending)
                    .filter(|b| b.from == from)
                    .count();
                let Some(bytes) = sidecar_bytes(raws[i]) else {
                    // a regular transaction from a sender that holds blob ones
                    if eth && own > 0 {
                        out[i] = Some((Err(ALREADY_RESERVED.to_owned()), false));
                        return None;
                    }
                    return Some((i, d));
                };
                // a blob transaction from a sender that holds regular ones
                if g.pool.count_from(&from) > g.blobs.values().filter(|b| b.from == from).count() {
                    out[i] = Some((Err(ALREADY_RESERVED.to_owned()), false));
                    return None;
                }
                // no nonce gap; a gapped one waits in the reorder buffer
                let next = self.on_head(|st| g.pool.nonce(st, from)).unwrap_or(0);
                let next = pending
                    .iter()
                    .filter(|b| b.from == from)
                    .map(|b| b.nonce + 1)
                    .fold(next, u64::max);
                if t.tx.nonce > next {
                    out[i] = Some(if g.gapped.len() < MAX_GAPPED {
                        g.gapped
                            .entry(hashes[i])
                            .or_insert_with(|| (now_unix(), Bytes::copy_from_slice(raws[i])));
                        (Ok(hashes[i]), false)
                    } else {
                        (Err("blob transaction nonce gap".to_owned()), false)
                    });
                    return None;
                }
                let b = BlobHeld {
                    from,
                    nonce: t.tx.nonce,
                    bytes,
                    fee_cap: t.fee_cap(),
                    blob_fee_cap: t.tx.blob_fee_cap.unwrap_or(0),
                };
                // a full pool evicts the worst blob transaction for a better paying one
                let mut e = g.blob_refusal(lim, b, &pending);
                while e
                    .as_deref()
                    .is_some_and(|e| e.starts_with("blob pool full"))
                {
                    let Some(v) = g.blob_victim(b, fees) else {
                        break;
                    };
                    if !self.on_head(|st| g.pool.drop_tx(st, v)).unwrap_or(false) {
                        break;
                    }
                    self.stats.remove(v);
                    g.release(&self.stats);
                    e = g.blob_refusal(lim, b, &pending);
                }
                if let Some(e) = e {
                    out[i] = Some((Err(e), false));
                    return None;
                }
                pending.push(b);
                held.insert(i, b);
                Some((i, d))
            })
            .unzip();
        let res = match self.on_state(head, |st| {
            g.pool.add_decoded_from(st, now(), decoded, origin)
        }) {
            Ok(r) => r,
            Err(e) => {
                for i in &todo {
                    out[*i] = Some((Err(e.clone()), false));
                }
                return out.into_iter().flatten().collect();
            }
        };
        for (i, r) in todo.into_iter().zip(res) {
            let (raw, h) = (raws[i], hashes[i]);
            out[i] = Some(match r {
                Ok(()) => {
                    g.keep(h, raw);
                    if let Some(b) = held.get(&i) {
                        g.keep_blob(h, *b);
                    }
                    if !g.arrivals.contains_key(&h) {
                        g.next_arrival += 1;
                        let n = g.next_arrival;
                        g.arrivals.insert(h, n);
                    }
                    self.stats.seen(h, now_unix());
                    (Ok(h), false)
                }
                Err(e) => {
                    let p = permanent(&e);
                    if p {
                        g.invalid.insert(h, e.to_string());
                    }
                    (Err(e.to_string()), p)
                }
            });
        }
        // A replacement or an eviction in this batch removed transactions the map still holds.
        g.release(&self.stats);
        let (txs, new) = Self::take_new(&mut g);
        let life = Self::take_lifecycle(&mut g);
        drop(g);
        self.publish(&new, &txs);
        self.publish_lifecycle(&life);
        out.into_iter().flatten().collect()
    }

    /// The transactions the pool made executable since the last call (geth `NewTxsEvent`), with
    /// their encodings.
    fn take_new(g: &mut Inner) -> (Vec<std::sync::Arc<PoolTx>>, Vec<(B256, Bytes)>) {
        let new = g.pool.take_new();
        let raws = new
            .iter()
            .filter_map(|t| g.raws.get(&t.hash).map(|r| (t.hash, r.clone())))
            .collect();
        (new, raws)
    }

    fn take_lifecycle(g: &mut Inner) -> Vec<LifeEvent> {
        g.pool.take_lifecycle()
    }

    /// `newPendingTransactions` on every transport that can push, outside the pool lock. Under
    /// `--rpc.pending-block empty` and `none` the pending view holds no pool transaction, so the
    /// hubs get nothing: `newPendingTransactions` subscriptions emit nothing and pending
    /// transaction filters poll `[]`. Gossip is not an RPC view and goes out in every mode.
    fn publish(&self, new: &[(B256, Bytes)], txs: &[std::sync::Arc<PoolTx>]) {
        if !txs.is_empty() {
            if let Some(g) = self
                .gossip
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            {
                let raws: std::collections::HashMap<_, _> = new.iter().cloned().collect();
                g.broadcast(txs, &raws, &self.stats);
            }
        }
        if new.is_empty() || self.pending.mode() != crate::config::PendingBlock::Full {
            return;
        }
        let hubs = self
            .core
            .hubs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let chain_id = self.core.spec.chain_id;
        for hub in hubs.iter().filter(|h| !h.is_empty()) {
            for (hash, raw) in new {
                let _ = hub.publish_pending(*hash, raw, chain_id);
            }
        }
    }

    /// `txLifecycle` on every transport that can push, outside the pool lock. Events carry
    /// hashes and reasons only, never transaction bodies.
    fn publish_lifecycle(&self, evs: &[LifeEvent]) {
        if evs.is_empty() {
            return;
        }
        // the lifecycle events that take a transaction out of the pool
        for ev in evs {
            let st = ev.status();
            if matches!(st, Status::Replaced | Status::Evicted | Status::Invalid) {
                self.drops.add(st.as_str(), 1);
            }
        }
        let hubs = self
            .core
            .hubs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for hub in hubs.iter().filter(|h| !h.is_empty()) {
            for ev in evs {
                let _ = hub.publish_tx_lifecycle(&lifecycle_json(ev));
            }
        }
    }

    /// Marks a block import as in progress until the guard drops; gossiped frame transactions
    /// are held back meanwhile and admitted when the last import ends.
    pub fn block_import_guard(self: &Arc<Self>) -> BlockImportGuard {
        self.imports
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        BlockImportGuard { pool: self.clone() }
    }

    fn importing(&self) -> bool {
        self.imports.load(std::sync::atomic::Ordering::Acquire) > 0
    }

    /// Moves the frame transactions (type `0x06`) of a gossip delivery into the deferred queue
    /// while a block import is in progress. Returns how many were held.
    fn defer_gossiped_frames(&self, ip: Option<std::net::IpAddr>, raws: &mut Vec<Bytes>) -> usize {
        if !self.importing() || !raws.iter().any(|r| r.first() == Some(&FRAME_TX_TYPE)) {
            return 0;
        }
        let mut held = 0;
        let mut dropped = 0u64;
        let mut q = self
            .deferred_frames
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        raws.retain(|r| {
            if r.first() != Some(&FRAME_TX_TYPE) {
                return true;
            }
            held += 1;
            if q.len() < MAX_DEFERRED_FRAMES {
                q.push_back((ip, r.clone()));
            } else {
                dropped += 1;
            }
            false
        });
        drop(q);
        if dropped > 0 {
            self.deferred_frames_dropped
                .fetch_add(dropped, std::sync::atomic::Ordering::Relaxed);
        }
        held
    }

    /// Admits the frame transactions held back during block imports, unless another import
    /// started meanwhile. Each keeps the verify origin of the peer that sent it.
    fn admit_deferred_frames(&self) {
        loop {
            if self.importing() {
                return;
            }
            let batch: Vec<(Option<std::net::IpAddr>, Bytes)> = {
                let mut q = self
                    .deferred_frames
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let n = q.len().min(DEFERRED_FRAME_BATCH);
                q.drain(..n).collect()
            };
            if batch.is_empty() {
                return;
            }
            let head = self.core.head().1;
            let mut by_origin: Vec<(Origin, Vec<&[u8]>)> = Vec::new();
            for (ip, raw) in &batch {
                let o = Self::wire_origin(*ip);
                match by_origin.iter_mut().find(|(x, _)| *x == o) {
                    Some((_, v)) => v.push(&raw[..]),
                    None => by_origin.push((o, vec![&raw[..]])),
                }
            }
            for (origin, refs) in by_origin {
                let out = self.admit_from(head, &refs, false, origin);
                let results: Vec<_> = out.iter().map(|(r, _)| r.clone()).collect();
                self.count_rejected(&results);
            }
        }
    }

    /// Gossiped frame transactions waiting for the end of a block import.
    #[doc(hidden)]
    pub fn deferred_frames_len(&self) -> usize {
        self.deferred_frames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Transactions of a `Transactions` message; a refusal is the sender's business, not ours.
    /// Returns how many were refused for a [`permanent`] reason: what the sending peer is
    /// charged for. A temporary disagreement (balance, nonce, price, a full pool) costs it nothing.
    /// Also returns the hashes admitted: only those earn their sender inclusion credit.
    ///
    /// The PQ verify budget is the peer's network prefix when its address `ip` is known, so a
    /// reconnect under a new node key does not get a new budget. With no address, every peer
    /// shares [`Origin::Unknown`]: a new node key does not get its own burst. The peer id is not a
    /// budget key.
    pub fn add_wire(
        &self,
        _peer: &xone_net::rlpx::PeerId,
        ip: Option<std::net::IpAddr>,
        txs: &[Raw],
    ) -> (usize, Vec<B256>) {
        let mut raws: Vec<Bytes> = txs.iter().map(from_wire).collect();
        // While a block is imported, gossiped frame transactions wait: their validation can run
        // up to MAX_VERIFY_GAS each, and a flood of them would take CPU from the import.
        self.defer_gossiped_frames(ip, &mut raws);
        let refs: Vec<&[u8]> = raws.iter().map(|r| &r[..]).collect();
        let origin = Self::wire_origin(ip);
        let out = self.admit_from(self.core.head().1, &refs, false, origin);

        let results: Vec<_> = out.iter().map(|(r, _)| r.clone()).collect();
        self.count_rejected(&results);
        let bad = out.iter().filter(|(_, p)| *p).count();
        (bad, results.into_iter().filter_map(Result::ok).collect())
    }

    /// The verify origin of a gossip delivery. An address selects its prefix. No address selects
    /// the one shared bucket, whatever the node key was.
    pub(crate) fn wire_origin(ip: Option<std::net::IpAddr>) -> Origin {
        ip.map_or(Origin::Unknown, Origin::subnet)
    }

    /// admit only the senders of `l` from now on.
    /// the local address filter of `--txpool.filter`.
    pub fn set_filter(&self, f: Arc<crate::txfilter::AddressFilter>) {
        *self.filter.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    pub fn set_allowlist(&self, l: Arc<crate::permissions::AccountAllowlist>) {
        *self
            .allowlist
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(l);
    }

    fn allowlist(&self) -> Option<Arc<crate::permissions::AccountAllowlist>> {
        self.allowlist
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Who may send special transactions (the producer's own sign transactions need its node to be a candidate).
    pub fn set_authority(&self, a: Authority) {
        self.lock().pool.set_authority(a);
    }

    /// The consensus encodings of everything the pool holds from `who` (executable and queued), by nonce.
    /// The producer sends them to its peers again with each new sign transaction: one sent while no peer
    /// listened leaves a nonce gap that keeps every later one out of a block.
    /// The consensus encoding of a pooled transaction, if the pool still holds it.
    pub fn raw(&self, hash: &B256) -> Option<Bytes> {
        self.lock().raws.get(hash)
    }

    fn gossip_handle(&self) -> Option<Arc<super::txgossip::TxGossip>> {
        self.gossip
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// [`Self::raw`] for a peer's `GetPooledTransactions`: a private transaction (
    /// `--txpool.nolocalgossip`) is not served.
    pub fn raw_served(&self, hash: &B256) -> Option<Bytes> {
        if self.gossip_handle().is_some_and(|g| g.is_private(hash)) {
            return None;
        }
        self.raw(hash)
    }

    /// [`Self::add_raws`] for local submissions: their hashes stay out of gossip with
    /// `--txpool.nolocalgossip`. RPC submissions share the [`Origin::Local`] PQ verify budget.
    pub(super) fn add_local_raws(&self, raws: &[&[u8]]) -> Vec<Result<B256, String>> {
        self.add_local_raws_from(raws, Origin::Local)
    }

    /// [`Self::add_local_raws`] for the node's own journal: transactions it admitted before, so
    /// [`Origin::Internal`], with no PQ verify budget and no draw on the RPC one.
    pub(super) fn add_journal_raws(&self, raws: &[&[u8]]) -> Vec<Result<B256, String>> {
        self.add_local_raws_from(raws, Origin::Internal)
    }

    fn add_local_raws_from(&self, raws: &[&[u8]], origin: Origin) -> Vec<Result<B256, String>> {
        let head = self.core.head().1;
        let Some(g) = self.gossip_handle() else {
            return self.add_raws_from(head, raws, origin);
        };
        // private before admission, which may already gossip; refusals are forgotten again
        let hashes: Vec<B256> = raws.iter().map(|r| consensus_hash(r)).collect();
        g.keep_private(hashes.iter().copied());
        let out = self.add_raws_from(head, raws, origin);
        let known = TxError::AlreadyKnown.to_string();
        g.forget_private(
            hashes
                .iter()
                .zip(&out)
                .filter(|(_, r)| r.as_ref().is_err_and(|e| *e != known))
                .map(|(h, _)| *h),
        );
        out
    }

    pub fn raws_of(&self, who: Address) -> Vec<Bytes> {
        let g = self.lock();
        let (pending, queued) = g.pool.content();
        let mut txs: Vec<_> = pending
            .get(&who)
            .into_iter()
            .chain(queued.get(&who))
            .flatten()
            .collect();
        txs.sort_by_key(|t| t.tx.nonce);
        txs.iter().filter_map(|t| g.raws.get(&t.hash)).collect()
    }

    /// The executable transactions for the block packer, with their consensus encodings. The time a transaction
    /// was first seen is not kept by the pool, so ties of price go by sender address.
    /// The executable transactions and their encodings. With `arrival` (`--dev.order fifo`)
    /// each carries its arrival number as `seen`; otherwise `seen` is 0, as before.
    pub fn pending_raws(
        &self,
        base_fee: u128,
        arrival: bool,
    ) -> (BTreeMap<Address, Vec<Cand>>, HashMap<B256, Bytes>) {
        let g = self.lock();
        let seen = |tx: &Arc<PoolTx>| {
            if arrival {
                g.arrivals.get(&tx.hash).copied().unwrap_or(u64::MAX)
            } else {
                0
            }
        };
        // the encodings of the candidates only. Queued transactions are not copied, and a held `Bytes`
        // cannot change under its hash (a replacement inserts a new entry). A candidate whose encoding
        // cannot be read (a blob file gone) is no candidate, nor are its sender's later nonces: every
        // candidate has its raw, so a body index is a candidate index.
        let mut raws = HashMap::new();
        let p: BTreeMap<Address, Vec<Cand>> = g
            .pool
            .pending(None, base_fee, None)
            .into_iter()
            .filter_map(|(a, v)| {
                let v: Vec<Cand> = v
                    .into_iter()
                    .map_while(|tx| {
                        raws.insert(tx.hash, g.raws.get(&tx.hash)?);
                        Some(Cand {
                            seen: seen(&tx),
                            tx,
                        })
                    })
                    .collect();
                (!v.is_empty()).then_some((a, v))
            })
            .collect();
        (p, raws)
    }

    /// The pool follows the head: promote, demote and drop what the new state made stale. After a
    /// branch switch the transactions of the blocks taken off and not on the new branch go back through
    /// normal admission on the new head state (geth `legacypool.go:1736-1816`, `:1868-1872`). Number,
    /// hash and gas limit come from one read of the history, so one head is used throughout. Returns
    /// how many transactions were taken back.
    /// `--txpool.censor.detect` with the watched addresses and the miss threshold.
    pub fn set_censor(&self, addrs: Vec<Address>, blocks: u64) {
        *self.censor.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(xone_builder::txpool::censor::Detector::new(addrs, blocks));
    }

    /// On a new head: feed the detector the head block and the pending transactions. Read-only.
    pub fn censor_scan(&self) {
        let mut c = self.censor.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(d) = c.as_mut() else { return };
        let (number, used, limit, base, included) = {
            let h = self.core.hist.read();
            let t = h.tip();
            (
                h.tip_number(),
                t.header.gas_used,
                t.header.gas_limit,
                pending_base_fee(&self.core.spec, &t.header),
                t.body
                    .transactions
                    .iter()
                    .map(|t| xone_executor::tx::tx_hash(t))
                    .collect::<std::collections::BTreeSet<_>>(),
            )
        };
        let pool: Vec<_> = self
            .lock()
            .pool
            .pending(None, base.unwrap_or(0), None)
            .into_values()
            .flatten()
            .map(|t| xone_builder::txpool::censor::Watched {
                hash: t.hash,
                from: t.tx.from,
                to: t.tx.to,
                gas: t.tx.gas,
            })
            .collect();
        for r in d.on_block(number, used, limit, &included, &pool) {
            crate::observe::metrics::CENSORSHIP_SUSPECTED
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::warn!(
                target: "xone_node::pool",
                tx = %r.hash, from = %r.from, to = ?r.to, misses = r.misses, block = r.block,
                "censorship suspected: watched transaction left out of blocks that had room"
            );
        }
    }

    pub fn reset(&self) -> usize {
        let (number, hash, gas, time, next_base, included) = {
            let h = self.core.hist.read();
            let t = h.tip();
            (
                h.tip_number(),
                t.hash,
                t.header.gas_limit,
                t.header.timestamp,
                pending_base_fee(&self.core.spec, &t.header),
                t.body
                    .transactions
                    .iter()
                    .map(|t| xone_executor::tx::tx_hash(t))
                    .collect::<Vec<_>>(),
            )
        };
        let branch = self.core.take_branch();
        // the accounts the blocks since the last reset changed. A head that moved while they were taken
        // would leave its accounts out of the next set, so then this reset and the next are full.
        let touched = self.core.take_touched();
        let stable = self.core.head().1 == hash;
        if !stable {
            self.core.touched_invalid();
        }
        let touched = touched.filter(|_| stable && branch.is_none());
        let mut g = self.lock();
        let pool = &mut g.pool;
        // Ethereum time forks and the EIP-1559 base fee come from the head header
        pool.set_head_info(time, next_base);
        // a pool that cannot reset keeps its transactions; the next head tries again
        let done = self.on_state(hash, |st| {
            let r = match &touched {
                Some(t) => pool.reset_touched(st, now(), number, gas, t).map(|_| ()),
                None => pool.reset(st, now(), number, gas),
            };
            // a 0x91 to 0x94 transaction keeps its nonce, so the state never drops it
            if r.is_ok() {
                pool.drop_included_xdcx(st, &included);
            }
            r
        });
        let failed = !matches!(done, Ok(Ok(())));
        // a blob transaction the head block included leaves the pool; its wrapper waits in
        // the limbo until the block is final
        let cap = self
            .blob_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .datacap;
        for h in &included {
            if !g.pool.has(h) {
                if let Some(raw) = g.raws.get(h).filter(|r| {
                    r.first()
                        .copied()
                        .is_some_and(xone_executor::tx::is_blob_type)
                }) {
                    g.limbo_push(*h, number, raw, cap);
                }
            }
        }
        g.release(&self.stats);
        let (txs, new) = Self::take_new(&mut g);
        let life = Self::take_lifecycle(&mut g);
        drop(g);
        // the senders of the included transactions earn inclusion score
        if let Some(gs) = self.gossip_handle() {
            gs.included(&included);
        }
        self.publish(&new, &txs);
        self.publish_lifecycle(&life);
        self.promote_gapped(hash);
        if failed {
            // the touched set and the branch delta were taken; the next reset is full and
            // offers the lost transactions again
            tracing::warn!(target: "xone_node::pool", "pool reset at {number} failed; the next head resets in full");
            self.core.touched_invalid();
            if let Some(b) = branch {
                self.core.restore_branch(b);
            }
            return 0;
        }
        let Some(b) = branch else { return 0 };
        // a lost blob transaction comes back with its sidecar from the limbo
        let lost: Vec<Bytes> = {
            let mut g = self.lock();
            b.lost()
                .into_iter()
                .map(|r| {
                    let h = alloy_primitives::keccak256(r);
                    g.limbo_take(&h)
                        .unwrap_or_else(|| Bytes::copy_from_slice(r))
                })
                .collect()
        };
        if lost.is_empty() {
            return 0;
        }
        let lost: Vec<&[u8]> = lost.iter().map(|r| &r[..]).collect();
        let back: Vec<B256> = self
            .add_raws_at(hash, &lost)
            .into_iter()
            .filter_map(Result::ok)
            .collect();
        if !back.is_empty() {
            let mut g = self.lock();
            for h in &back {
                g.pool.emit_reinjected(*h);
            }
            let life = Self::take_lifecycle(&mut g);
            drop(g);
            self.publish_lifecycle(&life);
        }
        back.len()
    }

    /// block `number` is final; its blob transactions leave the limbo for good.
    pub fn finalize(&self, number: u64) {
        let mut g = self.lock();
        g.limbo.retain(|_, (n, _)| *n > number);
        g.limbo_bytes = g.limbo.values().map(|(_, r)| r.len() as u64).sum();
    }

    /// transactions in the limbo (tests).
    #[cfg(test)]
    pub(crate) fn limbo_len(&self) -> usize {
        self.lock().limbo.len()
    }

    /// geth `SendRawTransaction`: after Osaka a version-0 blob wrapper becomes version 1.
    fn upcast<'a>(&self, raw: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        let osaka = self.core.spec.ethereum_rules
            && raw
                .first()
                .copied()
                .is_some_and(xone_executor::tx::is_blob_type)
            && self.lock().pool.time_forks()[2];
        match osaka.then(|| xone_executor::tx::upcast_sidecar(raw)) {
            Some(Ok(Some(v1))) => v1.into(),
            _ => raw.into(),
        }
    }

    /// geth `legacypool` eviction tick: drops queued accounts idle for longer than the pool
    /// lifetime at `now` (unix seconds), with their encodings. Pending transactions never expire.
    /// Returns how many transactions went.
    pub fn expire(&self, now: u64) -> usize {
        let mut g = self.lock();
        let Inner {
            pool,
            raws,
            arrivals,
            ..
        } = &mut *g;
        let n = self.on_head(|st| pool.evict_expired(st, now)).unwrap_or(0);
        if n > 0 {
            raws.retain(|h| pool.has(h));
            arrivals.retain(|h, _| pool.has(h));
        }
        let life = pool.take_lifecycle();
        drop(g);
        self.publish_lifecycle(&life);
        n
    }
}

/// geth `evictionInterval`: how often queued transactions are checked for expiry.
const EVICTION_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// the pool backup, Ethereum rules only (XDC nodes keep a pool that starts empty).
impl PoolShared {
    fn backup_enabled(&self) -> bool {
        self.core.spec.ethereum_rules
    }

    /// Write the pool (pending, then queued; each sender in nonce order) to the backup file,
    /// within [`pool_backup::MAX_BYTES`]; the lowest tips go first when it does not fit.
    /// `None` on an XDC chain.
    pub fn backup(&self) -> Option<std::io::Result<usize>> {
        self.backup_capped(super::pool_backup::MAX_BYTES)
    }

    pub fn backup_capped(&self, cap: usize) -> Option<std::io::Result<usize>> {
        if !self.backup_enabled() {
            return None;
        }
        let txs: Vec<(Bytes, u128)> = {
            let g = self.lock();
            let (p, q) = g.pool.content();
            p.into_values()
                .chain(q.into_values())
                .flatten()
                // the blob store keeps its own wrappers over a restart
                .filter(|t| !g.raws.on_disk(&t.hash))
                .filter_map(|t| Some((g.raws.get(&t.hash)?.clone(), t.tip_cap())))
                .collect()
        };
        Some(super::pool_backup::save(
            &super::pool_backup::path(&self.core.dir),
            &txs,
            cap,
            now(),
        ))
    }

    /// Add the backup's transactions back, each revalidated on the head state like an RPC
    /// submission. A backup written more than the pool lifetime ago is expired and adds nothing.
    /// Returns `(read, accepted)`; `None` on an XDC chain.
    pub fn restore(&self) -> Option<std::io::Result<(usize, usize)>> {
        if !self.backup_enabled() {
            return None;
        }
        Some(
            super::pool_backup::load(&super::pool_backup::path(&self.core.dir)).map(
                |(saved, raws)| {
                    if now().saturating_sub(saved) > self.lifetime_secs {
                        return (raws.len(), 0);
                    }
                    let refs: Vec<&[u8]> = raws.iter().map(|r| r.as_ref()).collect();
                    let ok = self.add_raws(&refs).iter().filter(|r| r.is_ok()).count();
                    (raws.len(), ok)
                },
            ),
        )
    }
}

impl PoolApi for PoolShared {
    fn perm_accounts(&self) -> Result<Vec<String>, String> {
        self.allowlist()
            .map(|l| l.accounts())
            .ok_or_else(|| xone_rpc::api::PERM_NOT_ENABLED.to_owned())
    }
    fn perm_add(&self, accounts: &[String]) -> Result<(), String> {
        let l = self
            .allowlist()
            .ok_or_else(|| xone_rpc::api::PERM_NOT_ENABLED.to_owned())?;
        l.add(accounts).map_err(|e| e.message().to_owned())
    }
    fn perm_remove(&self, accounts: &[String]) -> Result<(), String> {
        let l = self
            .allowlist()
            .ok_or_else(|| xone_rpc::api::PERM_NOT_ENABLED.to_owned())?;
        l.remove(accounts).map_err(|e| e.message().to_owned())
    }
    fn perm_reload(&self) -> Option<Result<(), String>> {
        self.allowlist()
            .map(|l| l.reload().map_err(|e| e.message().to_owned()))
    }
    fn generation(&self) -> Option<u64> {
        Some(PoolShared::generation(self))
    }
    fn clear(&self, upto: Option<u64>) -> Result<(u64, usize), String> {
        PoolShared::clear(self, upto)
    }
    fn remove_pending(&self, hash: B256) -> Result<bool, String> {
        PoolShared::remove_pending(self, hash)
    }
    fn set_min_tip(&self, tip: u64, revalidate: bool) -> Result<u64, String> {
        PoolShared::set_min_tip(self, tip, revalidate)
    }
    fn min_tip(&self) -> Option<u128> {
        Some(self.lock().pool.min_tip())
    }
    fn capacity(&self) -> Option<u64> {
        Some(self.lock().pool.capacity())
    }
    /// `(pending, queued)` transaction counts, as geth `txpool_status`. `Pool::len` is
    /// `(transactions, slots)` and is capacity accounting, not this contract.
    fn status(&self) -> (usize, usize) {
        self.lock().pool.stats()
    }

    #[allow(clippy::type_complexity)]
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        let g = self.lock();
        let (p, q) = g.pool.content();
        let conv = |m: BTreeMap<Address, Vec<Arc<PoolTx>>>| {
            m.into_iter()
                .map(|(a, v)| (a, v.iter().filter_map(|t| g.raws.get(&t.hash)).collect()))
                .collect()
        };
        (conv(p), conv(q))
    }

    fn blobs(&self, hashes: &[B256]) -> Vec<Option<(Bytes, Vec<Bytes>)>> {
        // the wire forms out under the lock (cheap clones); the sidecars are parsed after it
        let raws: Vec<Option<Bytes>> = {
            let g = self.lock();
            hashes
                .iter()
                .map(|vh| g.raws.get(g.blob_ix.get(vh)?))
                .collect()
        };
        hashes
            .iter()
            .zip(raws)
            .map(|(vh, raw)| {
                let (blobs, comms, proofs) = xone_executor::tx::blob_sidecar(&raw?)?;
                let i = comms
                    .iter()
                    .position(|c| xone_evm::kzg::versioned_hash(c) == *vh)?;
                let per = proofs.len() / comms.len();
                let proofs = proofs.get(i * per..(i + 1) * per)?;
                Some((
                    Bytes::from(blobs.get(i)?.clone()),
                    proofs.iter().map(|p| Bytes::from(p.clone())).collect(),
                ))
            })
            .collect()
    }

    fn transaction(&self, hash: B256) -> Option<Bytes> {
        let g = self.lock();
        g.pool.get(&hash)?;
        g.raws.get(&hash)
    }

    fn check_raw(&self, raw: &[u8]) -> Result<B256, String> {
        let head = self.core.head().1;
        let r = self
            .admit_or_check(head, &[&self.upcast(raw)], true, true, Origin::Local)
            .remove(0)
            .0;
        self.count_rejected(std::slice::from_ref(&r));
        r
    }

    fn add_raw(&self, raw: &[u8]) -> Result<B256, String> {
        let raw = &*self.upcast(raw);
        let r = self.add_local_raws(&[raw]).remove(0);
        if let Ok(h) = &r {
            self.track_local(*h, raw);
        }
        r
    }

    fn pending_nonce(&self, who: Address) -> Option<u64> {
        let mut g = self.lock();
        self.on_head(|st| g.pool.nonce(st, who)).ok()
    }

    fn pending_shows_pool(&self) -> bool {
        self.pending.mode() == crate::config::PendingBlock::Full
    }

    fn gas_price(&self) -> U256 {
        U256::from(min_gas_price(&self.core.spec, self.core.head().0))
    }

    fn diagnose(&self, hash: B256) -> Option<serde_json::Value> {
        use serde_json::json;
        use xone_builder::txpool::diagnose::{Diagnosis, Queued};
        let mut g = self.lock();
        let d = self.on_head(|st| g.pool.diagnose(st, &hash)).ok()?;
        let q = |n: u64| format!("{n:#x}");
        Some(match d {
            Diagnosis::Unknown => json!({"status": "unknown"}),
            Diagnosis::Replaced { by } => json!({"status": "replaced", "replacedBy": by}),
            Diagnosis::Pending => json!({"status": "pending"}),
            Diagnosis::Queued(r) => {
                let mut v = json!({"status": "queued", "reason": r.code()});
                let extra = match r {
                    Queued::NonceTooLow { account_nonce } => {
                        json!({"accountNonce": q(account_nonce)})
                    }
                    Queued::NonceGap { expected, missing } => {
                        json!({"expectedNonce": q(expected), "missingNonce": q(missing)})
                    }
                    Queued::Ancestor { nonce } => json!({"expectedNonce": q(nonce)}),
                    Queued::GasLimit { gas, limit } => {
                        json!({"gas": q(gas), "gasLimit": q(limit)})
                    }
                    Queued::Funds { cost, balance } => json!({"cost": cost, "balance": balance}),
                    Queued::Promotable => json!({}),
                };
                if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
                    m.extend(e.clone());
                }
                v
            }
        })
    }
    fn lifecycle(&self, hash: B256) -> Option<serde_json::Value> {
        let rec = self.lock().pool.lifecycle_of(hash)?;
        let mut v = serde_json::json!({"status": rec.status.as_str(), "hash": hash});
        if let Some(by) = rec.replaced_by {
            v["replacedBy"] = serde_json::json!(by);
        }
        Some(v)
    }
    fn propagation_stats(&self) -> serde_json::Value {
        self.stats.current_json()
    }
    fn new_propagation_stats(&self) -> serde_json::Value {
        self.stats.recent_json()
    }
}

/// How often the pool backup is rewritten while the node runs.
const BACKUP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

pub struct PoolService {
    shared: Arc<PoolShared>,
    rt: Handle,
    task: Option<JoinHandle<()>>,
}

impl PoolService {
    pub fn new(shared: Arc<PoolShared>, rt: Handle) -> Self {
        Self {
            shared,
            rt,
            task: None,
        }
    }
}

impl Service for PoolService {
    fn name(&self) -> &str {
        "pool"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        match self.shared.restore() {
            Some(Ok((read, ok))) if read > 0 => {
                eprintln!("pool: restored {ok} of {read} transactions from the backup");
            }
            Some(Err(e)) => eprintln!("pool: backup not restored: {e}"),
            _ => {}
        }
        match self.shared.load_blob_store() {
            (read, ok) if read > 0 => {
                eprintln!("pool: {ok} of {read} blob transactions added back from the blob store");
            }
            _ => {}
        }
        match self.shared.load_journal() {
            Some(Ok((read, ok))) if read > 0 => {
                eprintln!("pool: {ok} of {read} local transactions added back from the journal");
            }
            Some(Err(e)) => eprintln!("pool: local journal not loaded: {e}"),
            _ => {}
        }
        let rejournal_every = self.shared.rejournal_every();
        let mut head = self.shared.core.head.subscribe();
        let shared = self.shared.clone();
        self.task = Some(self.rt.spawn(async move {
            // Expiry runs on its own monotonic tick, so a stalled head still ages the queue out.
            let mut tick = tokio::time::interval(EVICTION_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            let mut backup = tokio::time::interval(BACKUP_INTERVAL);
            backup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            backup.tick().await;
            let mut rejournal = tokio::time::interval(rejournal_every.unwrap_or(BACKUP_INTERVAL));
            rejournal.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            rejournal.tick().await;
            loop {
                tokio::select! {
                    _ = rejournal.tick(), if rejournal_every.is_some() => {
                        let s = shared.clone();
                        if let Ok(Some(Err(e))) = tokio::task::spawn_blocking(move || s.rejournal()).await {
                            eprintln!("pool: local journal rewrite failed: {e}");
                        }
                    }
                    _ = backup.tick() => {
                        let s = shared.clone();
                        if let Ok(Some(Err(e))) = tokio::task::spawn_blocking(move || s.backup()).await {
                            eprintln!("pool: backup failed: {e}");
                        }
                    }
                    h = head.changed() => {
                        if h.is_err() {
                            break;
                        }
                        // the watch coalesces: the latest head is processed, and a branch
                        // switch's delta is taken once (`Core::take_branch`)
                        head.borrow_and_update();
                        let s = shared.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            s.reset();
                            s.resubmit_locals();
                            if let Some(Err(e)) = s.sync_journal() {
                                eprintln!("pool: local journal sync failed: {e}");
                            }
                            s.censor_scan();
                        })
                        .await;
                        // one background thread; the next head ends it (head check per chunk)
                        if shared.prewarm.load(std::sync::atomic::Ordering::Relaxed) {
                            let s = shared.clone();
                            std::thread::Builder::new()
                                .name("pool-prewarm".into())
                                .spawn(move || {
                                    s.prewarm_pool();
                                })
                                .ok();
                        }
                    }
                    _ = tick.tick() => {
                        let s = shared.clone();
                        let _ = tokio::task::spawn_blocking(move || s.expire(now())).await;
                    }
                }
            }
        }));
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
        match self.shared.backup() {
            Some(Ok(n)) if n > 0 => eprintln!("pool: {n} transactions written to the backup"),
            Some(Err(e)) => eprintln!("pool: backup failed: {e}"),
            _ => {}
        }
        if let Some(Err(e)) = self.shared.rejournal() {
            eprintln!("pool: local journal rewrite failed: {e}");
        }
    }
}

/// Under Ethereum rules, the EIP-1559 base fee of the block after `head`; `None` on XDC chains
/// (the pool prices with the fixed tier there) and before London.
fn pending_base_fee(
    spec: &xone_chainspec::ChainSpec,
    head: &xone_primitives::Header,
) -> Option<u128> {
    if !spec.ethereum_rules {
        return None;
    }
    let fee = u64::try_from(head.base_fee?).unwrap_or(u64::MAX);
    Some(u128::from(xone_evm::basefee::eip1559_next_base_fee(
        fee,
        head.gas_used,
        head.gas_limit,
    )))
}

#[cfg(test)]
#[path = "pool_blob_tests.rs"]
mod blob_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_state_independent_refusals_are_cached_and_the_cache_is_bounded() {
        assert!(permanent(&TxError::InvalidSender("bad".into())));
        assert!(permanent(&TxError::IntrinsicGas {
            gas: 1,
            need: 21_000
        }));
        assert!(!permanent(&TxError::InsufficientFunds));
        assert!(!permanent(&TxError::NonceTooLow { next: 2, tx: 1 }));
        assert!(!permanent(&TxError::Underpriced));
        assert!(!permanent(&TxError::AlreadyKnown));
        assert!(!permanent(&TxError::OperatorGasCap { cap: 1, gas: 2 }));
        assert!(!permanent(&TxError::OperatorSizeCap { size: 2, limit: 1 }));
        // refusals that end at a fork are not cached or charged
        assert!(!permanent(&TxError::TypeNotSupported(
            "type 3 rejected, pool not yet in Cancun".into()
        )));
        let mut c = Invalid::default();
        for i in 0..(3 * INVALID_GEN as u64) {
            c.insert(B256::left_padding_from(&i.to_be_bytes()), "bad".into());
        }
        assert!(c.len() <= 2 * INVALID_GEN);
        let last = B256::left_padding_from(&(3 * INVALID_GEN as u64 - 1).to_be_bytes());
        assert_eq!(c.get(&last).as_deref(), Some("bad"));
        assert_eq!(c.get(&B256::ZERO), None);
    }

    /// Peers with no address share one verify origin. Two prefixes of one IPv4 block do not, and
    /// an addressed peer is not that shared origin.
    #[test]
    fn a_peer_without_an_address_shares_one_verify_origin() {
        use std::net::{IpAddr, Ipv6Addr};
        assert_eq!(PoolShared::wire_origin(None), Origin::Unknown);
        assert_eq!(PoolShared::wire_origin(None), PoolShared::wire_origin(None));
        let a = IpAddr::from([203, 0, 113, 7]);
        let b = IpAddr::from([203, 0, 113, 9]);
        let other = IpAddr::from([203, 0, 114, 7]);
        assert_eq!(PoolShared::wire_origin(Some(a)), Origin::subnet(a));
        assert_eq!(
            PoolShared::wire_origin(Some(a)),
            PoolShared::wire_origin(Some(b)),
            "same prefix"
        );
        assert_ne!(
            PoolShared::wire_origin(Some(a)),
            PoolShared::wire_origin(Some(other))
        );
        assert_ne!(PoolShared::wire_origin(Some(a)), Origin::Unknown);
        let v6a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 1));
        let v6b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 0xffff, 0, 0, 0, 9));
        let v6c = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 2, 0, 0, 0, 0, 1));
        assert_eq!(
            PoolShared::wire_origin(Some(v6a)),
            PoolShared::wire_origin(Some(v6b)),
            "same 48-bit prefix"
        );
        assert_ne!(
            PoolShared::wire_origin(Some(v6a)),
            PoolShared::wire_origin(Some(v6c))
        );
    }
}
