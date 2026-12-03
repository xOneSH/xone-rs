//! The chain as the node runs it: `xone_sync::chain::Chain` over the [`NodeStore`] (MDBX and the
//! segment files, ADR-005), the executor adapter (`xone_executor::execute_verified`) and the header
//! check adapter (`HeaderVerifier`), both reading the node's own [`History`]. A restart reconciles
//! the store, unwinds it to the newest state checkpoint and replays every block above it through the
//! same `Chain::insert`, so nothing that was stored is trusted without being verified and executed
//! again.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, PoisonError, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{Address, Bytes, B256, U256};
use tokio::sync::watch;
use xone_chainspec::{ChainSpec, Genesis};
use xone_consensus::{
    chain::SignTx,
    v1::{checkpoint::masternodes_of, snapshot::Snapshot},
    v2::gap_snapshot,
    verify::{Body, HeaderError, HeaderVerifier},
};
use xone_db::mdbx::T;
use xone_executor::{code_cache::CodeCache, execute_verified_pull};
use xone_primitives::{Header, WideBalance};
use xone_rpc::subscriptions::Hub;
use xone_state::{
    trie::flat_root, Account, FlatRead, FlatWrite, MemFlat, Missing, StateDiff, StateRead,
};
use xone_sync::{
    bootstrap::{
        minimal::{self, Held},
        Class, Retention,
    },
    chain::{
        insert::Outcome,
        resume::{resume, ResumeError, Resumed},
        Chain, ChainRead, HeaderCheck, InsertError,
    },
    executor::{BlockExecutor, ExecError, Execution, ReceiptRoots},
    store::{Block, Store, StoreError, Unwound},
};

use super::{
    hist::{
        gap_row, reseed, switch_of_row, switch_row, window_of, HistInner, Stored, MEMORY_WINDOW,
    },
    senders::Senders,
    store::{self, Ckpt, FileError, NodeStore},
};
use crate::observe::slow::{self, Phases};

// Minimal mode deletes when the floor has moved this many blocks past the first held block: a
// rewrite of the segment files every 256 blocks, not every block.

fn hex_bytes(b: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(b))
}

fn account_json(a: &Account) -> serde_json::Value {
    serde_json::json!({
        "nonce": a.nonce,
        "balance": hex_bytes(&a.balance.to_be_bytes()),
        "storageRoot": format!("{:#x}", a.storage_root),
        "codeHash": format!("{:#x}", a.code_hash),
    })
}

fn invalid_payloads(st: &dyn StateRead, ex: &Execution) -> Vec<(String, Vec<u8>)> {
    let mut pre_acc = serde_json::Map::new();
    let mut pre_stor = serde_json::Map::new();
    for a in ex.diff.accounts.keys() {
        pre_acc.insert(
            format!("{a:#x}"),
            st.account(*a)
                .map(|x| account_json(&x))
                .unwrap_or(serde_json::Value::Null),
        );
    }
    for &(a, slot) in ex.diff.storage.keys() {
        let e = pre_stor
            .entry(format!("{a:#x}"))
            .or_insert_with(|| serde_json::json!({}));
        if let Some(o) = e.as_object_mut() {
            o.insert(
                format!("{slot:#x}"),
                serde_json::Value::String(format!("{:#x}", st.storage(a, slot))),
            );
        }
    }
    let mut diff_acc = serde_json::Map::new();
    for (a, new) in &ex.diff.accounts {
        diff_acc.insert(
            format!("{a:#x}"),
            new.as_ref()
                .map(account_json)
                .unwrap_or(serde_json::Value::Null),
        );
    }
    let mut diff_stor = serde_json::Map::new();
    for (&(a, slot), v) in &ex.diff.storage {
        let e = diff_stor
            .entry(format!("{a:#x}"))
            .or_insert_with(|| serde_json::json!({}));
        if let Some(o) = e.as_object_mut() {
            o.insert(
                format!("{slot:#x}"),
                serde_json::Value::String(format!("{v:#x}")),
            );
        }
    }
    let pre = serde_json::json!({ "accounts": pre_acc, "storage": pre_stor });
    let diff = serde_json::json!({ "accounts": diff_acc, "storage": diff_stor });
    let receipts: Vec<String> = ex.receipts.iter().map(|r| hex_bytes(r)).collect();
    vec![
        (
            "prestate.json".into(),
            serde_json::to_vec_pretty(&pre).unwrap_or_default(),
        ),
        (
            "diff.json".into(),
            serde_json::to_vec_pretty(&diff).unwrap_or_default(),
        ),
        (
            "receipts.json".into(),
            serde_json::to_vec_pretty(&receipts).unwrap_or_default(),
        ),
    ]
}

pub const PRUNE_SLACK: u64 = 256;
/// index rows and time one inline prune call may spend (reth's pruner limits).
const PRUNE_STEP_ROWS: usize = 20_000;
const PRUNE_STEP_TIME: std::time::Duration = std::time::Duration::from_millis(100);

/// Blocks above the anchor whose state can be opened (RPC reads at a block, unwind window, the roots
/// a node serves over snap/1). 4096: a snap client needs the 0x88 state of every gap block up to
/// `3E + G - 1` (3,149 on every XDC network) below its pivot, and its pivot 64 below the head of the
/// node that serves it (ADR-005 amendment 2026-11-12, `spec/snap/pivot.md`).
pub const RETENTION: u64 = 4096;
/// Blocks of deferred index rows built per step.
const INDEX_PAGE: usize = 2000;
/// Blocks of an imported run whose senders are recovered ahead of the one executing.
const SENDERS_AHEAD: usize = 16;

/// Minimum `--history.state` for a full node: the 0x88 gap window `3E + G - 1` (3,149 on every
/// XDC network) plus the 64-block offset of a snap pivot below the head that serves it. `0` (keep
/// every block) is accepted only with `--gcmode archive`.
pub const MIN_RETENTION: u64 = 3_149 + 64;

/// ponytail: group commit of a node that does not sign. The block commits of this interval become
/// steady together: one sync of each touched segment chunk, the segment directories and MDBX, instead
/// of a dozen syncs per block (about 30 ms each on a busy disk, 3 blocks per second). A crash of the
/// system loses at most this interval, which is fetched again. Shorter if that is too much.
pub const GROUP_COMMIT: std::time::Duration = std::time::Duration::from_secs(1);

/// [`GROUP_COMMIT`] on Ethereum chains (`ethereum_rules`). A steady point syncs MDBX's dirty pages;
/// on a Hoodi test sync (shared disk) one took about 1-5 s and with one per second the syncs held
/// 80 % of the import time. Ten seconds of blocks share one sync, and pages written again inside the
/// interval are written once. A system crash loses at most this interval, which is fetched again; a
/// process crash loses nothing. With [`MdbxStore::set_defer_side_writes`] the steady point is taken
/// at the next block commit, so at the head (12 s slots) every block still becomes steady one slot
/// later.
///
/// [`MdbxStore::set_defer_side_writes`]: xone_sync::mdbx::MdbxStore::set_defer_side_writes
pub const ETH_GROUP_COMMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The group commit interval of a node that does not sign on chain `spec`.
pub fn group_commit_period(spec: &ChainSpec) -> std::time::Duration {
    if spec.ethereum_rules {
        ETH_GROUP_COMMIT
    } else {
        GROUP_COMMIT
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// the import gate is closed, or the block is past `--halt.*` or `--synctarget`: nothing
    /// was written (Engine API SYNCING, never INVALID).
    #[error("block import is held (import gate closed, halt or sync target)")]
    Held,
    #[error("{0}")]
    File(#[from] FileError),
    #[error("genesis: {0}")]
    Genesis(String),
    #[error("refused to resume: {0}")]
    Resume(#[from] ResumeError),
    #[error("block {number}: {error}")]
    Insert { number: u64, error: InsertError },
    #[error("{0}")]
    Inconsistent(String),
    /// the reorg is deeper than the history window (Engine API `-38006`).
    #[error("{0}")]
    TooDeep(String),
    /// a block of the branch is known by header only (SYNCING, not INVALID).
    #[error("{0}")]
    Missing(String),
    #[error(
        "the datadir was bootstrapped from a snapshot and has no history below its anchor: start it with --minimal"
    )]
    Anchored,
    #[error(
        "--minimal starts from the anchor of an imported snapshot, and this datadir has none: run `xone snapshot import` first (a minimal node never syncs from genesis or reads an archive)"
    )]
    NotAnchored,
    #[error("minimal mode: {0}")]
    Minimal(String),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error(
        "the datadir was written by a build without the history tables (TxLookup, ConsensusEpoch, ConsensusSnapshot): remove it and sync again"
    )]
    NoHistoryTables,
    /// The gcmode of a datadir is fixed by its first block: an archive keeps the state of every block
    /// from genesis, which a full datadir no longer has.
    #[error(
        "the datadir holds a chain synced with --gcmode {stored}; it cannot run with --gcmode {asked} (start it with --gcmode {stored}, or sync a new datadir)"
    )]
    GcMode {
        stored: &'static str,
        asked: &'static str,
    },
}

fn gc_name(archive: bool) -> &'static str {
    if archive {
        "archive"
    } else {
        "full"
    }
}

/// How [`Core::open_opts`] opens a datadir.
#[derive(Debug, Clone, Copy)]
pub struct Opts {
    /// Start from the anchor of an imported snapshot ([`Core::open_with`]).
    pub minimal: bool,
    /// Group commit, for a node that does not sign ([`GROUP_COMMIT`]).
    pub group_commit: bool,
    /// `--state.disk` ([`Core::open_full`]).
    pub disk_state: bool,
    /// `--gcmode archive`: the store writes the history of every block and the RPC serves the state of
    /// any block. Accepted on an empty datadir, which it marks; refused on a datadir of the other mode.
    pub archive: bool,
    /// The state window ([`RETENTION`]; a test sets a smaller one).
    pub retention: u64,
    /// Operator `--history.state`, when the flag or config was set. `None` keeps a persisted
    /// datadir policy, or [`RETENTION`] on a new datadir. Not validated for in-process tests.
    pub history_state: Option<u64>,
    /// `--cache` in megabytes: sizes the disk-state caches.
    pub cache_mb: u32,
    /// `--db.segment-readers`: read handles of closed segment chunks kept open.
    pub segment_readers: usize,
    /// The MDBX map geometry of `--db.max-size` and `--db.growth-step`.
    pub geometry: xone_db::mdbx::Geometry,
    /// `--snapshot.chunk-bytes`.
    pub chunk_bytes: u64,
    /// `--history.preimages`.
    pub preimages: xone_sync::mdbx::Preimages,
    /// `--db.readahead`.
    pub readahead: xone_db::ReadAhead,
    /// `--history.bodies`; 0 keeps the whole chain.
    pub body_history: u64,
    /// `--history.receipts`; 0 keeps the whole chain.
    pub receipt_history: u64,
    /// `--history.pre-merge=drop`: Ethereum networks keep no bodies or receipts below the merge block.
    pub pre_merge_drop: bool,
    /// `--history.logs`; 0 serves the whole chain.
    pub log_history: u64,
    /// `--history.transactions`: blocks of transaction lookup index kept; 0 keeps all.
    pub tx_history: u64,
    /// An archive catch-up builds its transaction and log index rows in bulk at the end instead of per block
    /// ([`Core::finish_index`]).
    pub defer_index: bool,
    /// A crash test: the start-up replay stops with an error after this many blocks, as a crash
    /// in the replay would. `None` in a node.
    #[doc(hidden)]
    pub replay_fault: Option<usize>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            minimal: false,
            group_commit: false,
            disk_state: false,
            archive: false,
            retention: RETENTION,
            history_state: None,
            cache_mb: xone_sync::mdbx::diskflat::DEFAULT_CACHE_MB,
            segment_readers: xone_db::segments::DEFAULT_READERS,
            geometry: xone_db::mdbx::Geometry::default(),
            chunk_bytes: xone_db::segments::DEFAULT_CHUNK_BYTES,
            preimages: xone_sync::mdbx::Preimages::All,
            readahead: xone_db::ReadAhead::Auto,
            body_history: 0,
            receipt_history: 0,
            pre_merge_drop: false,
            log_history: 0,
            tx_history: 0,
            defer_index: false,
            replay_fault: None,
        }
    }
}

/// The state as a sized reader, so the generic executor and the pool can take a `&dyn StateRead`.
pub struct Dyn<'a>(pub &'a dyn StateRead);

impl StateRead for Dyn<'_> {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        self.0.as_sync()
    }
    fn account(&self, address: Address) -> Option<Account> {
        self.0.account(address)
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        self.0.storage(address, slot)
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        self.0.root_with(diff)
    }
    fn warm(&self, keys: &[(Address, Option<B256>)]) {
        self.0.warm(keys);
    }
}

/// A block on the history tip whose store rows and publication wait for its commit.
/// The `Rewards` row: the block hash, then the record JSON.
pub(crate) fn reward_row(hash: B256, rec: &xone_consensus::reward::Record) -> Vec<u8> {
    let mut row = hash.to_vec();
    row.extend(serde_json::to_vec(rec).unwrap_or_default());
    row
}

struct Staged {
    number: u64,
    hash: B256,
    codes: BTreeMap<B256, Bytes>,
    switch: Option<super::hist::Switch>,
    gap_row: Option<(u64, Vec<u8>)>,
    reward: Option<Vec<u8>>,
}

struct Pending {
    hash: B256,
    /// The `--store-reward` row of the block: hash, then the record JSON.
    reward: Option<Vec<u8>>,
    snap: Option<Snapshot>,
    signs: Vec<SignTx>,
    codes: BTreeMap<B256, Bytes>,
    wide: Vec<(Address, Option<WideBalance>)>,
    receipts: Vec<Bytes>,
    /// The accounts the block changed.
    touched: Vec<Address>,
}

pub struct History {
    pub inner: RwLock<HistInner>,
    pending: Mutex<Option<Pending>>,
    /// Phase times of the block being imported (`--debug.logslowblock`), filled by
    /// [`NodeCheck`] and [`NodeExec`].
    phases: Mutex<Phases>,
    /// Headers of Engine-API payloads stored without setting the head.
    sides: Mutex<BTreeMap<B256, Header>>,
    /// Execution leftovers of those payloads, used when `forkchoiceUpdated` adopts them.
    engine_pending: Mutex<BTreeMap<B256, Pending>>,
    /// the tip's number while its commit is in flight (`u64::MAX`: none). RPC answers below it.
    unpublished: std::sync::atomic::AtomicU64,
    /// Raw block access lists of the last executed Amsterdam blocks, so `getPayloadBodiesV2` and
    /// `debug_getRawBlockAccessList` need no re-execution for recent blocks.
    bals: Mutex<BalCache>,
}

/// How many recent block access lists [`History`] keeps.
pub const BAL_CACHE_BLOCKS: usize = 256;

/// Insertion-ordered, bounded map from block hash to its raw access list.
#[derive(Default)]
pub struct BalCache {
    map: std::collections::HashMap<B256, Bytes>,
    order: std::collections::VecDeque<B256>,
}

impl BalCache {
    pub fn put(&mut self, hash: B256, raw: Bytes, cap: usize) {
        if self.map.insert(hash, raw).is_none() {
            self.order.push_back(hash);
        }
        while self.order.len() > cap {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }
    pub fn get(&self, hash: &B256) -> Option<Bytes> {
        self.map.get(hash).cloned()
    }
}

impl History {
    /// Keeps the access list an execution produced (bounded, newest last).
    pub fn remember_bal(&self, hash: B256, raw: Bytes) {
        self.bals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(hash, raw, BAL_CACHE_BLOCKS);
    }
    /// The access list of a recently executed block, if still kept.
    pub fn recent_bal(&self, hash: B256) -> Option<Bytes> {
        self.bals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&hash)
    }

    pub fn read(&self) -> std::sync::RwLockReadGuard<'_, HistInner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn write(&self) -> std::sync::RwLockWriteGuard<'_, HistInner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }
    fn pending(&self) -> std::sync::MutexGuard<'_, Option<Pending>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn phases(&self) -> std::sync::MutexGuard<'_, Phases> {
        self.phases.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// whether block `number` is in the history while its commit is in flight: RPC does not serve it.
    pub fn unpublished(&self, number: u64) -> bool {
        self.unpublished.load(Ordering::Acquire) == number
    }
    #[cfg(test)]
    pub fn mark_unpublished(&self, number: u64) {
        self.unpublished.store(number, Ordering::Release);
    }

    pub fn note_side(&self, header: Header) {
        self.sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(header.hash(), header);
    }

    /// forgets the side headers numbered `below` or lower.
    pub fn prune_sides(&self, below: u64) {
        self.sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, h| h.number > below);
    }

    pub fn side_header(&self, hash: B256) -> Option<Header> {
        if let Some(h) = self
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&hash)
            .cloned()
        {
            return Some(h);
        }
        self.read().by_hash(hash).map(|s| s.header.clone())
    }

    fn stash_engine_pending(&self, hash: B256) {
        if let Some(p) = self.pending().take() {
            if p.hash == hash {
                let mut m = self
                    .engine_pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                // ponytail: 16 side records, the oldest hash goes first; a deeper side branch is re-executed
                if m.len() >= 16 {
                    m.pop_first();
                }
                m.insert(hash, p);
            }
        }
    }

    fn take_engine_pending(&self, hash: B256) -> Option<Pending> {
        self.engine_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&hash)
            .or_else(|| {
                let p = self.pending().take();
                p.filter(|p| p.hash == hash)
            })
    }
}

/// `BlockExecutor` over `execute_verified`: the block must extend the tip of the node's history.
/// `Chain::insert` runs [`NodeCheck`] on the header (with its QC) before it executes the block, so
/// the header is verified once per block, as geth's `insertChain` does; the senders come from the
/// node's [`Senders`] workers.
pub struct NodeExec {
    spec: ChainSpec,
    hist: std::sync::Arc<History>,
    senders: std::sync::Arc<Senders>,
}

impl BlockExecutor for NodeExec {
    fn execute(
        &self,
        parent: &dyn StateRead,
        header: &Header,
        body: &Body,
    ) -> Result<Execution, ExecError> {
        let fail = |e: String| ExecError::Failed(e);
        let t0 = Instant::now();
        // start recovery at once so it overlaps the tip checks and pre-execution work;
        // run_block pulls transaction i as soon as its sender is known.
        let homestead = self.spec.homestead.is_active(header.number);
        let mut recovered = {
            let _span = tracing::trace_span!(target: crate::observe::otlp::TRACE_TARGET, "senders")
                .entered();
            self.senders.stream(&body.transactions, homestead)
        };
        let t1 = Instant::now();
        self.hist.phases().senders = t1.duration_since(t0);
        let h = self.hist.read();
        let tip = h.tip();
        let pending = self.hist.pending();
        let extends_tip = header.parent_hash == tip.hash && header.number == h.tip_number() + 1;
        // the previous block may be committing and not yet on the history tip.
        let extends_pending = pending
            .as_ref()
            .is_some_and(|p| p.hash == header.parent_hash && header.number == h.tip_number() + 2);
        // a V2 sibling of the head: its parent is the head's parent, a canonical block
        let sibling = (!extends_tip && !extends_pending && h.is_head_sibling(header))
            .then(|| h.by_hash(header.parent_hash).map(|p| p.header.clone()))
            .flatten();
        drop(pending);
        drop(h);
        let side_buf =
            if header.ethereum_layout && !extends_tip && !extends_pending && sibling.is_none() {
                self.hist.side_header(header.parent_hash)
            } else {
                None
            };
        let h = self.hist.read();
        let tip = h.tip();
        if !extends_tip && !extends_pending && sibling.is_none() && side_buf.is_none() {
            return Err(fail(format!(
                "block {} does not extend the tip {}: side branches are not executed yet",
                header.number,
                h.tip_number()
            )));
        }
        let parent_header = sibling
            .as_ref()
            .or(side_buf.as_ref())
            .unwrap_or(&tip.header);
        let snap = h.snaps.get(&parent_header.number);
        let _espan =
            tracing::trace_span!(target: crate::observe::otlp::TRACE_TARGET, "execute").entered();
        let out = execute_verified_pull(
            &self.spec,
            &Dyn(parent),
            header,
            body,
            |txs, up_to| recovered.fill(txs, up_to),
            parent_header,
            &*h,
        )
        .map_err(|e| fail(e.to_string()))?;
        self.hist.phases().execute = t1.elapsed();
        // Ethereum-layout blocks have no XDPoS seal to apply to the V1 snapshot.
        let v1 = !header.ethereum_layout
            && self
                .spec
                .xdpos
                .v2
                .as_ref()
                .is_none_or(|v| header.number <= v.switch_block);
        let next = match (v1, snap) {
            (true, Some(s)) => Some(
                s.apply(std::slice::from_ref(header), self.spec.xdpos.epoch)
                    .map_err(|e| fail(e.to_string()))?,
            ),
            // Keep the last snapshot so the next Ethereum-layout block has a parent snap.
            (false, Some(s)) if header.ethereum_layout => Some(s.clone()),
            _ => None,
        };
        if let Some(t) = crate::supply::tracer() {
            t.record(&crate::supply::of_block(
                parent,
                header,
                &out.diff,
                out.gas_used,
            ));
        }
        let wide = out
            .diff
            .accounts
            .iter()
            .map(|(a, acc)| {
                (
                    *a,
                    acc.as_ref()
                        .filter(|x| x.balance.is_wide())
                        .map(|x| x.balance.clone()),
                )
            })
            .collect();
        if let Some(raw) = &out.bal {
            self.hist.remember_bal(out.hash, raw.clone());
        }
        let reward = out.reward.as_ref().map(|r| reward_row(out.hash, r));
        *self.hist.pending() = Some(Pending {
            hash: out.hash,
            reward,
            snap: next,
            signs: out.signs,
            codes: out.codes,
            wide,
            receipts: out.receipt_encodings.clone(),
            touched: out.diff.accounts.keys().copied().collect(),
        });
        Ok(Execution {
            diff: out.diff,
            receipts: out.receipt_encodings,
            state_root: out.state_root,
            gas_used: out.gas_used,
            access_list_hash: out.bal_hash,
            requests_hash: out
                .requests
                .as_deref()
                .map(xone_executor::requests::requests_hash),
            aux: Bytes::new(),
            roots: Some(ReceiptRoots {
                root: out.receipt_root,
                bloom: out.bloom,
            }),
            tx_diffs: out.tx_diffs,
            bal: out.bal,
        })
    }
}

/// `HeaderCheck` over `HeaderVerifier`, with the context of the node's history.
pub struct NodeCheck {
    spec: ChainSpec,
    hist: std::sync::Arc<History>,
    /// Double proposals are kept as evidence.
    evidence: std::sync::Arc<crate::evidence::Evidence>,
}

impl HeaderCheck for NodeCheck {
    fn check(
        &self,
        _chain: &dyn ChainRead,
        header: &Header,
        parent: &Header,
        now: u64,
    ) -> Result<(), HeaderError> {
        let t0 = Instant::now();
        let _span =
            tracing::trace_span!(target: crate::observe::otlp::TRACE_TARGET, "verify").entered();
        if header.ethereum_layout {
            // Hive/Ethereum headers: parent link plus the post-Merge rules (HeaderVerifier).
            let dummy = xone_consensus::verify::Context::V2(Default::default());
            let r = HeaderVerifier::new(&self.spec).verify(header, parent, now, &dummy);
            self.hist.phases().verify = t0.elapsed();
            return r;
        }
        let h = self.hist.read();
        if parent.hash() != h.tip().hash && !h.is_head_sibling(header) {
            return Err(HeaderError::UnknownAncestor(parent.number));
        }
        let ctx = h.context(header, parent, h.snaps.get(&parent.number))?;
        let r = HeaderVerifier::new(&self.spec).verify(header, parent, now, &ctx);
        drop(h);
        self.hist.phases().verify = t0.elapsed();
        let v2 = self.spec.xdpos.v2.as_ref();
        if r.is_ok() && v2.is_some_and(|v| header.number > v.switch_block) {
            let _ = self.evidence.observe_header(header);
        }
        r
    }
}

pub type NodeChain = Chain<NodeStore, NodeExec, NodeCheck>;

/// unlinked payloads the stash keeps (reth: 2 epochs).
const ENGINE_UNLINKED_MAX: usize = 64;
/// Insertion order and the payloads by hash.
type EngineLimits = (
    crate::diskguard::ImportGate,
    Option<B256>,
    std::sync::Arc<crate::syncstop::Halt>,
);
type UnlinkedStash = (VecDeque<B256>, HashMap<B256, (Header, Body)>);

pub struct Core {
    pub spec: ChainSpec,
    pub chain: NodeChain,
    pub hist: std::sync::Arc<History>,
    pub dir: PathBuf,
    pub genesis: B256,
    /// Reads committed bodies and receipts of old blocks with no store or import lock ([`Core::records`]).
    reader: super::hist::Src,
    ckpt_every: AtomicU64,
    pub head: watch::Sender<(u64, B256)>,
    /// Started from an imported snapshot: prunes below the retention floor, serves nothing below it.
    pub minimal: bool,
    /// `--gcmode archive`: the state of every block is in the store's history tables.
    pub archive: bool,
    /// `--state.disk`: flat state and contract codes live in MDBX, not `HistInner` or `Ckpt`.
    pub disk_state: bool,
    /// Effective state window of this process (`--history.state`, or the persisted datadir policy).
    pub retention: u64,
    /// Blocks the retention floor moves before the store is rewritten ([`PRUNE_SLACK`]; a test sets 0).
    pub prune_slack: u64,
    /// `--history.bodies` / `--history.receipts` / `--history.logs`; 0 keeps all.
    pub body_history: u64,
    pub receipt_history: u64,
    pub log_history: u64,
    pub tx_history: u64,
    /// First block whose body and receipts are kept: the merge block under `--history.pre-merge=drop` on
    /// an Ethereum network, else 0.
    pub pre_merge_floor: u64,
    /// Recovers the senders of bodies as they arrive, ahead of their import.
    pub senders: std::sync::Arc<Senders>,
    /// `--dev.fork`: pinned remote state for RPC reads and `eth_call`.
    pub fork: Option<std::sync::Arc<crate::fork::Fork>>,
    /// The state checkpoint being written ([`Self::checkpoint_in_background`]).
    saving: Mutex<Option<std::thread::JoinHandle<Result<(), FileError>>>>,
    /// The subscription hubs of the WebSocket and IPC endpoints: each canonical block and each block
    /// a reorg removes is published to them ([`Self::publish`]).
    pub hubs: Mutex<Vec<std::sync::Arc<Hub>>>,
    /// Vote and proposal equivocation evidence, `XDPoS_getEvidence`.
    pub evidence: std::sync::Arc<crate::evidence::Evidence>,
    /// Blocks this process has imported onto the head ([`Self::import`] returned `Extended`
    /// after the commit, history push and publication). Starts at 0 on every start, never
    /// decreases (a reorg or set-head does not take blocks off it), and counts no failed
    /// import, side block or start-up replay: the `xone_blocks_imported_total` counter.
    pub imported: std::sync::atomic::AtomicU64,
    /// Blocks re-executed on start to reach the durable head. Zero when a disk-state node
    /// reopened an intact head without EVM replay.
    pub evm_replayed: u64,
    /// The transaction delta of the branch switches ([`Self::adopt`]) the pool has not taken yet
    /// ([`Self::take_branch`]). Several switches before the pool runs are merged into one.
    branch: Mutex<Option<BranchDelta>>,
    /// the accounts every block imported since the pool last took this changed, so the pool revalidates
    /// those senders only. `None`: something else moved the head (a side branch, an unwind, a failed import,
    /// the start), and the pool does a full reset.
    touched: Mutex<Option<std::collections::BTreeSet<Address>>>,
    /// `--debug.logslowblock`: log an imported block that took at least this long; `None` is off.
    pub slow_block: Option<Duration>,
    /// Blocks the slow-block log wrote (`xone_slow_blocks_total`).
    pub slow_blocks: AtomicU64,
    /// Engine API outcomes: `xone_engine_*`.
    pub engine_tallies: crate::observe::metrics::EngineTallies,
    /// Gas and wall time of imported blocks: `xone_gas_imported_total`,
    /// `xone_block_import_seconds`.
    pub import_tallies: crate::observe::metrics::ImportTallies,
    /// Evidence entries of invalid blocks dropped to stay inside the bounds ([`crate::invalid`]).
    pub invalid_dropped: crate::invalid::Dropped,
    /// Kafka (or other) chain-data exporter. Off when None. Import never waits on it.
    pub exporter: Mutex<Option<std::sync::Arc<crate::kafka::Exporter>>>,
    /// In-process live chain hooks. Import never waits on them.
    pub hooks: Mutex<Vec<std::sync::Arc<dyn crate::hooks::LiveHooks>>>,
    /// Optional Parity `trace_*` store. Off (None) by default.
    pub trace_store: Option<std::sync::Arc<crate::trace_store::TraceStore>>,
    /// Optional `--ots.index` address-appearance index. Off (None) by default.
    pub ots_index: Option<std::sync::Arc<crate::ots_index::OtsIndex>>,
    /// In-process extensions (ADR-012): range notifications, the pruning hold, catch-up.
    pub exex: std::sync::Arc<crate::exex::Manager>,
    /// Last `newFinalizedHeads` number published; `u64::MAX` means none yet.
    last_finalized: AtomicU64,
    /// Canonical blocks whose store commit is not durable yet (`GroupCommit`); flushed when it is.
    pending_persisted: Mutex<Vec<(Header, B256)>>,
    /// V2 blocks stored as a side block at the height of the head ([`Self::take_siblings`]): the producer votes on them.
    siblings: Mutex<Vec<(Header, Body)>>,
    /// Payloads `newPayload` carried whose parent we lack: the backfill starts from their header
    /// and body instead of asking a peer for a block it may not have.
    engine_unlinked: Mutex<UnlinkedStash>,
    /// Blocks the backfill refused as invalid: (hash, latest valid ancestor, reason). The Engine
    /// API drains them into its invalid tips, so `newPayload` and `forkchoiceUpdated` of the
    /// block or a descendant answer INVALID.
    engine_refused: Mutex<Vec<(B256, B256, String)>>,
    /// Gap-snapshot floor of the last [`Self::held`], by head.
    gap_floor: xone_sync::bootstrap::minimal::GapFloorMemo,
    /// serialises `engine_newPayload` (geth `newPayloadLock`).
    engine_new_payload: Mutex<()>,
    /// Head hash a consensus client asked us to backfill (Engine API).
    engine_sync: Mutex<Option<B256>>,
    /// Number of the block an Engine API backfill executes toward (0: none); `eth_syncing`
    /// reports it as the highest block.
    engine_target: AtomicU64,
    /// The import gate (disk guard, `admin_pauseBlockProcessing`), `--synctarget` and
    /// `--halt.*` the Engine API path obeys as the peer follower does ([`Self::engine_held`]).
    engine_limits: std::sync::OnceLock<EngineLimits>,
    /// The one shared read view of an in-memory state ([`Self::state_view`]): snap/1 answers and
    /// `eth_getProof` at the same block borrow it instead of each copying the whole state.
    state_view: Mutex<Option<(B256, std::sync::Arc<xone_sync::mdbx::rowsnap::RowSnap>)>>,
    /// Held while one state copy for [`Self::state_view`] is built: builds run one at a time.
    pub(crate) state_view_build: Mutex<()>,
}

/// What a branch switch changed for the pool (geth `legacypool.go:1736-1816`): the consensus encodings
/// of the transactions of the blocks taken off, and the hashes of those of the blocks put on. Bounded:
/// past [`xone_builder::txpool::pending::MAX_REORG_DEPTH`] the lists are dropped and only the depth is kept.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BranchDelta {
    /// `|old head - new head|`, summed over merged switches (geth counts one switch the same way).
    pub depth: u64,
    pub discarded: Vec<Bytes>,
    pub included: std::collections::BTreeSet<B256>,
    /// The head this delta leads to (the last merged switch).
    pub head: B256,
}

impl BranchDelta {
    /// `self` then `next`: a transaction put on by one switch and taken off by a later one is
    /// discarded again; one taken off and then put on is included.
    pub fn merge(&mut self, next: BranchDelta) {
        self.depth = self.depth.saturating_add(next.depth);
        self.head = next.head;
        if self.depth > xone_builder::txpool::pending::MAX_REORG_DEPTH {
            self.discarded.clear();
            self.included.clear();
            return;
        }
        for raw in &next.discarded {
            self.included.remove(&alloy_primitives::keccak256(raw));
        }
        let mut seen: std::collections::BTreeSet<B256> = self
            .discarded
            .iter()
            .map(alloy_primitives::keccak256)
            .collect();
        for raw in next.discarded {
            if seen.insert(alloy_primitives::keccak256(&raw)) {
                self.discarded.push(raw);
            }
        }
        self.included.extend(next.included);
    }

    /// The transactions to offer the pool again: discarded and not included, oldest block first.
    pub fn lost(&self) -> Vec<&[u8]> {
        if self.depth > xone_builder::txpool::pending::MAX_REORG_DEPTH {
            return vec![];
        }
        self.discarded
            .iter()
            .filter(|r| !self.included.contains(&alloy_primitives::keccak256(r)))
            .map(|r| &r[..])
            .collect()
    }
}

/// Seconds ahead of the local clock a FutureBlock may be without being dumped. The window of
/// the pinned geth-XDC `core/blockchain.go` `maxTimeFutureBlocks` (30). The header rule itself
/// allows no time ahead; a block further ahead is dumped like any other invalid block.
pub const FUTURE_WINDOW: u64 = 30;

/// True when the import was refused only because the block's timestamp is ahead of our clock.
pub fn is_future(e: &InsertError) -> bool {
    matches!(e, InsertError::Header(HeaderError::FutureBlock { .. }))
}

/// True when [`is_future`] and the timestamp is at most [`FUTURE_WINDOW`] ahead of the clock
/// used for the check: the block is not dumped and may be retried once the clock reaches it.
pub fn is_near_future(e: &InsertError) -> bool {
    match e {
        InsertError::Header(HeaderError::FutureBlock { time, now }) => {
            *time <= now.saturating_add(FUTURE_WINDOW)
        }
        _ => false,
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Genesis state, code and header, checked against each other.
fn genesis_state(
    g: &Genesis,
    spec: &ChainSpec,
) -> Result<(MemFlat, BTreeMap<B256, Bytes>, Header), CoreError> {
    let e = |e: xone_chainspec::Error| CoreError::Genesis(e.to_string());
    let mut flat = MemFlat::recording();
    let mut codes = BTreeMap::new();
    for (a, acc) in &g.alloc {
        let code_hash = if acc.code.is_empty() {
            alloy_primitives::KECCAK256_EMPTY
        } else {
            let h = alloy_primitives::keccak256(&acc.code);
            codes.insert(h, acc.code.clone());
            h
        };
        flat.set_account(
            *a,
            Some(Account {
                nonce: acc.nonce,
                balance: acc.balance.clone(),
                code_hash,
                ..Default::default()
            }),
        );
        for (k, v) in &acc.storage {
            flat.set_slot(*a, *k, U256::from_be_bytes(v.0));
        }
    }
    let header = g.to_header(spec).map_err(e)?;
    if flat_root(&flat) != header.state_root {
        return Err(CoreError::Genesis(
            "the genesis alloc does not give the genesis state root".into(),
        ));
    }
    Ok((flat, codes, header))
}

/// The seal signer (V1) or the coinbase (V2) of `h`; zero for the genesis block.
pub(crate) fn miner_of(spec: &ChainSpec, h: &Header) -> Result<Address, CoreError> {
    if h.number == 0 {
        return Ok(Address::ZERO);
    }
    if h.ethereum_layout {
        return Ok(h.coinbase);
    }
    if spec
        .xdpos
        .v2
        .as_ref()
        .is_some_and(|v| h.number > v.switch_block)
    {
        return Ok(h.coinbase);
    }
    h.v1_signer()
        .map_err(|e| CoreError::Inconsistent(format!("block {}: {e}", h.number)))
}

/// Writes `c`, then removes the checkpoints below `keep_from`.
fn save(dir: &Path, c: &Ckpt, keep_from: u64) -> Result<(), FileError> {
    store::save_ckpt(dir, c)?;
    store::drop_ckpts_below(dir, keep_from);
    Ok(())
}

impl Drop for Core {
    fn drop(&mut self) {
        if let Err(e) = self.join_save() {
            eprintln!("chain: {e}");
        }
        if let Err(e) = self.chain.with_store_mut(NodeStore::steady) {
            eprintln!("store: the last blocks are not steady on close: {e}");
        }
        self.flush_persisted();
    }
}

fn export_block(s: &Stored) -> crate::kafka::BlockExport {
    use serde_json::{json, Value};
    use xone_consensus::verify::Receipt;
    let receipts: Vec<Value> = s
        .receipts
        .iter()
        .map(|r| json!(format!("0x{}", alloy_primitives::hex::encode(r))))
        .collect();
    let mut logs = Vec::new();
    // `logIndex` is the position of the log in the block, as in the JSON-RPC
    let mut index = 0usize;
    let mut undecoded = 0usize;
    for (i, raw) in s.receipts.iter().enumerate() {
        let Ok(rc) = Receipt::decode(raw) else {
            undecoded += 1;
            continue;
        };
        for log in &rc.logs {
            logs.push(json!({
                "address": format!("{:#x}", log.address),
                "topics": log.topics().iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                "data": format!("0x{}", alloy_primitives::hex::encode(&log.data.data)),
                "logIndex": index,
                "transactionIndex": i,
            }));
            index += 1;
        }
    }
    if undecoded > 0 {
        eprintln!(
            "kafka: block {}: {undecoded} receipts do not decode; their logs are not exported",
            s.header.number
        );
    }
    crate::kafka::BlockExport {
        number: s.header.number,
        hash: format!("{:#x}", s.hash),
        parent: format!("{:#x}", s.header.parent_hash),
        receipts: json!(receipts),
        logs: json!(logs),
        traces: json!([]),
    }
}

/// The store's tables already sit at `l` and their trie root matches that header.
fn disk_head_intact(store: &store::NodeStore, l: &store::Loaded) -> bool {
    if store.head() != (l.number, l.hash) {
        return false;
    }
    let Ok(Some(h)) = store.canonical_header(l.number) else {
        return false;
    };
    h.hash() == l.hash && store.state_root() == h.state_root
}

/// The sign transactions of a stored block, as its execution recorded them (`signed_hash` of each
/// transaction, the sender, the receipt status). A block without records has none to give.
fn signs_of_records(
    chain_id: u64,
    body: &Body,
    receipts: &[Bytes],
) -> Result<Vec<SignTx>, CoreError> {
    let bad =
        |e: String| CoreError::Inconsistent(format!("sign transactions of a stored block: {e}"));
    let mut out = Vec::new();
    for (raw, r) in body.transactions.iter().zip(receipts) {
        let t = xone_executor::tx::decode(raw, chain_id).map_err(|e| bad(e.to_string()))?;
        if let Some(signed) = xone_consensus::chain::signed_hash(t.to, &t.data) {
            let r = xone_consensus::verify::Receipt::decode(r).map_err(|e| bad(e.to_string()))?;
            out.push(SignTx {
                sender: t.from,
                signed,
                ok: r.post_state_or_status[..] == [1u8],
            });
        }
    }
    Ok(out)
}

/// Rebuilds history from stored blocks `from..=loaded.number` without EVM execution.
fn append_disk_tail(
    inner: &mut HistInner,
    node_store: &store::NodeStore,
    loaded: &store::Loaded,
    from: u64,
    spec: &ChainSpec,
    header: &dyn Fn(u64) -> Result<Header, CoreError>,
) -> Result<(), CoreError> {
    if from > loaded.number {
        return Ok(());
    }
    let epoch = spec.xdpos.epoch;
    let v2_switch = spec.xdpos.v2.as_ref().map(|v| v.switch_block);
    for n in from..=loaded.number {
        let header = header(n)?;
        // The sign transactions of the tail come from its stored bodies, whatever the memory
        // window: the checkpoint holds none above its own block, and a V1 reward walks them.
        let (body, receipts) = store::records(node_store, loaded, n)
            .map_err(|e| CoreError::Inconsistent(e.to_string()))?;
        let signs = if spec.ethereum_rules {
            vec![]
        } else {
            signs_of_records(spec.chain_id, &body, &receipts)?
        };
        let (body, receipts) = if n + super::hist::MEMORY_WINDOW > loaded.number {
            (body, receipts)
        } else {
            (Body::default(), vec![])
        };
        let s = Stored {
            hash: header.hash(),
            miner: miner_of(spec, &header)?,
            signs,
            header,
            body,
            receipts,
        };
        // Ethereum rules have no XDPoS V1 signer snapshots to carry forward
        let v1 = !spec.ethereum_rules && v2_switch.is_none_or(|sw| n <= sw);
        if v1 {
            let parent = n.checked_sub(1).and_then(|p| inner.snaps.get(&p).cloned());
            let Some(prev) = parent else {
                return Err(CoreError::Inconsistent(format!(
                    "no V1 snapshot of block {} to reopen disk state at the head",
                    n.saturating_sub(1)
                )));
            };
            let next = prev
                .apply(std::slice::from_ref(&s.header), epoch)
                .map_err(|e| CoreError::Inconsistent(format!("V1 snapshot of block {n}: {e}")))?;
            inner.snaps.insert(n, next);
        }
        if inner.is_gap_block(n) {
            // every imported gap block writes its pool row after the block commit: a kill
            // between the two leaves none, and the verified replay path must rebuild it, or
            // every vote and timeout of the next epoch fails with a missing gap snapshot
            let g = node_store
                .reader()
                .row(T::ConsensusSnapshot, n)
                .map_err(|e| CoreError::Inconsistent(e.to_string()))?
                .and_then(|row| super::hist::gap_of_row(n, &row))
                .ok_or_else(|| CoreError::Inconsistent(format!("no gap pool row of block {n}")))?;
            inner.gaps.insert(n, g);
        }
        inner.push(s, BTreeMap::new(), Vec::new(), None, None);
    }
    Ok(())
}

/// whether an insert error says the block is invalid. A store, reorg, side-branch or
/// missing-record error is a fault of this node, not a verdict on the block.
pub fn is_block_verdict(e: &xone_sync::chain::insert::InsertError) -> bool {
    use xone_sync::chain::insert::InsertError as I;
    !matches!(
        e,
        I::Reorg(_) | I::Side(_) | I::Store(_) | I::MissingRecord(_)
    )
}

/// where the history step of a block spends its time (state open and derivation, the
/// history push, the store rows, the publish), summed over the process; a run of blocks logs its
/// share.
static HIST_PARTS: [std::sync::atomic::AtomicU64; 4] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 4];
/// blocks whose history wrote store rows (each such write first waits for the commit).
static HIST_ROW_BLOCKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Runs of at least this many blocks log their history parts.
const HIST_PARTS_RUN: usize = 8;
const HIST_PART_NAMES: [&str; 4] = ["state open and derive", "push", "store rows", "publish"];

/// A checkpoint, prune or freeze step after the block is committed and published: a failure is
/// logged and the next block tries again. The block is in the store, history and head, so the
/// import succeeded; an `Err` would stop a producer from sending its own sealed block and fail the
/// peer that supplied it.
fn after_commit<T>(what: &str, r: Result<T, CoreError>) {
    if let Err(e) = r {
        tracing::warn!(
            "chain: {what} after the block commit failed, retried with a later block: {e}"
        );
    }
}

fn hist_part(i: usize, since: std::time::Instant) {
    let n = u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX);
    HIST_PARTS[i].fetch_add(n, Ordering::Relaxed);
}

fn hist_parts() -> [u64; 4] {
    std::array::from_fn(|i| HIST_PARTS[i].load(Ordering::Relaxed))
}

impl Core {
    /// Opens `<dir>`: genesis on a new datadir, else the checkpoint and the stored blocks above it,
    /// replayed and verified. Refuses a datadir whose files do not fit `genesis`.
    pub fn open(
        spec: ChainSpec,
        genesis: &Genesis,
        dir: &Path,
        ckpt_every: u64,
    ) -> Result<Self, CoreError> {
        Self::open_with(spec, genesis, dir, ckpt_every, false, false)
    }

    /// [`Core::open`], and with `minimal` the start of a node from the anchor of an imported snapshot
    /// (`spec/bootstrap/minimal-mode.md`): the datadir must be anchored, holds nothing below its
    /// first retained block, and prunes to the derived retention floor as the head moves. An
    /// anchored datadir is never opened as a full node, and a full datadir never as a minimal one.
    /// `group_commit` (a node that does not sign) makes the block commits steady once per
    /// [`GROUP_COMMIT`] instead of each on the device before it returns (`xone_sync::mdbx::Config`).
    pub fn open_with(
        spec: ChainSpec,
        genesis: &Genesis,
        dir: &Path,
        ckpt_every: u64,
        minimal: bool,
        group_commit: bool,
    ) -> Result<Self, CoreError> {
        Self::open_full(spec, genesis, dir, ckpt_every, minimal, group_commit, false)
    }

    /// [`Core::open_with`], and with `disk_state` (`--state.disk`) the head state is read from the
    /// store's tables behind bounded caches: no checkpoint carries state rows, and a start reads the
    /// tables instead of a checkpoint's copy (`docs/ops/disk-state.md`).
    pub fn open_full(
        spec: ChainSpec,
        genesis: &Genesis,
        dir: &Path,
        ckpt_every: u64,
        minimal: bool,
        group_commit: bool,
        disk_state: bool,
    ) -> Result<Self, CoreError> {
        let o = Opts {
            minimal,
            group_commit,
            disk_state,
            ..Opts::default()
        };
        Self::open_opts(spec, genesis, dir, ckpt_every, o)
    }

    /// [`Core::open_full`] with every option, `--gcmode archive` among them.
    pub fn open_opts(
        spec: ChainSpec,
        genesis: &Genesis,
        dir: &Path,
        ckpt_every: u64,
        o: Opts,
    ) -> Result<Self, CoreError> {
        let Opts {
            defer_index,
            minimal,
            group_commit,
            disk_state,
            archive,
            retention,
            history_state,
            cache_mb,
            segment_readers,
            geometry,
            chunk_bytes,
            preimages,
            readahead,
            body_history,
            receipt_history,
            pre_merge_drop,
            log_history,
            tx_history,
            replay_fault,
        } = o;
        let pre_merge_floor = if pre_merge_drop && spec.ethereum_rules {
            xone_chainspec::merge_block(&spec)
        } else {
            0
        };
        let (flat0, codes0, g) = genesis_state(genesis, &spec)?;
        std::fs::create_dir_all(dir).map_err(|e| FileError(format!("{}: {e}", dir.display())))?;
        let mut node_store = store::open_tuned(
            dir,
            retention,
            group_commit.then_some(group_commit_period(&spec)),
            disk_state,
            cache_mb,
            geometry,
            chunk_bytes,
            preimages,
            readahead,
        )?;
        node_store.set_segment_readers(segment_readers);
        node_store.set_defer_index(defer_index);
        // A node that does not sign: a block's code and consensus rows join the group commit instead
        // of a steady commit each (on XDC after a snap install: 15 of 24 catch-up blocks paid a steady commit
        // of about 50 ms for these rows). A signer has no group commit, so its rows stay steady.
        node_store.set_defer_side_writes(group_commit);
        let stored = node_store
            .state_history()
            .map_err(|e| CoreError::Inconsistent(format!("history.state: {e}")))?;
        let effective = match (history_state, stored) {
            (Some(n), _) => n,
            (None, Some(n)) => n,
            (None, None) => retention,
        };
        let window = if effective == 0 { u64::MAX } else { effective };
        if stored != Some(effective) {
            node_store
                .set_state_history(effective)
                .map_err(|e| CoreError::Inconsistent(format!("history.state: {e}")))?;
        }
        let retention = window;
        let resumed = resume(&mut node_store)?;
        // the gcmode is the datadir's: set with its first block, checked on every later start
        match (&resumed, node_store.archive()) {
            (Resumed::Fresh, _) => node_store.set_archive(archive)?,
            (_, stored) if stored != archive => {
                return Err(CoreError::GcMode {
                    stored: gc_name(stored),
                    asked: gc_name(archive),
                });
            }
            _ => {}
        }
        let loaded = store::load(&node_store)?;
        let anchored = loaded.as_ref().is_some_and(|l| l.anchor.is_some());
        match (anchored, minimal) {
            (true, false) => return Err(CoreError::Anchored),
            (false, true) => return Err(CoreError::NotAnchored),
            _ => {}
        }
        match resumed {
            Resumed::Fresh => {
                node_store
                    .init_anchor(g.clone(), flat0.clone())
                    .map_err(|e| CoreError::Inconsistent(e.to_string()))?;
                node_store
                    .put_codes(codes0.iter().map(|(h, c)| (*h, c.clone())))
                    .map_err(|e| CoreError::Inconsistent(e.to_string()))?;
            }
            // Header pruning (`--history.bodies` and friends) deletes the canonical row of block 0
            // with the rest below the floor; the datadir's chain marker then names the genesis.
            Resumed::Head { .. }
                if !anchored
                    && match node_store.canonical_hash(0) {
                        Some(h) => h != g.hash(),
                        None => {
                            dir.parent()
                                .and_then(|d| crate::datadir::marker(d).ok())
                                .map(|m| m.genesis_hash)
                                != Some(g.hash().to_string())
                        }
                    } =>
            {
                return Err(CoreError::Inconsistent(
                    "the stored chain does not start at this genesis".into(),
                ));
            }
            Resumed::Head { .. } => {}
        }
        if loaded.is_some() && !node_store.has_history_tables()? {
            return Err(CoreError::NoHistoryTables);
        }
        let ck = loaded.as_ref().map(|l| {
            // An intact `--state.disk` Ethereum store already holds its verified state, headers,
            // bodies, and receipts at `l.number` and carries no XDPoS signer/gap snapshots.
            if disk_state
                && spec.ethereum_rules
                && l.number > 0
                && l.number >= l.first
                && disk_head_intact(&node_store, l)
            {
                let mut c = store::Ckpt::without_state(l.number, l.hash);
                c.signs_from = l.first;
                c.td = node_store
                    .reader()
                    .td(l.number, l.hash)
                    .ok()
                    .flatten()
                    .unwrap_or(U256::ZERO);
                return Ok(Some(c));
            }
            store::find_ckpt(dir, l.number, |c| {
                c.number >= l.first && node_store.canonical_hash(c.number) == Some(c.hash)
            })
            .map_err(CoreError::Inconsistent)
        });
        let mut ck = ck.transpose()?.flatten();
        let window = window_of(&spec);
        // the window read and the head reopen are the start's longest steps
        let opened = std::time::Instant::now();
        let header = |n: u64| {
            node_store.canonical_header(n)?.ok_or_else(|| {
                CoreError::Inconsistent(format!("block {n} is missing from the store"))
            })
        };
        let (start, flat, mut inner) = match (ck.as_mut(), &loaded) {
            (Some(c), Some(l)) => {
                let mut snap = Snapshot::new(c.number, c.hash, c.signers.clone());
                snap.recents = c.recents.clone();
                let gaps = c
                    .gaps
                    .iter()
                    .map(|(n, v)| {
                        (
                            *n,
                            gap_snapshot::SnapshotV2 {
                                number: *n,
                                candidates: v.clone(),
                            },
                        )
                    })
                    .collect();
                // The window below the checkpoint: headers from the store, sign transactions from the
                // checkpoint (it holds those of its own window, from `signs_from`), bodies and
                // receipts for the memory window only. A minimal node holds nothing below its first
                // retained header.
                // `l.first` is 1 both for a full node and for headers pruned below exactly 1
                // (block 0 alone): the window starts at 0 only while block 0 is held
                let first = if anchored || l.first > 1 || node_store.canonical_hash(0).is_none() {
                    l.first
                } else {
                    0
                };
                let from = first
                    .max(c.signs_from)
                    .max((c.number + 1).saturating_sub(window));
                let mut inner = HistInner {
                    spec: spec.clone(),
                    base: from,
                    blocks: VecDeque::new(),
                    window,
                    src: Some(node_store.reader()),
                    codes: if disk_state {
                        BTreeMap::new()
                    } else {
                        c.codes.clone()
                    },
                    wide: BTreeMap::new(),
                    wide_undo: BTreeMap::new(),
                    undo_from: None,
                    snaps: BTreeMap::from([(c.number, snap)]),
                    gaps,
                    switches: vec![],
                    td: U256::ZERO,
                    code_cache: CodeCache::default(),
                    fork: None,
                    subnet_snaps: Default::default(),
                };
                // each block of the window costs a store read and the sender recovery of
                // its transactions and seal; the blocks are read on all cores, then indexed in order
                let read = |n: u64| -> Result<Stored, CoreError> {
                    let header = header(n)?;
                    // The sign transactions are the stored bodies': a checkpoint
                    // written after a reopen that lacked some carries the gap on. The
                    // checkpoint's own rows serve a block whose records the store no longer holds.
                    let (body, receipts) = store::records(&node_store, l, n)?;
                    let signs = if n >= l.records_from() && !spec.ethereum_rules {
                        signs_of_records(spec.chain_id, &body, &receipts)?
                    } else {
                        c.signs.get(&n).map_or(vec![], |v| {
                            v.iter()
                                .map(|(sender, signed, ok)| SignTx {
                                    sender: *sender,
                                    signed: *signed,
                                    ok: *ok,
                                })
                                .collect()
                        })
                    };
                    let (body, receipts) = if n + MEMORY_WINDOW > c.number {
                        (body, receipts)
                    } else {
                        (Body::default(), vec![])
                    };
                    Ok(Stored {
                        hash: header.hash(),
                        miner: miner_of(&spec, &header)?,
                        signs,
                        header,
                        body,
                        receipts,
                    })
                };
                let blocks: Vec<u64> = (from..=c.number).collect();
                let threads = std::thread::available_parallelism()
                    .map_or(1, |n| n.get())
                    .clamp(1, 8);
                let part = blocks.len().div_ceil(threads).max(1);
                let read_all = std::thread::scope(|sc| {
                    let jobs: Vec<_> = blocks
                        .chunks(part)
                        .map(|ns| sc.spawn(|| ns.iter().map(|n| read(*n)).collect::<Vec<_>>()))
                        .collect();
                    jobs.into_iter()
                        .map(|j| j.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                        .collect::<Vec<_>>()
                });
                for (n, s) in blocks.iter().copied().zip(read_all.into_iter().flatten()) {
                    let s = s?;
                    inner.index(&s, n);
                    inner.td += s.header.difficulty;
                    inner.blocks.push_back(s);
                }
                eprintln!(
                    "xone: start: window of {} blocks ({from}..={}) read in {} ms",
                    (c.number + 1).saturating_sub(from),
                    c.number,
                    opened.elapsed().as_millis()
                );
                if !anchored || !c.td.is_zero() {
                    // The history starts inside the chain: the checkpoint carries the total
                    // difficulty (an anchored one since the snap install gives the pivot's).
                    // A checkpoint of a snapshot file has none: the window's own sum is a lower
                    // bound, and XDPoS peers rank by block number and round, not by difficulty.
                    inner.td = c.td;
                }
                // the switches below the window are rows of `ConsensusEpoch`
                let mut switches = Vec::new();
                for (n, row) in node_store.reader().rows(T::ConsensusEpoch)? {
                    if n >= from {
                        break;
                    }
                    switches.push(switch_of_row(n, &row).ok_or_else(|| {
                        CoreError::Inconsistent(format!("the epoch switch row of block {n}"))
                    })?);
                }
                switches.append(&mut inner.switches);
                inner.switches = switches;
                // Only snapshot recovery may supply the flat state of a row-free checkpoint.
                if !anchored
                    && !disk_state
                    && c.haccounts.is_empty()
                    && c.hstorage.is_empty()
                    && c.accounts.is_empty()
                {
                    return Err(CoreError::Inconsistent(format!(
                        "the state checkpoint of block {} holds no state rows (written with --state.disk): start with --state.disk",
                        c.number
                    )));
                }
                // with disk state the rows are the store's, not the checkpoint's
                let flat = if disk_state {
                    MemFlat::default()
                } else if c.haccounts.is_empty() && c.accounts.is_empty() {
                    // Snapshot import writes the pivot into the tables and a checkpoint
                    // without rows. Reopen in memory-state from the tables, reverting
                    // changesets when the store has moved past the checkpoint.
                    match node_store.mem_flat_at(c.number, c.hash) {
                        Ok(f) if f.hashed_accounts().next().is_some() => f,
                        _ => {
                            return Err(CoreError::Inconsistent(format!(
                                "the state checkpoint of block {} holds no state rows (written with --state.disk): start with --state.disk",
                                c.number
                            )));
                        }
                    }
                } else {
                    c.flat()
                };
                (c.number, flat, inner)
            }
            _ => {
                let signers = if g.ethereum_layout {
                    // Ethereum genesis extraData is not an XDPoS vanity+seal.
                    Vec::new()
                } else {
                    masternodes_of(&g.extra_data).map_err(|e| CoreError::Genesis(e.to_string()))?
                };
                let snap = Snapshot::new(0, g.hash(), signers);
                let mut inner = HistInner {
                    spec: spec.clone(),
                    base: 0,
                    blocks: VecDeque::from([Stored {
                        hash: g.hash(),
                        header: g.clone(),
                        miner: Address::ZERO,
                        signs: vec![],
                        body: Body::empty_for(&g),
                        receipts: vec![],
                    }]),
                    window,
                    src: Some(node_store.reader()),
                    codes: if disk_state { BTreeMap::new() } else { codes0 },
                    wide: BTreeMap::new(),
                    wide_undo: BTreeMap::new(),
                    undo_from: None,
                    snaps: BTreeMap::from([(0, snap)]),
                    gaps: BTreeMap::new(),
                    switches: vec![],
                    td: g.difficulty,
                    code_cache: CodeCache::default(),
                    fork: None,
                    subnet_snaps: Default::default(),
                };
                if spec.xdpos.subnet {
                    if let Ok(s) =
                        xone_consensus::v2::subnet_snapshot::SubnetSnapshot::from_genesis_extra(
                            &g.extra_data,
                            g.hash(),
                        )
                    {
                        inner.put_subnet_snap(s);
                    }
                }
                (
                    0,
                    if disk_state {
                        MemFlat::default()
                    } else {
                        flat0
                    },
                    inner,
                )
            }
        };
        // Accounts above 2^256 are tracked by address (`Env::wide_balances`); the flat state holds only
        // hashes, so each address comes from the preimage table (filled by execution, genesis and
        // installs). An unknown one is an error, never a silently narrowed balance.
        let track_wide = |inner: &mut HistInner,
                          node_store: &store::NodeStore,
                          wide: Vec<(B256, Account)>|
         -> Result<(), CoreError> {
            for (ha, a) in wide {
                let addr = node_store
                    .preimage(ha)
                    .filter(|p| p.len() == 20)
                    .map(|p| Address::from_slice(&p))
                    .ok_or_else(|| {
                        CoreError::Inconsistent(format!(
                            "the account with key {ha} holds more than 2^256 and its address is not in this datadir"
                        ))
                    })?;
                inner.wide.insert(addr, a.balance);
            }
            Ok(())
        };
        // a disk-state datadir whose tables already sit at the durable head is opened
        // there. History of the tail is rebuilt from the store (headers, bodies, receipts,
        // V1 snapshots, gap rows). The store is not unwound and the EVM is not run.
        let from_head = disk_state
            && loaded
                .as_ref()
                .is_some_and(|l| disk_head_intact(&node_store, l));
        if from_head {
            if let Some(l) = &loaded {
                if let Err(e) =
                    append_disk_tail(&mut inner, &node_store, l, start + 1, &spec, &header)
                {
                    // inconsistent metadata: the verified path is unwind-and-replay below
                    eprintln!(
                        "xone: disk-state head reopen failed ({e}); replaying from the checkpoint"
                    );
                    // rebuild from the checkpoint only: drop any tail we may have added
                    while inner.tip_number() > start {
                        let _ = inner.pop_to(start);
                    }
                    // fall through to the replay path
                } else {
                    // stay on from_head
                }
            }
        }
        let from_head =
            from_head && inner.tip_number() == loaded.as_ref().map(|l| l.number).unwrap_or(start);
        eprintln!(
            "xone: start: history window and head ready {} ms after the store opened",
            opened.elapsed().as_millis()
        );
        let anchor = inner.tip().header.clone();
        if !disk_state {
            track_wide(
                &mut inner,
                &node_store,
                flat.hashed_accounts()
                    .filter(|(_, a)| a.balance.is_wide())
                    .collect(),
            )?;
            if flat_root(&flat) != anchor.state_root {
                return Err(CoreError::Inconsistent(format!(
                    "the state checkpoint of block {start} does not give its state root"
                )));
            }
        }
        if anchored && ck.is_none() {
            return Err(CoreError::Inconsistent(
                "an anchored datadir without a state checkpoint at or below its head".into(),
            ));
        }
        let hist = std::sync::Arc::new(History {
            inner: RwLock::new(inner),
            pending: Mutex::new(None),
            phases: Mutex::default(),
            sides: Mutex::default(),
            engine_pending: Mutex::default(),
            unpublished: std::sync::atomic::AtomicU64::new(u64::MAX),
            bals: Mutex::default(),
        });
        // The blocks above the checkpoint are read before the store goes back to it, and replayed
        // below. A disk-state node that already reopened at the head skips this.
        let replay = if from_head {
            vec![]
        } else {
            match &loaded {
                Some(l) => (start + 1..=l.number)
                    .map(|n| Ok((header(n)?, store::records(&node_store, l, n)?.0)))
                    .collect::<Result<Vec<_>, CoreError>>()?,
                None => vec![],
            }
        };
        // A replay that stopped (a crash, a full disk, a refused import) left the blocks above the
        // store head as stateless rows (below): they extend the replay. Not under Ethereum rules,
        // where the consensus client sets the head.
        let mut tail: Vec<(Header, Body)> = vec![];
        if let Some(l) = loaded.as_ref().filter(|_| !spec.ethereum_rules) {
            let mut tip = (l.number, l.hash);
            loop {
                let mut next: Vec<Block> = node_store
                    .side_hashes_at(tip.0 + 1)
                    .into_iter()
                    .filter(|(_, executed)| !executed)
                    .filter_map(|(h, _)| node_store.stateless(h))
                    .filter(|b| b.header.parent_hash == tip.1)
                    .collect();
                // a fork among them is left to the sync
                if next.len() != 1 {
                    break;
                }
                let b = next.remove(0);
                tip = (b.number(), b.hash());
                tail.push((b.header, b.body));
            }
        }
        // A minimal node holds what its head needs: the head the datadir stopped at, not the
        // checkpoint the store goes back to for the replay (that one is up to a checkpoint interval
        // behind, and needs a longer history than a snapshot of a later pivot holds).
        if minimal {
            minimal::check_start(&spec, &node_store)
                .map_err(|e| CoreError::Minimal(e.to_string()))?;
        }
        if !from_head && loaded.as_ref().is_some_and(|l| start < l.number) {
            // the blocks the unwind deletes stay as stateless rows until each is imported again
            // (its commit deletes the row): a replay that stops loses none of them
            for (h, b) in &replay {
                node_store
                    .put_stateless(&Block::new(h.clone(), b.clone()))
                    .map_err(|e| {
                        CoreError::Inconsistent(format!("stash block {}: {e}", h.number))
                    })?;
            }
            node_store.unwind_to(start, Unwound::Drop).map_err(|e| {
                CoreError::Inconsistent(format!(
                    "no state checkpoint within the last {retention} blocks to replay from: {e}"
                ))
            })?;
        }
        if disk_state {
            // the state of `start` is the store's: its trie root is the check, the wide accounts
            // are read from the tables
            let wide = node_store.wide_accounts();
            track_wide(&mut hist.write(), &node_store, wide)?;
        }
        eprintln!(
            "xone: start: replay of {} blocks read, wide accounts tracked {} ms after the store opened",
            replay.len(),
            opened.elapsed().as_millis()
        );
        let root = if disk_state {
            node_store.state_root()
        } else {
            node_store.flat_root()
        };
        eprintln!(
            "xone: start: state root read {} ms after the store opened",
            opened.elapsed().as_millis()
        );
        if from_head {
            if node_store.head() != (anchor.number, anchor.hash()) || root != anchor.state_root {
                return Err(CoreError::Inconsistent(format!(
                    "the store at block {} is not the durable head's state",
                    anchor.number
                )));
            }
        } else if node_store.head() != (start, anchor.hash()) || root != anchor.state_root {
            return Err(CoreError::Inconsistent(format!(
                "the store at block {start} is not the checkpoint's state"
            )));
        }
        // the total difficulty of `start` is exact unless an anchored datadir's checkpoint
        // has none (a snapshot file carries none); the store's index continues from it.
        if !anchored || ck.as_ref().is_some_and(|c| !c.td.is_zero()) {
            let (td, hash) = {
                let h = hist.read();
                (h.td, h.tip().hash)
            };
            node_store
                .seed_td(start, hash, td)
                .map_err(|e| CoreError::Inconsistent(format!("total difficulty index: {e}")))?;
        }
        eprintln!(
            "xone: start: total difficulty seeded {} ms after the store opened",
            opened.elapsed().as_millis()
        );
        let senders = std::sync::Arc::new(Senders::new(spec.chain_id));
        let exec = NodeExec {
            spec: spec.clone(),
            hist: hist.clone(),
            senders: senders.clone(),
        };
        let evidence = std::sync::Arc::new(crate::evidence::Evidence::new(dir));
        let check = NodeCheck {
            spec: spec.clone(),
            hist: hist.clone(),
            evidence: evidence.clone(),
        };
        let reader = node_store.reader();
        let chain = Chain::new(spec.clone(), node_store, exec, check);
        let (head, _) = watch::channel((start, hist.read().tip().hash));
        let mut core = Self {
            spec,
            chain,
            hist,
            dir: dir.to_owned(),
            genesis: g.hash(),
            reader,
            ckpt_every: AtomicU64::new(ckpt_every),
            head,
            minimal,
            archive,
            disk_state,
            retention,
            prune_slack: PRUNE_SLACK,
            body_history,
            receipt_history,
            log_history,
            tx_history,
            pre_merge_floor,
            senders,
            fork: None,
            saving: Mutex::new(None),
            state_view: Mutex::new(None),
            state_view_build: Mutex::new(()),
            hubs: Mutex::default(),
            evidence,
            branch: Mutex::default(),
            touched: Mutex::default(),
            imported: std::sync::atomic::AtomicU64::new(0),
            evm_replayed: 0,
            slow_block: None,
            slow_blocks: AtomicU64::new(0),
            engine_tallies: Default::default(),
            import_tallies: Default::default(),
            invalid_dropped: crate::invalid::Dropped::default(),
            exporter: Mutex::new(None),
            hooks: Mutex::new(Vec::new()),
            trace_store: None,
            ots_index: None,
            exex: std::sync::Arc::new(
                crate::exex::Manager::open(Some(dir.to_path_buf()), crate::exex::DEFAULT_MAX_LAG)
                    .unwrap_or_else(|e| {
                        eprintln!("exex: {e}; extensions start with no finished heights");
                        crate::exex::Manager::in_memory(crate::exex::DEFAULT_MAX_LAG)
                    }),
            ),
            last_finalized: AtomicU64::new(u64::MAX),
            pending_persisted: Mutex::new(Vec::new()),
            siblings: Mutex::new(Vec::new()),
            engine_unlinked: Mutex::default(),
            engine_refused: Mutex::default(),
            gap_floor: Default::default(),
            engine_new_payload: Mutex::new(()),
            engine_sync: Mutex::new(None),
            engine_target: AtomicU64::new(0),
            engine_limits: std::sync::OnceLock::new(),
        };
        eprintln!(
            "xone: start: core built {} ms after the store opened",
            opened.elapsed().as_millis()
        );
        core.evm_replayed = replay.len() as u64;
        for (i, (header, body)) in replay.into_iter().enumerate() {
            let number = header.number;
            if replay_fault == Some(i) {
                return Err(CoreError::Inconsistent(format!(
                    "replay fault before block {number}"
                )));
            }
            match core.import(header, body, now())? {
                Outcome::Extended => {}
                o => {
                    return Err(CoreError::Inconsistent(format!(
                        "stored block {number} replayed as {o:?}"
                    )));
                }
            }
        }
        if let Some(l) = loaded {
            if core.chain.head() != (l.number, l.hash) {
                return Err(CoreError::Inconsistent(format!(
                    "the replay ends at {:?}, the store's head was {} {}",
                    core.chain.head(),
                    l.number,
                    l.hash
                )));
            }
        }
        // the blocks a stopped replay left above the store head; one that does not import ends
        // the tail and the sync takes over from there
        for (header, body) in tail {
            let number = header.number;
            match core.import(header, body, now()) {
                Ok(Outcome::Extended) => core.evm_replayed += 1,
                o => {
                    eprintln!("xone: start: stashed block {number} not replayed: {o:?}");
                    break;
                }
            }
        }
        // the replay re-executes stored blocks: it is not an import by this process
        core.imported.store(0, std::sync::atomic::Ordering::Relaxed);
        eprintln!(
            "xone: start: replay done {} ms after the store opened",
            opened.elapsed().as_millis()
        );
        Ok(core)
    }

    /// Keeps the block and the error of a refused import for the operator. Never fails.
    fn dump_invalid(
        &self,
        number: u64,
        hash: B256,
        header: &Header,
        body: &Body,
        error: &InsertError,
    ) {
        // a block at most FUTURE_WINDOW ahead of our clock is no evidence of a fault: it
        // imports once the clock reaches it, so it never takes a place in the dump directory.
        // A block further ahead is dumped like any other invalid block.
        if is_near_future(error) {
            return;
        }
        let raw = alloy_rlp::encode(xone_net::eth::Block {
            header: header.clone(),
            transactions: body.transactions.iter().map(super::to_wire).collect(),
            uncles: body.uncles.clone(),
            withdrawals: body
                .withdrawals
                .as_ref()
                .map(|w| w.iter().cloned().map(xone_net::eth::Raw).collect()),
        });
        let extras = self.invalid_json(header, body);
        let files: Vec<(&str, &[u8])> = extras
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        crate::invalid::record_files(
            &self.dir,
            number,
            &hash.0,
            &raw,
            &format!("{error:?}"),
            &files,
            &self.invalid_dropped,
        );
    }

    /// Re-executes a refused block on the parent's state (the tip is still the parent) and
    /// serialises prestate, the state diff and the receipts. Empty when that is not possible.
    fn invalid_json(&self, header: &Header, body: &Body) -> Vec<(String, Vec<u8>)> {
        let gathered = self.chain.with_store(|s| {
            let st = s.state_at(header.parent_hash).ok()?;
            let ex = self.chain.executor().execute(&*st, header, body).ok()?;
            Some(invalid_payloads(&*st, &ex))
        });
        gathered.unwrap_or_default()
    }

    /// The header rules of the node (`NodeCheck`) for `header` on `parent`, with nothing stored and no
    /// double-proposal evidence kept: `--mine.shadow` asks whether the block it built would be accepted.
    pub fn check_header(&self, header: &Header, parent: &Header, now: u64) -> Result<(), String> {
        {
            let h = self.hist.read();
            if parent.hash() != h.tip().hash && !h.is_head_sibling(header) {
                return Err(format!("unknown ancestor {}", parent.number));
            }
        }
        self.verify_on(header, parent, now)
            .map_err(|e| e.to_string())
    }

    /// The header rules for `header` on `parent`, a block of the history at or below the tip: its context
    /// reads only `parent` and the blocks below it, so a branch header is checked before anything is unwound.
    fn verify_on(&self, header: &Header, parent: &Header, now: u64) -> Result<(), HeaderError> {
        let h = self.hist.read();
        let ctx = h.context(header, parent, h.snaps.get(&parent.number))?;
        HeaderVerifier::new(&self.spec).verify(header, parent, now, &ctx)
    }

    /// The side blocks stored since the last call, oldest first.
    pub fn take_siblings(&self) -> Vec<(Header, Body)> {
        std::mem::take(&mut *self.siblings.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Imports one block: header check, execution, root comparison and the store commit. `Extended`
    /// adds it to the history.
    pub fn import(&self, header: Header, body: Body, now: u64) -> Result<Outcome, CoreError> {
        let t0 = Instant::now();
        *self.hist.phases() = Phases::default();
        let block = Block::new(header, body);
        let (hash, number) = (block.hash(), block.number());
        let _span = tracing::trace_span!(
            target: crate::observe::otlp::TRACE_TARGET,
            "import",
            number,
            hash = %hash,
        )
        .entered();
        let body = block.body.clone();
        let header = block.header.clone();
        *self.hist.pending() = None;
        let out = self.chain.insert(block, now).map_err(|error| {
            self.dump_invalid(number, hash, &header, &body, &error);
            CoreError::Insert { number, error }
        })?;
        if out != Outcome::Extended {
            self.touched_invalid();
            // an executed side block keeps its record under its hash: when its branch is adopted the
            // chain settles it without executing it again, and history needs that record
            if out == Outcome::Side {
                self.hist.stash_engine_pending(hash);
            }
            *self.hist.pending() = None;
            if out == Outcome::Side {
                let mut q = self.siblings.lock().unwrap_or_else(PoisonError::into_inner);
                if q.len() < 16 {
                    q.push((header.clone(), body.clone()));
                }
            }
            return Ok(out);
        }
        let t_insert = Instant::now();
        let _hspan =
            tracing::trace_span!(target: crate::observe::otlp::TRACE_TARGET, "history").entered();
        // The block is committed. If its history context cannot be built, rewind the chain to the
        // parent so the store head and the history tip stay the same block.
        let derived = (|| -> Result<_, CoreError> {
            let mut p = self.hist.take_engine_pending(hash).ok_or_else(|| {
                CoreError::Inconsistent(format!("no execution record for {hash}"))
            })?;
            let (mut snap, mut gap, mut err) = (p.snap.take(), None, None);
            let want_gap = self.hist.read().is_gap_block(number);
            self.chain
                .reader()
                .with_state(hash, &mut |s| {
                    if let Some(sn) = snap.as_mut() {
                        err = reseed(&self.spec, sn, &Dyn(s), number).err();
                    }
                    if want_gap && err.is_none() {
                        match gap_snapshot::build(&Dyn(s), number) {
                            Ok(g) => gap = Some(g),
                            Err(e) => err = Some(e.to_string()),
                        }
                    }
                })
                .map_err(|e| CoreError::Inconsistent(e.to_string()))?;
            if let Some(e) = err {
                return Err(CoreError::Inconsistent(format!("block {number}: {e}")));
            }
            let miner = miner_of(&self.spec, &header)?;
            Ok((p, snap, gap, miner))
        })();
        let (p, snap, gap, miner) = derived.inspect_err(|_| {
            self.touched_invalid();
            let _ = self.chain.set_head(number - 1);
        })?;
        if let Some(t) = self
            .touched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            t.extend(p.touched.iter().copied());
        }
        let gap_row = gap.as_ref().map(|g| (g.number, gap_row(g)));
        self.import_tallies.receipts(&p.receipts);
        let switch = self.hist.write().push(
            Stored {
                hash,
                header,
                miner,
                signs: p.signs,
                body,
                receipts: p.receipts,
            },
            p.codes.clone(),
            p.wide,
            snap,
            gap,
        );
        if self.spec.xdpos.subnet {
            if let Err(e) = self.hist.write().record_subnet_gap(number, hash) {
                self.touched_invalid();
                let _ = self.chain.set_head(number - 1);
                return Err(CoreError::Inconsistent(format!("subnet gap {number}: {e}")));
            }
        }
        // What the history keeps of a block beyond its window, in the store's consensus tables. They
        // are written before any checkpoint of this block, so a restart that replays from a checkpoint
        // finds the rows of every block at or below it, and an unwind deletes the rows above its
        // target with the blocks. New contract code is written into `Bytecodes` here too.
        if !p.codes.is_empty() || switch.is_some() || gap_row.is_some() || p.reward.is_some() {
            self.chain.with_store_mut(|s| -> Result<(), StoreError> {
                if !p.codes.is_empty() {
                    s.put_codes(p.codes.iter().map(|(h, c)| (*h, c.clone())))?;
                }
                if let Some(row) = &p.reward {
                    s.put_consensus(T::Rewards, number, row)?;
                }
                if let Some(w) = &switch {
                    s.put_consensus(T::ConsensusEpoch, w.number, &switch_row(w))?;
                }
                if let Some((n, row)) = &gap_row {
                    s.put_consensus(T::ConsensusSnapshot, *n, row)?;
                }
                Ok(())
            })?;
            if self.disk_state && !p.codes.is_empty() {
                let mut g = self.hist.write();
                for h in p.codes.keys() {
                    g.codes.remove(h);
                }
            }
        }
        self.head.send_replace((number, hash));
        self.import_tallies
            .head(hash, crate::observe::metrics::unix_ms());
        self.publish_tip();
        let every = self.ckpt_every.load(Ordering::Relaxed);
        if every != 0 && number.is_multiple_of(every) {
            after_commit("checkpoint", self.checkpoint_in_background());
        }
        self.imported
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        after_commit("prune", self.prune());
        after_commit("freeze", self.freeze_history());
        let total = t0.elapsed();
        let gas_used = self.hist.read().tip().header.gas_used;
        self.import_tallies.block(gas_used, total);
        if slow::is_slow(self.slow_block, total) {
            let mut p = *self.hist.phases();
            p.insert = t_insert.duration_since(t0);
            p.history = t_insert.elapsed();
            p.total = total;
            let (gas, txs) = {
                let h = self.hist.read();
                let t = h.tip();
                (t.header.gas_used, t.body.transactions.len())
            };
            self.slow_blocks.fetch_add(1, Ordering::Relaxed);
            // geth `logSlow` ends in `log.Warn(string(jsonBytes))`: the JSON is the message of a warn record, so the
            // line follows `--log.format` and the verbosity like every other record
            tracing::warn!(target: "exec", "{}", slow::line(number, &hash.to_string(), gas, txs, &p));
        }
        Ok(out)
    }

    /// Import a contiguous run, executing N+1 while N commits. History of each published
    /// block is applied after the next hand-off (or a final flush). At most one commit is in flight.
    pub fn import_run(&self, blocks: Vec<(Header, Body)>, now: u64) -> Result<usize, CoreError> {
        let parts0 = hist_parts();
        let rows0 = HIST_ROW_BLOCKS.load(Ordering::Relaxed);
        let mut n = 0usize;
        // the stashed block and its own import time so far: its execution, then its commit (read
        // when the flush that waited for it returns) and its history. The next block's execution,
        // which overlaps the commit, is not counted twice.
        let mut stash: Option<(Header, Body, Pending, Duration)> = None;
        let mut blocks: std::collections::VecDeque<(Header, Body)> = blocks.into();
        // a stale commit time from an import outside this run is not this run's first block's
        let _ = xone_sync::timing::take_last_commit();
        // blocks at the front of `blocks` whose senders are already queued on the workers
        let mut warmed = 0usize;
        while let Some((header, body)) = blocks.pop_front() {
            // the senders of the next `SENDERS_AHEAD` blocks are recovered on the workers while this one
            // executes (geth `insertChain` recovers the batch ahead, `core/blockchain.go:2526`): a run of
            // light blocks no longer leaves the workers idle before a heavy one
            warmed = warmed.saturating_sub(1);
            while warmed < SENDERS_AHEAD.min(blocks.len()) {
                let (h, b) = &blocks[warmed];
                self.senders.warm(b.transactions.clone());
                // the seal too (9.6% of import CPU on Apothem V1); the popped block is not warmed: nothing
                // runs ahead of it, so the import thread recovers its seal inline
                if h.number != 0 && !h.ethereum_layout {
                    let v2 = self
                        .spec
                        .xdpos
                        .v2
                        .as_ref()
                        .filter(|v| h.number > v.switch_block);
                    self.senders
                        .warm_seal(h.clone(), v2.map(|v| v.is_bal_seal(h.number)));
                }
                warmed += 1;
            }
            let block = Block::new(header.clone(), body.clone());
            let (hash, number) = (block.hash(), block.number());
            // the previous block goes on the history tip (hidden from RPC), this block executes over
            // the head plus its diff while its commit builds rows, then it is flushed and published
            let mut block = Some(block);
            if let Some((h, b, p, mut own)) = if self.chain.overlapping() {
                stash.take()
            } else {
                None
            } {
                let prev = h.number;
                let prev_gas = h.gas_used;
                let t = Instant::now();
                let staged = xone_sync::timing::time(xone_sync::timing::Stage::History, || {
                    self.stage_history(h, b, p)
                })?;
                own += t.elapsed();
                let t = Instant::now();
                let prepared = block.take().map(|blk| self.chain.prepare_open(blk, now));
                let mut this = t.elapsed();
                if let Err(e) = self.chain.flush_pipeline() {
                    self.unstage(prev);
                    return Err(CoreError::Insert {
                        number: prev,
                        error: e.into(),
                    });
                }
                own += xone_sync::timing::take_last_commit();
                let t = Instant::now();
                xone_sync::timing::time(xone_sync::timing::Stage::History, || {
                    self.publish_history(staged)
                })?;
                self.import_tallies.block(prev_gas, own + t.elapsed());
                let t = Instant::now();
                let out = prepared
                    .ok_or_else(|| CoreError::Inconsistent("no block".into()))?
                    .and_then(|pr| self.chain.commit_prepared(pr))
                    .map_err(|error| {
                        self.dump_invalid(number, hash, &header, &body, &error);
                        CoreError::Insert { number, error }
                    })?;
                this += t.elapsed();
                if out != Outcome::Extended {
                    self.chain.flush_pipeline().map_err(|e| CoreError::Insert {
                        number,
                        error: e.into(),
                    })?;
                    self.touched_invalid();
                    return Ok(n);
                }
                let p = self.hist.take_engine_pending(hash).ok_or_else(|| {
                    CoreError::Inconsistent(format!("no execution record for {hash}"))
                })?;
                stash = Some((header, body, p, this));
                n += 1;
                continue;
            }
            // The header check and `NodeExec` both need the previous block on the history tip, so its
            // commit and its history must be done before this block starts (the pipelined commit ran this block first:
            // every run of two or more blocks failed "does not extend the tip" and the import stalled).
            if let Some((h, b, p, own)) = stash.take() {
                let number = h.number;
                self.chain.flush_pipeline().map_err(|e| CoreError::Insert {
                    number,
                    error: e.into(),
                })?;
                self.finish_timed(h, b, p, own)?;
            }
            let block = block.ok_or_else(|| CoreError::Inconsistent("no block".into()))?;
            let t = Instant::now();
            let out = self.chain.insert_open(block, now).map_err(|error| {
                self.dump_invalid(number, hash, &header, &body, &error);
                CoreError::Insert { number, error }
            })?;
            let this = t.elapsed();
            if out != Outcome::Extended {
                self.chain.flush_pipeline().map_err(|e| CoreError::Insert {
                    number,
                    error: e.into(),
                })?;
                self.touched_invalid();
                return Ok(n);
            }
            let p = self.hist.take_engine_pending(hash).ok_or_else(|| {
                CoreError::Inconsistent(format!("no execution record for {hash}"))
            })?;
            stash = Some((header, body, p, this));
            n += 1;
        }
        self.chain.flush_pipeline().map_err(|e| {
            let number = stash.as_ref().map(|(h, _, _, _)| h.number).unwrap_or(0);
            CoreError::Insert {
                number,
                error: e.into(),
            }
        })?;
        if let Some((h, b, p, own)) = stash {
            self.finish_timed(h, b, p, own)?;
        }
        if n > 0 {
            self.housekeeping();
        }
        if n >= HIST_PARTS_RUN {
            let d = hist_parts();
            let parts: Vec<String> = HIST_PART_NAMES
                .iter()
                .zip(d.iter().zip(parts0))
                .map(|(name, (now, was))| format!("{name} {} ms", now.saturating_sub(was) / 1000))
                .collect();
            eprintln!(
                "chain: history of {n} blocks: {} ({} blocks wrote store rows)",
                parts.join(", "),
                HIST_ROW_BLOCKS
                    .load(Ordering::Relaxed)
                    .saturating_sub(rows0)
            );
        }
        Ok(n)
    }

    /// History, head publish and checkpoint of a block whose MDBX commit has already returned.
    /// [`Self::finish_stashed_history`] of a block of a staged run whose commit was just flushed, and
    /// its import time into `xone_block_import_seconds`: `own` (its execution) plus its commit plus
    /// its history.
    fn finish_timed(
        &self,
        header: Header,
        body: Body,
        p: Pending,
        own: Duration,
    ) -> Result<(), CoreError> {
        let gas = header.gas_used;
        let own = own + xone_sync::timing::take_last_commit();
        let t = Instant::now();
        xone_sync::timing::time(xone_sync::timing::Stage::History, || {
            self.finish_stashed_history(header, body, p)
        })?;
        self.import_tallies.block(gas, own + t.elapsed());
        Ok(())
    }

    fn finish_stashed_history(
        &self,
        header: Header,
        body: Body,
        p: Pending,
    ) -> Result<(), CoreError> {
        let staged = self.stage_history(header, body, p)?;
        self.publish_history(staged)
    }

    /// takes a staged block back off the history tip: its commit failed.
    fn unstage(&self, number: u64) {
        let _ = self.hist.write().pop_to(number.saturating_sub(1));
        self.hist.unpublished.store(u64::MAX, Ordering::Release);
    }

    /// The history part of [`Self::finish_stashed_history`]: the block goes on the tip, which needs its state
    /// only (the head plus its diff while its commit is in flight). RPC does not serve it until
    /// [`Self::publish_history`].
    fn stage_history(
        &self,
        header: Header,
        body: Body,
        mut p: Pending,
    ) -> Result<Staged, CoreError> {
        let hash = header.hash();
        let number = header.number;
        let t = std::time::Instant::now();
        let derived = (|| -> Result<_, CoreError> {
            let (mut snap, mut gap, mut err) = (p.snap.take(), None, None);
            let want_gap = self.hist.read().is_gap_block(number);
            self.chain
                .with_state_open(hash, &mut |s| {
                    if let Some(sn) = snap.as_mut() {
                        err = reseed(&self.spec, sn, &Dyn(s), number).err();
                    }
                    if want_gap && err.is_none() {
                        match gap_snapshot::build(&Dyn(s), number) {
                            Ok(g) => gap = Some(g),
                            Err(e) => err = Some(e.to_string()),
                        }
                    }
                })
                .map_err(|e| CoreError::Inconsistent(e.to_string()))?;
            if let Some(e) = err {
                return Err(CoreError::Inconsistent(format!("block {number}: {e}")));
            }
            let miner = miner_of(&self.spec, &header)?;
            Ok((p, snap, gap, miner))
        })();
        let (p, snap, gap, miner) = derived.inspect_err(|_| {
            self.touched_invalid();
            let _ = self.chain.set_head(number - 1);
        })?;
        if let Some(t) = self
            .touched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            t.extend(p.touched.iter().copied());
        }
        hist_part(0, t);
        let t = std::time::Instant::now();
        let gap_row = gap.as_ref().map(|g| (g.number, gap_row(g)));
        self.import_tallies.receipts(&p.receipts);
        let mut h = self.hist.write();
        self.hist.unpublished.store(number, Ordering::Release);
        let switch = h.push(
            Stored {
                hash,
                header: header.clone(),
                miner,
                signs: p.signs,
                body: body.clone(),
                receipts: p.receipts,
            },
            p.codes.clone(),
            p.wide,
            snap,
            gap,
        );
        drop(h);
        hist_part(1, t);
        Ok(Staged {
            number,
            hash,
            codes: p.codes,
            switch,
            gap_row,
            reward: p.reward,
        })
    }

    /// The store and publish part of [`Self::finish_stashed_history`], once the block's commit returned.
    fn publish_history(&self, st: Staged) -> Result<(), CoreError> {
        let Staged {
            number,
            hash,
            codes,
            switch,
            gap_row,
            reward,
        } = st;
        self.hist.unpublished.store(u64::MAX, Ordering::Release);
        let t = std::time::Instant::now();
        if !codes.is_empty() || switch.is_some() || gap_row.is_some() || reward.is_some() {
            HIST_ROW_BLOCKS.fetch_add(1, Ordering::Relaxed);
            self.chain.with_store_mut(|s| -> Result<(), StoreError> {
                if !codes.is_empty() {
                    s.put_codes(codes.iter().map(|(h, c)| (*h, c.clone())))?;
                }
                if let Some(row) = &reward {
                    s.put_consensus(T::Rewards, number, row)?;
                }
                if let Some(w) = &switch {
                    s.put_consensus(T::ConsensusEpoch, w.number, &switch_row(w))?;
                }
                if let Some((n, row)) = &gap_row {
                    s.put_consensus(T::ConsensusSnapshot, *n, row)?;
                }
                Ok(())
            })?;
            if self.disk_state && !codes.is_empty() {
                let mut g = self.hist.write();
                for h in codes.keys() {
                    g.codes.remove(h);
                }
            }
        }
        hist_part(2, t);
        let t = std::time::Instant::now();
        self.head.send_replace((number, hash));
        self.import_tallies
            .head(hash, crate::observe::metrics::unix_ms());
        self.publish_tip();
        let every = self.ckpt_every.load(Ordering::Relaxed);
        if every != 0 && number.is_multiple_of(every) {
            after_commit("checkpoint", self.checkpoint_in_background());
        }
        hist_part(3, t);
        self.imported
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// The pruning and freezing that follow a block (or, for a run, its last block): both go up to a
    /// floor, so one call after a run does what a call after each block did, without a store lock, a
    /// directory listing and possibly a commit per block (68 percent of a catch-up import).
    fn housekeeping(&self) {
        xone_sync::timing::time(xone_sync::timing::Stage::Prune, || {
            after_commit("prune", self.prune());
            after_commit("freeze", self.freeze_history());
        });
    }

    /// Switches to the branch `blocks` (consecutive, the first one's parent is a canonical block of ours): our
    /// blocks above that parent are unwound (`Chain::set_head`, never below the committed block) and taken off
    /// the history, then the branch is imported. Only a branch that ends above our head is taken: geth keeps its V2 head
    /// against a sibling at or below it and reorganises to a block above it whose parent is not the head
    /// (`keepsV2Head`, `writeBlockAndSetHead`, `core/blockchain.go:2419-2442`). If the branch fails to import, our blocks are imported back. Returns (dropped, added).
    /// The safety record is not touched: it lives outside the chain store (ADR-010 section 5).
    /// Execute and store an Engine API payload without moving the canonical head.
    pub fn engine_store_payload(
        &self,
        header: Header,
        body: Body,
        now: u64,
    ) -> Result<Outcome, CoreError> {
        self.store_payload(header, body, now, false)
    }

    /// [`Self::engine_store_payload`] for a header whose `tx_root` `engine_newPayload` computed from
    /// this same body; every other source keeps the body's tx-root check.
    pub fn engine_store_new_payload(
        &self,
        header: Header,
        body: Body,
        now: u64,
    ) -> Result<Outcome, CoreError> {
        self.store_payload(header, body, now, true)
    }

    fn store_payload(
        &self,
        header: Header,
        body: Body,
        now: u64,
        tx_root_derived: bool,
    ) -> Result<Outcome, CoreError> {
        if !self.spec.ethereum_rules {
            return Err(CoreError::Inconsistent(
                "Engine API payloads are accepted only under Ethereum rules".into(),
            ));
        }
        let extends_head = self.head().1 == header.parent_hash;
        if self.engine_held(header.number, header.timestamp, extends_head) {
            // kept for the backfill walk: once the gate reopens a later forkchoice or child
            // payload finds it here, with no peer to fetch it from
            self.engine_stash_unlinked(header, body);
            return Err(CoreError::Held);
        }
        let hash = header.hash();
        let number = header.number;
        let gas = header.gas_used;
        let side = header.clone();
        let block = Block::new(header, body);
        let t0 = Instant::now();
        let out = if tx_root_derived {
            self.chain.insert_engine_payload(block, now)
        } else {
            self.chain.insert_without_set_head(block, now)
        }
        .map_err(|error| CoreError::Insert { number, error })?;
        // a payload that executed (execution, state root, commit) is one block import; a known or a
        // stateless one did no work
        if matches!(
            out,
            Outcome::Extended | Outcome::Side | Outcome::Adopted { .. }
        ) {
            self.import_tallies.block(gas, t0.elapsed());
        }
        // the header is a side header only once the insert kept the block
        self.hist.note_side(side);
        self.hist.stash_engine_pending(hash);
        Ok(out)
    }

    pub fn engine_stash_unlinked(&self, header: Header, body: Body) {
        let mut m = self
            .engine_unlinked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // 64 payloads, the oldest goes first; a dropped one is fetched from a peer
        let hash = header.hash();
        if m.1.insert(hash, (header, body)).is_some() {
            return;
        }
        m.0.push_back(hash);
        if m.0.len() > ENGINE_UNLINKED_MAX {
            if let Some(old) = m.0.pop_front() {
                m.1.remove(&old);
            }
        }
    }

    /// the block ran, or is canonical. A header held without state is not executed.
    pub fn engine_is_executed(&self, hash: B256) -> bool {
        self.hist.read().by_hash(hash).is_some() || self.chain.record_any(hash).is_some()
    }

    pub fn engine_new_payload_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.engine_new_payload
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn engine_note_refused(&self, hash: B256, parent: B256, e: &CoreError) {
        use xone_consensus::verify::BodyError as B;
        use xone_sync::chain::insert::InsertError as I;
        let CoreError::Insert { error, .. } = e else {
            return;
        };
        // The receipt checks run on the receipts that execution produced, after the body matched
        // its header (Hive "Invalid Missing Ancestor Syncing ReOrg, ReceiptsRoot" and
        // "Incomplete Transactions" stayed SYNCING): a verdict on the block, as in geth
        // `ValidateState`.
        let executed = matches!(
            error,
            I::Body(
                B::ReceiptCount { .. } | B::BloomMismatch { .. } | B::ReceiptRootMismatch { .. }
            )
        );
        if !is_block_verdict(error)
            || matches!(
                error,
                I::UnknownParent { .. } | I::KnownInvalid { .. } | I::InvalidAncestor { .. }
            )
            // a peer supplies the body and the import refuses a mismatch with the header
            // before it runs: that is the peer's fault, never the block's
            || (matches!(error, I::Body(_)) && !executed)
        {
            return;
        }
        // not a verdict on the block: the executor lacked a state view (`newPayload` answers ACCEPTED)
        if let I::Exec(x) = error {
            let s = x.to_string();
            if s.contains("state view") || s.contains("cannot compute a state root") {
                return;
            }
        }
        self.engine_refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((hash, parent, e.to_string()));
    }

    pub fn take_engine_refused(&self) -> Vec<(B256, B256, String)> {
        std::mem::take(
            &mut *self
                .engine_refused
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    pub fn engine_unlinked(&self, hash: B256) -> Option<(Header, Body)> {
        self.engine_unlinked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .get(&hash)
            .cloned()
    }

    pub fn engine_request_backfill(&self, hash: B256) {
        *self
            .engine_sync
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(hash);
    }

    /// Wires the gate, `--synctarget` and `--halt.*` into the Engine API path. Set once at start.
    pub fn set_engine_limits(
        &self,
        gate: crate::diskguard::ImportGate,
        stop_at: Option<B256>,
        halt: std::sync::Arc<crate::syncstop::Halt>,
    ) {
        let _ = self.engine_limits.set((gate, stop_at, halt));
    }

    /// Whether the Engine API may not write a block with this number and header time now: the
    /// same checks the peer follower makes before an import (`chain.rs` `import`).
    /// `extends_head`: the block's parent is the canonical head, so a halt refusal means the
    /// head reached the halt and is remembered (the node then stops, exit 6); any other block is
    /// refused without that mark.
    pub fn engine_held(&self, number: u64, time: u64, extends_head: bool) -> bool {
        self.engine_limits
            .get()
            .is_some_and(|(gate, stop_at, halt)| {
                gate.stopped()
                    || crate::syncstop::reached(self, *stop_at)
                    || !(if extends_head {
                        halt.allows(number, time)
                    } else {
                        halt.permits(number, time)
                    })
            })
    }

    fn engine_gate_closed(&self) -> bool {
        self.engine_limits.get().is_some_and(|(g, ..)| g.stopped())
    }

    pub fn set_engine_target(&self, number: u64) {
        self.engine_target.store(number, Ordering::Relaxed);
    }

    /// Number of the block an Engine API backfill executes toward, 0 when there is none.
    pub fn engine_target(&self) -> u64 {
        self.engine_target.load(Ordering::Relaxed)
    }

    pub fn take_engine_backfill(&self) -> Option<B256> {
        self.engine_sync
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    pub fn engine_has_block(&self, hash: B256) -> bool {
        self.hist.read().by_hash(hash).is_some()
            || self.hist.side_header(hash).is_some()
            || self.chain.with_store(|s| s.header(hash)).is_some()
    }

    pub fn engine_header(&self, hash: B256) -> Option<Header> {
        self.hist
            .read()
            .header_by_hash(hash)
            .map(|h| h.into_owned())
            .or_else(|| self.hist.side_header(hash))
            .or_else(|| self.chain.with_store(|s| s.header(hash)))
    }

    pub fn engine_body(&self, hash: B256) -> Option<Body> {
        if let Some(n) = self.hist.read().number_of(hash) {
            if let Some(b) = self.body(n, hash) {
                return Some(b);
            }
        }
        // a payload held in memory answers too; not the unlinked stash (unwritten: the
        // Engine API returns null for it, see `engine_backfill_body`)
        self.chain.record_any(hash).map(|r| r.block.body)
    }

    /// `engine_body`, or the body of a payload a held or unlinked import stashed: for the
    /// backfill only, so it recovers without a peer.
    pub fn engine_backfill_body(&self, hash: B256) -> Option<Body> {
        self.engine_body(hash)
            .or_else(|| self.engine_unlinked(hash).map(|(_, b)| b))
    }

    /// Make `hash` the canonical head: unwind, adopt stored payloads, and push history.
    pub fn engine_set_canonical(&self, hash: B256, now: u64) -> Result<Outcome, CoreError> {
        if !self.spec.ethereum_rules {
            return Err(CoreError::Inconsistent(
                "Engine API fork choice is accepted only under Ethereum rules".into(),
            ));
        }
        if self.hist.read().tip().hash == hash {
            return Ok(Outcome::Known);
        }
        // no unwind and no commit while the gate is closed
        if self.engine_gate_closed() {
            return Err(CoreError::Held);
        }
        // the read guard must be gone before `unwind_to` takes the write lock
        let canonical_at = {
            let h = self.hist.read();
            h.number_of(hash)
                .filter(|n| h.hash_at(*n) == Some(hash))
                .map(|n| (n, h.tip_number()))
        };
        if let Some((n, tip)) = canonical_at {
            if n < tip {
                let dropped = self.unwind_to_keep(n)?;
                // the transactions of the dropped blocks go back to the pool
                self.note_branch(self.engine_delta(n, &dropped));
                self.engine_keep_unwound(&dropped);
            }
            return Ok(Outcome::Known);
        }
        let mut branch: Vec<(Header, Body)> = Vec::new();
        let mut cur = hash;
        let fork = loop {
            {
                let h = self.hist.read();
                if let Some(n) = h.number_of(cur) {
                    if h.hash_at(n) == Some(cur) {
                        break n;
                    }
                }
            }
            // a block kept without state (ACCEPTED) is executed by `engine_commit_one`
            let blk = match self.chain.record_any(cur) {
                Some(rec) => rec.block,
                None => self.chain.with_store(|s| s.stateless(cur)).ok_or_else(|| {
                    CoreError::Missing(format!("engine payload {cur} is not stored"))
                })?,
            };
            let parent = blk.parent();
            branch.push((blk.header, blk.body));
            if branch.len() > 65_536 {
                return Err(CoreError::Inconsistent(
                    "engine canonicalisation walked too many parents".into(),
                ));
            }
            cur = parent;
        };
        // a branch whose first block is held is not taken: no unwind
        if branch.last().is_some_and(|(h, _)| {
            self.engine_held(h.number, h.timestamp, self.head().1 == h.parent_hash)
        }) {
            return Err(CoreError::Held);
        }
        let dropped = self.unwind_to_keep(fork)?;
        let mut last = Outcome::Known;
        let mut held = false;
        for (hdr, body) in branch.into_iter().rev() {
            // the branch is committed up to the halt or sync target, as the follower imports
            if self.engine_held(hdr.number, hdr.timestamp, self.head().1 == hdr.parent_hash) {
                held = true;
                break;
            }
            match self.engine_commit_one(hdr, body, now) {
                Ok(o) => last = o,
                Err(e) => {
                    // as `adopt`, our own blocks back when the branch does not commit
                    self.engine_restore(fork, &dropped, now);
                    return Err(e);
                }
            }
        }
        if !dropped.is_empty() {
            // as `adopt`, the pool takes back the transactions only the old blocks held
            self.note_branch(self.engine_delta(fork, &dropped));
            self.engine_keep_unwound(&dropped);
        }
        if held {
            return Err(CoreError::Held);
        }
        Ok(last)
    }

    /// (Hive `Transaction Re-Org`, `Re-Org Back into Canonical Chain`): the blocks a
    /// forkchoice took off the canonical chain stay stored as side payloads, as geth keeps them,
    /// so a later forkchoice back to them finds them. `unwind_to_keep` already kept the records;
    /// no block runs again, only the side headers are noted.
    fn engine_keep_unwound(&self, dropped: &[Stored]) {
        for s in dropped {
            self.hist.note_side(s.header.clone());
        }
    }

    /// The pool delta of a fork-choice switch from `fork`: the transactions of `dropped` are
    /// offered again, those now on the chain above `fork` are not.
    fn engine_delta(&self, fork: u64, dropped: &[Stored]) -> BranchDelta {
        let old_head = fork.saturating_add(u64::try_from(dropped.len()).unwrap_or(u64::MAX));
        let (new_head, new_hash) = self.head();
        BranchDelta {
            depth: old_head.abs_diff(new_head),
            discarded: dropped
                .iter()
                .flat_map(|s| s.body.transactions.iter().cloned())
                .collect(),
            included: {
                let h = self.hist.read();
                (fork + 1..=new_head)
                    .filter_map(|n| h.at(n))
                    .flat_map(|s| s.body.transactions.iter().map(alloy_primitives::keccak256))
                    .collect()
            },
            head: new_hash,
        }
    }

    /// Put the blocks a failed fork-choice switch dropped back on top of `fork`. A block that does
    /// not import stops the restore (logged): the head is then `fork` or a block of the old chain.
    fn engine_restore(&self, fork: u64, dropped: &[Stored], now: u64) {
        if let Err(e) = self.unwind_to(fork) {
            eprintln!("engine: forkchoice switch failed and the old chain cannot be restored: {e}");
            return;
        }
        for s in dropped {
            if let Err(e) = self.engine_commit_one(s.header.clone(), s.body.clone(), now) {
                eprintln!(
                    "engine: forkchoice switch failed and the old chain stops at {}: {e}",
                    s.header.number.saturating_sub(1)
                );
                return;
            }
        }
    }

    fn engine_commit_one(
        &self,
        header: Header,
        body: Body,
        now: u64,
    ) -> Result<Outcome, CoreError> {
        let hash = header.hash();
        let number = header.number;
        let out = match self.chain.adopt_hash(hash) {
            Ok(o) => o,
            Err(_) => self
                .chain
                .insert(Block::new(header.clone(), body.clone()), now)
                .map_err(|error| CoreError::Insert { number, error })?,
        };
        if self.hist.read().tip().hash != hash {
            self.push_engine_head(header, body)?;
        }
        Ok(out)
    }

    fn push_engine_head(&self, header: Header, body: Body) -> Result<(), CoreError> {
        let hash = header.hash();
        let p = self
            .hist
            .take_engine_pending(hash)
            .unwrap_or_else(|| Pending {
                hash,
                reward: None,
                snap: None,
                signs: Vec::new(),
                codes: BTreeMap::new(),
                wide: Vec::new(),
                receipts: self
                    .chain
                    .with_store(|s| s.record(hash).map(|r| r.receipts))
                    .unwrap_or_default(),
                touched: Vec::new(),
            });
        self.finish_stashed_history(header, body, p)?;
        self.housekeeping();
        Ok(())
    }

    /// make the stored V2 sibling `hash` of the head the head (a QC formed on it, not on our
    /// head): the head is taken off and the sibling, already executed beside it, is imported on the
    /// common parent. Returns the blocks taken off; on a failure the old head is put back.
    pub fn adopt_sibling(&self, hash: B256, now: u64) -> Result<Vec<Stored>, CoreError> {
        let bad = |m: String| CoreError::Inconsistent(m);
        let block = self
            .chain
            .with_store(|s| s.record(hash).map(|r| r.block))
            .ok_or_else(|| bad(format!("sibling {hash} is not stored")))?;
        let (header, body) = (block.header, block.body);
        if !self.hist.read().is_head_sibling(&header) {
            return Err(bad(format!("{hash} is not a V2 sibling of the head")));
        }
        let fork = header.number - 1;
        let dropped = self.unwind_to(fork)?;
        match self.import(header, body, now) {
            Ok(Outcome::Extended) => Ok(dropped),
            r => {
                for s in &dropped {
                    if !matches!(
                        self.import(s.header.clone(), s.body.clone(), now),
                        Ok(Outcome::Extended)
                    ) {
                        break;
                    }
                }
                Err(bad(format!("the sibling does not import: {r:?}")))
            }
        }
    }

    pub fn adopt(
        &self,
        mut blocks: Vec<(Header, Body)>,
        now: u64,
    ) -> Result<(usize, usize), CoreError> {
        let bad = |m: String| CoreError::Inconsistent(m);
        // a prefix that is already ours (another peer's branch adopted since this one was cut) is skipped:
        // unwinding to import the same blocks again would publish `removed` events and reset the pool for nothing
        let ours = {
            let h = self.hist.read();
            blocks
                .iter()
                .take_while(|(x, _)| h.hash_at(x.number) == Some(x.hash()))
                .count()
        };
        blocks.drain(..ours);
        let (Some((first, _)), Some((last, _))) = (blocks.first(), blocks.last()) else {
            return Ok((0, 0));
        };
        let fork = first
            .number
            .checked_sub(1)
            .ok_or_else(|| bad("a branch from genesis".into()))?;
        let (head, _) = self.head();
        if last.number <= head {
            return Err(bad(format!(
                "the branch ends at {}, not above our head {head}",
                last.number
            )));
        }
        if self.hist.read().hash_at(fork) != Some(first.parent_hash) {
            return Err(bad(format!(
                "the branch does not start on our block {fork}"
            )));
        }
        // the first branch header is checked on its parent before our blocks are unwound: a branch that fails
        // it would otherwise publish `removed` events and reset the pool for nothing
        let parent = self
            .hist
            .read()
            .by_hash(first.parent_hash)
            .map(|s| s.header.clone());
        if let Some(p) = parent.filter(|p| !first.ethereum_layout && p.number < head) {
            self.verify_on(first, &p, now)
                .map_err(|e| bad(format!("the branch does not import: {e}")))?;
        }
        let dropped = self.unwind_to(fork)?;
        let mut added = 0;
        for (h, b) in blocks {
            match self.import(h, b, now) {
                Ok(Outcome::Extended) => added += 1,
                r => {
                    // our own blocks back, the branch is refused
                    let back = self.chain.set_head(fork).is_ok()
                        && self
                            .hist
                            .write()
                            .pop_to(fork)
                            .map(|b| self.publish(&b, true))
                            .is_ok();
                    for s in dropped.iter().filter(|_| back) {
                        if !matches!(
                            self.import(s.header.clone(), s.body.clone(), now),
                            Ok(Outcome::Extended)
                        ) {
                            break;
                        }
                    }
                    return Err(bad(format!("the branch does not import: {r:?}")));
                }
            }
        }
        let txs = |b: &mut dyn Iterator<Item = &Body>| -> Vec<Bytes> {
            b.flat_map(|b| b.transactions.iter().cloned()).collect()
        };
        let old_head = fork + dropped.len() as u64;
        let (new_head, new_hash) = self.head();
        let delta = BranchDelta {
            depth: old_head.abs_diff(new_head),
            discarded: txs(&mut dropped.iter().map(|s| &s.body)),
            included: {
                let h = self.hist.read();
                (fork + 1..=new_head)
                    .filter_map(|n| h.at(n))
                    .flat_map(|s| s.body.transactions.iter().map(alloy_primitives::keccak256))
                    .collect()
            },
            head: new_hash,
        };
        self.note_branch(delta);
        Ok((dropped.len(), added))
    }

    /// Keeps `delta` for the pool, merged with any not yet taken, then announces the head again: the
    /// pool runs on a head change, and the delta is in place before it does.
    pub fn note_branch(&self, delta: BranchDelta) {
        let mut slot = self.branch.lock().unwrap_or_else(PoisonError::into_inner);
        match slot.as_mut() {
            Some(d) => d.merge(delta),
            None => *slot = Some(delta),
        }
        drop(slot);
        self.head.send_modify(|_| {});
    }

    /// Puts back a delta the pool took and could not apply, ahead of any newer one, without
    /// a head notification: the next head change applies it.
    pub fn restore_branch(&self, older: BranchDelta) {
        let mut slot = self.branch.lock().unwrap_or_else(PoisonError::into_inner);
        let mut d = older;
        if let Some(newer) = slot.take() {
            d.merge(newer);
        }
        *slot = Some(d);
    }

    /// The accounts changed by the blocks since the last call, once; `None` when the pool must reset fully.
    pub fn take_touched(&self) -> Option<std::collections::BTreeSet<Address>> {
        self.touched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(Default::default())
    }

    pub fn touched_invalid(&self) {
        *self.touched.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The branch delta not yet taken, once: a repeated or late head notification gets `None`.
    pub fn take_branch(&self) -> Option<BranchDelta> {
        self.branch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Takes the blocks above `number` off the store (`Chain::set_head`) and the history, never below the
    /// committed block, and only when the history can follow (`HistInner::can_pop_to`). Returns them.
    pub fn unwind_to(&self, number: u64) -> Result<Vec<Stored>, CoreError> {
        self.unwind_to_with(number, false)
    }

    /// [`Self::unwind_to`] for Engine API callers: the dropped blocks stay as side records.
    fn unwind_to_keep(&self, number: u64) -> Result<Vec<Stored>, CoreError> {
        self.unwind_to_with(number, true)
    }

    fn unwind_to_with(&self, number: u64, keep: bool) -> Result<Vec<Stored>, CoreError> {
        let bad = |m: String| CoreError::Inconsistent(m);
        if let Some(c) = self.chain.committed().filter(|c| number < c.number) {
            return Err(CoreError::TooDeep(format!(
                "block {number} is below the committed block {}",
                c.number
            )));
        }
        // nothing is unwound unless the history can follow the store back
        self.hist
            .read()
            .can_pop_to(number)
            .map_err(CoreError::TooDeep)?;
        if keep {
            self.chain.set_head_keep(number)
        } else {
            self.chain.set_head(number)
        }
        .map_err(|e| bad(format!("set head {number}: {e}")))?;
        let dropped = self.hist.write().pop_to(number).map_err(bad)?;
        self.touched_invalid();
        *self.hist.pending() = None;
        self.publish(&dropped, true);
        let hash = self.hist.read().tip().hash;
        self.head.send_replace((number, hash));
        Ok(dropped)
    }

    /// Publish the current tip after dropping the history read guard.
    /// Fan-out and [`Self::publish_finalized`] (which reads history again) must not
    /// run under that guard: a queued writer would stall import, and a second
    /// read on this thread could deadlock.
    fn publish_tip(&self) {
        let tip = self.hist.read().tip().clone();
        self.publish(&[tip], false);
    }

    /// Sends `blocks` (ascending) to the subscription hubs: a canonical block's header and logs, or
    /// with `removed` the logs of blocks a reorg took off (geth `eth/filters/filter_system.go:453`,
    /// `core/blockchain.go:3572`). A block whose receipts do not decode is logged and skipped: the
    /// subscribers miss it, the chain does not.
    fn publish(&self, blocks: &[Stored], removed: bool) {
        // a reorg or set-head advances the read-only state-service generation.
        if removed {
            super::statesvc::bump_on_reorg();
            // an unwound block is never reported persisted at the next durable flush
            let gone: std::collections::HashSet<_> = blocks.iter().map(|b| b.hash).collect();
            self.pending_persisted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|(_, h)| !gone.contains(h));
        }
        if let Some(exp) = self
            .exporter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            if removed {
                for s in blocks.iter().rev() {
                    exp.revert(s.header.number, &format!("{:#x}", s.hash));
                }
            } else {
                for s in blocks {
                    exp.commit(&export_block(s));
                }
            }
        }
        {
            let hooks = self.hooks.lock().unwrap_or_else(PoisonError::into_inner);
            let exex = self.exex.active();
            if !hooks.is_empty() || exex {
                let evs: Vec<crate::hooks::ChainEvent<'_>> = blocks
                    .iter()
                    .map(|s| crate::hooks::ChainEvent {
                        number: s.header.number,
                        hash: s.hash,
                        header: &s.header,
                        transactions: &s.body.transactions,
                        receipts: &s.receipts,
                        removed,
                    })
                    .collect();
                crate::hooks::notify(&hooks, &evs);
                if exex {
                    self.exex.publish(&evs);
                }
            }
        }
        let hubs = self.hubs.lock().unwrap_or_else(PoisonError::into_inner);
        for hub in hubs.iter().filter(|h| !h.is_empty()) {
            for s in blocks {
                if let Err(e) = hub.publish_block(
                    &self.spec,
                    &s.header,
                    s.hash,
                    &s.body.transactions,
                    &s.receipts,
                    removed,
                ) {
                    eprintln!(
                        "rpc: subscriptions: block {}: {}",
                        s.header.number, e.message
                    );
                }
                if !removed {
                    let _ = hub.publish_xdpos_block(&self.spec, &s.header, s.hash);
                }
            }
        }
        drop(hubs);
        if !removed {
            self.publish_persisted(blocks);
            self.publish_finalized();
        }
    }

    /// `newPersistedHeads`: the store commit of these blocks is on the device, or they are
    /// queued until group-commit becomes steady.
    fn publish_persisted(&self, blocks: &[Stored]) {
        // no subscriber: nothing to notify, and a queue nobody reads would grow with the height
        let watched = self
            .hubs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|h| !h.is_empty());
        if !watched {
            self.pending_persisted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            return;
        }
        let durable = self
            .chain
            .with_store(|s| s.durability() == xone_db::Durability::Durable);
        if !durable {
            let mut q = self
                .pending_persisted
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            q.extend(blocks.iter().map(|s| (s.header.clone(), s.hash)));
            let extra = q.len().saturating_sub(4096); // a store that is never steady must not grow it
            q.drain(..extra);
            return;
        }
        let mut all = {
            let mut q = self
                .pending_persisted
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *q)
        };
        all.extend(blocks.iter().map(|s| (s.header.clone(), s.hash)));
        if all.is_empty() {
            return;
        }
        let hubs = self.hubs.lock().unwrap_or_else(PoisonError::into_inner);
        for hub in hubs.iter().filter(|h| !h.is_empty()) {
            for (header, hash) in &all {
                let _ = hub.publish_persisted(&serde_json::Value::Object(
                    xone_rpc::json::header_json(header, *hash),
                ));
            }
        }
    }

    /// Flush queued persisted notifications after the store is made steady (close / group commit).
    pub fn flush_persisted(&self) {
        self.publish_persisted(&[]);
    }

    /// `newFinalizedHeads` when the QC-committed number advances.
    fn publish_finalized(&self) {
        let Some(link) = self.chain.committed() else {
            return;
        };
        let prev = self.last_finalized.load(Ordering::Relaxed);
        if prev == link.number {
            return;
        }
        self.last_finalized.store(link.number, Ordering::Relaxed);
        let _ = crate::autocompact::note_work(&self.dir);
        let header = self
            .hist
            .read()
            .header_by_hash(link.hash)
            .map(|h| h.into_owned())
            .unwrap_or_else(|| Header {
                number: link.number,
                ..Header::default()
            });
        let hubs = self.hubs.lock().unwrap_or_else(PoisonError::into_inner);
        let payload = serde_json::Value::Object(xone_rpc::json::header_json(&header, link.hash));
        for hub in hubs.iter().filter(|h| !h.is_empty()) {
            let _ = hub.publish_finalized(&payload);
            let _ = hub.publish_xdpos_commit(link.number, link.hash, link.round);
        }
    }

    /// Attaches in-process extension `id` (ADR-012) at the current head: it first gets the
    /// range it missed since its last finished block (a reorg below that as `Reorged` from the
    /// committed block), then the live notifications.
    pub fn exex_register(&self, id: &str) -> Result<crate::exex::Handle, String> {
        let final_number = self.chain.committed().map_or(0, |l| l.number);
        self.exex
            .register(id, self.head(), final_number, |n| self.canonical_hash(n))
    }

    /// Registers an in-process indexer hook. Already-imported blocks are not replayed.
    pub fn add_hook(&self, hook: std::sync::Arc<dyn crate::hooks::LiveHooks>) {
        self.hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hook);
    }

    /// Writes a state checkpoint of the head. A snapshot with votes in flight is not saved: the
    /// checkpoint would lose them (the harness's rule). Returns the number saved.
    pub fn checkpoint(&self) -> Result<Option<u64>, CoreError> {
        let Some((c, keep_from)) = self.head_ckpt()? else {
            return Ok(None);
        };
        self.join_save()?;
        save(&self.dir, &c, keep_from)?;
        Ok(Some(c.number))
    }

    /// [`Self::checkpoint`] with the write (gzip JSON, sync, rename) on a thread of its own: the
    /// import takes the state and goes on (geth writes its state outside `insertChain` too,
    /// `core/blockchain.go:2335-2370`). The next checkpoint and the close wait for it; its error is
    /// that of the next checkpoint.
    fn checkpoint_in_background(&self) -> Result<Option<u64>, CoreError> {
        let Some((c, keep_from)) = self.head_ckpt()? else {
            return Ok(None);
        };
        self.join_save()?;
        let (dir, n) = (self.dir.clone(), c.number);
        *self.saving() = Some(std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            save(&dir, &c, keep_from)?;
            eprintln!(
                "chain: state checkpoint of block {n} written in {} ms",
                t0.elapsed().as_millis()
            );
            Ok(())
        }));
        Ok(Some(n))
    }

    fn saving(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<std::thread::JoinHandle<Result<(), FileError>>>> {
        self.saving.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for the checkpoint being written, if any.
    fn join_save(&self) -> Result<(), CoreError> {
        match self.saving().take().map(std::thread::JoinHandle::join) {
            None | Some(Ok(Ok(()))) => Ok(()),
            Some(Ok(Err(e))) => Err(e.into()),
            Some(Err(_)) => Err(CoreError::Inconsistent(
                "the state checkpoint writer panicked".into(),
            )),
        }
    }

    /// The checkpoint of the head and the lowest checkpoint number to keep once it is written.
    fn head_ckpt(&self) -> Result<Option<(Ckpt, u64)>, CoreError> {
        // Lock order: the store before the history, so the history guard is dropped
        // before `with_store` and taken again after it.
        let (n, hash) = {
            let h = self.hist.read();
            let n = h.tip_number();
            if n == 0
                || h.snaps
                    .get(&n)
                    .is_some_and(|s| !s.votes.is_empty() || !s.tally.is_empty())
            {
                return Ok(None);
            }
            (n, h.tip().hash)
        };
        let (mut c, disk) = self
            .chain
            .with_store(|s| {
                let disk = s.disk_state();
                (s.head() == (n, hash)).then(|| {
                    let c = if disk {
                        Ckpt::without_state(n, hash)
                    } else {
                        Ckpt::of_flat(n, hash, s.head_flat())
                    };
                    (c, disk)
                })
            })
            .ok_or_else(|| {
                CoreError::Inconsistent("the store head is not the history tip".into())
            })?;
        let h = self.hist.read();
        if h.tip_number() != n || h.tip().hash != hash {
            // the head moved between the two guards: the next checkpoint takes the new head
            return Ok(None);
        }
        let snap = h.snaps.get(&n);
        if !disk {
            c.codes = h.codes.clone();
        }
        if let Some(s) = snap {
            c.signers = s.get_signers();
            c.recents = s.recents.clone();
        }
        c.signs = h
            .blocks
            .iter()
            .filter(|b| !b.signs.is_empty())
            .map(|b| {
                (
                    b.header.number,
                    b.signs.iter().map(|s| (s.sender, s.signed, s.ok)).collect(),
                )
            })
            .collect();
        c.signs_from = h.base;
        c.td = h.td;
        c.gaps = h
            .gaps
            .iter()
            .map(|(n, g)| (*n, g.candidates.clone()))
            .collect();
        drop(h);
        // A restart replays from the newest checkpoint at or below the head and within the unwind
        // window, so an older one is never read: a minimal node keeps the newest only, a full node
        // also the one before it (the newest may be above a head that a crash took back).
        let keep_from = if self.minimal {
            n
        } else {
            n.saturating_sub(self.ckpt_every.load(Ordering::Relaxed))
        };
        Ok(Some((c, keep_from)))
    }

    /// Block spacing of durable state checkpoints (`CHECKPOINT_EVERY` at open).
    pub fn trie_flush_interval(&self) -> u64 {
        self.ckpt_every.load(Ordering::Relaxed)
    }

    /// Updates the checkpoint spacing for later imports. `0` is refused: it would disable
    /// checkpoints for the rest of the process.
    pub fn set_trie_flush_interval(&self, n: u64) -> Result<u64, String> {
        if n == 0 {
            return Err("trie flush interval must be at least 1 block".into());
        }
        self.ckpt_every.store(n, Ordering::Relaxed);
        Ok(n)
    }

    pub fn head(&self) -> (u64, B256) {
        self.chain.head()
    }

    /// the canonical hash of block `n`, from the window or the store.
    pub fn canonical_hash(&self, n: u64) -> Option<B256> {
        self.hist.read().hash_at(n)
    }

    /// the export records of canonical block `n`, read back for a resumed Kafka export.
    pub fn export_at(&self, n: u64) -> Option<crate::kafka::BlockExport> {
        let (hash, header) = {
            let h = self.hist.read();
            (h.hash_at(n)?, h.header_at(n)?.into_owned())
        };
        let receipts = self.receipts(n, hash)?;
        Some(export_block(&Stored {
            hash,
            header,
            miner: Address::ZERO,
            signs: vec![],
            body: Body::default(),
            receipts,
        }))
    }

    /// Body and receipts of canonical block `n` (`hash`): from the history inside its memory window,
    /// else from the store (`MEMORY_WINDOW`). `None` for a block the node does not hold.
    pub fn records(&self, n: u64, hash: B256) -> Option<(Body, Vec<Bytes>)> {
        Some((self.body(n, hash)?, self.receipts(n, hash)?))
    }

    /// The body of canonical block `n` (`hash`), see [`Self::records`].
    pub fn body(&self, n: u64, hash: B256) -> Option<Body> {
        self.part(n, hash, |s| s.body.clone(), |r| r.body(n, hash))
    }

    /// The receipts of canonical block `n` (`hash`), see [`Self::records`].
    pub fn receipts(&self, n: u64, hash: B256) -> Option<Vec<Bytes>> {
        self.part(n, hash, |s| s.receipts.clone(), |r| r.receipts(n, hash))
    }

    /// `mem` of block `n` inside the memory window, else `disk` of the store. Below the window the
    /// read is the segment file and one MDBX read transaction, with no store lock and no import lock,
    /// so a slow request for old blocks never waits for an import. A block the store does not
    /// hold (below a minimal node's retention floor) is `None` at once.
    fn part<T>(
        &self,
        n: u64,
        hash: B256,
        mem: impl FnOnce(&super::hist::Stored) -> T,
        disk: impl FnOnce(&super::hist::Src) -> Result<Option<T>, xone_sync::store::StoreError>,
    ) -> Option<T> {
        {
            let h = self.hist.read();
            match h.at(n) {
                Some(s) if s.hash != hash => return None,
                Some(s) if h.in_memory(n) => return Some(mem(s)),
                None if n > h.tip_number() => return None,
                _ => {}
            }
        }
        disk(&self.reader).ok()?
    }

    /// Contract code by hash: the history's code cache first, then the store's persistent
    /// `Bytecodes` table, read with no store or import lock. After a restart of a disk-state node,
    /// or once the cache no longer holds an entry, deployed code is still found. A failed store read
    /// is logged and answers `None`, like code the node does not hold.
    /// The retained keccak preimage of `hash` (`debug_preimage`).
    pub fn preimage(&self, hash: B256) -> Option<Bytes> {
        self.chain.with_store(|s| s.preimage(hash))
    }

    /// State of `hash`, with `--dev.fork` filling accounts the local chain does not hold.
    pub fn with_fork_state(
        &self,
        hash: B256,
        f: &mut dyn FnMut(&dyn xone_state::StateRead),
    ) -> Result<(), xone_state::Missing> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fail = AtomicBool::new(false);
        let r = match &self.fork {
            None => self.chain.reader().with_state(hash, f),
            Some(fork) => self.chain.reader().with_state(hash, &mut |s| {
                let view = crate::fork::ForkView {
                    local: s,
                    fork,
                    fail: &fail,
                };
                f(&view);
            }),
        };
        if fail.load(Ordering::Relaxed) {
            return Err(xone_state::Missing::ReadFailed);
        }
        r
    }

    /// The store reader (no chain lock), for a detached snapshot export.
    pub fn store_reader(&self) -> &super::hist::Src {
        &self.reader
    }

    pub fn code(&self, hash: B256) -> Option<Bytes> {
        if let Some(c) = self.hist.read().codes.get(&hash) {
            return Some(c.clone());
        }
        if let Some(c) = self.fork.as_ref().and_then(|f| f.code(hash)) {
            return Some(c);
        }
        match self.reader.code(hash) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("rpc: reading code {hash} from the store: {e}");
                None
            }
        }
    }

    /// The total difficulty after canonical block `n` (`hash`), from the store's index;
    /// `None` when the node does not know the exact value.
    pub fn td(&self, n: u64, hash: B256) -> Option<U256> {
        self.reader.td(n, hash).ok().flatten()
    }

    /// The number of canonical block `hash`, for a request that names blocks by hash.
    pub fn number_of(&self, hash: B256) -> Option<u64> {
        self.hist.read().number_of(hash)
    }

    /// `--gcmode archive`: runs `f` on the state after canonical block (`number`, `hash`), read from
    /// the store's history tables with no store or import lock. `Ok(false)`: the node is not an
    /// archive, or the block is not canonical; nothing ran.
    pub fn with_history(
        &self,
        number: u64,
        hash: B256,
        f: &mut dyn FnMut(&dyn StateRead),
    ) -> Result<bool, StoreError> {
        if !self.archive {
            return Ok(false);
        }
        self.reader.with_state_at(number, hash, f)
    }

    /// The state rows after block `number` of an archive (what `eth_getProof` below the window
    /// proves from); `None` on a node that is not an archive or when `hash` is not that block.
    pub fn history_state_rows(
        &self,
        number: u64,
        hash: B256,
    ) -> Result<Option<xone_sync::store::StateRows>, StoreError> {
        if !self.archive {
            return Ok(None);
        }
        self.reader.rows_at_block(number, hash)
    }

    /// The state root after block `number` of an archive, recomputed from every row of the store
    /// (`xone_sync::mdbx::history::root_at`): the check that the history is whole.
    pub fn history_root(&self, number: u64) -> Result<B256, StoreError> {
        self.reader.state_root_at(number)
    }

    /// The rows of the history tables (accounts, slots).
    pub fn history_rows(&self) -> Result<(usize, usize), StoreError> {
        self.reader.history_rows()
    }

    /// The lowest block whose body and receipts this node serves: 0 on a node that holds from genesis.
    pub fn served_from(&self) -> u64 {
        self.held()
            .map_or(0, |h| h.bodies_from.max(h.receipts_from))
    }

    /// What a minimal node holds, for the RPC; `None` on a node that followed from genesis.
    pub fn held(&self) -> Option<Held> {
        let mut h = self
            .chain
            .with_store(|s| Held::of_store_memo(&self.spec, s, self.retention, &self.gap_floor))
            .ok()?;
        let (head, _) = self.chain.head();
        let cap = self
            .chain
            .committed()
            .map(|l| l.number)
            .unwrap_or(head)
            .min(head);
        // operator log window; never above the receipt floor already held
        if self.log_history != 0 {
            let want = head
                .saturating_add(1)
                .saturating_sub(self.log_history)
                .min(cap);
            h.logs_from = want.max(h.receipts_from);
        }
        Some(h)
    }

    /// The shared read view of the in-memory state after canonical block `hash` (state root
    /// `root`). One view is kept: a request at the same block borrows it, a request at another
    /// block replaces it (the old copy is dropped before the new one is made), so the state copies
    /// alive at once do not grow with peer or RPC traffic. The copy is built outside the slot lock,
    /// so the held view stays readable during a build, but under `state_view_build`: calls that
    /// vary the block build one copy at a time, not one each in parallel, and a call
    /// queued behind a build at its own block shares that build. The view is dropped once its block
    /// leaves the state window ([`Self::release_state_view`]). A node on disk state has no such view
    /// (`Store::state_rows` refuses), it reads its tables instead.
    pub fn state_view(
        &self,
        hash: B256,
        root: B256,
    ) -> Result<std::sync::Arc<xone_sync::mdbx::rowsnap::RowSnap>, Missing> {
        let slot = || {
            self.state_view
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        let held = || match slot().as_ref() {
            Some((h, v)) if *h == hash && v.root() == root => Some(v.clone()),
            _ => None,
        };
        if let Some(v) = held() {
            return Ok(v);
        }
        let _build = self
            .state_view_build
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        {
            let mut s = slot();
            match s.as_ref() {
                // the build this call waited behind was at this block: share it
                Some((h, v)) if *h == hash && v.root() == root => return Ok(v.clone()),
                _ => *s = None,
            }
        }
        let rows = self.chain.with_store(|s| s.state_rows(hash))?;
        let view = std::sync::Arc::new(xone_sync::mdbx::rowsnap::RowSnap::new(root, rows));
        *slot() = Some((hash, view.clone()));
        Ok(view)
    }

    /// Drops the shared view once the head has moved its block out of the state window, so an
    /// idle node does not keep a second state copy. Runs as the head advances ([`Self::prune`]).
    fn release_state_view(&self) {
        let held = self
            .state_view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|(h, _)| *h);
        let Some(hash) = held else { return };
        let head = self.chain.head().0;
        let number = self.chain.with_store(|s| s.header(hash)).map(|h| h.number);
        if number.is_some_and(|n| head.saturating_sub(n) < self.retention) {
            return;
        }
        let mut s = self
            .state_view
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.as_ref().is_some_and(|(h, _)| *h == hash) {
            *s = None;
        }
    }

    /// The shared view held now, if any (tests).
    #[cfg(test)]
    pub(crate) fn held_state_view(
        &self,
    ) -> Option<(B256, std::sync::Arc<xone_sync::mdbx::rowsnap::RowSnap>)> {
        self.state_view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The state of `block` can be read: within the state window, or anywhere on an archive, which
    /// serves it from its history tables (`--gcmode archive` alone leaves the window at 4096,
    /// and the window check refused every block below it).
    pub fn state_held(&self, block: u64) -> Result<(), xone_sync::bootstrap::retention::Missing> {
        if self.archive {
            return Ok(());
        }
        self.held().map_or(Ok(()), |h| {
            h.is_within(xone_sync::bootstrap::retention::Class::State, block)
        })
    }

    /// Deletes what the retention floor of the head has passed, from the store and the history
    /// (`minimal::prune`; the committed block is a ceiling).
    /// Rewrite closed XSEG chunks below the committed floor as zstd v2.
    pub fn freeze_history(&self) -> Result<usize, CoreError> {
        let Some(floor) = self.chain.committed().map(|l| l.number) else {
            return Ok(0);
        };
        // a head within two minutes of the clock is the end of a catch-up: the rows it left out are built
        let fresh = self.hist.read().tip().header.timestamp + 120 >= now();
        self.chain
            .with_store_mut(|s| {
                let done = s.freeze_below(floor)?;
                if fresh {
                    s.build_deferred_index(INDEX_PAGE)?;
                }
                Ok(done)
            })
            .map_err(|e: StoreError| CoreError::Minimal(e.to_string()))
    }

    /// Builds every index row a catch-up left out: the end of `xone bench sync`; a node does it
    /// once its head is fresh ([`Core::freeze_history`]).
    pub fn finish_index(&self) -> Result<(), CoreError> {
        self.chain
            .with_store_mut(|s| {
                while s.build_deferred_index(INDEX_PAGE)? > 0 {}
                Ok(())
            })
            .map_err(|e: StoreError| CoreError::Minimal(e.to_string()))
    }

    fn prune(&self) -> Result<(), CoreError> {
        self.release_state_view();
        self.prune_history(self.prune_slack)
    }

    /// Delete bodies and receipts below the operator and consensus floors.
    /// `slack` 0 applies the floors immediately (used by `xone db prune`).
    pub fn prune_history(&self, slack: u64) -> Result<(), CoreError> {
        let committed = self.chain.committed().map(|l| l.number);
        let every = self.ckpt_every.load(Ordering::Relaxed);
        // between imports a prune call is bounded; `xone db prune` (slack 0) is not
        self.chain.with_store_mut(|s| {
            s.set_prune_budget((slack != 0).then_some((PRUNE_STEP_ROWS, PRUNE_STEP_TIME)))
        });
        let windows = minimal::HistoryWindows {
            bodies: self.body_history,
            receipts: self.receipt_history,
            logs: self.log_history,
        };
        // `--history.pre-merge=drop` (Ethereum networks): bodies and receipts below the
        // merge block go, headers stay; capped at the committed block and at the extension hold.
        // The window presets below still apply.
        if self.spec.ethereum_rules && self.pre_merge_floor != 0 {
            let cap = match (committed, self.exex.prune_limit()) {
                (Some(c), Some(h)) => Some(c.min(h.saturating_add(1))),
                (c, h) => c.or(h.map(|h| h.saturating_add(1))),
            };
            // The ommer rules read the bodies of the seven blocks below a new block (geth
            // `VerifyUncles`): keep them, or a block with an uncle is refused as a dangling uncle
            // when the node imports pre-Merge blocks with the drop on.
            let ommer_window = self
                .chain
                .head()
                .0
                .saturating_sub(xone_consensus::verify::OMMER_ANCESTORS as u64);
            let cap = Some(cap.map_or(ommer_window, |c| c.min(ommer_window)));
            let kept = self
                .chain
                .with_store_mut(|s| minimal::prune_below(s, cap, self.pre_merge_floor))
                .map_err(|e| CoreError::Minimal(e.to_string()))?;
            if let Some(k) = kept {
                self.hist
                    .write()
                    .prune(k.headers_from, k.bodies_from, k.receipts_from, 0);
            }
        }
        if self.tx_history != 0 {
            let head = self.chain.head().0;
            let cap = committed.unwrap_or(head).min(head);
            let tx_floor = head
                .saturating_add(1)
                .saturating_sub(self.tx_history)
                .min(cap);
            if tx_floor > 0 {
                self.chain
                    .with_store_mut(|s| s.prune_tx_lookup_below(tx_floor, 1024))
                    .map_err(|e| CoreError::Minimal(e.to_string()))?;
            }
        }
        let wanted = self.minimal || windows.bodies != 0 || windows.receipts != 0;
        if !wanted {
            return Ok(());
        }
        let kept = self
            .chain
            .with_store_mut(|s| {
                let head = s.head().0;
                let restart = (every != 0).then(|| {
                    if self.spec.ethereum_rules {
                        store::latest_ckpt_number(&self.dir, head).unwrap_or(0)
                    } else {
                        head - head % every
                    }
                });
                minimal::prune_history(
                    &self.spec,
                    s,
                    committed,
                    restart,
                    slack,
                    windows,
                    self.minimal,
                    self.exex.prune_limit(),
                )
            })
            .map_err(|e| CoreError::Minimal(e.to_string()))?;
        if let Some(k) = kept {
            let (head, _) = self.chain.head();
            // Ethereum networks have no XDPoS epoch, so no gap snapshots
            let gaps_from = if self.spec.ethereum_rules {
                0
            } else {
                Retention::derive(&self.spec, head)
                    .map_err(|e| CoreError::Minimal(e.to_string()))?
                    .floor(Class::GapSnapshot)
            };
            self.hist
                .write()
                .prune(k.headers_from, k.bodies_from, k.receipts_from, gaps_from);
        }
        let _ = crate::autocompact::note_work(&self.dir);
        Ok(())
    }
}

#[cfg(test)]
mod export_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// `logIndex` counts in the block across receipts of 2, 0 and 3 logs.
    #[test]
    fn exported_log_index_counts_in_the_block() {
        use xone_consensus::verify::Receipt;
        let log = |n: u8| {
            alloy_primitives::Log::new_unchecked(Address::repeat_byte(n), vec![], Bytes::new())
        };
        let rc = |logs: Vec<alloy_primitives::Log>| {
            Bytes::from(
                Receipt {
                    tx_type: 0,
                    post_state_or_status: Bytes::from_static(&[1]),
                    cumulative_gas_used: 21_000,
                    logs,
                    frame: None,
                }
                .encode_consensus(),
            )
        };
        let s = Stored {
            hash: B256::ZERO,
            header: Header::default(),
            miner: Address::ZERO,
            signs: vec![],
            body: Body::default(),
            receipts: vec![
                rc(vec![log(1), log(2)]),
                rc(vec![]),
                rc(vec![log(3), log(4), log(5)]),
            ],
        };
        let out = export_block(&s);
        let logs = out.logs.as_array().unwrap();
        let idx: Vec<u64> = logs
            .iter()
            .map(|l| l["logIndex"].as_u64().unwrap())
            .collect();
        let tx: Vec<u64> = logs
            .iter()
            .map(|l| l["transactionIndex"].as_u64().unwrap())
            .collect();
        assert_eq!(idx, vec![0, 1, 2, 3, 4]);
        assert_eq!(tx, vec![0, 0, 2, 2, 2]);
    }
}

#[cfg(test)]
mod group_commit_tests {
    use super::*;

    /// the cache keeps the newest lists and drops the oldest at its cap.
    #[test]
    fn bal_cache_is_bounded_and_newest_last() {
        let mut c = BalCache::default();
        let h = |n: u8| B256::repeat_byte(n);
        for n in 1..=4u8 {
            c.put(h(n), Bytes::from(vec![n]), 3);
        }
        assert!(c.get(&h(1)).is_none());
        assert_eq!(c.get(&h(4)), Some(Bytes::from(vec![4])));
        // the same block again replaces the value and does not age out another
        c.put(h(2), Bytes::from(vec![9]), 3);
        assert_eq!(c.get(&h(2)), Some(Bytes::from(vec![9])));
        assert!(c.get(&h(3)).is_some());
    }

    #[test]
    fn ethereum_chains_group_ten_seconds_and_xdc_keeps_one() {
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        assert!(hoodi.ethereum_rules);
        assert_eq!(group_commit_period(&hoodi), ETH_GROUP_COMMIT);
        let xdc = xone_chainspec::mainnet();
        assert!(!xdc.ethereum_rules);
        assert_eq!(group_commit_period(&xdc), GROUP_COMMIT);
    }

    #[test]
    fn intact_ethereum_disk_state_reopens_without_checkpoint_file() {
        use alloy_primitives::{b256, B64};
        use xone_consensus::verify::Body;
        use xone_primitives::BlockNonce;
        use xone_sync::{
            bootstrap::manifest::Side,
            store::{Install, Record, StateRows},
        };
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        let genesis = xone_chainspec::EthereumNetwork::Hoodi.genesis().unwrap();
        let dir = std::env::temp_dir().join(format!("xone-eth-reopen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let empty_root = b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
        let empty_ommers =
            b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");
        let empty_requests =
            b256!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let mut prev = b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let mut headers = Vec::new();
        for n in 45u64..=300u64 {
            let h = Header {
                parent_hash: prev,
                uncle_hash: empty_ommers,
                gas_limit: 36_000_000,
                gas_used: 0,
                number: n,
                timestamp: 1_742_213_400 + n * 12,
                difficulty: U256::ZERO,
                nonce: BlockNonce(B64::ZERO),
                state_root: empty_root,
                tx_root: empty_root,
                receipt_root: empty_root,
                base_fee: Some(U256::from(1_000_000_000u64)),
                withdrawals_hash: Some(empty_root),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_root: Some(B256::ZERO),
                requests_hash: Some(empty_requests),
                ethereum_layout: true,
                ..Header::default()
            };
            prev = h.hash();
            headers.push(h);
        }
        let pivot_hdr = headers.last().unwrap().clone();
        let records = headers[headers.len() - 2..]
            .iter()
            .cloned()
            .map(|h| Record {
                block: xone_sync::store::Block::new(h, Body::default()),
                receipts: vec![],
                diff: Default::default(),
                aux: Bytes::new(),
            })
            .collect();
        let anchor = crate::eth_install::eth_anchor(&hoodi, &pivot_hdr, 0);
        let install = Install {
            anchor: Bytes::from(anchor.encode()),
            headers,
            records,
            state: StateRows::default(),
            preimages: vec![],
            retention: 256,
            rows_in_tables: false,
        };
        let mut s = store::open(&dir, 256, None, true).unwrap();
        crate::snapshot::install(
            &dir,
            &mut s,
            300,
            pivot_hdr.hash(),
            U256::ZERO,
            &Side::default(),
            install,
        )
        .unwrap();
        drop(s);

        // Simulate a checkpoint stranded below `l.first` (e.g. removed / stale): intact disk state
        // still reopens cleanly at block 300.
        let _ = std::fs::remove_dir_all(dir.join("state"));
        assert!(store::latest_ckpt_number(&dir, u64::MAX).is_none());
        let reopened = Core::open_full(hoodi, &genesis, &dir, 0, true, false, true).unwrap();
        assert_eq!(reopened.head(), (300, pivot_hdr.hash()));
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
