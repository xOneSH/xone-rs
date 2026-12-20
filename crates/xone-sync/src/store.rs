//! The storage the chain manager runs on. One trait, implemented by the MDBX binding (later) and by
//! `testkit::MemStore` (feature `testkit`). Every write method is one ADR-005 step with its kill points; a
//! method that returns `Ok` has published its generation (the commit returned).

use alloy_primitives::{Address, Bytes, B256, U256};
use xone_consensus::{v2::commit::Link, verify::Body};
use xone_db::{Action, Cause, Durability, ManifestState, SegmentTail};
use xone_primitives::Header;
use xone_state::{Account, CommitError, Missing, StateDiff, StateRead};

/// A block with its hash, computed once.
#[derive(Debug, Clone)]
pub struct Block {
    pub header: Header,
    pub body: Body,
    hash: B256,
}

impl Block {
    pub fn new(header: Header, body: Body) -> Self {
        let hash = header.hash();
        Self { header, body, hash }
    }
    pub fn hash(&self) -> B256 {
        self.hash
    }
    pub fn number(&self) -> u64 {
        self.header.number
    }
    pub fn parent(&self) -> B256 {
        self.header.parent_hash
    }
}

/// An executed block: what a commit or a side insert persists.
#[derive(Debug, Clone)]
pub struct Record {
    pub block: Block,
    pub receipts: Vec<Bytes>,
    pub diff: StateDiff,
    /// The executor's own rows for this block, persisted with it ([`crate::executor::Execution::aux`]).
    pub aux: Bytes,
}

/// The stages of the sync pipeline, in order. A stage checkpoint is the last block the
/// stage has finished; every stage starts at its checkpoint plus one. `Execution` is the head: it
/// is written by `commit_block` in the same transaction as the block (S5), so it cannot disagree
/// with it. The other four are written by their own store call, in one transaction with the rows
/// the stage produced (`spec/sync/stages.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    Headers,
    Bodies,
    Senders,
    Execution,
    Finish,
}

impl Stage {
    pub const ALL: [Stage; 5] = [
        Stage::Headers,
        Stage::Bodies,
        Stage::Senders,
        Stage::Execution,
        Stage::Finish,
    ];

    /// The key of the checkpoint row.
    pub fn name(self) -> &'static str {
        match self {
            Stage::Headers => "headers",
            Stage::Bodies => "bodies",
            Stage::Senders => "senders",
            Stage::Execution => "execution",
            Stage::Finish => "finish",
        }
    }
}

/// What `unwind_to` does with the blocks above the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwound {
    /// They stay as side blocks with their state diffs (a reorg may re-adopt them).
    Keep,
    /// They are deleted (`set-head`, geth `delFn`, `blockchain.go:1501-1521`).
    Drop,
}

/// ADR-005 kill points (sections 5 and 8). The names are the IDs of `tests/fault/PLAN.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KillPoint {
    K05,
    K06,
    K07,
    K08,
    K09,
    K10,
    K11,
    K12,
    K13,
    K14,
    K15,
    K16,
    K17,
    U3a,
    U3b,
    U4a,
    U4b,
    /// Pruning (ADR-005 section 10): before the floor commit, after it, after the first unlink,
    /// after the last, directory synced.
    PR1,
    PR2,
    PR3,
    PR4,
    PR5,
    /// Start-up repair (section 7): after a truncate before the file fsync, after the file fsync
    /// before the directory fsync, after the quarantine copy before the truncate.
    RP1,
    RP2,
    RP3,
    /// A catch-up batch: before the batch's MDBX commit (the blocks of the batch are
    /// published in the process and not in MDBX), after it.
    KB1,
    KB2,
}

impl KillPoint {
    /// The ID of `tests/fault/PLAN.md`.
    pub fn name(self) -> &'static str {
        match self {
            KillPoint::K05 => "K05",
            KillPoint::K06 => "K06",
            KillPoint::K07 => "K07",
            KillPoint::K08 => "K08",
            KillPoint::K09 => "K09",
            KillPoint::K10 => "K10",
            KillPoint::K11 => "K11",
            KillPoint::K12 => "K12",
            KillPoint::K13 => "K13",
            KillPoint::K14 => "K14",
            KillPoint::K15 => "K15",
            KillPoint::K16 => "K16",
            KillPoint::K17 => "K17",
            KillPoint::U3a => "U3a",
            KillPoint::U3b => "U3b",
            KillPoint::U4a => "U4a",
            KillPoint::U4b => "U4b",
            KillPoint::PR1 => "PR1",
            KillPoint::PR2 => "PR2",
            KillPoint::PR3 => "PR3",
            KillPoint::PR4 => "PR4",
            KillPoint::PR5 => "PR5",
            KillPoint::RP1 => "RP1",
            KillPoint::RP2 => "RP2",
            KillPoint::RP3 => "RP3",
            KillPoint::KB1 => "KB1",
            KillPoint::KB2 => "KB2",
        }
    }

    /// The pruning points, reachable only on a store that prunes (`MdbxStore::prune_to`).
    pub const PRUNE: [KillPoint; 5] = [
        KillPoint::PR1,
        KillPoint::PR2,
        KillPoint::PR3,
        KillPoint::PR4,
        KillPoint::PR5,
    ];
    /// The repair points, reachable only when `repair` has something to cut.
    pub const REPAIR: [KillPoint; 3] = [KillPoint::RP1, KillPoint::RP2, KillPoint::RP3];
    /// The batch points, reachable only on a store that batches catch-up blocks
    /// (`MdbxStore::set_batch`).
    pub const BATCH: [KillPoint; 2] = [KillPoint::KB1, KillPoint::KB2];
    /// The commit and unwind points of ADR-005 sections 5 and 8: every store has them.
    pub const ALL: [KillPoint; 17] = {
        use KillPoint::*;
        [
            K05, K06, K07, K08, K09, K10, K11, K12, K13, K14, K15, K16, K17, U3a, U3b, U4a, U4b,
        ]
    };
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The process died here (test double). The store accepts no further call.
    #[error("process crashed at {0:?}")]
    Crashed(KillPoint),
    /// ADR-005 section 9: fail-stop. No retry in process.
    #[error("store degraded: {0:?}")]
    Degraded(Cause),
    #[error("state: {0}")]
    State(#[from] CommitError),
    #[error("cannot unwind to {0}: above the head or outside the retained window")]
    Unwind(u64),
    /// A read of the state of a block the store no longer holds: below its oldest retained block,
    /// or too many changes below the head to undo. Not damage: the request is out of range.
    #[error("state of block {number} is outside the retained state window: {why}")]
    OutsideWindow { number: u64, why: String },
    /// A stored record failed its check (CRC, digest, root or decode). Nothing is served from it.
    #[error("damaged datadir: {0}")]
    Damaged(String),
    /// `install_snapshot` on a datadir that already holds blocks.
    #[error("the datadir is not empty")]
    NotEmpty,
    /// `install_snapshot` input that does not hold together (not the importer's doing: the importer
    /// has checked all of this, the store checks it again before the one commit).
    #[error("snapshot rejected by the store: {0}")]
    BadInstall(&'static str),
    /// `prune` with floors that are not `headers_from <= records_from <= head`.
    #[error("cannot prune to {headers_from}/{records_from}: head is {head}")]
    Prune {
        headers_from: u64,
        records_from: u64,
        head: u64,
    },
}

/// The state of one block by hashed key (`keccak(address)`, `keccak(address) || keccak(slot)`), the
/// way the store keeps it and snap/1 carries it (ADR-005 amendment 2026-11-12). Order is not
/// specified; zero slots are absent.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StateRows {
    pub accounts: Vec<(B256, Account)>,
    pub storage: Vec<(B256, B256, U256)>,
}

impl StateRows {
    /// Rows from plain keys (a snapshot file, a test): each key is hashed here. The preimages are
    /// returned with the rows so that the store can keep them.
    pub fn from_plain(
        accounts: impl IntoIterator<Item = (Address, Account)>,
        storage: impl IntoIterator<Item = (Address, B256, U256)>,
    ) -> (Self, Vec<(B256, Bytes)>) {
        let mut pre = Vec::new();
        let mut rows = Self::default();
        for (a, x) in accounts {
            let h = alloy_primitives::keccak256(a);
            pre.push((h, Bytes::copy_from_slice(a.as_slice())));
            rows.accounts.push((h, x));
        }
        for (a, k, v) in storage {
            let hs = alloy_primitives::keccak256(k);
            pre.push((hs, Bytes::copy_from_slice(k.as_slice())));
            rows.storage.push((alloy_primitives::keccak256(a), hs, v));
        }
        (rows, pre)
    }
}

/// A verified snapshot, to be the whole content of an empty datadir ([`Store::install_snapshot`]).
/// The last entry of `headers` and of `records` is the pivot, whose state is `state`.
#[derive(Debug, Clone)]
pub struct Install {
    /// The anchor manifest as it was verified (RLP), kept so that a restart knows the datadir is
    /// anchored and at which format.
    pub anchor: Bytes,
    /// Consecutive headers, first retained to pivot.
    pub headers: Vec<Header>,
    /// Consecutive blocks with their bodies and receipts, first retained to pivot. Their state
    /// diffs and executor rows are empty.
    pub records: Vec<Record>,
    pub state: StateRows,
    /// The preimages of keys in `state` that the installer holds (a snapshot file carries them, a
    /// snap/1 download does not). Optional: each is kept only if it hashes to its key.
    pub preimages: Vec<(B256, Bytes)>,
    /// Blocks above the pivot whose state stays openable (the store's `retention`).
    pub retention: u64,
    /// `state` is empty: the rows were downloaded straight into the store's state tables
    /// (`mdbx::snapstate::SnapState`, `--state.disk`). The install checks their root by streaming
    /// them and writes everything else.
    pub rows_in_tables: bool,
}

/// What start-up reads from the datadir before `xone_db::reconcile` decides.
pub struct Scan {
    pub generation: u64,
    pub manifest: ManifestState,
    pub tails: Vec<SegmentTail>,
    /// The index or the block tables hold anything at all.
    pub has_records: bool,
}

pub trait Store {
    // ---- reads. Nothing above the published head is visible on the canonical index.
    fn head(&self) -> (u64, B256);
    /// Published store generation (commit, prune, unwind). Default 0 for stores that do not track one.
    fn generation(&self) -> u64 {
        0
    }
    fn canonical_hash(&self, number: u64) -> Option<B256>;
    /// Any stored header: canonical, side or stateless.
    fn header(&self, hash: B256) -> Option<Header>;
    /// A block executed and stored with its state diff (canonical or side).
    fn record(&self, hash: B256) -> Option<Record>;
    /// A block stored without state (parent state not available).
    fn stateless(&self, hash: B256) -> Option<Block>;
    /// The ommers of a stored block, or `None` when its body is not stored.
    fn uncles(&self, hash: B256) -> Option<Vec<Header>> {
        self.record(hash)
            .map(|r| r.block.body.uncles)
            .or_else(|| self.stateless(hash).map(|b| b.body.uncles))
    }
    /// Post-state of `hash`, canonical inside the retained window or on a side branch.
    fn state_at(&self, hash: B256) -> Result<Box<dyn StateRead + '_>, Missing>;
    /// An owned view of the post-state of `hash`, for executing the next block while this one
    /// commits. The default copies every row; stores that can pin a snapshot override it.
    fn snapshot_state(&self, hash: B256) -> Result<Box<dyn StateRead + Send>, Missing> {
        let rows = self.state_rows(hash)?;
        Ok(Box::new(HashedMapState::from_rows(rows)))
    }
    /// the state of `base` with `diff` over it, a block whose commit is in flight; `None` when this
    /// store cannot give it without copying rows. The view's `root_with_side` roots a child block.
    fn state_with<'a>(
        &'a self,
        _base: B256,
        _diff: &'a StateDiff,
    ) -> Option<Box<dyn StateRead + 'a>> {
        None
    }
    /// [`Self::commit_block`] through the lock that holds the store. The default holds the write
    /// lock throughout; a store may build the block's rows under a read lock, so that the next block
    /// can read the head state meanwhile. A store that does takes no other write between its calls:
    /// the caller lets no writer in until it returns.
    fn commit_through(
        lock: &std::sync::RwLock<Self>,
        rec: &Record,
        committed: Option<Link>,
    ) -> Result<(), StoreError>
    where
        Self: Sized,
    {
        lock.write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .commit_block(rec, committed)
    }
    /// Highest committed V2 block, persisted with the block commit.
    fn committed(&self) -> Option<Link>;
    fn stateless_children(&self, parent: B256) -> usize;
    /// Hashes of the side blocks held at `number`, executed (`true`) or stored without state
    /// (`false`), in hash order. Default: none.
    fn side_hashes_at(&self, number: u64) -> Vec<(B256, bool)> {
        let _ = number;
        Vec::new()
    }
    /// Contract bytecode by hash (`T::Bytecodes`) when the store holds it.
    fn code(&self, hash: B256) -> Option<Bytes> {
        let _ = hash;
        None
    }
    fn durability(&self) -> Durability;
    /// The first canonical block a crash may lose because its commit was deferred (group commit),
    /// `None` when every committed block is durable.
    fn first_volatile(&self) -> Option<u64> {
        None
    }
    /// Makes every committed block durable (syncs a deferred group). A store without deferred
    /// commits does nothing.
    fn make_steady(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
    /// Flushes deferred commits and forces every subsequent commit to fsync (hot-standby signing switch).
    fn set_durable(&mut self) -> Result<(), StoreError> {
        self.make_steady()
    }
    /// Failed reads of the flat state since the store opened, never decreasing. A reader compares
    /// it before and after its reads: a change means an answer may be a default, not the stored
    /// value. A store whose reads cannot fail keeps the default 0.
    fn state_read_failures(&self) -> u64 {
        0
    }
    /// The MDBX read transactions this process holds; `None` for a store without MDBX.
    /// Reading it logs, once each, the readers open longer than `xone_db::mdbx::LONG_READER`.
    fn readers(&self) -> Option<xone_db::mdbx::ReaderStats> {
        None
    }
    /// Per-table `(name, entries, bytes)` of the chain database, from the tables' B-tree
    /// headers in one read transaction: no row is scanned. `None` for a store without MDBX.
    fn table_stats(&self) -> Option<Vec<(&'static str, u64, u64)>> {
        None
    }
    /// Candidate blocks in the covered overlap of `[from, to]` for a log filter, plus the
    /// inclusive coverage range. `None` means the index has no usable coverage: the caller
    /// must scan retained blocks and must not treat this as "no matches".
    fn log_index_hint(
        &self,
        _from: u64,
        _to: u64,
        _addrs: &[Address],
        _topics: &[Vec<B256>],
    ) -> Option<(Vec<u64>, (u64, u64))> {
        None
    }

    // ---- writes
    /// records `td` as the total difficulty of canonical block `n` (`hash`) when the store
    /// holds none for it, so the index continues from there with each commit. The caller passes
    /// only an exact value. A store without the index ignores it.
    fn seed_td(&mut self, _n: u64, _hash: B256, _td: U256) -> Result<(), StoreError> {
        Ok(())
    }
    /// Queues per-transaction state diffs to be written with the next [`Self::commit_block`]
    /// of block `number`. No-op when the feature is off or the store does not keep them.
    fn queue_tx_state(&mut self, _number: u64, _diffs: Vec<StateDiff>) {}
    /// Queues the raw block access list of block `number` (`hash`) to be written with the next
    /// [`Self::commit_block`] of that block. Only a store that keeps them acts on it.
    fn queue_bal(&mut self, _number: u64, _hash: B256, _raw: Bytes) {}
    /// The block access list stored with block `number` (`hash`), if any.
    fn bal(&self, _number: u64, _hash: B256) -> Result<Option<Bytes>, StoreError> {
        Ok(None)
    }
    /// Incremental per-transaction diffs of canonical block `number`, if they were stored.
    fn tx_state(&self, _number: u64) -> Result<Option<Vec<StateDiff>>, StoreError> {
        Ok(None)
    }

    /// Extends the head by one block (S1-S7). `committed` is the committed block after this one.
    fn commit_block(&mut self, rec: &Record, committed: Option<Link>) -> Result<(), StoreError>;
    /// Removes every canonical block above `number` in one atomic step (U1-U5): state, receipts,
    /// canonical index, segment tails and consensus rows. The committed block is not changed.
    fn unwind_to(&mut self, number: u64, blocks: Unwound) -> Result<(), StoreError>;
    /// Stores an executed block that is not canonical (one MDBX transaction).
    fn put_side(&mut self, rec: &Record) -> Result<(), StoreError>;
    /// Stores a block whose parent state is not available.
    fn put_stateless(&mut self, block: &Block) -> Result<(), StoreError>;
    /// Deletes every non-canonical block (with or without state) numbered `below` or lower, from
    /// memory and disk in one transaction; returns how many. Default: none held.
    fn prune_side(&mut self, below: u64) -> Result<usize, StoreError> {
        let _ = below;
        Ok(0)
    }
    /// Side blocks held, with or without state. Default: none.
    fn side_count(&self) -> usize {
        0
    }
    /// The consensus client's `(safe, finalized)` block hashes, as last written.
    fn engine_tags(&self) -> (Option<B256>, Option<B256>) {
        (None, None)
    }
    /// Writes the `(safe, finalized)` hashes in one transaction, like the other `Meta` rows.
    fn put_engine_tags(
        &mut self,
        safe: Option<B256>,
        finalized: Option<B256>,
    ) -> Result<(), StoreError> {
        let _ = (safe, finalized);
        Ok(())
    }

    // ---- staged sync. Each write is one MDBX transaction (S5, S6: kill points K14 and K16):
    // the rows and the stage checkpoint appear together or not at all.
    /// The last block `stage` has finished; the head for `Execution`. 0 before the first.
    fn checkpoint(&self, stage: Stage) -> u64;
    /// A header stored by the headers stage, not yet consumed by `finish`.
    fn staged_header(&self, number: u64) -> Option<Header>;
    /// A body stored by the bodies stage, not yet consumed by `finish`.
    fn staged_body(&self, number: u64) -> Option<Body>;
    /// Stores consecutive headers and moves the `Headers` checkpoint to the last one.
    fn stage_headers(&mut self, headers: &[Header]) -> Result<(), StoreError>;
    /// Stores the bodies of blocks `from..` and moves the `Bodies` checkpoint to the last one.
    fn stage_bodies(&mut self, from: u64, bodies: &[Body]) -> Result<(), StoreError>;
    /// Moves the checkpoint of `Senders` (a stage that stores no rows).
    fn set_checkpoint(&mut self, stage: Stage, number: u64) -> Result<(), StoreError>;
    /// `Finish`: the checkpoint moves to `up_to` and the staged rows up to it are deleted.
    fn finish(&mut self, up_to: u64) -> Result<(), StoreError>;
    /// Reorg: deletes the staged rows above `number` and cuts every checkpoint but `Execution` to it.
    fn unwind_stages(&mut self, number: u64) -> Result<(), StoreError>;

    // ---- bootstrap
    /// The plain state after the canonical block `hash`, inside the retained state window.
    fn state_rows(&self, hash: B256) -> Result<StateRows, Missing>;
    /// [`Self::state_rows`] that a request can cancel: `Ok(None)` once `cancel` is set. A store
    /// that copies between rows overrides this to stop mid-copy; this default checks only before.
    fn state_rows_cancel(
        &self,
        hash: B256,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<StateRows>, Missing> {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        self.state_rows(hash).map(Some)
    }
    /// Accounts of the state after canonical `hash` at or above `start`, in hashed-key order,
    /// until `f` returns `false`. A store that can read a key range overrides this and does the
    /// work of the rows `f` takes; this default copies the whole state first.
    fn walk_accounts_from(
        &self,
        hash: B256,
        start: B256,
        f: &mut dyn FnMut(B256, Account) -> bool,
    ) -> Result<(), Missing> {
        let mut rows = self.state_rows(hash)?;
        rows.accounts.sort_unstable_by_key(|(h, _)| *h);
        for (h, a) in rows.accounts {
            if h >= start && !f(h, a) {
                break;
            }
        }
        Ok(())
    }
    /// Up to `max` accounts at or above `start`, each followed by its non-zero slots, in
    /// hashed-key order. `Ok(Some(k))`: the page is full, the next starts at `k`. A store that
    /// can read a key range overrides this to build its view once per page; this default asks
    /// per account.
    fn walk_state_page(
        &self,
        hash: B256,
        start: B256,
        max: usize,
        f: &mut dyn FnMut(xone_state::StateRow) -> bool,
    ) -> Result<Option<B256>, Missing> {
        let mut rows = Vec::new();
        let mut next = None;
        self.walk_accounts_from(hash, start, &mut |ha, a| {
            if rows.len() == max {
                next = Some(ha);
                return false;
            }
            rows.push((ha, a));
            true
        })?;
        for (ha, a) in rows {
            if !f(xone_state::StateRow::Account(ha, a)) {
                return Ok(None);
            }
            let mut go = true;
            self.walk_slots_from(hash, ha, B256::ZERO, &mut |k, v| {
                go = f(xone_state::StateRow::Slot(k, v));
                go
            })?;
            if !go {
                return Ok(None);
            }
        }
        Ok(next)
    }
    /// Non-zero slots of account `ha` in the state after canonical `hash` at or above `start`,
    /// in hashed-key order, until `f` returns `false`. Same cost note as
    /// [`Store::walk_accounts_from`].
    fn walk_slots_from(
        &self,
        hash: B256,
        ha: B256,
        start: B256,
        f: &mut dyn FnMut(B256, U256) -> bool,
    ) -> Result<(), Missing> {
        let mut rows = self.state_rows(hash)?;
        rows.storage.retain(|(a, k, _)| *a == ha && *k >= start);
        rows.storage.sort_unstable_by_key(|(_, k, _)| *k);
        for (_, k, v) in rows.storage {
            if !f(k, v) {
                break;
            }
        }
        Ok(())
    }
    /// Merkle root of the state after canonical `hash`, without building a `MemFlat`.
    fn state_root_of_block(&self, hash: B256) -> Result<B256, Missing> {
        let mut rows = self.state_rows(hash)?;
        rows.accounts.sort_unstable_by_key(|(h, _)| *h);
        rows.storage.sort_unstable_by_key(|(a, k, _)| (*a, *k));
        Ok(xone_state::trie::root_of_sorted_rows(
            &rows.accounts,
            &rows.storage,
        ))
    }
    /// Hashed accounts after canonical `hash`, in key order.
    fn walk_hashed_accounts(
        &self,
        hash: B256,
        on_account: &mut dyn FnMut(B256, Account),
    ) -> Result<(), Missing> {
        let mut rows = self.state_rows(hash)?;
        rows.accounts.sort_unstable_by_key(|(h, _)| *h);
        for (h, a) in rows.accounts {
            on_account(h, a);
        }
        Ok(())
    }
    /// Hashed slots after canonical `hash`, in key order.
    fn walk_hashed_slots(
        &self,
        hash: B256,
        on_slot: &mut dyn FnMut(B256, B256, U256),
    ) -> Result<(), Missing> {
        let mut rows = self.state_rows(hash)?;
        rows.storage.sort_unstable_by_key(|(a, k, _)| (*a, *k));
        for (a, k, v) in rows.storage {
            on_slot(a, k, v);
        }
        Ok(())
    }
    /// A snap/1 view of canonical `hash` that can be used after the chain lock is dropped.
    /// The default is no view (the node answers empty).
    fn snap_block(&self, hash: B256) -> Result<(u64, B256), Missing> {
        Err(Missing::Block(hash))
    }
    /// The address (20 bytes) or slot (32 bytes) behind `hash`, if this node has seen it: the
    /// preimage table is filled by execution and by installs, never required.
    fn preimage(&self, hash: B256) -> Option<Bytes>;
    /// Makes an empty datadir the anchored datadir of `s`: one generation holds the state, the
    /// canonical index, the headers, the records, the anchor manifest and the segment manifest
    /// whose `first_block` is the first retained block of each segment (ADR-005 sections 6.3, 12).
    /// [`StoreError::NotEmpty`] on a datadir that holds anything.
    fn install_snapshot(&mut self, s: Install) -> Result<(), StoreError>;
    /// The anchor manifest installed by [`Store::install_snapshot`], `None` on a datadir that was
    /// not bootstrapped from a snapshot.
    fn anchor(&self) -> Option<Bytes>;
    /// ADR-005 section 10: headers below `headers_from` and records (bodies and receipts, state
    /// diffs, executor rows) below `records_from` stop being visible and are deleted; a header
    /// between the two floors stays. A floor below the current one is a no-op (the manifest
    /// `first_block` only grows), one above the head is [`StoreError::Prune`].
    fn prune(&mut self, headers_from: u64, records_from: u64) -> Result<(), StoreError> {
        self.prune_parts(headers_from, records_from, records_from)
    }
    /// Like [`Store::prune`], with independent body and receipt floors.
    /// `headers_from` must be at most both record floors, and no floor may exceed the head.
    fn prune_parts(
        &mut self,
        headers_from: u64,
        bodies_from: u64,
        receipts_from: u64,
    ) -> Result<(), StoreError>;
    /// bound each [`Store::prune_parts`] call to `rows` deleted index rows and a time;
    /// a call that stops early keeps its progress and leaves the floors where they were, the next
    /// call goes on. `None`: one call does it all. A store that deletes in one step ignores it.
    fn set_prune_budget(&mut self, _limit: Option<(usize, std::time::Duration)>) {}
    /// Builds the `TxLookup` and log index rows of up to `max` blocks whose rows an archive catch-up left out;
    /// the number of blocks done, 0 when none is left.
    fn build_deferred_index(&mut self, max: usize) -> Result<usize, StoreError> {
        let _ = max;
        Ok(0)
    }

    /// Rewrite closed chunks whose last block is below `floor` as zstd XSEG v2.
    fn freeze_below(&mut self, floor: u64) -> Result<usize, StoreError> {
        let _ = floor;
        Ok(0)
    }

    /// Address-selective receipt retention. Empty addresses: no selection, the receipt
    /// floor is exclusive as before.
    fn receipt_keep(&self) -> crate::bootstrap::retention::ReceiptKeep {
        crate::bootstrap::retention::ReceiptKeep::default()
    }

    /// The stashed receipts of canonical block `n` (`--history.retain-logs`), ascending by
    /// transaction index. `None` when a row is in the old format (a bare receipt) and its
    /// transaction hash and log offset can no longer be rebuilt.
    fn selective_receipts(&self, n: u64) -> Option<Vec<SelectiveReceipt>> {
        let _ = n;
        None
    }

    /// Persist the operator's kept-log addresses (floors are filled at prune).
    fn set_retain_logs(
        &mut self,
        _rules: Vec<(
            alloy_primitives::Address,
            crate::bootstrap::retention::Window,
        )>,
    ) {
    }

    /// Write verified history below the current manifest `first_block`.
    /// `headers` are ascending and must end at the current header floor minus one.
    /// Bodies and receipts may be shorter (a class not being backfilled); each
    /// present item is the body or receipts of the header at the same index when
    /// the slice covers that header's number.
    /// Lowers `first_block` only for a contiguous range. Default: not supported.
    fn backfill_history(
        &mut self,
        _headers: &[Header],
        _bodies: &[(u64, Body)],
        _receipts: &[(u64, Vec<Bytes>)],
    ) -> Result<(), StoreError> {
        Err(StoreError::Damaged(
            "history backfill is not served by this store".into(),
        ))
    }

    // ---- restart
    fn scan(&self) -> Scan;
    /// The manifest alone, as [`Self::scan`] reads it, without the segment-file scan: the
    /// retention floors on every RPC read come from here.
    fn manifest_state(&self) -> ManifestState {
        self.scan().manifest
    }
    /// Applies the actions of `xone_db::reconcile` and the idempotent publication: truncates, removes
    /// orphan chunk files and a stale journal.
    fn repair(&mut self, actions: &[Action]) -> Result<(), StoreError>;
}

/// Owned hashed state, used by [`Store::snapshot_state`]'s default (tests and memory stores).
pub(crate) struct HashedMapState {
    accounts: std::collections::BTreeMap<B256, Account>,
    storage: std::collections::BTreeMap<(B256, B256), U256>,
}

impl HashedMapState {
    pub(crate) fn from_rows(rows: StateRows) -> Self {
        let mut storage = std::collections::BTreeMap::new();
        for (ha, hs, v) in rows.storage {
            if !v.is_zero() {
                storage.insert((ha, hs), v);
            }
        }
        Self {
            accounts: rows.accounts.into_iter().collect(),
            storage,
        }
    }
}

impl StateRead for HashedMapState {
    fn account(&self, address: Address) -> Option<Account> {
        self.accounts
            .get(&alloy_primitives::keccak256(address))
            .cloned()
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        self.storage
            .get(&(
                alloy_primitives::keccak256(address),
                alloy_primitives::keccak256(slot),
            ))
            .copied()
            .unwrap_or(U256::ZERO)
    }
}

/// One receipt stashed by `--history.retain-logs`, with what the pruned body and the other
/// receipts of its block would have given: enough to serve its logs as before the prune.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectiveReceipt {
    pub block: alloy_primitives::B256,
    pub tx_index: u64,
    pub tx_hash: alloy_primitives::B256,
    /// Logs in the receipts before this one in its block (the block-wide `logIndex` base).
    pub log_offset: u64,
    /// Consensus encoding of the receipt.
    pub receipt: alloy_primitives::Bytes,
}

/// Logical size of the flat state after one block (`debug_stateSize`). Bytes count the hashed
/// key plus the value: an account is 32 + its slim RLP, a slot is 32 + 32, a code is its length.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StateSize {
    pub accounts: u64,
    pub account_bytes: u64,
    pub storages: u64,
    pub storage_bytes: u64,
    pub codes: u64,
    pub code_bytes: u64,
}

/// Accounts per page of the `debug_stateSize` walk.
pub const STATE_SIZE_PAGE: usize = 2048;

/// [`state_size_paged`] over one store, in pages of [`STATE_SIZE_PAGE`] accounts.
pub fn state_size(
    s: &dyn Store,
    hash: B256,
    stop: &dyn Fn() -> bool,
    code_len: &dyn Fn(B256) -> Option<usize>,
) -> Result<Option<StateSize>, Missing> {
    state_size_paged(
        &|start, f| s.walk_state_page(hash, start, STATE_SIZE_PAGE, f),
        stop,
        code_len,
    )
}

/// One page of a state walk: from a key, rows to the callback, where the next page starts.
pub type StatePage<'a> = dyn Fn(B256, &mut dyn FnMut(xone_state::StateRow) -> bool) -> Result<Option<B256>, Missing>
    + 'a;

/// Counts the accounts, slots and distinct codes of one block's state. `page(start, f)` walks one
/// page from account key `start` and says where the next begins; the caller takes the store
/// lock inside it, so a commit can run between pages. A page that errors (the block left the
/// retained window) ends the walk with that error rather than mixing states. `stop` is checked
/// on every row and ends the walk with `None`. Across pages the walk keeps the running totals
/// and the set of code hashes already counted. It does not keep account rows, slot rows or
/// bytecode, so a large state is read a page at a time rather than loaded whole.
pub fn state_size_paged(
    page: &StatePage<'_>,
    stop: &dyn Fn() -> bool,
    code_len: &dyn Fn(B256) -> Option<usize>,
) -> Result<Option<StateSize>, Missing> {
    use xone_state::StateRow;
    let mut out = StateSize::default();
    let mut seen = std::collections::HashSet::new();
    let mut start = B256::ZERO;
    loop {
        let mut cancelled = false;
        let next = page(start, &mut |row| {
            if stop() {
                cancelled = true;
                return false;
            }
            match row {
                StateRow::Account(_, acc) => {
                    out.accounts += 1;
                    out.account_bytes +=
                        32 + u64::try_from(acc.slim_rlp().len()).unwrap_or(u64::MAX);
                    if acc.code_hash != alloy_primitives::KECCAK256_EMPTY
                        && seen.insert(acc.code_hash)
                    {
                        if let Some(n) = code_len(acc.code_hash) {
                            out.codes += 1;
                            out.code_bytes += u64::try_from(n).unwrap_or(u64::MAX);
                        }
                    }
                }
                // the flat row's storage_root is not reliable on in-memory state: always walk
                StateRow::Slot(..) => {
                    out.storages += 1;
                    out.storage_bytes += 64;
                }
            }
            true
        })?;
        if cancelled || stop() {
            return Ok(None);
        }
        match next {
            Some(k) => start = k,
            None => return Ok(Some(out)),
        }
    }
}
