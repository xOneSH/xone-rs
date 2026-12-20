//! [`MdbxStore`]: the [`Store`] over MDBX tables and static-file segments, implementing ADR-005
//! exactly: the commit order of section 5 (journal, execute, stage segments, fsync segments, fsync
//! directories, one MDBX transaction that carries the manifest and the generation, commit, publish),
//! the restart reconciliation of section 7, the atomic unwind of section 8, the failure policy of
//! section 9 and pruning (section 10).
//!
//! MDBX is the authority for every table. Reads of state go through an in-memory
//! [`StateProvider`] that is rebuilt from the tables at start-up and checked against the head's
//! state root; it is a read model, never written ahead of the tables. Segment bytes beyond the
//! committed manifest length are staged and never read.
//!
//! ponytail: the flat state and the trie live in memory (the trie is xone-state's, and has no
//! tables yet). Replace [`StateProvider`] with a table-backed one when the trie is persisted; the
//! tables and the protocol here do not change.
//!
//! Kill points: [`KillPoint`] names every step; the store asks its segment directory whether one fires
//! (`SegDir::probe`). Only the in-memory disk of the fault harness ever answers yes.

pub mod codec;
pub mod coderec;
pub mod detached;
pub mod diskflat;
pub(crate) mod histidx;
pub mod history;
mod logindex;
pub mod prebuild;
pub mod rowsnap;
pub(crate) mod slotcs;
pub mod snapserve;
pub mod snapstate;
pub mod tables;
pub mod trierows;

/// EIP-7928 `HISTORY_PRUNE_EPOCHS` (14,299) in blocks: block access lists are kept this long.
const BAL_RETENTION_BLOCKS: u64 = 14_299 * 32;

use std::{
    collections::{BTreeMap, HashMap},
    io,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError},
};

use crate::bootstrap::retention::{AddrWindow, ReceiptKeep, Window};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use codec::{
    body_rlp, dec_account, dec_block, dec_body, dec_diff, dec_header, dec_link, dec_receipts,
    dec_record, dec_tx_state, enc_block, enc_diff, enc_link, enc_record, enc_slot_value,
    enc_tx_state, header_rlp, receipts_rlp,
};
use diskflat::{DiskFlat, Flat};
use trierows::{migrate_packed_paths, rebuild, write_flush, MdbxRows, TRIEROOT_KEY};
use xone_consensus::{
    v2::commit::Link,
    verify::{Body, Receipt},
};
use xone_db::{
    mdbx::{Env, MdbxError, Rd, Wr, T},
    segments::freeze::{decode_frozen, encode_frozen, FreezeJob, Frozen},
    segments::{
        chunk_of, chunk_path, frame, is_enospc, SegDir, SegError, SegFile, Segs, Staged,
        HEADER_LEN, JOURNAL, JOURNAL_TMP,
    },
    Action, Cause, DecodeError, Durability, Manifest, ManifestState, Segment, SegmentEntry,
    SegmentTail, GEN_KEY, MANIFEST_KEY,
};
use xone_primitives::Header;
use xone_state::{
    trie::{flat_root, root_of_sorted_rows},
    Account, ChangeSet, ChangeSetSource, CommitError, CowFlat, FlatRead, FlatWrite, Flush,
    KeyHashes, MemFlat, Missing, OwnedView, StateDiff, StateProvider, StateRead, StateTrie,
};

use crate::store::{
    Block, Install, KillPoint, Record, Scan, SelectiveReceipt, Stage, StateRows, Store, StoreError,
    Unwound,
};

const COMMITTED_KEY: &[u8] = b"committed";
/// `Meta` rows (32-byte hash): the consensus client's safe and finalized blocks.
const SAFE_KEY: &[u8] = b"engine-safe";
const FINALIZED_KEY: &[u8] = b"engine-finalized";
const ANCHOR_KEY: &[u8] = b"anchor";
const RECEIPT_KEEP_KEY: &[u8] = b"receipt-keep";
/// Written with the first commit of a datadir whose every block commit writes its `TxLookup` rows (and
/// whose node writes its consensus rows). A datadir without it was made by an older build.
const HISTORY_KEY: &[u8] = b"history";
const FROZEN_KEY: &[u8] = b"frozen_xseg";
/// `Meta` row (u64 BE): the first block whose `TxLookup` and log index rows an archive catch-up left out to
/// build in bulk later ([`MdbxStore::build_deferred_index`]); every block from it up is without rows.
const IDX_DEFER_KEY: &[u8] = b"idx_deferred";
/// A block this much older than the clock is part of a catch-up: its index rows are deferred.
const IDX_DEFER_AGE_SECS: u64 = 3600;
const NO_DEFER: u64 = u64::MAX;
/// `Meta` row (u64 BE) that [`clear_log_index`] writes: the first block whose log index rows are to be
/// rebuilt ([`MdbxStore::build_deferred_index`]). Until the rebuild reaches the head, a committed block
/// writes its `TxLookup` rows but not its log index rows.
const LOGIDX_REBUILD_KEY: &[u8] = b"logindex_rebuild";
const TX_PRUNED_TO_KEY: &[u8] = b"tx_pruned_to";
/// `Meta` rows: the next block whose `TxLookup` / log index rows a bounded history prune
/// still has to delete. A restart goes on there; the manifest floors move only at the end.
const PRUNE_LOOKUP_CURSOR_KEY: &[u8] = b"prune_lookup_cursor";
const PRUNE_LOG_CURSOR_KEY: &[u8] = b"prune_log_cursor";
/// The height under which a bounded prune may have deleted changeset rows. It commits with the
/// first deletion, ahead of the manifest floors, so a cold read never sees a partial changeset.
const PRUNE_CS_BELOW_KEY: &[u8] = b"prune_changeset_below";

/// What one bounded prune step may still delete: rows (transactions or receipts) and time.
/// A step always finishes one block, so it always moves.
struct Lim {
    rows: usize,
    deadline: Option<std::time::Instant>,
}

impl Lim {
    fn none() -> Lim {
        Lim {
            rows: usize::MAX,
            deadline: None,
        }
    }
    fn spent(&self) -> bool {
        self.rows == 0
            || self
                .deadline
                .is_some_and(|d| std::time::Instant::now() >= d)
    }
}

/// Deletes the rows of `t` in `[from, to)` in key order within `lim`; `Ok(true)` when none is left.
/// `also` runs for each row before it goes (a row of another table that it names).
fn del_below(
    tx: &Wr,
    t: T,
    from: &[u8],
    to: &[u8],
    lim: &mut Lim,
    mut also: impl FnMut(&[u8], &[u8]) -> R<()>,
) -> R<bool> {
    loop {
        if lim.spent() {
            return Ok(false);
        }
        let rows = tx.range_limit(t, from, Some(to), lim.rows.min(SCAN_PAGE))?;
        if rows.is_empty() {
            return Ok(true);
        }
        for (k, v) in &rows {
            also(k, v)?;
            tx.del(t, k)?;
        }
        lim.rows = lim.rows.saturating_sub(rows.len());
    }
}

/// `Meta` row: the layout of the state tables. Absent: version 1 (`PlainAccountState`,
/// `PlainStorageState`, changesets keyed by address) or a datadir that holds nothing yet.
const SCHEMA_KEY: &[u8] = b"schema";
/// Version 2: state and changesets keyed by hash ([`migrate_v1`]).
const SCHEMA_V2: u64 = 2;
/// Version 3: adds the `BlockAccessLists` table. Opening a version 2 datadir creates the
/// empty table and writes the marker ([`MdbxStore::open`]); nothing else changes, so the datadir
/// keeps all its rows. An older build refuses a version 3 datadir ([`OpenError::Schema`]).
#[cfg(test)]
const SCHEMA_V3: u64 = 3;
/// Version 4: `TrieNodes` is DUP_SORT by owner in a datadir created by that version
/// (`xone_db::mdbx::Env::trie_nodes_dup`); a version 3 datadir kept its unique-key table.
#[cfg(test)]
const SCHEMA_V4: u64 = 4;
/// Version 5: `TrieNodes` paths are variable-length (`xone_state::pathpack`: 3 to 45
/// bytes) instead of a fixed 34 bytes, in either table layout. The rows of an older datadir are not
/// rewritten: a datadir of schema 1 to 4 that holds trie rows is refused
/// ([`OpenError::TrieLayout`]) before anything is written, so it stays usable by the build that
/// wrote it; one without trie rows takes the marker. A build that reads up to 4 refuses a version 5
/// datadir ([`OpenError::Schema`]).
const SCHEMA_V5: u64 = 5;
/// Version 6: a `TrieNodes` branch of hashed children is stored as its child mask and hashes
/// (`xone_db::mdbx` `hsdup::pack_node`) and read back as its RLP; any other node is stored as
/// before. A version 5 datadir opens as it is (its rows read the same) and takes the marker, and
/// branches written from then on are packed. A build that reads up to 5 refuses a version 6 datadir
/// ([`OpenError::Schema`]), which may hold packed branches.
const SCHEMA: u64 = 6;
// Compaction and copy refuse a datadir above this build's schema (`xone_db::mdbx::KNOWN_SCHEMA`):
// raising `SCHEMA` fails the build until that guard is raised with it.
const _: () = assert!(SCHEMA == xone_db::mdbx::KNOWN_SCHEMA);
/// `Meta` row of a datadir made with `--gcmode archive` (value `archive`): every block commit writes
/// its changeset into `AccountHistory` and `StorageHistory` too. Written on an empty datadir only.
const GCMODE_KEY: &[u8] = b"gcmode";
/// Persisted `--history.state` (big-endian u64): the effective state window of this datadir.
const STATE_HISTORY_KEY: &[u8] = b"state_history";
const FSYNC_FAILED: &str = "FSYNC_FAILED";

/// Which keccak preimages the store keeps. Address preimages (20 bytes) are always kept:
/// XDC wide balances need them. Slot preimages may be dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Preimages {
    /// Every preimage execution produces (the default).
    #[default]
    All,
    /// Only 20-byte address preimages, required for XDC wide balances.
    Required,
}

/// What S1 to S4 of a block commit leave for S5 ([`MdbxStore::commit_stage`]).
struct CommitStage {
    staged: [Staged; 3],
    manifest: Manifest,
    new_base: u64,
    defer: bool,
    trie: Option<(B256, Flush)>,
    /// the true storage root of each account whose slots the block changes.
    roots: BTreeMap<B256, B256>,
    /// Hashed keys shared by the incremental trie and `write_diff`.
    keys: KeyHashes,
}

/// Holds a pinned MDBX read transaction for the life of a state view.
struct PinnedState<V> {
    inner: V,
    _pin: Option<diskflat::PinGuard>,
}

impl<V: StateRead> StateRead for PinnedState<V> {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        self.inner.as_sync()
    }
    fn account(&self, address: alloy_primitives::Address) -> Option<xone_state::Account> {
        self.inner.account(address)
    }
    fn storage(&self, address: alloy_primitives::Address, slot: B256) -> U256 {
        self.inner.storage(address, slot)
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        self.inner.root_with(diff)
    }
    fn root_with_side(&self, diff: &StateDiff) -> Result<B256, Missing> {
        self.inner.root_with_side(diff)
    }
    fn root_task(&self) -> Option<xone_state::RootTask> {
        self.inner.root_task()
    }
}

/// Owned snapshot of the published head: a fresh [`DiskFlat`] pinned to the last committed
/// tables, so the import thread can execute N+1 while N's write transaction is in flight.
struct PinnedHead {
    flat: diskflat::DiskFlat,
    _pin: Option<diskflat::PinGuard>,
}

impl StateRead for PinnedHead {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        Some(self)
    }
    fn account(&self, address: alloy_primitives::Address) -> Option<xone_state::Account> {
        use xone_state::FlatRead;
        self.flat
            .hashed_account(alloy_primitives::keccak256(address))
    }
    fn storage(&self, address: alloy_primitives::Address, slot: B256) -> U256 {
        use xone_state::FlatRead;
        self.flat.hashed_storage(
            alloy_primitives::keccak256(address),
            alloy_primitives::keccak256(slot),
        )
    }
    fn root_with(&self, _diff: &StateDiff) -> Result<B256, Missing> {
        Err(Missing::NoRoot)
    }
}

/// The post-state of a block held with no store lock ([`MdbxStore::owned_state_long`]).
pub enum LongView {
    Mem(OwnedView<CowFlat>),
    /// The changesets above the block over the tables as one pinned read transaction saw them.
    /// The pin serves the thread that took the view only: read it on that thread, and drop it
    /// there. Pages of that transaction stay pinned until it is dropped.
    Disk {
        view: Box<OwnedView<DiskFlat>>,
        _pin: diskflat::PinGuard,
    },
}

impl LongView {
    /// A disk read of this view failed: an answer it gave may be a default, not the state.
    pub fn read_failed(&self) -> bool {
        match self {
            Self::Mem(view) => view.read_failed(),
            Self::Disk { view, .. } => view.flat().failures() != 0 || view.read_failed(),
        }
    }
}

impl StateRead for LongView {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        // another thread would read a newer transaction than the pinned one
        match self {
            Self::Mem(_) => Some(self),
            Self::Disk { .. } => None,
        }
    }
    fn account(&self, address: Address) -> Option<xone_state::Account> {
        match self {
            Self::Mem(v) => v.account(address),
            Self::Disk { view, .. } => view.account(address),
        }
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        match self {
            Self::Mem(v) => v.storage(address, slot),
            Self::Disk { view, .. } => view.storage(address, slot),
        }
    }
    fn root_with(&self, _diff: &StateDiff) -> Result<B256, Missing> {
        Err(Missing::NoRoot)
    }
}

pub struct Config {
    /// Blocks above the oldest openable one that keep a changeset (the unwind and state window).
    pub retention: u64,
    /// Blocks per segment chunk file.
    pub per_file: u64,
    /// Byte ceiling for a segment chunk file; 0 means the block grid only.
    pub max_chunk_bytes: u64,
    /// `--history.preimages`.
    pub preimages: Preimages,
    /// `None`: ADR-005 as written, every block commit is on the device when it returns. `Some(t)`:
    /// group commit, for a node that does not sign. A block commit skips the journal, segment and
    /// directory syncs and MDBX runs `SafeNoSync`. [`MdbxStore::steady`] syncs the segment chunks the
    /// deferred blocks wrote to, then makes MDBX steady; it runs on the first block commit `t` after
    /// the last steady point, before every other write transaction, and when the owner calls it (the
    /// node does on close). A crash of the process loses nothing (the bytes are in the page cache); a
    /// crash of the system rolls MDBX back to its last steady commit, whose segment bytes were synced
    /// before it, and the restart cuts the frames above it (ADR-005 section 7) and fetches those
    /// blocks again. [`Store::durability`] is not `Durable` while blocks are deferred.
    pub group_commit: Option<std::time::Duration>,
    /// `--state.disk`: the head state is read from the `HashedAccounts` and `HashedStorages` tables
    /// behind bounded caches ([`DiskFlat`]) instead of a copy of every row in memory. The rows, the
    /// roots and the commit order are the same.
    pub disk_state: bool,
    /// `--cache` in megabytes: sizes the disk-state caches ([`diskflat::caps_for`]).
    pub cache_mb: u32,
    /// `--state.trie-cache` in megabytes: storage tries kept across flushes; 0 is off.
    pub trie_cache_mb: u32,
    /// `--db.max-size` and `--db.growth-step`: the MDBX map geometry.
    pub geometry: xone_db::mdbx::Geometry,
    /// `--db.readahead`.
    pub readahead: xone_db::ReadAhead,
}

/// The bounds of one catch-up batch ([`MdbxStore::set_batch`]): it is flushed when it holds this
/// many blocks or this many bytes, whichever comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchLimits {
    pub blocks: u64,
    pub bytes: u64,
}

/// Bytes of rows one catch-up batch holds at most ([`BatchLimits::bytes`] of `--sync.batch-blocks`).
pub const BATCH_BYTES: u64 = 512 << 20;

/// A block whose timestamp is at least this many seconds behind the clock is a catch-up block: it
/// may join a batch. A block nearer the clock is the tip and commits on its own.
pub const BATCH_TIP_LAG_SECS: u64 = 60;

/// Whether a block with this timestamp is behind the tip by [`BATCH_TIP_LAG_SECS`] or more.
fn catching_up(timestamp: u64) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    timestamp.saturating_add(BATCH_TIP_LAG_SECS) <= now
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// ADR-005 section 7, P2: a sync failed earlier in this boot, so the page cache may hold bytes
    /// the device never got. Reopen after the next boot.
    #[error("an fsync failed earlier in this boot ({0}); refusing to open until the next boot")]
    FsyncFailedSameBoot(String),
    #[error("{0}")]
    Mdbx(#[from] MdbxError),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("this datadir has state-table schema {0}; this build reads up to {SCHEMA}. Use the build that wrote it")]
    Schema(u64),
    /// a datadir of an older schema holds `TrieNodes` rows under the fixed-width path keys,
    /// which this build does not read. Nothing was written.
    #[error("this datadir has state-table schema {0}: its TrieNodes rows use the fixed 34-byte path keys, and this build (schema {SCHEMA}) reads only the variable-length keys. Nothing was changed. Keep running the build that wrote it, or snap-sync a new datadir with this build")]
    TrieLayout(u64),
    /// The `schema` row is present but is not an 8-byte little-endian version. Absence means a
    /// version-1 datadir and starts the migration; a malformed row is corruption, never absence.
    #[error("the state-table schema marker is malformed ({0} bytes, expected 8); refusing to open or migrate")]
    SchemaMarker(usize),
    /// A version-1 row the migration cannot re-key. Nothing was written.
    #[error("schema 1 to 2 migration: {0}; nothing was changed")]
    Corrupt(String),
}

/// What the `schema` row says, with a malformed row kept apart from an absent one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaMarker {
    /// No row: a version-1 datadir, or one that holds nothing yet.
    Absent,
    Version(u64),
}

fn parse_schema(row: Option<&[u8]>) -> Result<SchemaMarker, OpenError> {
    match row {
        None => Ok(SchemaMarker::Absent),
        Some(b) => {
            let a: [u8; 8] = b.try_into().map_err(|_| OpenError::SchemaMarker(b.len()))?;
            let v = u64::from_le_bytes(a);
            if v == 0 {
                return Err(OpenError::SchemaMarker(b.len()));
            }
            if v > SCHEMA {
                return Err(OpenError::Schema(v));
            }
            Ok(SchemaMarker::Version(v))
        }
    }
}

/// The exact key length of a version-1 changeset row: `block || address` (28) and
/// `block || address || slot` (60).
const V1_ACCOUNT_CS_KEY: usize = 28;
const V1_STORAGE_CS_KEY: usize = 60;

/// Checks every version-1 row the migration splits, before it writes anything, so a truncated
/// key is a typed error and not a panic in `split_at`.
fn check_v1(tx: &Wr) -> Result<(), OpenError> {
    for (k, _) in tx.range(T::PlainStorage, &[], None)? {
        if k.len() != 52 {
            return Err(OpenError::Corrupt(format!(
                "PlainStorage key of {} bytes, expected 52",
                k.len()
            )));
        }
    }
    for (t, len, name) in [
        (T::AccountChangeSets, V1_ACCOUNT_CS_KEY, "AccountChangeSets"),
        (T::StorageChangeSets, V1_STORAGE_CS_KEY, "StorageChangeSets"),
    ] {
        for (k, _) in tx.range(t, &[], None)? {
            if k.len() != len {
                return Err(OpenError::Corrupt(format!(
                    "{name} key of {} bytes, expected {len}",
                    k.len()
                )));
            }
        }
    }
    Ok(())
}

/// `Meta` row of an in-flight version-1 to 2 migration: `stage u8 || last committed key`.
/// The schema marker is written only when every stage has finished, so a crash mid-migration
/// leaves the datadir openable and the next open resumes from this cursor.
const MIGRATE_KEY: &[u8] = b"migrate_v1";
/// Rows copied or re-keyed per committed transaction.
const MIGRATE_BATCH: usize = 4096;

/// Version 1 to 2: the address-keyed state tables become the hash-keyed ones, the changesets
/// are re-keyed, the plain tables are emptied. Work is committed in batches so a crash can
/// resume from the last committed key. Every key is hashed from the address the old row
/// carries, so nothing is looked up and nothing can be wrong but by a bug in `keccak256`.
/// The state root is checked at load (`load_state`) as on any start. A first-start check of
/// version-1 keys still refuses before any write.
fn migrate_v1(env: &Env) -> Result<(), OpenError> {
    migrate_v1_batched(env, MIGRATE_BATCH)
}

fn migrate_progress(tx: &Wr) -> Result<Option<(u8, Vec<u8>)>, OpenError> {
    Ok(tx.get(T::Meta, MIGRATE_KEY)?.map(|b| {
        let stage = b.first().copied().unwrap_or(1);
        let cur = if b.len() > 1 {
            b[1..].to_vec()
        } else {
            Vec::new()
        };
        (stage, cur)
    }))
}

fn save_progress(tx: &Wr, stage: u8, cur: &[u8]) -> Result<(), OpenError> {
    let mut v = Vec::with_capacity(1 + cur.len());
    v.push(stage);
    v.extend_from_slice(cur);
    tx.put(T::Meta, MIGRATE_KEY, &v)?;
    Ok(())
}

fn migrate_v1_batched(env: &Env, batch: usize) -> Result<(), OpenError> {
    loop {
        let tx = env.write()?;
        if migrate_v1_step(&tx, batch)? {
            tx.commit()?;
            return Ok(());
        }
        tx.commit()?;
    }
}

/// One committed batch. `Ok(true)`: the schema marker is written and the migration is done.
fn migrate_v1_step(tx: &Wr, batch: usize) -> Result<bool, OpenError> {
    let progress = migrate_progress(tx)?;
    if progress.is_none() {
        check_v1(tx)?;
    }
    let (mut stage, mut cur) = progress.unwrap_or((1, Vec::new()));
    let mut left = batch;
    while left > 0 {
        if stage >= 5 {
            tx.del_range(T::PlainAccounts, &[], None)?;
            tx.del_range(T::PlainStorage, &[], None)?;
            tx.del(T::Meta, MIGRATE_KEY)?;
            tx.put(T::Meta, SCHEMA_KEY, &SCHEMA_V2.to_le_bytes())?;
            return Ok(true);
        }
        let (used, next) = match stage {
            1 => copy_plain_accounts(tx, &cur, left)?,
            2 => copy_plain_storage(tx, &cur, left)?,
            3 => rekey_changesets(tx, T::AccountChangeSets, false, &cur, left)?,
            4 => rekey_changesets(tx, T::StorageChangeSets, true, &cur, left)?,
            _ => (0, None),
        };
        left = left.saturating_sub(used);
        if let Some(k) = next {
            save_progress(tx, stage, &k)?;
            return Ok(false);
        }
        stage += 1;
        cur.clear();
        if stage < 5 {
            save_progress(tx, stage, &[])?;
        }
    }
    Ok(false)
}

fn skip_cursor(cur: &[u8], k: &[u8]) -> bool {
    !cur.is_empty() && k == cur
}

fn copy_plain_accounts(
    tx: &Wr,
    cur: &[u8],
    limit: usize,
) -> Result<(usize, Option<Vec<u8>>), OpenError> {
    let take = limit + usize::from(!cur.is_empty());
    let rows = tx.range_limit(T::PlainAccounts, cur, None, take)?;
    let mut n = 0;
    for (k, v) in rows {
        if skip_cursor(cur, &k) {
            continue;
        }
        put_account(tx, &keccak256(&k), &v)?;
        put_preimage(tx, &k, Preimages::All)?;
        n += 1;
        if n == limit {
            return Ok((n, Some(k)));
        }
    }
    Ok((n, None))
}

fn copy_plain_storage(
    tx: &Wr,
    cur: &[u8],
    limit: usize,
) -> Result<(usize, Option<Vec<u8>>), OpenError> {
    let take = limit + usize::from(!cur.is_empty());
    let rows = tx.range_limit(T::PlainStorage, cur, None, take)?;
    let mut n = 0;
    for (k, v) in rows {
        if skip_cursor(cur, &k) {
            continue;
        }
        let (a, s) = k.split_at(k.len().min(20));
        tx.put(
            T::HashedStorages,
            &[keccak256(a).as_slice(), keccak256(s).as_slice()].concat(),
            &v,
        )?;
        put_preimage(tx, a, Preimages::All)?;
        put_preimage(tx, s, Preimages::All)?;
        n += 1;
        if n == limit {
            return Ok((n, Some(k)));
        }
    }
    Ok((n, None))
}

fn rekey_changesets(
    tx: &Wr,
    table: T,
    storage: bool,
    cur: &[u8],
    limit: usize,
) -> Result<(usize, Option<Vec<u8>>), OpenError> {
    let take = limit + usize::from(!cur.is_empty());
    let rows = tx.range_limit(table, cur, None, take)?;
    let fetched = rows.len();
    let mut n = 0;
    let mut last = None;
    for (k, v) in rows {
        if skip_cursor(cur, &k) {
            continue;
        }
        // A row already rewritten by a previous (interrupted) batch has a v2 key length
        // and is left as-is; only a version-1 key is re-keyed. v2 keys interleave with
        // remaining v1 keys (hash vs address after the block), so the cursor still
        // advances over them.
        let v1_len = if storage {
            V1_STORAGE_CS_KEY
        } else {
            V1_ACCOUNT_CS_KEY
        };
        if k.len() == v1_len {
            let (nblk, rest) = k.split_at(8);
            let mut nk = nblk.to_vec();
            if storage {
                let (a, s) = rest.split_at(20);
                nk.extend_from_slice(keccak256(a).as_slice());
                nk.extend_from_slice(keccak256(s).as_slice());
            } else {
                nk.extend_from_slice(keccak256(rest).as_slice());
            }
            tx.del(table, &k)?;
            tx.put(table, &nk, &v)?;
            n += 1;
        }
        last = Some(k);
    }
    if fetched < take {
        Ok((n, None))
    } else {
        Ok((n, last))
    }
}

#[derive(Clone, Copy)]
enum Dead {
    Crashed(KillPoint),
    Failed(Cause),
    /// A check found the in-memory state and the tables disagreeing: a data or logic
    /// fault, not an I/O one, so [`MdbxStore::alive`] reports [`StoreError::Damaged`]. No
    /// same-boot marker: the tables are still at the old head and a restart reopens there.
    Damaged,
}

/// Version tag of a [`T::Witnesses`] row.
const WITNESS_TAG: &[u8] = b"WIT1";

/// Key of [`T::BlockAccessLists`] and [`T::Witnesses`]: `block u64 BE || block hash`.
fn bal_key(n: u64, hash: &B256) -> [u8; 40] {
    let mut k = [0u8; 40];
    k[..8].copy_from_slice(&be(n));
    k[8..].copy_from_slice(hash.as_slice());
    k
}

fn be(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

fn seg_key(s: Segment, n: u64) -> [u8; 9] {
    let mut k = [0u8; 9];
    k[0] = s.id();
    k[1..].copy_from_slice(&be(n));
    k
}

fn le_u64(b: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(..8)?.try_into().ok()?))
}

fn be_u64(b: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(..8)?.try_into().ok()?))
}

/// Account changeset keys: `block || keccak(address)`. Storage changeset keys are [`slotcs::key`].
fn cs_key(n: u64, ha: &B256) -> [u8; 40] {
    let mut k = [0u8; 40];
    k[..8].copy_from_slice(&be(n));
    k[8..].copy_from_slice(ha.as_slice());
    k
}

/// History keys (`--gcmode archive`): the changeset key with the block last,
/// `keccak(address) || block` and `keccak(address) || keccak(slot) || block`.
fn hist_key(ha: &B256, n: u64) -> [u8; 40] {
    let mut k = [0u8; 40];
    k[..32].copy_from_slice(ha.as_slice());
    k[32..].copy_from_slice(&be(n));
    k
}

fn hist_skey(ha: &B256, hs: &B256, n: u64) -> [u8; 72] {
    let mut k = [0u8; 72];
    k[..32].copy_from_slice(ha.as_slice());
    k[32..64].copy_from_slice(hs.as_slice());
    k[64..].copy_from_slice(&be(n));
    k
}

/// The `TxLookup` rows of block `n`'s transactions: `tx_hash(tx) -> n u64 BE || index u32 BE`
/// ([`xone_executor::tx::tx_hash`], the hash JSON-RPC looks a transaction up by).
/// Rows are sorted by key before they are written, so the puts walk the table in key order
/// (`put_ordered`, `MDBX_APPEND` when every key lies above the last row) instead of one
/// random put per transaction. A repeated hash in the same block keeps the
/// later index, as the old one-by-one upserts did.
fn put_tx_lookup(tx: &Wr, n: u64, body: &Body) -> R<()> {
    if body.transactions.is_empty() {
        return Ok(());
    }
    let mut rows: Vec<(alloy_primitives::B256, Vec<u8>)> = body
        .transactions
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            (
                xone_executor::tx::tx_hash(t),
                [&be(n)[..], &i.to_be_bytes()].concat(),
            )
        })
        .collect();
    rows.sort_by_key(|r| r.0);
    let rows: Vec<&(alloy_primitives::B256, Vec<u8>)> = rows
        .iter()
        .enumerate()
        .filter(|(i, r)| rows.get(i + 1).is_none_or(|x| x.0 != r.0))
        .map(|(_, r)| r)
        .collect();
    tx.put_ordered(
        T::TxLookup,
        rows.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )?;
    Ok(())
}

/// The block number a `TxLookup` value names (`n u64 BE || index u32 BE`).
fn tx_lookup_block(v: &[u8]) -> Option<u64> {
    be_u64(v.get(..8)?)
}

/// The `TxLookup` rows of the canonical blocks `from..to` that history pruning takes away. A row is
/// deleted only while it still names that block: a hash that a retained block now carries (the same
/// transaction bytes again) keeps its row. A block whose body is no longer readable is skipped; the
/// repair scan finds its rows by their block number.
fn prune_tx_lookup<D: SegDir>(
    tx: &Wr,
    segs: &Segs<D>,
    from: u64,
    to: u64,
    lim: &mut Lim,
) -> R<u64> {
    for n in from..to {
        if lim.spent() {
            return Ok(n);
        }
        let Some(start) = tx.get(T::SegIdx, &seg_key(Segment::Bodies, n))? else {
            continue;
        };
        let Some(start) = le_u64(&start) else {
            continue;
        };
        let Some(body) = segs
            .read(Segment::Bodies, n, start)
            .ok()
            .and_then(|f| dec_body(&f))
        else {
            continue;
        };
        lim.rows = lim.rows.saturating_sub(body.transactions.len());
        for t in &body.transactions {
            let k = xone_executor::tx::tx_hash(t);
            if tx
                .get(T::TxLookup, k.as_slice())?
                .is_some_and(|v| tx_lookup_block(&v) == Some(n))
            {
                tx.del(T::TxLookup, k.as_slice())?;
            }
        }
    }
    Ok(to.max(from))
}

/// Like [`prune_tx_lookup`] for the log index; the next block still to do.
fn prune_log_index<D: SegDir>(
    tx: &Wr,
    segs: &Segs<D>,
    from: u64,
    to: u64,
    lim: &mut Lim,
) -> R<u64> {
    let mut at = from.min(to);
    while at < to {
        if lim.spent() {
            break;
        }
        let n = at;
        at += 1;
        let Some(start) = tx.get(T::SegIdx, &seg_key(Segment::Receipts, n))? else {
            continue;
        };
        let Some(start) = le_u64(&start) else {
            continue;
        };
        let Some(raw) = segs
            .read(Segment::Receipts, n, start)
            .ok()
            .and_then(|f| dec_receipts(&f))
        else {
            continue;
        };
        lim.rows = lim.rows.saturating_sub(raw.len());
        logindex::del(tx, n, &raw)?;
    }
    logindex::prune_floor(tx, at)?;
    Ok(at)
}

fn del_tx_lookup(tx: &Wr, body: &Body) -> R<()> {
    for t in &body.transactions {
        tx.del(T::TxLookup, xone_executor::tx::tx_hash(t).as_slice())?;
    }
    Ok(())
}

fn hashed_skey(ha: &B256, hs: &B256) -> [u8; 64] {
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(ha.as_slice());
    k[32..].copy_from_slice(hs.as_slice());
    k
}

type R<V> = Result<V, MdbxError>;

fn put_account(tx: &Wr, ha: &B256, rlp: &[u8]) -> R<()> {
    tx.put(T::HashedAccounts, ha.as_slice(), rlp)
}

fn del_account(tx: &Wr, ha: &B256) -> R<()> {
    tx.del(T::HashedAccounts, ha.as_slice())
}

fn put_slot(tx: &Wr, ha: &B256, hs: &B256, v: &[u8]) -> R<()> {
    tx.put(T::HashedStorages, &hashed_skey(ha, hs), v)
}

fn del_slot(tx: &Wr, ha: &B256, hs: &B256) -> R<()> {
    tx.del(T::HashedStorages, &hashed_skey(ha, hs))
}

/// Keeps what execution knows: the address and the slot behind a hash. Never read back for
/// consensus; only to show an address (export, dump) and to serve xpre/1.
/// A total-difficulty row: big-endian without leading zeros.
fn put_td(tx: &Wr, n: u64, td: U256) -> R<()> {
    let b = td.to_be_bytes::<32>();
    let z = b.iter().take_while(|x| **x == 0).count().min(31);
    tx.put(T::TotalDifficulty, &be(n), &b[z..])
}

fn put_preimage(tx: &Wr, pre: &[u8], keep: Preimages) -> R<()> {
    // required: keep address preimages only (20 bytes). Slot preimages are 32 bytes.
    if keep == Preimages::Required && pre.len() != 20 {
        return Ok(());
    }
    tx.put(T::Preimages, keccak256(pre).as_slice(), pre)
}

/// Rows copied at a time by a paged scan (`xone_db::mdbx::Tx::scan_pages`).
const SCAN_PAGE: usize = 1024;

// Writes the diff of block `n` into the state tables and its changeset (whole prior records) into
// the changeset tables: the same semantics as `StateDiff::apply`, over the tables. `archive`: the
// same prior records go into the history tables, keyed by state key first.

/// A `SelectiveReceipts` row in format 1: `0xff || block hash || tx hash || log offset u64 BE ||
/// receipt`. The old format is the bare receipt, which never starts with `0xff` (a list prefix
/// of that size is 2^64 bytes).
const SELECTIVE_V1: u8 = 0xff;

fn enc_selective(block: B256, tx: B256, log_offset: u64, receipt: &[u8]) -> Vec<u8> {
    let mut v = vec![SELECTIVE_V1];
    v.extend_from_slice(block.as_slice());
    v.extend_from_slice(tx.as_slice());
    v.extend_from_slice(&log_offset.to_be_bytes());
    v.extend_from_slice(receipt);
    v
}

fn dec_selective(tx_index: u64, v: &[u8]) -> Option<SelectiveReceipt> {
    let v = v.strip_prefix(&[SELECTIVE_V1])?;
    Some(SelectiveReceipt {
        block: B256::from_slice(v.get(..32)?),
        tx_index,
        tx_hash: B256::from_slice(v.get(32..64)?),
        log_offset: u64::from_be_bytes(v.get(64..72)?.try_into().ok()?),
        receipt: Bytes::copy_from_slice(v.get(72..)?),
    })
}

fn encode_receipt_keep(k: &ReceiptKeep) -> Vec<u8> {
    // v1 has no windows; v2 appends them after the address list
    let mut v = vec![if k.windows.is_empty() { 1u8 } else { 2u8 }];
    v.extend_from_slice(&k.full_from.to_be_bytes());
    v.extend_from_slice(&k.selective_from.unwrap_or(u64::MAX).to_be_bytes());
    let n = u16::try_from(k.addresses.len()).unwrap_or(u16::MAX);
    v.extend_from_slice(&n.to_be_bytes());
    for a in k.addresses.iter().take(usize::from(n)) {
        v.extend_from_slice(a.as_slice());
    }
    if !k.windows.is_empty() {
        v.extend_from_slice(
            &u16::try_from(k.windows.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        for (a, w) in k.windows.iter().take(usize::from(u16::MAX)) {
            let (tag, arg) = match w.window {
                Window::Full => (0u8, 0),
                Window::Distance(n) => (1, n),
                Window::Before(n) => (2, n),
            };
            v.extend_from_slice(a.as_slice());
            v.push(tag);
            v.extend_from_slice(&arg.to_be_bytes());
            v.extend_from_slice(&w.floor.to_be_bytes());
        }
    }
    v
}

fn decode_receipt_keep(b: &[u8]) -> Option<ReceiptKeep> {
    if b.len() < 19 || !matches!(b[0], 1 | 2) {
        return None;
    }
    let full_from = u64::from_be_bytes(b[1..9].try_into().ok()?);
    let sel = u64::from_be_bytes(b[9..17].try_into().ok()?);
    let n = usize::from(u16::from_be_bytes(b[17..19].try_into().ok()?));
    let end = 19 + n * 20;
    if b.len() < end || (b[0] == 1 && b.len() != end) {
        return None;
    }
    let mut addresses = std::collections::BTreeSet::new();
    for i in 0..n {
        let o = 19 + i * 20;
        addresses.insert(alloy_primitives::Address::from_slice(&b[o..o + 20]));
    }
    let mut windows = std::collections::BTreeMap::new();
    if b[0] == 2 {
        let m = usize::from(u16::from_be_bytes(b.get(end..end + 2)?.try_into().ok()?));
        if b.len() != end + 2 + m * 37 {
            return None;
        }
        for i in 0..m {
            let o = end + 2 + i * 37;
            let arg = u64::from_be_bytes(b[o + 21..o + 29].try_into().ok()?);
            let window = match b[o + 20] {
                0 => Window::Full,
                1 => Window::Distance(arg),
                2 => Window::Before(arg),
                _ => return None,
            };
            windows.insert(
                alloy_primitives::Address::from_slice(&b[o..o + 20]),
                AddrWindow {
                    window,
                    floor: u64::from_be_bytes(b[o + 29..o + 37].try_into().ok()?),
                },
            );
        }
    }
    Some(ReceiptKeep {
        addresses,
        windows,
        full_from,
        selective_from: (sel != u64::MAX).then_some(sel),
    })
}

// Writes the diff of block `n` into the state tables and its changeset (whole prior
// records) into the changeset tables: the same semantics as `StateDiff::apply`, over
// the tables. `archive`: the same prior records go into the history tables, keyed by
// state key first. Rows of each table are collected and written in key order with
// `put_ordered`, the same pattern as `put_tx_lookup`.

#[allow(
    clippy::too_many_arguments,
    reason = "one changeset row per call; a context struct would be a redesign"
)]
fn record_slot_cs(
    n: u64,
    archive: bool,
    index: bool,
    ha: &B256,
    hs: &B256,
    prior: Vec<u8>,
    storage_cs: &mut BTreeMap<[u8; slotcs::KEY_LEN], Vec<u8>>,
    storage_hist: &mut BTreeMap<[u8; 72], Vec<u8>>,
    storage_histidx: &mut Vec<[u8; 64]>,
    recorded: &mut std::collections::BTreeSet<(B256, B256)>,
) {
    if archive {
        if index {
            storage_histidx.push(hashed_skey(ha, hs));
        } else {
            storage_hist.insert(hist_skey(ha, hs, n), prior.clone());
        }
    }
    storage_cs.insert(slotcs::key(n, ha, hs), prior);
    recorded.insert((*ha, *hs));
}

#[cfg(test)]
fn write_diff(tx: &Wr, n: u64, d: &StateDiff, archive: bool, keep: Preimages) -> R<()> {
    write_diff_keys(tx, n, d, &d.key_hashes(), &BTreeMap::new(), archive, keep).map(drop)
}

fn write_diff_keys(
    tx: &Wr,
    n: u64,
    d: &StateDiff,
    keys: &KeyHashes,
    roots: &BTreeMap<B256, B256>,
    archive: bool,
    keep: Preimages,
) -> R<ChangeSet> {
    let index = archive && histidx::published_tx(tx);
    let ha_of = |a: &Address| keys.address.get(a).copied().unwrap_or_else(|| keccak256(a));
    let hs_of = |s: &B256| keys.slot.get(s).copied().unwrap_or_else(|| keccak256(s));

    let mut account_cs = BTreeMap::<[u8; 40], Vec<u8>>::new();
    let mut account_hist = BTreeMap::<[u8; 40], Vec<u8>>::new();
    let mut account_histidx: Vec<[u8; 32]> = Vec::new();
    let mut storage_cs = BTreeMap::<[u8; slotcs::KEY_LEN], Vec<u8>>::new();
    let mut storage_hist = BTreeMap::<[u8; 72], Vec<u8>>::new();
    let mut storage_histidx: Vec<[u8; 64]> = Vec::new();
    let mut hashed_accounts_put = BTreeMap::<[u8; 32], Vec<u8>>::new();
    let mut hashed_accounts_del: Vec<[u8; 32]> = Vec::new();
    let mut hashed_storage_put = BTreeMap::<[u8; 64], Vec<u8>>::new();
    let mut hashed_storage_del: Vec<[u8; 64]> = Vec::new();
    let mut preimages = BTreeMap::<[u8; 32], Vec<u8>>::new();
    let mut slot_cs_recorded = std::collections::BTreeSet::<(B256, B256)>::new();

    let take_preimage = |hash: B256, pre: &[u8], out: &mut BTreeMap<[u8; 32], Vec<u8>>| {
        if keep == Preimages::Required && pre.len() != 20 {
            return;
        }
        out.insert(hash.0, pre.to_vec());
    };

    for (a, new) in &d.accounts {
        let ha = ha_of(a);
        let prior = match tx.get(T::HashedAccounts, ha.as_slice())? {
            None => vec![0],
            Some(r) => [&[1][..], &r].concat(),
        };
        if archive {
            if index {
                account_histidx.push(ha.0);
            } else {
                account_hist.insert(hist_key(&ha, n), prior.clone());
            }
        }
        account_cs.insert(cs_key(n, &ha), prior);
        if new.is_none() || d.wiped.contains(a) {
            // collect first, then delete after every prior is read: a recreate may put
            // a slot this wipe removed, and the storage loop still needs the old value
            tx.scan_prefix(T::HashedStorages, ha.as_slice(), SCAN_PAGE, |k, v| {
                let hs = B256::from_slice(&k[32..]);
                record_slot_cs(
                    n,
                    archive,
                    index,
                    &ha,
                    &hs,
                    enc_slot_value(U256::from_be_slice(v)),
                    &mut storage_cs,
                    &mut storage_hist,
                    &mut storage_histidx,
                    &mut slot_cs_recorded,
                );
                hashed_storage_del.push(k.try_into().map_err(|_| MdbxError::corrupted())?);
                Ok(())
            })?;
        }
        if new.is_some() {
            take_preimage(ha, a.as_slice(), &mut preimages);
        }
    }
    for ((a, s), v) in &d.storage {
        if matches!(d.accounts.get(a), Some(None)) {
            continue;
        }
        let (ha, hs) = (ha_of(a), hs_of(s));
        let prior = tx
            .get(T::HashedStorages, &hashed_skey(&ha, &hs))?
            .unwrap_or_else(|| vec![0; 32]);
        if !d.wiped.contains(a) || !slot_cs_recorded.contains(&(ha, hs)) {
            record_slot_cs(
                n,
                archive,
                index,
                &ha,
                &hs,
                enc_slot_value(U256::from_be_slice(&prior)),
                &mut storage_cs,
                &mut storage_hist,
                &mut storage_histidx,
                &mut slot_cs_recorded,
            );
        }
        if v.is_zero() {
            hashed_storage_del.push(hashed_skey(&ha, &hs));
        } else {
            hashed_storage_put.insert(hashed_skey(&ha, &hs), v.to_be_bytes::<32>().to_vec());
            take_preimage(ha, a.as_slice(), &mut preimages);
            take_preimage(hs, s.as_slice(), &mut preimages);
        }
    }
    for (a, new) in &d.accounts {
        let ha = ha_of(a);
        match new {
            Some(x) => {
                // the row keeps the trie's storage root, not the one the executor read
                let rlp = match roots.get(&ha) {
                    Some(r) if *r != x.storage_root => xone_state::Account {
                        storage_root: *r,
                        ..x.clone()
                    }
                    .rlp(),
                    _ => x.rlp(),
                };
                hashed_accounts_put.insert(ha.0, rlp);
            }
            None => hashed_accounts_del.push(ha.0),
        }
    }
    // an account whose slots changed but that the diff does not list (an XDC system write)
    // gets its row rewritten with the new root, and a changeset row so an unwind restores it
    let listed: std::collections::BTreeSet<B256> = d.accounts.keys().map(ha_of).collect();
    for (ha, r) in roots {
        if listed.contains(ha) {
            continue;
        }
        let Some(row) = tx.get(T::HashedAccounts, ha.as_slice())? else {
            continue;
        };
        let Some(mut acc) = codec::dec_account(&row) else {
            continue;
        };
        if acc.storage_root == *r {
            continue;
        }
        let prior = [&[1][..], &row].concat();
        if archive {
            if index {
                account_histidx.push(ha.0);
            } else {
                account_hist.insert(hist_key(ha, n), prior.clone());
            }
        }
        account_cs.insert(cs_key(n, ha), prior);
        acc.storage_root = *r;
        hashed_accounts_put.insert(ha.0, acc.rlp());
    }

    tx.put_ordered(
        T::AccountChangeSets,
        account_cs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )?;
    tx.put_ordered(
        slotcs::TABLE,
        storage_cs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )?;
    if archive && !index {
        tx.put_ordered(
            T::AccountHistory,
            account_hist
                .iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice())),
        )?;
        tx.put_ordered(
            T::StorageHistory,
            storage_hist
                .iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice())),
        )?;
    }
    account_histidx.sort();
    for p in account_histidx {
        histidx::append_height(tx, T::AccountHistIdx, &p, n)?;
    }
    storage_histidx.sort();
    for p in storage_histidx {
        histidx::append_height(tx, T::StorageHistIdx, &p, n)?;
    }

    hashed_storage_del.sort();
    hashed_storage_del.dedup();
    for k in &hashed_storage_del {
        if !hashed_storage_put.contains_key(k) {
            tx.del(T::HashedStorages, k)?;
        }
    }
    tx.put_ordered(
        T::HashedStorages,
        hashed_storage_put
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice())),
    )?;
    hashed_accounts_del.sort();
    hashed_accounts_del.dedup();
    for k in &hashed_accounts_del {
        tx.del(T::HashedAccounts, k)?;
    }
    tx.put_ordered(
        T::HashedAccounts,
        hashed_accounts_put
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice())),
    )?;
    tx.put_ordered(
        T::Preimages,
        preimages.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )?;
    // the changeset the rows above hold, from the staged rows: no second read of the priors
    changeset_rows(
        account_cs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        storage_cs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )
    .ok_or_else(MdbxError::corrupted)
}

/// What [`revert_block`] decoded from the changeset rows of one block and applied to the flat
/// tables. The unwind compares it with the changeset the state model holds (the normalised check).
#[derive(Debug, Default, PartialEq, Eq)]
struct Reverted {
    accounts: BTreeMap<B256, Option<Account>>,
    storage: BTreeMap<(B256, B256), U256>,
}

fn revert_block(tx: &Wr, k: u64) -> R<Reverted> {
    let mut done = Reverted::default();
    for (key, val) in tx.prefix(T::AccountChangeSets, &be(k))? {
        let ha = B256::from_slice(&key[8..40]);
        match val.split_first() {
            Some((1, rlp)) => {
                done.accounts
                    .insert(ha, Some(dec_account(rlp).ok_or_else(MdbxError::corrupted)?));
                put_account(tx, &ha, rlp)?
            }
            _ => {
                done.accounts.insert(ha, None);
                del_account(tx, &ha)?
            }
        }
        tx.del(T::AccountChangeSets, &key)?;
        tx.del(T::AccountHistory, &hist_key(&ha, k))?;
        histidx::remove_height(tx, T::AccountHistIdx, ha.as_slice(), k)?;
    }
    for (key, val) in tx.prefix(slotcs::TABLE, &be(k))? {
        // a key of another length is a damaged row: refuse it instead of slicing past its end
        let (_, ha, hs) = slotcs::split(&key).ok_or_else(MdbxError::corrupted)?;
        let slot = slotcs::prior(&val).ok_or_else(MdbxError::corrupted)?;
        done.storage.insert((ha, hs), slot);
        if slot.is_zero() {
            del_slot(tx, &ha, &hs)?;
        } else {
            put_slot(tx, &ha, &hs, &slot.to_be_bytes::<32>())?;
        }
        tx.del(slotcs::TABLE, &key)?;
        tx.del(T::StorageHistory, &hist_skey(&ha, &hs, k))?;
        histidx::remove_height(tx, T::StorageHistIdx, &hist_skey(&ha, &hs, 0)[..64], k)?;
    }
    Ok(done)
}

/// One difference between the reverted rows and the model's changeset, with the raw values
/// from both sides (before any normalisation). `normalised` is set when the two sides differ
/// only by a nil value (a zero slot, an absent account) versus a missing key.
struct SideDiff {
    text: String,
    normalised: bool,
}

/// Every key at which `rows` and `model` differ. A nil value (`is_nil`) and a missing key are
/// a normalisation-only difference; any other disagreement is a real mismatch. The text always
/// carries the raw values (`absent` when a side has no key).
fn map_diffs<K: Ord + std::fmt::Debug, V: PartialEq + std::fmt::Debug>(
    rows: &BTreeMap<K, V>,
    model: &BTreeMap<K, V>,
    is_nil: impl Fn(&V) -> bool,
) -> Vec<SideDiff> {
    let show = |v: Option<&V>| match v {
        Some(v) => format!("{v:?}"),
        None => "absent".into(),
    };
    let mut out = Vec::new();
    let mut keys: Vec<&K> = rows.keys().chain(model.keys()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        let rv = rows.get(k);
        let mv = model.get(k);
        let (how, normalised) = match (rv, mv) {
            (Some(v), Some(w)) if v == w => continue,
            (Some(v), None) if is_nil(v) => ("only in the reverted rows", true),
            (None, Some(w)) if is_nil(w) => ("only in the model", true),
            (Some(_), None) => ("only in the reverted rows", false),
            (None, Some(_)) => ("only in the model", false),
            (Some(_), Some(_)) => ("differs", false),
            (None, None) => continue,
        };
        out.push(SideDiff {
            text: format!("{k:?} {how}: reverted={} model={}", show(rv), show(mv)),
            normalised,
        });
    }
    out
}

/// Process-wide counts of the normalised unwind checks. Read by the metrics as
/// `xone_db_unwind_check_mismatches_total` and `xone_db_unwind_check_normalised_total`.
pub mod unwind_check {
    use std::sync::atomic::{AtomicU64, Ordering};

    static MISMATCHES: AtomicU64 = AtomicU64::new(0);
    static NORMALISED: AtomicU64 = AtomicU64::new(0);

    pub(super) fn record_mismatch() {
        MISMATCHES.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_normalised() {
        NORMALISED.fetch_add(1, Ordering::Relaxed);
    }

    /// Unwinds with a real mismatch (not only a nil-versus-missing difference) since start.
    pub fn mismatches() -> u64 {
        MISMATCHES.load(Ordering::Relaxed)
    }

    /// Unwinds whose only differences, or some of whose differences, were hidden by treating a
    /// nil value as a missing key.
    pub fn normalised() -> u64 {
        NORMALISED.load(Ordering::Relaxed)
    }
}

/// Result of [`check_reverted`]: real mismatches and differences that only the nil-versus-missing
/// normalisation hides. Both are logged and counted; neither stops the node.
#[derive(Debug, Default, PartialEq, Eq)]
struct RevertCheck {
    mismatches: Vec<String>,
    normalised: Vec<String>,
}

/// B-4: the rows [`revert_block`] decoded and applied for each dropped block should be the
/// changeset the state model holds for that block. The model's changesets come from the block's
/// execution (memory state) or from `changeset_of` at commit or open (disk state); `revert_block`
/// walks and deletes the rows itself, so this is an independent check of that walk. `reverted` is
/// in the order of the unwind, newest block first; `model` is [`StateProvider::changesets_above`].
///
/// A zero slot and an absent slot, and an absent account and a missing one, are treated as the
/// same change for the real-mismatch list, because the two sides write a wipe, a re-creation or
/// a zero prior in different shapes. Those pairs are still recorded in [`RevertCheck::normalised`]
/// so a masked case is visible. A block-count or block-order disagreement is a real mismatch and
/// stays log-only, like the others. It becomes a stop only after the two sides are shown to
/// match on every fixture block and on the real-traffic import.
fn check_reverted(model: &[(u64, Arc<ChangeSet>)], reverted: &[(u64, Reverted)]) -> RevertCheck {
    let mut out = RevertCheck::default();
    if model.len() != reverted.len() {
        out.mismatches.push(format!(
            "the model holds {} changesets above the target, {} blocks were reverted",
            model.len(),
            reverted.len()
        ));
        return out;
    }
    for ((n, cs), (k, r)) in model.iter().zip(reverted) {
        if n != k {
            out.mismatches.push(format!(
                "the model's block {n} is not the reverted block {k}"
            ));
            continue;
        }
        let mut push = |kind: &str, diffs: Vec<SideDiff>| {
            for d in diffs {
                let line = format!("block {k} {kind}: {}", d.text);
                if d.normalised {
                    out.normalised.push(line);
                } else {
                    out.mismatches.push(line);
                }
            }
        };
        push(
            "storage changeset",
            map_diffs(&r.storage, &cs.storage, U256::is_zero),
        );
        push(
            "account changeset",
            map_diffs(&r.accounts, &cs.accounts, Option::is_none),
        );
    }
    out
}

/// The per-block changeset rows, read for the blocks that the state
/// provider no longer holds in memory (older than [`xone_state::HOT_BLOCKS`]).
struct ChangeRows(Arc<Env>);

impl ChangeRows {
    /// Whether the rows of block `number` are kept: `prune_parts` deletes the rows below the body
    /// and receipt floors of a non-archive store; a block under them has no rows, which is not an
    /// empty changeset. `None` when the store cannot be read.
    fn kept(rd: &Rd, number: u64) -> Option<bool> {
        if rd.get(T::Meta, GCMODE_KEY).ok()?.as_deref() == Some(b"archive") {
            return Some(true);
        }
        let m = Manifest::decode(&rd.get(T::Meta, MANIFEST_KEY).ok()??).ok()?;
        let below = rd
            .get(T::Meta, PRUNE_CS_BELOW_KEY)
            .ok()?
            .and_then(|b| be_u64(&b));
        let floor = m.entries[1].first_block.min(m.entries[2].first_block);
        Some(number >= floor.max(below.unwrap_or(0)))
    }

    /// One read transaction for a point scan of `blocks` (ascending): the lowest is kept and the
    /// highest is still the canonical block `top`, so every row read is of the blocks the view
    /// was opened over.
    fn scan_tx(&self, blocks: &[u64], top: B256) -> Result<Rd<'_>, Missing> {
        let rd = self.0.read().map_err(|_| Missing::ReadFailed)?;
        let (Some(&lo), Some(&hi)) = (blocks.first(), blocks.last()) else {
            return Ok(rd);
        };
        if Self::kept(&rd, lo) != Some(true) {
            return Err(Missing::ReadFailed);
        }
        match rd.get(T::CanonicalHeaders, &be(hi)) {
            Ok(Some(h)) if h.as_slice() == top.as_slice() => Ok(rd),
            _ => Err(Missing::ReadFailed),
        }
    }
}

impl ChangeSetSource for ChangeRows {
    fn changeset(&self, number: u64) -> Option<ChangeSet> {
        let rd = self.0.read().ok()?;
        if !Self::kept(&rd, number)? {
            return None;
        }
        changeset_of(&rd, number).ok()
    }

    fn readable(&self, number: u64) -> bool {
        self.0
            .read()
            .ok()
            .and_then(|rd| Self::kept(&rd, number))
            .unwrap_or(false)
    }

    /// One `AccountChangeSets` point read a block, in one read transaction.
    fn first_account_prior(
        &self,
        blocks: &[u64],
        top: B256,
        ha: B256,
    ) -> Result<Option<Option<Account>>, Missing> {
        let rd = self.scan_tx(blocks, top)?;
        for n in blocks {
            let row = rd
                .get(T::AccountChangeSets, &cs_key(*n, &ha))
                .map_err(|_| Missing::ReadFailed)?;
            if let Some(val) = row {
                // the same decoding as `changeset_rows`
                return match val.split_first() {
                    Some((1, rlp)) => dec_account(rlp).map(Some).ok_or(Missing::ReadFailed),
                    _ => Ok(None),
                }
                .map(Some);
            }
        }
        Ok(None)
    }

    /// The rows of every block of `blocks` by cursor walks of the changeset tables, the first row
    /// of a key kept and the later ones not decoded. A long run is cut into runs walked
    /// on scoped threads, each in its own read transaction that checks the run's lowest block is
    /// kept and `top` is still canonical (so every snapshot has the same blocks below `top`); the
    /// older run's rows win.
    fn merged(&self, blocks: &[u64], top: B256) -> Result<ChangeSet, Missing> {
        let (Some(&lo), Some(&hi)) = (blocks.first(), blocks.last()) else {
            return Ok(ChangeSet::default());
        };
        // a walk reads every block in [lo, hi]: only a run of consecutive blocks is asked so
        let len = (hi - lo).checked_add(1).ok_or(Missing::ReadFailed)?;
        if u64::try_from(blocks.len()).ok() != Some(len) {
            return Err(Missing::ReadFailed);
        }
        let runs = xone_primitives::cpus::cpus()
            .min(MERGE_THREADS)
            .min(usize::try_from(len / MERGE_RUN_BLOCKS).unwrap_or(usize::MAX))
            .max(1);
        let per = len.div_ceil(u64::try_from(runs).unwrap_or(1));
        let walk = |from: u64| -> Result<RunRows, Missing> {
            let to = from.saturating_add(per - 1).min(hi);
            let rd = self.scan_tx(&[from, hi], top)?;
            merged_rows(&rd, from, to).ok_or(Missing::ReadFailed)
        };
        let starts: Vec<u64> = (lo..=hi)
            .step_by(usize::try_from(per).unwrap_or(usize::MAX))
            .collect();
        let mut parts = match starts.as_slice() {
            [one] => vec![walk(*one)?],
            _ => std::thread::scope(|s| {
                let hs: Vec<_> = starts.iter().map(|f| s.spawn(move || walk(*f))).collect();
                hs.into_iter()
                    .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                    .collect::<Result<Vec<_>, _>>()
            })?,
        }
        .into_iter();
        // one run at least: `starts` begins with `lo`
        let Some((mut accounts, mut storage)) = parts.next() else {
            return Err(Missing::ReadFailed);
        };
        for (a, st) in parts {
            for (k, v) in a {
                accounts.entry(k).or_insert(v);
            }
            for (k, v) in st {
                storage.entry(k).or_insert(v);
            }
        }
        Ok(ChangeSet {
            accounts: accounts.into_iter().collect(),
            storage: storage
                .into_iter()
                .map(|(k, v)| ((B256::from_slice(&k[..32]), B256::from_slice(&k[32..])), v))
                .collect(),
            wiped: Default::default(),
        })
    }

    /// One storage changeset point read a block, in one read transaction. A wipe writes
    /// the prior of every slot it clears, so the first row is the slot's value.
    fn first_slot_prior(
        &self,
        blocks: &[u64],
        top: B256,
        ha: B256,
        hs: B256,
    ) -> Result<Option<U256>, Missing> {
        let rd = self.scan_tx(blocks, top)?;
        for n in blocks {
            let row = rd
                .get(slotcs::TABLE, &slotcs::key(*n, &ha, &hs))
                .map_err(|_| Missing::ReadFailed)?;
            if let Some(val) = row {
                return slotcs::prior(&val).map(Some).ok_or(Missing::ReadFailed);
            }
        }
        Ok(None)
    }
}

fn changeset_of(rd: &Rd, k: u64) -> Result<ChangeSet, StoreError> {
    let bad = || StoreError::Damaged(format!("changeset of block {k}"));
    let accounts = rd.prefix(T::AccountChangeSets, &be(k)).map_err(|_| bad())?;
    let storage = rd.prefix(slotcs::TABLE, &be(k)).map_err(|_| bad())?;
    changeset_rows(
        accounts.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        storage.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )
    .ok_or_else(bad)
}

/// Most threads [`ChangeRows::merged`] walks on, and the fewest blocks a thread walks.
const MERGE_THREADS: usize = 4;
const MERGE_RUN_BLOCKS: u64 = 256;

/// The merged rows of a run of blocks: account priors, and slot priors keyed by the row key
/// without its block (address hash then slot hash).
type RunRows = (
    alloy_primitives::map::B256Map<Option<Account>>,
    alloy_primitives::map::FbMap<64, U256>,
);

/// The changeset rows of blocks `lo..=hi` merged: the first (oldest) row of a key wins, with the
/// decoding of [`changeset_rows`]. `None` on a row that does not decode or a failed read.
fn merged_rows(rd: &Rd, lo: u64, hi: u64) -> Option<RunRows> {
    use alloy_primitives::map::{B256Map, FbMap};
    const PAGE: usize = 1 << 16;
    let from = be(lo);
    let to = hi.checked_add(1).map(be);
    let mut bad = false;
    let mut accounts: B256Map<Option<Account>> = B256Map::default();
    rd.scan_pages(
        T::AccountChangeSets,
        &from,
        to.as_ref().map(|t| &t[..]),
        PAGE,
        |key, val| {
            let Some(ha) = key.get(8..40).map(B256::from_slice) else {
                bad = true;
                return Ok(());
            };
            if let std::collections::hash_map::Entry::Vacant(e) = accounts.entry(ha) {
                match val.split_first() {
                    Some((1, rlp)) => match dec_account(rlp) {
                        Some(a) => {
                            e.insert(Some(a));
                        }
                        None => bad = true,
                    },
                    _ => {
                        e.insert(None);
                    }
                }
            }
            Ok(())
        },
    )
    .ok()?;
    let mut storage: FbMap<64, U256> = FbMap::default();
    rd.scan_pages(
        slotcs::TABLE,
        &from,
        to.as_ref().map(|t| &t[..]),
        PAGE,
        |key, val| {
            match (key.get(8..).filter(|k| k.len() == 64), slotcs::prior(val)) {
                (Some(k), Some(v)) => {
                    storage
                        .entry(alloy_primitives::FixedBytes::from_slice(k))
                        .or_insert(v);
                }
                _ => bad = true,
            }
            Ok(())
        },
    )
    .ok()?;
    (!bad).then_some((accounts, storage))
}

/// A block's [`ChangeSet`] from its `AccountChangeSets` and `StorageChangeSets` rows.
fn changeset_rows<'a>(
    accounts: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    storage: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Option<ChangeSet> {
    let mut cs = ChangeSet::default();
    for (key, val) in accounts {
        let acc = match val.split_first() {
            Some((1, rlp)) => Some(dec_account(rlp)?),
            _ => None,
        };
        cs.accounts.insert(B256::from_slice(key.get(8..40)?), acc);
    }
    for (key, val) in storage {
        let (_, a, s) = slotcs::split(key)?;
        // the same decoding as revert_block: a value over 32 bytes is damage, not a panic
        cs.storage.insert((a, s), slotcs::prior(val)?);
    }
    Some(cs)
}

use xone_state::provider::PROOF_UNDO_ROWS;

/// The account proof of `address` and its `slots` over the trie rows that `row` gives by full key.
fn prove_rows(
    state_root: B256,
    address: alloy_primitives::Address,
    slots: &[B256],
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<xone_state::trie::AccountProof, StoreError> {
    use xone_state::mpt::{ACCOUNT_PREFIX, STORAGE_PREFIX};
    let damaged = |e: String| StoreError::Damaged(e);
    let ha = alloy_primitives::keccak256(address);
    let row = |prefix: &[u8], nibs: &[u8]| row(&xone_state::pathpack::pack_key_nibs(prefix, nibs));
    let (account_proof, leaf) =
        xone_state::rowproof::prove_from_rows(state_root, ha, &|n| row(&[ACCOUNT_PREFIX], n))
            .map_err(|e| damaged(format!("account trie: {e}")))?;
    let account = leaf
        .map(|v| {
            <xone_state::Account as alloy_rlp::Decodable>::decode(&mut v.as_slice())
                .map_err(|e| damaged(format!("account leaf: {e}")))
        })
        .transpose()?;
    let storage_root = account
        .as_ref()
        .map_or(alloy_trie::EMPTY_ROOT_HASH, |a| a.storage_root);
    let mut prefix = vec![STORAGE_PREFIX];
    prefix.extend_from_slice(ha.as_slice());
    let mut storage = Vec::with_capacity(slots.len());
    for slot in slots {
        let (proof, leaf) = xone_state::rowproof::prove_from_rows(
            storage_root,
            alloy_primitives::keccak256(slot),
            &|n| row(&prefix, n),
        )
        .map_err(|e| damaged(format!("storage trie: {e}")))?;
        let value = match leaf {
            Some(v) => <U256 as alloy_rlp::Decodable>::decode(&mut v.as_slice())
                .map_err(|e| damaged(format!("storage leaf: {e}")))?,
            None => U256::ZERO,
        };
        storage.push((*slot, value, proof));
    }
    Ok(xone_state::trie::AccountProof {
        account,
        account_proof,
        storage_root,
        storage,
    })
}

/// [`xone_state::trie::StateView::collapse_nodes`] over the trie rows that `row` gives by full
/// key: the proofs of the nearest surviving neighbours of every key in `gone`.
fn collapse_rows(
    state_root: B256,
    gone: &xone_state::trie::Gone,
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<Bytes>, StoreError> {
    use alloy_primitives::keccak256;
    use std::collections::BTreeSet;
    use xone_state::mpt::{ACCOUNT_PREFIX, STORAGE_PREFIX};
    use xone_state::rowproof::{neighbours_from_rows, prove_from_rows};
    let damaged = |e: String| StoreError::Damaged(e);
    let mut out = Vec::new();
    let mut walk = |root: B256, gone: BTreeSet<B256>, prefix: &[u8]| {
        let row = |n: &[u8]| row(&xone_state::pathpack::pack_key_nibs(prefix, n));
        let mut keys = BTreeSet::new();
        for k in &gone {
            keys.extend(
                neighbours_from_rows(root, *k, &|x| gone.contains(x), &row)
                    .map_err(|e| damaged(format!("neighbour walk: {e}")))?,
            );
        }
        for k in keys {
            let (proof, _) =
                prove_from_rows(root, k, &row).map_err(|e| damaged(format!("neighbour: {e}")))?;
            out.extend(proof);
        }
        Ok::<_, StoreError>(())
    };
    walk(
        state_root,
        gone.accounts.iter().map(keccak256).collect(),
        &[ACCOUNT_PREFIX],
    )?;
    for (a, slots) in &gone.slots {
        let storage_root = prove_rows(state_root, *a, &[], row)?.storage_root;
        let mut prefix = vec![STORAGE_PREFIX];
        prefix.extend_from_slice(keccak256(a).as_slice());
        walk(storage_root, slots.iter().map(keccak256).collect(), &prefix)?;
    }
    Ok(out)
}

/// The rows of `TrieNodes` and the `trieroot` marker.
pub type TrieRows = (Vec<(Vec<u8>, Vec<u8>)>, Option<Vec<u8>>);

pub struct MdbxStore<D: SegDir> {
    env: Arc<Env>,
    segs: Segs<D>,
    cfg: Config,
    path: PathBuf,
    generation: u64,
    manifest: Option<Manifest>,
    head: (u64, B256),
    committed: Option<Link>,
    /// The verified anchor manifest of a datadir bootstrapped from a snapshot.
    anchor: Option<Bytes>,
    /// Oldest openable block: rows of blocks at or below it have no changeset.
    base: u64,
    /// `--gcmode archive`: the `gcmode` row of `Meta`.
    archive: bool,
    state: StateProvider<Flat>,
    side: HashMap<B256, Record>,
    stateless: HashMap<B256, Block>,
    degraded: Option<Cause>,
    reconciling: bool,
    /// Rows and time one [`Store::prune_parts`] call may spend on index rows; `None`: all.
    prune_budget: Option<(usize, std::time::Duration)>,
    dead: Option<Dead>,
    /// A fired `Probe::IoCommitted`: the commit in flight is applied before the error is returned.
    committed_on_error: bool,
    /// Group commit: the first block whose commit is not steady yet, and when MDBX was last made steady.
    deferred: Option<u64>,
    steady_at: std::time::Instant,
    /// Group commit, Ethereum chains: a write transaction outside a block commit (the contract
    /// code of a block, its consensus rows) joins the deferred group instead of making MDBX steady,
    /// and the steady point moves to the start of the next block commit, so it covers a block and
    /// the rows written after it together ([`Self::set_defer_side_writes`]).
    defer_side: bool,
    /// Runtime promotion from group commit to per-block sync.
    sync_each_fallback: bool,
    /// [`Self::set_batch`]: the most blocks and bytes one MDBX write transaction takes during
    /// catch-up; `None`: one transaction per block.
    batch: Option<BatchLimits>,
    /// Blocks in the open batch of the environment.
    batched: u64,
    /// Per-transaction diffs to write with the next matching [`Self::commit_block`].
    pending_tx_state: std::sync::Mutex<Option<(u64, Vec<StateDiff>)>>,
    /// The block access list to write with the next matching [`Self::commit_block`].
    pending_bal: std::sync::Mutex<Option<(u64, B256, Bytes)>>,
    /// [`Self::set_defer_index`].
    defer_idx: bool,
    /// The `idx_deferred` row, [`NO_DEFER`] when absent.
    idx_from: std::sync::atomic::AtomicU64,
    /// The `logindex_rebuild` row, [`NO_DEFER`] when absent.
    log_from: std::sync::atomic::AtomicU64,
    /// Whole-state copies [`Store::state_rows`] has made on this store (read by tests).
    state_copies: std::sync::atomic::AtomicU64,
}

impl<D: SegDir> MdbxStore<D> {
    /// Whole-state copies [`Store::state_rows`] has made on this store since it was opened. A
    /// request served from the shared state view makes none. Read by tests of this and dependent crates.
    pub fn state_copies(&self) -> u64 {
        self.state_copies.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// P2, P3: opens `chain.mdbx` at `path` over the segment directory `dir`. Nothing is checked
    /// beyond that: [`crate::chain::resume`] runs `scan`, `reconcile` and `repair`.
    pub fn open(path: &Path, dir: D, cfg: Config) -> Result<Self, OpenError> {
        if let Some(f) = dir.open(FSYNC_FAILED)? {
            let mut b = vec![0u8; usize::try_from(f.size()?).unwrap_or(0)];
            f.read_at(0, &mut b)?;
            let boot = dir.boot_id();
            if b == boot.as_bytes() {
                return Err(OpenError::FsyncFailedSameBoot(boot));
            }
        }
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_geometry_with(
            path,
            &names,
            cfg.group_commit.is_none(),
            cfg.geometry,
            cfg.readahead,
        )?;
        let mut s = Self {
            env: Arc::new(env),
            segs: Segs::new_with(dir, cfg.per_file, cfg.max_chunk_bytes),
            state: StateProvider::new(Flat::Mem(CowFlat::default()), 0, B256::ZERO, cfg.retention),
            cfg,
            path: path.to_owned(),
            generation: 0,
            manifest: None,
            head: (0, B256::ZERO),
            committed: None,
            anchor: None,
            base: 0,
            archive: false,
            side: HashMap::new(),
            stateless: HashMap::new(),
            degraded: None,
            reconciling: true,
            prune_budget: None,
            dead: None,
            committed_on_error: false,
            deferred: None,
            steady_at: std::time::Instant::now(),
            defer_side: false,
            sync_each_fallback: false,
            batch: None,
            batched: 0,
            pending_tx_state: std::sync::Mutex::new(None),
            pending_bal: std::sync::Mutex::new(None),
            defer_idx: false,
            idx_from: std::sync::atomic::AtomicU64::new(NO_DEFER),
            log_from: std::sync::atomic::AtomicU64::new(NO_DEFER),
            state_copies: std::sync::atomic::AtomicU64::new(0),
        };
        let schema = {
            let rd = s.env.read()?;
            let row = rd.get(T::Meta, SCHEMA_KEY)?;
            parse_schema(row.as_deref())?
        };
        // trie rows of an older schema are under fixed-width path keys; refuse them before
        // anything (the version 1 migration too) is written
        let readable = matches!(schema, SchemaMarker::Version(v) if v == SCHEMA || v == SCHEMA_V5);
        if !readable && !s.env.read()?.is_empty(T::TrieNodes)? {
            return Err(OpenError::TrieLayout(match schema {
                SchemaMarker::Absent => 1,
                SchemaMarker::Version(v) => v,
            }));
        }
        if schema == SchemaMarker::Absent {
            migrate_v1(&s.env)?;
        }
        // either TrieNodes layout (DUP_SORT, or the unique-key table of an older datadir) holds the
        // variable-length keys of version 5; version 6 adds packed branches (DUP_SORT layout only)
        let want = SCHEMA;
        if schema != SchemaMarker::Version(want) {
            // version 2 (or a datadir just migrated from 1): the new table exists, empty, since
            // `Env::open_geometry_with` created it; one committed row says so
            let tx = s.env.write()?;
            tx.put(T::Meta, SCHEMA_KEY, &want.to_le_bytes())?;
            tx.commit()?;
        }
        let rd = s.env.read()?;
        s.generation = rd
            .get(T::Meta, GEN_KEY)?
            .and_then(|b| le_u64(&b))
            .unwrap_or(0);
        s.manifest = rd
            .get(T::Meta, MANIFEST_KEY)?
            .and_then(|b| Manifest::decode(&b).ok());
        s.committed = rd.get(T::Meta, COMMITTED_KEY)?.and_then(|b| dec_link(&b));
        s.anchor = rd.get(T::Meta, ANCHOR_KEY)?.map(Bytes::from);
        s.archive = rd.get(T::Meta, GCMODE_KEY)?.as_deref() == Some(b"archive");
        let frozen = rd.get(T::Meta, FROZEN_KEY)?;
        if let Some(n) = rd.get(T::Meta, IDX_DEFER_KEY)?.as_deref().and_then(be_u64) {
            s.idx_from.store(n, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(n) = rd
            .get(T::Meta, LOGIDX_REBUILD_KEY)?
            .as_deref()
            .and_then(be_u64)
        {
            s.log_from.store(n, std::sync::atomic::Ordering::Relaxed);
        }
        drop(rd);
        histidx::migrate(&s.env)?;
        if let Some(m) = &s.manifest {
            s.segs.recover_rewrites(m).map_err(io::Error::other)?;
            s.head = (m.head_number, m.head_hash);
            s.segs.publish(m);
        }
        if let Some(b) = frozen {
            if let Some(rows) = decode_frozen(&b) {
                s.segs.load_frozen(&rows);
            }
        }
        Ok(s)
    }

    /// The directory and the MDBX path, after the store is dropped: what a restart opens.
    pub fn into_parts(self) -> (PathBuf, D) {
        (self.path, self.segs.dir)
    }

    pub fn segs(&self) -> &Segs<D> {
        &self.segs
    }

    /// Count of frozen header records: the exclusive end of the highest frozen headers chunk,
    /// or 0 when no chunk has been sealed (`debug_dbAncients`).
    pub fn ancients(&self) -> u64 {
        let mut end = 0u64;
        for (s, chunk) in self.segs.frozen_rows() {
            if s != Segment::Headers {
                continue;
            }
            end = end.max(self.segs.next_chunk(s, chunk));
        }
        end
    }

    /// One raw table lookup (`debug_dbGet`). Read-only, no decode.
    pub fn raw_get(&self, t: T, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.rd()?
            .get(t, key)
            .map_err(|e| StoreError::Damaged(e.to_string()))
    }

    /// Whether the chunk that holds `n` of `s` has been sealed.
    pub fn is_frozen(&self, s: Segment, n: u64) -> bool {
        let chunk = self.segs.chunk(s, n);
        self.segs
            .frozen_rows()
            .iter()
            .any(|&(seg, c)| seg == s && c == chunk)
    }

    /// Raw stored payload of segment `s` at block `n`, if the SegIdx row exists.
    pub fn segment_frame(&self, s: Segment, n: u64) -> Result<Option<Vec<u8>>, StoreError> {
        let rd = self.rd()?;
        let Some(start) = rd
            .get(T::SegIdx, &seg_key(s, n))
            .map_err(|e| StoreError::Damaged(e.to_string()))?
            .and_then(|b| le_u64(&b))
        else {
            return Ok(None);
        };
        self.segs
            .read(s, n, start)
            .map(Some)
            .map_err(|e| StoreError::Damaged(e.to_string()))
    }

    /// Closed chunks whose last block is below `floor` and that are not frozen yet, by segment and first block.
    fn freeze_candidates(&self, floor: u64) -> Result<Vec<(Segment, u64)>, StoreError> {
        let frozen = self.segs.frozen_rows();
        let mut out = Vec::new();
        for s in Segment::ALL {
            let chunks = self
                .segs
                .chunks(s)
                .map_err(|e| StoreError::Damaged(e.to_string()))?;
            let active = self.segs.chunk(s, self.head.0);
            for c in chunks {
                if c >= active || self.segs.next_chunk(s, c) > floor || frozen.contains(&(s, c)) {
                    continue;
                }
                out.push((s, c));
            }
        }
        Ok(out)
    }

    /// Freeze one closed chunk and commit new SegIdx rows plus the frozen set.
    fn freeze_one(&mut self, s: Segment, chunk: u64) -> Result<(), StoreError> {
        self.alive()?;
        if let Some(xone_db::segments::Probe::Crash) = self.segs.dir.probe("K-freeze-3") {
            return Err(StoreError::Damaged("K-freeze-3".into()));
        }
        let frozen = match self.segs.freeze_chunk(s, chunk) {
            Ok(f) => f,
            Err(e) => return Err(self.freeze_failed(e)),
        };
        self.commit_frozen(frozen)
    }

    /// A failed freeze: nothing to freeze (skipped by `freeze_below`) or a K-freeze-1/2 kill is not a disk
    /// failure.
    fn freeze_failed(&mut self, e: SegError) -> StoreError {
        match e {
            SegError::Io(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::InvalidData
                        | io::ErrorKind::Interrupted
                ) =>
            {
                StoreError::Damaged(e.to_string())
            }
            e => self.seg_failed(&e),
        }
    }

    /// Commits the SegIdx rows of a written v2 file and the frozen set in one transaction, then marks the
    /// chunk frozen and removes its v1 file.
    fn commit_frozen(&mut self, frozen: Frozen) -> Result<(), StoreError> {
        let (s, chunk) = (frozen.segment, frozen.chunk);
        let mut rows = self.segs.frozen_rows();
        rows.push((s, chunk));
        let blob = encode_frozen(&rows);
        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        let r = (|| -> R<()> {
            for (block, start) in &frozen.starts {
                tx.put(T::SegIdx, &seg_key(s, *block), &start.to_le_bytes())?;
            }
            tx.put(T::Meta, FROZEN_KEY, &blob)?;
            Ok(())
        })();
        r.map_err(|e| self.db_failed(&e))?;
        self.commit_steady(tx)?;
        if let Some(xone_db::segments::Probe::Crash) = self.segs.dir.probe("K-freeze-4") {
            return Err(StoreError::Damaged("K-freeze-4".into()));
        }
        self.segs.set_frozen(s, chunk);
        self.segs
            .dir
            .remove(&chunk_path(s, chunk))
            .map_err(|e| self.io_failed(&e))?;
        self.segs
            .dir
            .sync(xone_db::segments::seg_dir(s))
            .map_err(|_| self.sync_failed())?;
        Ok(())
    }

    fn rd(&self) -> Result<Rd<'_>, StoreError> {
        self.env
            .read()
            .map_err(|e| StoreError::Damaged(e.to_string()))
    }

    fn alive(&self) -> Result<(), StoreError> {
        match self.dead {
            None => Ok(()),
            Some(Dead::Crashed(k)) => Err(StoreError::Crashed(k)),
            Some(Dead::Failed(c)) => Err(StoreError::Degraded(c)),
            Some(Dead::Damaged) => Err(StoreError::Damaged(
                "the store stopped after a state check failed; restart to reopen at the old head"
                    .into(),
            )),
        }
    }

    /// One kill point (ADR-005 sections 5, 7, 8 and 10). A real directory never fires; the in-memory
    /// disk of the fault harness does.
    fn step(&mut self, point: KillPoint) -> Result<(), StoreError> {
        use xone_db::segments::Probe;
        let Some(p) = self.segs.dir.probe(point.name()) else {
            return Ok(());
        };
        self.committed_on_error = p == Probe::IoCommitted;
        let (dead, e) = match p {
            Probe::Crash => (Dead::Crashed(point), StoreError::Crashed(point)),
            Probe::Io | Probe::IoCommitted => {
                (Dead::Failed(Cause::Io), StoreError::Degraded(Cause::Io))
            }
            Probe::Full => return Err(self.db_failed(&MdbxError::map_full())),
        };
        self.dead = Some(dead);
        Err(e)
    }

    /// ADR-005 section 9, fail-stop: no retry in this process. The marker holds the boot id.
    fn fail_stop(&mut self, cause: Cause) -> StoreError {
        tracing::error!("xone-db: degraded cause={cause:?} (fail-stop)");
        self.dead = Some(Dead::Failed(cause));
        let boot = self.segs.dir.boot_id();
        let r = (|| -> io::Result<()> {
            let mut f = self.segs.dir.create(FSYNC_FAILED)?;
            f.write_at(0, boot.as_bytes())?;
            f.sync_all()?;
            self.segs.dir.sync(".")
        })();
        let _ = r; // best effort: the guard of P2 is absent if this failed (open question 7)
        StoreError::Degraded(cause)
    }

    /// Truncates the segments to the committed length and removes an orphan chunk (section 9, ENOSPC).
    fn cleanup(&mut self) -> Result<(), SegError> {
        let Some(m) = self.manifest.clone() else {
            return Ok(());
        };
        for e in &m.entries {
            let chunk = self.segs.chunk(e.segment, e.last_block);
            self.segs.truncate(e.segment, chunk, e.len)?;
            self.segs.sync_chunk(e.segment, chunk)?;
        }
        for (s, c) in self.segs.orphans(&m)? {
            self.segs.remove_chunk(s, c)?;
        }
        self.segs.sync_dirs()
    }

    /// A failed write (not a sync). ENOSPC with a clean cleanup is recoverable: the store reads on
    /// and tries again. Anything else, or a failed cleanup, is fail-stop.
    fn write_failed(&mut self, cause: Cause) -> StoreError {
        if cause == Cause::NoSpace {
            if self.cleanup().is_ok() {
                tracing::error!("xone-db: degraded cause=no_space");
                self.degraded = Some(Cause::NoSpace);
                return StoreError::Degraded(Cause::NoSpace);
            }
            return self.fail_stop(Cause::Io);
        }
        self.fail_stop(cause)
    }

    /// The disk state already went back to the unwind target, but the tables did not commit. A
    /// recoverable `NoSpace` would leave the head's trie and flat caches answering for the wrong
    /// block, so the store stops. No same-boot marker: the tables and `TRIEROOT` are
    /// still the old head, and a restart reopens there.
    fn unwind_lost(&mut self, e: StoreError) -> StoreError {
        if self.dead.is_none() {
            let cause = match e {
                StoreError::Degraded(c) => c,
                _ => Cause::Io,
            };
            tracing::error!("xone-db: unwind did not commit after the disk state moved cause={cause:?} (fail-stop)");
            self.dead = Some(Dead::Failed(cause));
        }
        e
    }

    /// The disk state went back to `number` but its root is not the header's. No
    /// transaction was opened: the tables and `TRIEROOT` are still the old head, the U1 journal is
    /// never replayed, and a restart reopens there. The process state is lost, so the store stops
    /// as [`Self::unwind_lost`] does, without the same-boot `FSYNC_FAILED` marker of `fail_stop`: a
    /// root mismatch is a data or logic fault, not a failed sync, so it is reported as
    /// [`StoreError::Damaged`] (and [`Dead::Damaged`]). The signer status is
    /// [`Durability::Degraded`] with [`Cause::StateMismatch`], not `Degraded(Io)`. The mismatch is
    /// deterministic, so the same unwind after a restart stops the store again (it fails closed).
    fn unwind_root_mismatch(&mut self, number: u64, got: B256, want: B256) -> StoreError {
        tracing::error!(
            "xone-db: unwind to {number}: the rewound state root {got} is not the header's \
             {want}; nothing was written, a restart reopens at the old head (fail-stop)"
        );
        self.unwind_damaged(StoreError::Damaged(format!(
            "unwind to block {number}: rewound state root {got}, header state root {want}"
        )))
    }

    /// [`Self::unwind_lost`] for a data fault: stops the store as `Damaged` and returns `e`.
    fn unwind_damaged(&mut self, e: StoreError) -> StoreError {
        if self.dead.is_none() {
            self.dead = Some(Dead::Damaged);
        }
        e
    }

    fn seg_failed(&mut self, e: &SegError) -> StoreError {
        match e {
            SegError::LenMismatch { .. } => self.fail_stop(Cause::Io),
            _ => self.write_failed(e.cause()),
        }
    }

    fn io_failed(&mut self, e: &io::Error) -> StoreError {
        self.write_failed(if is_enospc(e) {
            Cause::NoSpace
        } else {
            Cause::Io
        })
    }

    fn db_failed(&mut self, e: &MdbxError) -> StoreError {
        self.write_failed(e.cause())
    }

    /// A sync returned an error: always fail-stop.
    fn sync_failed(&mut self) -> StoreError {
        self.fail_stop(Cause::FsyncFailed)
    }

    /// The MDBX commit returned an error. A full map or disk is found while the commit allocates
    /// its free-list pages, before the meta page: the recoverable `NoSpace` of a write, which a
    /// larger `--db.max-size` fixes on a plain restart. Anything else may be a failed sync.
    fn commit_failed(&mut self, e: &MdbxError) -> StoreError {
        match e.cause() {
            Cause::NoSpace => self.write_failed(Cause::NoSpace),
            _ => self.sync_failed(),
        }
    }

    // ---- group commit

    /// The commit of a write transaction other than a deferred block commit: the deferred blocks'
    /// segment bytes reach the device first, then the commit, which group commit makes steady.
    /// Group commit only (a no-op without it): let the side writes of a block (contract code,
    /// consensus rows) join the deferred group. Each was a separate steady commit with its own
    /// fdatasync on the import thread; on a Hoodi test sync that was ~80 % of the import time of
    /// a block that deploys contracts. The steady point moves from the end of a block commit to the
    /// start of the next one, so a steady commit never covers a block without the rows written for
    /// it after its commit: a system crash rolls both back together, and a process crash loses
    /// nothing (the bytes are in the page cache).
    pub fn set_defer_side_writes(&mut self, on: bool) {
        self.defer_side = on && self.cfg.group_commit.is_some();
    }

    fn commit_steady(&mut self, tx: Wr<'_>) -> Result<(), StoreError> {
        self.sync_deferred()?;
        tx.commit().map_err(|e| self.commit_failed(&e))?;
        self.sync_env()
    }

    /// Group commit: syncs the segment chunks and directories the deferred blocks wrote to.
    fn sync_deferred(&mut self) -> Result<(), StoreError> {
        let Some(from) = self.deferred else {
            return Ok(());
        };
        for s in Segment::ALL {
            let last = self.segs.chunk(s, self.head.0.max(from));
            let mut c = self.segs.chunk(s, from);
            while c <= last {
                self.segs.sync_chunk(s, c).map_err(|_| self.sync_failed())?;
                let next = self.segs.next_chunk(s, c);
                if next <= c {
                    break;
                }
                c = next;
            }
        }
        self.segs.sync_dirs().map_err(|_| self.sync_failed())
    }

    fn sync_env(&mut self) -> Result<(), StoreError> {
        if self.env.batch_bytes() > 0 {
            self.flush_batch()?;
        }
        if self.cfg.group_commit.is_some() || self.sync_each_fallback {
            self.env.sync().map_err(|_| self.sync_failed())?;
        }
        self.deferred = None;
        self.steady_at = std::time::Instant::now();
        Ok(())
    }

    /// Group commit only: during catch-up (a block [`BATCH_TIP_LAG_SECS`] or more behind the
    /// clock) up to `limits` of blocks share one MDBX write transaction, written at the end in key
    /// order per table, instead of one transaction each. The blocks of the open batch are
    /// published (head, reads) as each one commits; MDBX holds them from the flush on, so a crash of
    /// the process goes back to the last flushed batch and the restart re-executes from there. A
    /// tip block, an unwind, a snapshot install, a repair, a steady point and [`Store::set_durable`]
    /// flush the batch first. `None` (the default): one transaction per block.
    pub fn set_batch(&mut self, limits: Option<BatchLimits>) {
        self.batch = limits.filter(|l| l.blocks > 1 && self.cfg.group_commit.is_some());
    }

    /// KB1, the flush of the batch, KB2. A failed flush stops the store: the batch's blocks are
    /// published in this process and not in MDBX, and a restart reopens at the last flush.
    fn flush_batch(&mut self) -> Result<(), StoreError> {
        use KillPoint::*;
        self.step(KB1)?;
        if let Err(e) = self.env.flush_batch() {
            let cause = e.cause();
            tracing::error!(
                "xone-db: the catch-up batch did not commit: {e}; a restart reopens at the last flush (fail-stop)"
            );
            self.dead = Some(Dead::Failed(cause));
            return Err(StoreError::Degraded(cause));
        }
        self.batched = 0;
        self.step(KB2)
    }

    /// Flushes and closes the batch: the next write transactions commit to MDBX one by one.
    fn end_batch(&mut self) -> Result<(), StoreError> {
        if !self.env.batch_open() {
            return Ok(());
        }
        self.flush_batch()?;
        self.env
            .end_batch()
            .map_err(|e| StoreError::Damaged(e.to_string()))
    }

    /// Group commit: every committed block is on the device after this returns. A no-op otherwise.
    pub fn steady(&mut self) -> Result<(), StoreError> {
        if self.deferred.is_none() && self.env.batch_bytes() == 0 {
            return Ok(());
        }
        self.alive()?;
        self.sync_deferred()?;
        self.sync_env()
    }

    // ---- reads

    fn seg_start(&self, rd: &Rd, s: Segment, n: u64) -> Option<u64> {
        le_u64(&rd.get(T::SegIdx, &seg_key(s, n)).ok()??)
    }

    fn read_seg(&self, rd: &Rd, s: Segment, n: u64) -> Result<Vec<u8>, StoreError> {
        let start = self
            .seg_start(rd, s, n)
            .ok_or_else(|| StoreError::Damaged(format!("no index row for {s:?} of block {n}")))?;
        self.segs
            .read(s, n, start)
            .map_err(|e| StoreError::Damaged(e.to_string()))
    }

    fn canonical_number(&self, rd: &Rd, hash: B256) -> Option<u64> {
        be_u64(&rd.get(T::HeaderNumbers, hash.as_slice()).ok()??)
    }

    fn header_at(&self, rd: &Rd, n: u64) -> Result<Header, StoreError> {
        dec_header(&self.read_seg(rd, Segment::Headers, n)?)
            .ok_or_else(|| StoreError::Damaged(format!("header of block {n}")))
    }

    /// The header of canonical block `n`, CRC-checked; `None` when `n` is not in the canonical index.
    pub fn canonical_header(&self, n: u64) -> Result<Option<Header>, StoreError> {
        let rd = self.rd()?;
        if rd
            .get(T::CanonicalHeaders, &be(n))
            .map_err(|e| StoreError::Damaged(e.to_string()))?
            .is_none()
        {
            return Ok(None);
        }
        self.header_at(&rd, n).map(Some)
    }

    /// Header, body and receipts of canonical block `n`, every frame CRC-checked.
    pub fn canonical_block(
        &self,
        n: u64,
    ) -> Result<Option<(Header, Body, Vec<Bytes>)>, StoreError> {
        let rd = self.rd()?;
        if rd
            .get(T::CanonicalHeaders, &be(n))
            .map_err(|e| StoreError::Damaged(e.to_string()))?
            .is_none()
        {
            return Ok(None);
        }
        let bad = |what| StoreError::Damaged(format!("{what} of block {n}"));
        Ok(Some((
            self.header_at(&rd, n)?,
            dec_body(&self.read_seg(&rd, Segment::Bodies, n)?).ok_or_else(|| bad("body"))?,
            dec_receipts(&self.read_seg(&rd, Segment::Receipts, n)?)
                .ok_or_else(|| bad("receipts"))?,
        )))
    }

    fn canonical_record(&self, rd: &Rd, n: u64) -> Result<Record, StoreError> {
        let (header, body, receipts) = {
            let bad = |what| StoreError::Damaged(format!("{what} of block {n}"));
            (
                self.header_at(rd, n)?,
                dec_body(&self.read_seg(rd, Segment::Bodies, n)?).ok_or_else(|| bad("body"))?,
                dec_receipts(&self.read_seg(rd, Segment::Receipts, n)?)
                    .ok_or_else(|| bad("receipts"))?,
            )
        };
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        // Outside the retained window a canonical block has no diff and no aux rows.
        let diff = match rd.get(T::BlockDiffs, &be(n)).map_err(db)? {
            Some(b) => dec_diff(&b).ok_or_else(|| bad_row("diff", n))?,
            None => StateDiff::default(),
        };
        let aux = rd.get(T::Aux, &be(n)).map_err(db)?.unwrap_or_else(Vec::new);
        Ok(Record {
            block: Block::new(header, body),
            receipts,
            diff,
            aux: Bytes::from(aux),
        })
    }

    /// The flat tables of the head, for a node that writes its own state checkpoints.
    ///
    /// # Errors
    /// With `disk_state`: the rows are in the tables, not in memory (use [`Self::wide_accounts`]
    /// or [`Self::state_root`]).
    pub fn head_flat(&self) -> Result<&CowFlat, StoreError> {
        match self.state.flat() {
            Flat::Mem(f) => Ok(f),
            Flat::Disk(_) => Err(StoreError::Damaged(
                "head_flat: the head state is on disk (--state.disk)".into(),
            )),
        }
    }

    /// The memory flat state at canonical block `number` with `hash`.
    ///
    /// When the store has moved past that block, the retained changesets are applied in reverse
    /// onto a copy of the head. Used to reopen a memory-state node whose checkpoint was written
    /// without rows (snapshot import always installs into the tables).
    pub fn mem_flat_at(&self, number: u64, hash: B256) -> Result<MemFlat, StoreError> {
        if self.cfg.disk_state {
            return Err(StoreError::Damaged(
                "mem_flat_at: the head state is on disk (--state.disk)".into(),
            ));
        }
        let rd = self.rd()?;
        let header = self.header_at(&rd, number)?;
        if header.hash() != hash {
            return Err(StoreError::Damaged(format!(
                "canonical hash at {number} is not the checkpoint's"
            )));
        }
        let head_n = self.head.0;
        if head_n < number {
            return Err(StoreError::Damaged(format!(
                "store head {head_n} is below checkpoint {number}"
            )));
        }
        let mut flat = self.head_flat()?.snapshot();
        if head_n > number {
            for k in (number + 1..=head_n).rev() {
                changeset_of(&rd, k)?.revert(&mut flat);
            }
        }
        drop(rd);
        if flat_root(&flat) != header.state_root {
            return Err(StoreError::Damaged(format!(
                "reverted state at {number} does not give the header's state root"
            )));
        }
        let mut out = MemFlat::default();
        for (ha, acc) in flat.hashed_accounts() {
            for (hs, v) in flat.hashed_slots(ha) {
                out.set_hashed_slot(ha, hs, v);
            }
            out.set_hashed_account(ha, Some(acc));
        }
        Ok(out)
    }

    /// The post-state of `hash` (canonical in the window, or side) as a view that borrows nothing:
    /// an O(1) snapshot of the memory flat state, the changesets above `hash` and the side diffs.
    /// `None` on disk state.
    pub fn owned_state(&self, hash: B256) -> Option<Result<OwnedView<CowFlat>, Missing>> {
        let Flat::Mem(flat) = self.state.flat() else {
            return None;
        };
        Some(self.owned_with(hash, || flat.snapshot()))
    }

    /// [`Self::owned_state`] for a caller that may hold it long (RPC). Memory state: `None` while
    /// an older snapshot keeps a full copy of the base alive ([`CowFlat::holds_old_copy`]), so the
    /// caller reads under the store lock instead of pinning one more copy. Disk state: a fresh
    /// [`DiskFlat`] on one read transaction pinned to this thread, opened here under the caller's
    /// store lock, so it reads the tables of the published head while later blocks commit.
    pub fn owned_state_long(&self, hash: B256) -> Option<Result<LongView, Missing>> {
        match self.state.flat() {
            Flat::Mem(flat) => {
                if flat.holds_old_copy() {
                    return None;
                }
                Some(self.owned_with(hash, || flat.snapshot()).map(LongView::Mem))
            }
            Flat::Disk(src) => {
                let view = match self.owned_with(hash, || DiskFlat::new(src.env())) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                // no pin: each read would open its own, newer transaction
                let pin = view.flat().pin()?;
                Some(Ok(LongView::Disk {
                    view: Box::new(view),
                    _pin: pin,
                }))
            }
        }
    }

    fn owned_with<G>(
        &self,
        hash: B256,
        mut flat: impl FnMut() -> G,
    ) -> Result<OwnedView<G>, Missing> {
        let mut diffs = Vec::new();
        let mut cur = hash;
        loop {
            match self.state.owned_at(cur, flat()) {
                Ok(v) => return Ok(diffs.into_iter().rev().fold(v, |v, d| v.child(d))),
                Err(Missing::ReadFailed) => return Err(Missing::ReadFailed),
                Err(_) => {}
            }
            let Some(r) = self.side.get(&cur) else {
                return Err(Missing::Block(hash));
            };
            diffs.push(r.diff.clone());
            cur = r.block.parent();
        }
    }

    /// Every row of `TrieNodes`, and the `trieroot` marker (for tests).
    pub fn trie_rows(&self) -> Result<TrieRows, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let rd = self.rd()?;
        Ok((
            rd.range(T::TrieNodes, &[], None).map_err(db)?,
            rd.get(T::Meta, TRIEROOT_KEY).map_err(db)?,
        ))
    }

    /// The snap download at `root` over this store's state tables (`--state.disk`): resumes the
    /// cursors of an earlier run. See [`snapstate::SnapState`].
    pub fn snap_state(&self, root: B256) -> Result<snapstate::SnapState, StoreError> {
        // the storage tries are built while the slots download
        snapstate::SnapState::open_with_prebuild(self.env.clone(), root)
            .map_err(|e| StoreError::Damaged(e.0))
    }

    /// `--state.disk` is on.
    pub fn disk_state(&self) -> bool {
        self.cfg.disk_state
    }

    /// `eth_getProof` on memory state at canonical block `hash` of the state window (state root
    /// `state_root`), for each target: from the in-memory head trie with the later changesets
    /// undone ([`StateProvider::proofs_at`]), so no call copies the state. `None`: not a
    /// canonical block of the window. An error past [`PROOF_UNDO_ROWS`] changes or on `cancel`.
    #[allow(clippy::type_complexity)]
    pub fn mem_proofs_at(
        &self,
        hash: B256,
        state_root: B256,
        targets: &[(alloy_primitives::Address, Vec<B256>)],
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<Vec<(alloy_primitives::Address, xone_state::trie::AccountProof)>>, StoreError>
    {
        self.state
            .proofs_at(hash, state_root, targets, cancel)
            .map_err(StoreError::Damaged)
    }

    /// `eth_getProof` on disk state: the nodes on the paths of `address` and `slots`, read from
    /// the `TrieNodes` rows by position in one read transaction ([`xone_state::rowproof`]),
    /// without loading the state. The rows are those of one state root (`trieroot`, the head);
    /// another `state_root` is `None` (the head moved on, or an older block).
    pub fn disk_proof(
        &self,
        state_root: B256,
        address: alloy_primitives::Address,
        slots: &[B256],
    ) -> Result<Option<xone_state::trie::AccountProof>, StoreError> {
        let rd = self.rd()?;
        let marker = rd
            .get(T::Meta, TRIEROOT_KEY)
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        if marker.as_deref() != Some(state_root.as_slice()) {
            return Ok(None);
        }
        prove_rows(state_root, address, slots, &|key| {
            trierows::trienode(&rd, key)
        })
        .map(Some)
    }

    /// [`Self::disk_proof`] for canonical block `number`: the head's rows, with the retained
    /// changesets of the blocks above `number` undone in memory (`StateTrie::apply` over the prior
    /// values, then `collect`: the nodes that differ at `number`), read through as an overlay. The
    /// root of the undone trie must be `state_root`, the header's. `None` when `number` is above the
    /// head or the rows are not the head's; an error when the window holds more than
    /// [`PROOF_UNDO_ROWS`] changes (the chain lock is held meanwhile).
    pub fn disk_proof_at(
        &self,
        number: u64,
        state_root: B256,
        address: alloy_primitives::Address,
        slots: &[B256],
    ) -> Result<Option<xone_state::trie::AccountProof>, StoreError> {
        let one = [(address, slots.to_vec())];
        Ok(self
            .disk_proofs_at(number, state_root, &one, &Default::default())?
            .and_then(|(mut v, _)| v.pop().map(|(_, p)| p)))
    }

    /// [`Self::disk_proof_at`] for many accounts and their slots over one view of the rows (the
    /// undo of the window is built once), as `debug_executionWitness` needs on `--state.disk`.
    /// The proofs come in the order of `targets`, then the nodes a block that removes `gone`
    /// merges ([`collapse_rows`]).
    #[allow(clippy::type_complexity)]
    pub fn disk_proofs_at(
        &self,
        number: u64,
        state_root: B256,
        targets: &[(alloy_primitives::Address, Vec<B256>)],
        gone: &xone_state::trie::Gone,
    ) -> Result<
        Option<(
            Vec<(alloy_primitives::Address, xone_state::trie::AccountProof)>,
            Vec<Bytes>,
        )>,
        StoreError,
    > {
        let head_n = self.head.0;
        if number > head_n {
            return Ok(None);
        }
        let damaged = |e: String| StoreError::Damaged(e);
        let rd = self.rd()?;
        let head_root = match rd
            .get(T::Meta, TRIEROOT_KEY)
            .map_err(|e| damaged(e.to_string()))?
        {
            Some(m) if m.len() == 32 => B256::from_slice(&m),
            _ => return Ok(None),
        };
        let prove_all = |row: &dyn Fn(&[u8]) -> Option<Vec<u8>>| {
            let proofs = targets
                .iter()
                .map(|(a, slots)| prove_rows(state_root, *a, slots, row).map(|p| (*a, p)))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Some((proofs, collapse_rows(state_root, gone, row)?)))
        };
        if number == head_n {
            if head_root != state_root {
                return Ok(None);
            }
            return prove_all(&|key| trierows::trienode(&rd, key));
        }
        // below the oldest block with a changeset the undo cannot reach: out of range, not damage
        if number < self.base {
            return Err(StoreError::OutsideWindow {
                number,
                why: format!("the oldest retained block is {} (head {head_n})", self.base),
            });
        }
        // the prior values of every key changed above `number`: the oldest change of a key last
        let mut accounts = BTreeMap::new();
        let mut storage = BTreeMap::new();
        let mut rows = 0usize;
        for k in (number + 1..=head_n).rev() {
            let cs = changeset_of(&rd, k)?;
            rows += cs.accounts.len() + cs.storage.len();
            if rows > PROOF_UNDO_ROWS {
                return Err(StoreError::OutsideWindow {
                    number,
                    why: format!(
                        "more than {PROOF_UNDO_ROWS} state changes between block {number} and the head {head_n}: too far below the head to prove"
                    ),
                });
            }
            accounts.extend(cs.accounts);
            storage.extend(cs.storage);
        }
        let mut trie = StateTrie::persisted(Arc::new(MdbxRows(self.env.clone())), head_root);
        let (root, _undo) = trie.apply(&accounts, &storage);
        if root != state_root || trie.failed() {
            return Err(damaged(format!(
                "the head state with blocks {}..={head_n} undone does not give the state root of block {number}",
                number + 1
            )));
        }
        let flush = trie.collect();
        let put: std::collections::HashMap<_, _> = flush.put.into_iter().collect();
        let del: std::collections::HashSet<_> = flush.del.into_iter().collect();
        let del_prefix = flush.del_prefix;
        prove_all(&|key| {
            if let Some(v) = put.get(key) {
                return Some(v.clone());
            }
            if del.contains(key) || del_prefix.iter().any(|p| key.starts_with(p)) {
                return None;
            }
            trierows::trienode(&rd, key)
        })
    }

    /// The store's MDBX environment, for snapshot import into the state tables.
    pub fn env(&self) -> std::sync::Arc<Env> {
        self.env.clone()
    }

    /// Cache counters of the disk flat state; `None` for the in-memory one.
    pub fn disk_stats(&self) -> Option<diskflat::Stats> {
        match self.state.flat() {
            Flat::Disk(f) => Some(f.stats()),
            Flat::Mem(_) => None,
        }
    }

    /// The hashed keys of the disk-state caches for a warm-start file, at most `max`
    /// ([`DiskFlat::hot_keys`]); `None` for the in-memory state.
    pub fn hot_state_keys(&self, max: usize) -> Option<diskflat::HotKeys> {
        match self.state.flat() {
            Flat::Disk(f) => Some(f.hot_keys(max)),
            Flat::Mem(_) => None,
        }
    }

    /// Hashed accounts of the kept storage tries ([`StateTrie::kept_tries`]), at most `max`.
    /// Empty when `--state.trie-cache` is 0.
    pub fn kept_trie_keys(&self, max: usize) -> Vec<B256> {
        if self.cfg.trie_cache_mb == 0 {
            return Vec::new();
        }
        self.state.kept_trie_keys(max)
    }

    /// Loads kept storage tries into the trie cache until `deadline` ([`StateProvider::preload_kept_tries`]).
    /// 0 when `--state.trie-cache` is 0. The state root is unchanged.
    pub fn preload_kept_tries(&self, keys: &[B256], deadline: std::time::Instant) -> usize {
        if self.cfg.trie_cache_mb == 0 {
            return 0;
        }
        self.state.preload_kept_tries(keys, deadline)
    }

    /// Reads `accounts` and `slots` into the disk-state caches until `deadline`
    /// ([`DiskFlat::prefill`]) and returns the keys read; 0 for the in-memory state. Only before the
    /// import runs: the caller holds the store and nothing else reads it.
    pub fn prefill_state(
        &self,
        accounts: &[B256],
        slots: &[(B256, B256)],
        deadline: std::time::Instant,
    ) -> usize {
        match self.state.flat() {
            Flat::Disk(f) => f.prefill(accounts, slots, deadline),
            Flat::Mem(_) => 0,
        }
    }

    /// The kept-trie cache counters of the head trie (all zero when `--state.trie-cache` is 0).
    pub fn trie_cache_stats(&self) -> xone_state::TrieCacheStats {
        self.state.trie_cache_stats()
    }

    /// The state root of the head, from the incremental trie (not a pass over every row).
    pub fn state_root(&self) -> B256 {
        self.state.root()
    }

    /// The accounts of the head state whose balance is above 2^256, by key.
    pub fn wide_accounts(&self) -> Vec<(B256, xone_state::Account)> {
        match self.state.flat() {
            Flat::Disk(d) => d.wide_accounts(),
            f => f
                .hashed_accounts()
                .filter(|(_, a)| a.balance.is_wide())
                .collect(),
        }
    }

    /// A read of the disk flat state failed while it was being loaded: the datadir cannot be used.
    fn flat_ok(&self, state: &StateProvider<Flat>) -> Result<(), StoreError> {
        match state.flat() {
            Flat::Disk(f) if f.failed() => Err(StoreError::Damaged(
                "state tables: a read failed while loading".into(),
            )),
            _ => Ok(()),
        }
    }

    /// A read of the disk flat state failed: stop before a block is committed on a wrong answer.
    fn flat_failed(&mut self) -> Result<(), StoreError> {
        if matches!(self.state.flat(), Flat::Disk(f) if f.failed()) || self.state.trie_failed() {
            // stop; the tables are not at fault, so the next start may go on (no fsync guard)
            tracing::error!("xone-db: a read of the disk state failed (fail-stop)");
            self.dead = Some(Dead::Failed(Cause::Io));
            return Err(StoreError::Degraded(Cause::Io));
        }
        Ok(())
    }

    /// State root over the whole flat state (for tests: equals the head's `state_root`).
    pub fn flat_root(&self) -> B256 {
        flat_root(self.state.flat())
    }

    /// Numbers of the canonical index, ascending.
    pub fn canonical_numbers(&self) -> Vec<u64> {
        self.rd()
            .and_then(|rd| {
                rd.range(T::CanonicalHeaders, &[], None)
                    .map_err(|e| StoreError::Damaged(e.to_string()))
            })
            .map(|rows| rows.iter().filter_map(|(k, _)| be_u64(k)).collect())
            .unwrap_or_else(|_| Vec::new())
    }

    /// Hashes of the side blocks with state and of the stateless ones, sorted.
    pub fn side_hashes(&self) -> Vec<B256> {
        let mut v: Vec<B256> = self
            .side
            .keys()
            .chain(self.stateless.keys())
            .copied()
            .collect();
        v.sort();
        v
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    /// Contract code by hash (`Bytecodes`). Accepts both bare legacy rows and
    /// compressed records.
    pub fn code(&self, hash: B256) -> Option<Bytes> {
        let b = self.rd().ok()?.get(T::Bytecodes, hash.as_slice()).ok()??;
        Some(Bytes::from(coderec::decode(&hash, &b).ok()?))
    }

    /// A consensus row (`ConsensusEpoch` or `ConsensusSnapshot`) of block `number`.
    pub fn consensus(&self, table: T, number: u64) -> Option<Vec<u8>> {
        self.rd().ok()?.get(table, &be(number)).ok()?
    }

    /// The rows of a consensus table with `from <= number <= to`, ascending, then the first row above
    /// `to` (geth `getRewardFileNamesInRange` keeps it), as `(number, row)`.
    pub fn consensus_range(
        &self,
        table: T,
        from: u64,
        to: u64,
    ) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let rd = self.rd()?;
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = rd
            .range(
                table,
                &be(from),
                to.checked_add(1).map(be).as_ref().map(|k| &k[..]),
            )
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        if let Some(next) = to.checked_add(1) {
            rows.extend(
                rd.range_limit(table, &be(next), None, 1)
                    .map_err(|e| StoreError::Damaged(e.to_string()))?,
            );
        }
        Ok(rows
            .into_iter()
            .filter_map(|(k, v): (Vec<u8>, Vec<u8>)| {
                Some((u64::from_be_bytes(k.try_into().ok()?), v))
            })
            .collect())
    }

    /// True when the datadir was made by a build that writes `TxLookup` with every block (`Meta`
    /// row `history`); an older one has no transaction index and no consensus rows.
    pub fn has_history_tables(&self) -> Result<bool, StoreError> {
        Ok(self
            .rd()?
            .get(T::Meta, HISTORY_KEY)
            .map_err(|e| StoreError::Damaged(e.to_string()))?
            .is_some())
    }

    /// The datadir keeps the state of every block (`--gcmode archive`).
    pub fn archive(&self) -> bool {
        self.archive
    }

    /// Marks a datadir that holds no chain yet as an archive (or not): from its first block on, every
    /// commit writes the history rows. [`StoreError::NotEmpty`] once it holds a chain, whose blocks
    /// below the head would have no history.
    /// Persisted `--history.state`, if this datadir has written the policy.
    pub fn state_history(&self) -> Result<Option<u64>, StoreError> {
        let err = |e: &dyn std::fmt::Display| StoreError::Damaged(e.to_string());
        let rd = self.env.read().map_err(|e| err(&e))?;
        Ok(rd
            .get(T::Meta, STATE_HISTORY_KEY)
            .map_err(|e| err(&e))?
            .and_then(|b| {
                let a: [u8; 8] = b.try_into().ok()?;
                Some(u64::from_be_bytes(a))
            }))
    }

    /// Records the effective state window and applies it to this process.
    pub fn set_state_history(&mut self, n: u64) -> Result<(), StoreError> {
        self.small_txn(
            |tx| tx.put(T::Meta, STATE_HISTORY_KEY, &n.to_be_bytes()),
            |s| s.cfg.retention = if n == 0 { u64::MAX } else { n },
        )
    }

    pub fn set_archive(&mut self, on: bool) -> Result<(), StoreError> {
        if self.manifest.is_some() || self.generation != 0 {
            return Err(StoreError::NotEmpty);
        }
        self.small_txn(
            |tx| match on {
                true => {
                    tx.put(T::Meta, GCMODE_KEY, b"archive")?;
                    histidx::mark_published(tx)
                }
                false => tx.del(T::Meta, GCMODE_KEY),
            },
            |s| s.archive = on,
        )
    }

    // ---- writes outside the head: one MDBX transaction each

    /// S5 and S6 for a write that does not move the head: the rows and `after` (the in-memory
    /// side) appear together or not at all.
    fn small_txn(
        &mut self,
        f: impl FnOnce(&Wr) -> R<()>,
        after: impl FnOnce(&mut Self),
    ) -> Result<(), StoreError> {
        self.alive()?;
        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        f(&tx).map_err(|e| self.db_failed(&e))?;
        self.step(KillPoint::K14)?;
        if side_joins_group(self.defer_side, self.deferred) {
            tx.commit().map_err(|e| self.commit_failed(&e))?;
        } else {
            self.commit_steady(tx)?;
        }
        after(self);
        self.step(KillPoint::K16)
    }

    /// keeps the execution witness (`WIT1 ||` its RPC JSON) of canonical block (`number`,
    /// `hash`) and drops the rows of any block at or above `number` first (a reorg that made the
    /// head lower or put another block at this height) and those more than `keep` blocks below it.
    /// Not a head move, and no unwind or prune touches the rows: the table is a cache keyed by the
    /// block hash, so a row of a block that left the chain (or that the restart replay unwound and
    /// imported again) is still that block's witness, and the next write drops it. A row that is
    /// lost or damaged is made again on request.
    pub fn put_witness(
        &mut self,
        number: u64,
        hash: B256,
        json: &[u8],
        keep: u64,
    ) -> Result<(), StoreError> {
        let mut row = Vec::with_capacity(WITNESS_TAG.len() + json.len());
        row.extend_from_slice(WITNESS_TAG);
        row.extend_from_slice(json);
        self.small_txn(
            |tx| {
                tx.del_range(T::Witnesses, &be(number), None)?;
                tx.put(T::Witnesses, &bal_key(number, &hash), &row)?;
                if let Some(cut) = (number + 1).checked_sub(keep.max(1)) {
                    tx.del_range(T::Witnesses, &[], Some(&be(cut)))?;
                }
                Ok(())
            },
            |_| (),
        )
    }

    /// the stored witness JSON of block (`number`, `hash`), if there is one that carries the
    /// version tag.
    pub fn witness(&self, number: u64, hash: B256) -> Result<Option<Vec<u8>>, StoreError> {
        let rd = self.rd()?;
        let row = rd
            .get(T::Witnesses, &bal_key(number, &hash))
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        Ok(row.and_then(|r| r.strip_prefix(WITNESS_TAG).map(<[u8]>::to_vec)))
    }

    /// Stores many code rows in one transaction.
    pub fn put_codes(
        &mut self,
        codes: impl IntoIterator<Item = (B256, Bytes)>,
    ) -> Result<(), StoreError> {
        let rows: Vec<(B256, Vec<u8>)> = codes
            .into_iter()
            .map(|(h, c)| (h, coderec::encode(&c)))
            .collect();
        if rows.is_empty() {
            return Ok(());
        }
        self.small_txn(
            |tx| {
                for (h, row) in &rows {
                    tx.put(T::Bytecodes, h.as_slice(), row)?;
                }
                Ok(())
            },
            |_| (),
        )
    }

    /// Removes one bytecode row and leaves the account that names `hash` in place.
    /// A later read of that hash finds no bytes.
    pub fn forget_code(&mut self, hash: B256) -> Result<(), StoreError> {
        self.small_txn(
            |tx| {
                tx.del(T::Bytecodes, hash.as_slice())?;
                Ok(())
            },
            |_| (),
        )
    }

    fn read_receipt_keep(&self) -> ReceiptKeep {
        let Ok(rd) = self.env.read() else {
            return ReceiptKeep::default();
        };
        rd.get(T::Meta, RECEIPT_KEEP_KEY)
            .ok()
            .flatten()
            .as_deref()
            .and_then(decode_receipt_keep)
            .unwrap_or(ReceiptKeep::default())
    }

    /// Copy receipts of `[from, to)` that name a kept contract into `SelectiveReceipts`
    /// and record coverage in `Meta`. Called before those receipt segments are removed.
    fn stash_selective_receipts(
        &self,
        tx: &Wr,
        from: u64,
        to: u64,
        keep: &mut ReceiptKeep,
        head: u64,
    ) -> Result<(), StoreError> {
        if keep.addresses.is_empty() || from >= to {
            return Ok(());
        }
        let floors: Vec<u64> = keep.windows.values().map(|w| w.floor).collect();
        keep.apply_head(head);
        // A row the risen floor of its address no longer keeps goes. Only the band a
        // floor passed in this pass is read, so each row is judged once per window move.
        for (w, f0) in keep.windows.values().zip(floors) {
            if w.floor <= f0 {
                continue;
            }
            let mut doomed = Vec::new();
            tx.scan_pages(
                T::SelectiveReceipts,
                &be(f0),
                Some(&be(w.floor)),
                SCAN_PAGE,
                |k, v| {
                    let n = k.get(..8).and_then(be_u64).unwrap_or(0);
                    let raw =
                        dec_selective(0, v).map_or_else(|| v.to_vec(), |r| r.receipt.to_vec());
                    if let Ok(r) = Receipt::decode(&raw) {
                        if !keep.keep_logs_at(n, r.logs.iter().map(|l| l.address)) {
                            doomed.push(k.to_vec());
                        }
                    }
                    Ok(())
                },
            )
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
            for k in doomed {
                tx.del(T::SelectiveReceipts, &k)
                    .map_err(|e| StoreError::Damaged(e.to_string()))?;
            }
        }
        // coverage starts at `from` even when no block of the range holds a kept log
        let mut lowest = Some(keep.selective_from.map_or(from, |x| x.min(from)));
        for n in from..to {
            let hb = tx
                .get(T::CanonicalHeaders, &be(n))
                .map_err(|e| StoreError::Damaged(e.to_string()))?;
            let Some(hb) = hb else {
                continue;
            };
            if hb.len() != 32 {
                continue;
            }
            let start = tx
                .get(T::SegIdx, &seg_key(Segment::Receipts, n))
                .map_err(|e| StoreError::Damaged(e.to_string()))?
                .and_then(|b| le_u64(&b));
            let Some(start) = start else {
                continue;
            };
            let frame = self
                .segs
                .read(Segment::Receipts, n, start)
                .map_err(|e| StoreError::Damaged(e.to_string()))?;
            let Some(recs) = dec_receipts(&frame) else {
                continue;
            };
            // The body is read once for the transaction hashes; without it the row stays in the
            // old format (bare receipt) and a log query for the block is refused as incomplete.
            let txs = tx
                .get(T::SegIdx, &seg_key(Segment::Bodies, n))
                .map_err(|e| StoreError::Damaged(e.to_string()))?
                .and_then(|b| le_u64(&b))
                .and_then(|s| self.segs.read(Segment::Bodies, n, s).ok())
                .and_then(|f| dec_body(&f))
                .map(|b| b.transactions)
                .filter(|t| t.len() == recs.len());
            let mut offset = 0u64;
            for (i, raw) in recs.iter().enumerate() {
                let Ok(r) = Receipt::decode(raw) else {
                    continue;
                };
                let first = offset;
                offset += u64::try_from(r.logs.len()).unwrap_or(u64::MAX);
                if !keep.keep_logs_at(n, r.logs.iter().map(|l| l.address)) {
                    continue;
                }
                let mut key = be(n).to_vec();
                key.extend_from_slice(&u32::try_from(i).unwrap_or(u32::MAX).to_be_bytes());
                let row = match &txs {
                    Some(t) => enc_selective(B256::from_slice(&hb), keccak256(&t[i]), first, raw),
                    None => raw.to_vec(),
                };
                tx.put(T::SelectiveReceipts, &key, &row)
                    .map_err(|e| StoreError::Damaged(e.to_string()))?;
                lowest = Some(lowest.map_or(n, |x| x.min(n)));
            }
        }
        keep.selective_from = lowest;
        keep.full_from = to;
        tx.put(T::Meta, RECEIPT_KEEP_KEY, &encode_receipt_keep(keep))
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        Ok(())
    }

    /// Stores a consensus row of block `number`; an unwind below `number` deletes it.
    pub fn put_consensus(&mut self, table: T, number: u64, row: &[u8]) -> Result<(), StoreError> {
        self.small_txn(|tx| tx.put(table, &be(number), row), |_| ())
    }

    // ---- the commit protocol

    fn next_manifest(
        &self,
        number: u64,
        hash: B256,
        ends: [(u64, B256); 3],
        first_block: u64,
    ) -> Manifest {
        let mut entries = [SegmentEntry {
            segment: Segment::Headers,
            first_block,
            last_block: number,
            len: 0,
            tail_digest: B256::ZERO,
        }; 3];
        for (i, s) in Segment::ALL.into_iter().enumerate() {
            entries[i] = SegmentEntry {
                segment: s,
                first_block: self
                    .manifest
                    .as_ref()
                    .map_or(first_block, |m| m.entries[i].first_block),
                last_block: number,
                len: ends[i].0,
                tail_digest: ends[i].1,
            };
        }
        Manifest {
            generation: self.generation + 1,
            head_number: number,
            head_hash: hash,
            entries,
        }
    }

    fn meta_rows(tx: &Wr, m: &Manifest) -> R<()> {
        tx.put(T::Meta, GEN_KEY, &m.generation.to_le_bytes())?;
        tx.put(T::Meta, MANIFEST_KEY, &m.encode())
    }

    /// After an unwind to `head`: the blocks from `head + 1` are rebuilt, so a deferral or a log index
    /// rebuild cannot start above it.
    fn cut_deferred(&self, tx: &Wr, head: u64) -> R<()> {
        use std::sync::atomic::Ordering::Relaxed;
        for (key, from) in [
            (IDX_DEFER_KEY, &self.idx_from),
            (LOGIDX_REBUILD_KEY, &self.log_from),
        ] {
            let f = from.load(Relaxed);
            if f != NO_DEFER && f > head.saturating_add(1) {
                tx.put(T::Meta, key, &be(head.saturating_add(1)))?;
                from.store(head.saturating_add(1), Relaxed);
            }
        }
        Ok(())
    }

    /// An archive catch-up leaves the `TxLookup` and log index rows of its blocks out and builds them in bulk
    /// ([`Self::build_deferred_index`]): the rows of a block are written one at a time into random pages, which
    /// was about a third of the time of a catch-up. A block more than [`IDX_DEFER_AGE_SECS`] behind the
    /// clock starts the deferral; once started it covers every block up to the build on any node, so no block
    /// is left out between indexed ones.
    pub fn set_defer_index(&mut self, on: bool) {
        self.defer_idx = on;
    }

    fn put_index(&self, tx: &Wr, rec: &Record) -> R<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let (b, n) = (&rec.block, rec.block.number());
        let started = self.idx_from.load(Relaxed) != NO_DEFER;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if started
            || (self.defer_idx
                && self.archive
                && b.header.timestamp.saturating_add(IDX_DEFER_AGE_SECS) < now)
        {
            if !started {
                tx.put(T::Meta, IDX_DEFER_KEY, &be(n))?;
                self.idx_from.store(n, Relaxed);
            }
            return Ok(());
        }
        put_tx_lookup(tx, n, &b.body)?;
        if self.log_from.load(Relaxed) != NO_DEFER {
            return Ok(());
        }
        logindex::put(tx, n, &rec.receipts)
    }

    /// Builds the `TxLookup` and log index rows of up to `max` blocks from the first one a catch-up left out,
    /// sorted by key, in one transaction with the new start (or without the row when the head is reached).
    /// Returns the blocks done; 0 when nothing is deferred. Until then a transaction hash of those blocks is
    /// unknown and a log query over them scans the receipts (coverage). A pending log index rebuild
    /// ([`clear_log_index`]) goes first.
    pub fn build_deferred_index(&mut self, max: usize) -> Result<usize, StoreError> {
        use std::sync::atomic::Ordering::Relaxed;
        self.alive()?;
        if max == 0 {
            return Ok(0);
        }
        if self.log_from.load(Relaxed) != NO_DEFER {
            let done = self.build_log_index(max)?;
            if done > 0 {
                return Ok(done);
            }
        }
        let from = self.idx_from.load(Relaxed);
        let head = self.head.0;
        if from == NO_DEFER {
            return Ok(0);
        }
        if from > head {
            self.small_txn(
                |tx| tx.del(T::Meta, IDX_DEFER_KEY).map(|_| ()),
                |s| {
                    s.idx_from.store(NO_DEFER, Relaxed);
                },
            )?;
            return Ok(0);
        }
        let to = head.min(from.saturating_add(u64::try_from(max).unwrap_or(u64::MAX) - 1));
        let (mut lookup, mut keys) = (Vec::new(), Vec::new());
        {
            let rd = self.rd()?;
            let read = |s: Segment, n: u64| -> Result<Vec<u8>, StoreError> {
                let start = rd
                    .get(T::SegIdx, &seg_key(s, n))
                    .map_err(|e| StoreError::Damaged(e.to_string()))?
                    .and_then(|b| le_u64(&b))
                    .ok_or_else(|| bad_row("index of a deferred block", n))?;
                self.segs
                    .read(s, n, start)
                    .map_err(|e| StoreError::Damaged(e.to_string()))
            };
            for n in from..=to {
                let body =
                    dec_body(&read(Segment::Bodies, n)?).ok_or_else(|| bad_row("body", n))?;
                let rcpts = dec_receipts(&read(Segment::Receipts, n)?)
                    .ok_or_else(|| bad_row("receipts", n))?;
                for (i, t) in body.transactions.iter().enumerate() {
                    let i = u32::try_from(i).unwrap_or(u32::MAX);
                    lookup.push((
                        xone_executor::tx::tx_hash(t),
                        [&be(n)[..], &i.to_be_bytes()].concat(),
                    ));
                }
                logindex::keys_of(n, &rcpts, &mut keys);
            }
        }
        // a stable sort keeps the later block of a repeated hash last, as one-by-one writes would
        lookup.sort_by_key(|r| r.0);
        let rows: Vec<&(B256, Vec<u8>)> = lookup
            .iter()
            .enumerate()
            .filter(|(i, r)| lookup.get(i + 1).is_none_or(|x| x.0 != r.0))
            .map(|(_, r)| r)
            .collect();
        let next = if to >= head { NO_DEFER } else { to + 1 };
        self.small_txn(
            |tx| {
                for (k, v) in &rows {
                    tx.put(T::TxLookup, k.as_slice(), v)?;
                }
                logindex::put_sorted(tx, keys, from, to)?;
                if next == NO_DEFER {
                    tx.del(T::Meta, IDX_DEFER_KEY)?;
                } else {
                    tx.put(T::Meta, IDX_DEFER_KEY, &be(next))?;
                }
                Ok(())
            },
            |s| s.idx_from.store(next, Relaxed),
        )?;
        Ok(usize::try_from(to - from + 1).unwrap_or(usize::MAX))
    }

    /// The log index rows of up to `max` blocks from the `logindex_rebuild` row (not below the receipt
    /// floor), in one transaction with the new start, or without the row when the head is reached.
    /// Only the log index: the `TxLookup` rows were not cleared.
    fn build_log_index(&mut self, max: usize) -> Result<usize, StoreError> {
        use std::sync::atomic::Ordering::Relaxed;
        let head = self.head.0;
        let floor = self
            .manifest
            .as_ref()
            .map_or(0, |m| m.entries[2].first_block);
        let from = self.log_from.load(Relaxed).max(floor);
        let to = head.min(from.saturating_add(u64::try_from(max).unwrap_or(u64::MAX) - 1));
        let mut keys = Vec::new();
        if from <= to {
            let rd = self.rd()?;
            for n in from..=to {
                let start = rd
                    .get(T::SegIdx, &seg_key(Segment::Receipts, n))
                    .map_err(|e| StoreError::Damaged(e.to_string()))?
                    .and_then(|b| le_u64(&b))
                    .ok_or_else(|| bad_row("index of a log index rebuild block", n))?;
                let raw = self
                    .segs
                    .read(Segment::Receipts, n, start)
                    .map_err(|e| StoreError::Damaged(e.to_string()))?;
                let rcpts = dec_receipts(&raw).ok_or_else(|| bad_row("receipts", n))?;
                logindex::keys_of(n, &rcpts, &mut keys);
            }
        }
        let next = if to >= head { NO_DEFER } else { to + 1 };
        self.small_txn(
            |tx| {
                if from <= to {
                    logindex::put_sorted(tx, keys, from, to)?;
                }
                if next == NO_DEFER {
                    tx.del(T::Meta, LOGIDX_REBUILD_KEY)?;
                } else {
                    tx.put(T::Meta, LOGIDX_REBUILD_KEY, &be(next))?;
                }
                Ok(())
            },
            |s| s.log_from.store(next, Relaxed),
        )?;
        Ok(usize::try_from(to.saturating_add(1).saturating_sub(from)).unwrap_or(usize::MAX))
    }

    /// The rows of one block that extends the head (S5). `anchor` is the whole starting state of a
    /// new datadir; otherwise the block's diff and its changeset are written, and the changeset
    /// is returned (empty for an anchor).
    #[allow(clippy::too_many_arguments)]
    fn commit_rows(
        &self,
        tx: &Wr,
        rec: &Record,
        staged: &[Staged; 3],
        m: &Manifest,
        committed: Option<&Link>,
        anchor: Option<&MemFlat>,
        new_base: u64,
        trie: Option<&(B256, Flush)>,
        keys: &KeyHashes,
        roots: &BTreeMap<B256, B256>,
    ) -> R<ChangeSet> {
        let b = &rec.block;
        let n = b.number();
        for (i, s) in Segment::ALL.into_iter().enumerate() {
            tx.put(T::SegIdx, &seg_key(s, n), &staged[i].start.to_le_bytes())?;
        }
        tx.put(T::CanonicalHeaders, &be(n), b.hash().as_slice())?;
        tx.put(T::HeaderNumbers, b.hash().as_slice(), &be(n))?;
        // the total difficulty follows the parent's row; genesis starts it. Without a parent
        // row (an anchored datadir before its seed) none is written: never a guessed value.
        let parent_td = match n.checked_sub(1) {
            None => Some(U256::ZERO),
            Some(p) => tx
                .get(T::TotalDifficulty, &be(p))?
                .map(|v| U256::from_be_slice(&v)),
        };
        match parent_td {
            Some(td) => put_td(tx, n, td.saturating_add(b.header.difficulty))?,
            None => tx.del(T::TotalDifficulty, &be(n))?,
        }
        tx.del(T::SideBlocks, b.hash().as_slice())?;
        tx.del(T::Stateless, b.hash().as_slice())?;
        let mut cs = ChangeSet::default();
        match anchor {
            Some(flat) => {
                tx.put(T::Meta, HISTORY_KEY, &[1])?;
                for (ha, acc) in flat.hashed_accounts() {
                    put_account(tx, &ha, &acc.rlp())?;
                    for (hs, v) in flat.hashed_slots(ha) {
                        put_slot(tx, &ha, &hs, &v.to_be_bytes::<32>())?;
                    }
                }
                for p in flat.preimages() {
                    put_preimage(tx, &p, self.cfg.preimages)?;
                }
            }
            None => {
                self.put_index(tx, rec)?;
                cs = write_diff_keys(
                    tx,
                    n,
                    &rec.diff,
                    keys,
                    roots,
                    self.archive,
                    self.cfg.preimages,
                )?;
                if let Some((root, rows)) = trie {
                    // the trie rows of the block and the root they are, with the block's own rows
                    write_flush(tx, rows)?;
                    tx.put(T::Meta, TRIEROOT_KEY, root.as_slice())?;
                }
                tx.put(T::BlockDiffs, &be(n), &enc_diff(&rec.diff))?;
                if !rec.aux.is_empty() {
                    tx.put(T::Aux, &be(n), &rec.aux)?;
                }
                if let Ok(mut g) = self.pending_tx_state.lock() {
                    if g.as_ref().is_some_and(|(k, _)| *k == n) {
                        if let Some((_, diffs)) = g.take() {
                            tx.put(T::TxStateHist, &be(n), &enc_tx_state(&diffs))?;
                        }
                    }
                }
                if let Ok(mut g) = self.pending_bal.lock() {
                    if g.as_ref()
                        .is_some_and(|(k, h, _)| *k == n && *h == b.hash())
                    {
                        if let Some((_, h, raw)) = g.take() {
                            tx.put(T::BlockAccessLists, &bal_key(n, &h), &raw)?;
                        }
                    }
                }
                if new_base > self.base {
                    // Aux rows stay: executors restore their context from every canonical block.
                    let upto = be(new_base + 1);
                    // Block access lists stay: EIP-7928 requires them for HISTORY_PRUNE_EPOCHS
                    // (14,299 epochs), far beyond this window. History pruning and unwind
                    // delete them.
                    for t in [T::BlockDiffs, T::TxStateHist] {
                        tx.del_range(t, &[], Some(&upto))?;
                    }
                    // ... and no longer than that: lists older than the EIP-7928 window go here
                    if let Some(cut) = n.checked_sub(BAL_RETENTION_BLOCKS) {
                        tx.del_range(T::BlockAccessLists, &[], Some(&be(cut + 1)))?;
                    }
                    // An archive's history index locates prior values in these changesets
                    // at every past height. Dropping them with the state window would leave
                    // index entries pointing at missing rows.
                    if !self.archive {
                        for t in [T::AccountChangeSets, slotcs::TABLE] {
                            tx.del_range(t, &[], Some(&upto))?;
                        }
                    }
                }
            }
        }
        if let Some(l) = committed {
            tx.put(T::Meta, COMMITTED_KEY, &enc_link(l))?;
        }
        Self::meta_rows(tx, m)?;
        Ok(cs)
    }

    /// S1 to S7 for one block. `anchor`: the first commit of a new datadir.
    /// What a block commit checks before S1: the block extends the head, no balance is out of range.
    fn commit_checks(&self, rec: &Record) -> Result<(), StoreError> {
        self.alive()?;
        let b = &rec.block;
        if b.parent() != self.head.1 || b.number() != self.head.0 + 1 {
            return Err(CommitError::NotExtending {
                head: self.head.1,
                parent: b.parent(),
            }
            .into());
        }
        for a in rec.diff.accounts.values().flatten() {
            a.balance.check_legal().map_err(CommitError::from)?;
        }
        if self.manifest.is_none() {
            return Err(StoreError::Unwind(self.head.0));
        }
        Ok(())
    }

    fn commit_inner(
        &mut self,
        rec: &Record,
        committed: Option<Link>,
        anchor: Option<MemFlat>,
    ) -> Result<(), StoreError> {
        let st = self.commit_stage(rec, anchor.as_ref())?;
        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        let cs = self
            .commit_rows(
                &tx,
                rec,
                &st.staged,
                &st.manifest,
                committed.as_ref(),
                anchor.as_ref(),
                st.new_base,
                st.trie.as_ref(),
                &st.keys,
                &st.roots,
            )
            .map_err(|e| self.db_failed(&e))?;
        self.commit_finish(tx, rec, committed, anchor.as_ref(), st, cs)
    }

    /// S1 to S4 of a block commit and what S5 writes with: the journal, the staged segments and their syncs.
    fn commit_stage(
        &mut self,
        rec: &Record,
        anchor: Option<&MemFlat>,
    ) -> Result<CommitStage, StoreError> {
        use KillPoint::*;
        let b = &rec.block;
        let n = b.number();
        // group commit defers the syncs of a block; the first commit of a datadir is always steady
        let defer = self.cfg.group_commit.is_some() && anchor.is_none();
        let batch = defer && self.batch.is_some() && catching_up(b.header.timestamp);
        if !batch {
            // the tip (or a datadir's first block): one transaction per block again
            self.end_batch()?;
        }
        if steady_before_block(
            self.defer_side,
            defer,
            self.deferred,
            self.cfg.group_commit,
            self.steady_at.elapsed(),
        ) {
            self.steady()?;
        }
        if batch {
            self.env.begin_batch();
        }
        // S2 execute: nothing durable
        self.step(K05)?;
        // S3 stage
        let payloads = [
            header_rlp(&b.header),
            body_rlp(&b.body),
            receipts_rlp(&rec.receipts),
        ];
        let mut staged = [None; 3];
        for (i, s) in Segment::ALL.into_iter().enumerate() {
            let st = self
                .segs
                .stage(s, n, &payloads[i])
                .map_err(|e| self.seg_failed(&e))?;
            staged[i] = Some(st);
            self.step([K06, K07, K08][i])?;
        }
        let staged = staged.map(|s| {
            s.unwrap_or(Staged {
                start: 0,
                end: 0,
                digest: B256::ZERO,
                created: false,
            })
        });
        if staged.iter().any(|s| s.created) {
            self.step(K09)?;
        }
        // S4 sync
        for (i, s) in Segment::ALL.into_iter().enumerate() {
            if !defer {
                self.segs.sync_file(s, n).map_err(|_| self.sync_failed())?;
            }
            self.step([K10, K11, K12][i])?;
        }
        if !defer {
            self.segs.sync_dirs().map_err(|_| self.sync_failed())?;
        }
        self.step(K13)?;
        // S5 transaction
        let first = self
            .manifest
            .as_ref()
            .map_or(n, |m| m.entries[0].first_block);
        let manifest = self.next_manifest(
            n,
            b.hash(),
            [
                (staged[0].end, staged[0].digest),
                (staged[1].end, staged[1].digest),
                (staged[2].end, staged[2].digest),
            ],
            first,
        );
        let new_base = if anchor.is_some() {
            n
        } else {
            self.base.max(n.saturating_sub(self.cfg.retention))
        };
        let keys = self
            .state
            .pending_key_hashes(&rec.diff)
            .unwrap_or_else(|| rec.diff.key_hashes());
        let trie = (self.cfg.disk_state && anchor.is_none())
            .then(|| self.state.trie_rows_keys(&rec.diff, &keys));
        let roots = if trie.is_some() {
            self.state.storage_roots(&keys)
        } else {
            BTreeMap::new()
        };
        self.flat_failed()?;
        Ok(CommitStage {
            staged,
            manifest,
            new_base,
            defer,
            trie,
            roots,
            keys,
        })
    }

    /// S5 after the rows, S6 and S7 of a block commit: the transaction commits and the block is published.
    fn commit_finish(
        &mut self,
        tx: Wr<'_>,
        rec: &Record,
        committed: Option<Link>,
        anchor: Option<&MemFlat>,
        st: CommitStage,
        cs: ChangeSet,
    ) -> Result<(), StoreError> {
        use KillPoint::*;
        let CommitStage {
            manifest,
            new_base,
            defer,
            ..
        } = st;
        let n = rec.block.number();
        self.step(K14)?;
        // S6 commit
        if let Err(e) = self.step(K15) {
            if self.committed_on_error && tx.commit().is_ok() {
                // the commit is applied, then the call reports an error: the outcome is unknown
                let _ = self.publish_commit(rec, &manifest, committed, anchor, new_base, cs);
            }
            return Err(e);
        }
        if defer {
            tx.commit().map_err(|e| self.commit_failed(&e))?;
            self.deferred.get_or_insert(n);
        } else {
            self.commit_steady(tx)?;
        }
        self.degraded = None;
        self.publish_commit(rec, &manifest, committed, anchor, new_base, cs)?;
        self.step(K16)?;
        // S7 publish: the visible lengths swap
        self.segs.publish(&manifest);
        self.step(K17)?;
        if let (Some(l), true) = (self.batch, defer && self.env.batch_open()) {
            self.batched += 1;
            if self.batched >= l.blocks || self.env.batch_bytes() >= l.bytes {
                self.flush_batch()?;
            }
        }
        match self.cfg.group_commit {
            Some(t) if defer && !self.defer_side && self.steady_at.elapsed() >= t => self.steady(),
            _ => Ok(()),
        }
    }

    /// The commit returned: the generation, the head and the read model move together.
    fn publish_commit(
        &mut self,
        rec: &Record,
        m: &Manifest,
        committed: Option<Link>,
        anchor: Option<&MemFlat>,
        new_base: u64,
        cs: ChangeSet,
    ) -> Result<(), StoreError> {
        let b = &rec.block;
        self.generation = m.generation;
        self.manifest = Some(m.clone());
        self.head = (b.number(), b.hash());
        if committed.is_some() {
            self.committed = committed;
        }
        self.side.remove(&b.hash());
        self.stateless.remove(&b.hash());
        self.base = new_base;
        match anchor {
            Some(f) => {
                self.state = if self.cfg.disk_state {
                    // the tables hold the anchor rows: the state reads them, the trie rows are built
                    self.disk_provider(
                        b.header.state_root,
                        (b.number(), b.hash()),
                        Vec::new(),
                        self.cfg.retention,
                    )?
                } else {
                    StateProvider::new(
                        Flat::Mem(CowFlat::new(f.clone())),
                        b.number(),
                        b.hash(),
                        self.cfg.retention,
                    )
                    .with_source(Arc::new(ChangeRows(self.env.clone())))
                };
            }
            None => {
                // the rows and the changeset `cs` are in the tables: the model takes what they hold,
                // in both state modes (no second derivation of the priors)
                let r = self
                    .state
                    .commit_written(b.hash(), b.parent(), &rec.diff, cs);
                if let Err(e) = r {
                    // The tables hold the block and the model could not take it: stop, a restart reloads.
                    self.fail_stop(Cause::Io);
                    return Err(e.into());
                }
                // the rows of the block are committed: the trie goes back to its top levels
                self.state.trie_finish();
                self.flat_failed()?;
            }
        }
        Ok(())
    }

    /// The first commit of a new datadir: `header` is the genesis block (or a trusted starting block)
    /// and `flat` its state. It goes through the same protocol as every block. A kill before it
    /// returns leaves files without an MDBX authority (row D2): the next start refuses, and an operator
    /// removes the datadir, which holds nothing.
    pub fn init_anchor(&mut self, header: Header, flat: MemFlat) -> Result<(), StoreError> {
        self.alive()?;
        if self.manifest.is_some() || self.generation != 0 {
            return Err(StoreError::Damaged("the datadir is not new".into()));
        }
        // rows of a snap download that died: opening the datadir as a new one would write over them
        let held = self
            .rd()?
            .is_empty(T::HashedAccounts)
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        if !held {
            return Err(StoreError::Damaged(
                "the state tables hold rows of an unfinished snap download: resume it with --syncmode snap --state.disk, or remove the datadir".into(),
            ));
        }
        let rec = Record {
            block: Block::new(header.clone(), Body::empty_for(&header)),
            receipts: Vec::new(),
            diff: StateDiff::default(),
            aux: Bytes::new(),
        };
        self.commit_inner(&rec, None, Some(flat))?;
        self.reconciling = false;
        Ok(())
    }

    // ---- start-up

    /// The state over the tables for head `base`/chain, with the trie rows checked against `root` (the
    /// head header's state root): used when the marker names `root`, else rebuilt from the flat
    /// tables in one streamed pass and checked. Writes the marker.
    fn disk_provider(
        &mut self,
        root: B256,
        base: (u64, B256),
        chain: Vec<(u64, B256, Option<ChangeSet>)>,
        retention: u64,
    ) -> Result<StateProvider<Flat>, StoreError> {
        let bad = |what: &str| StoreError::Damaged(format!("state tables: {what}"));
        let (ca, cs) = diskflat::caps_for(self.cfg.cache_mb);
        tracing::info!(
            // info-ok: once per start
            "state: disk-state caches hold up to {} accounts and {} slots (--cache {} MB)",
            ca * 2,
            cs * 2,
            self.cfg.cache_mb
        );
        let flat = DiskFlat::with_caps(self.env.clone(), ca, cs);
        let t_migrate = std::time::Instant::now();
        migrate_packed_paths(&self.env).map_err(|e| StoreError::Damaged(e.to_string()))?;
        tracing::info!(
            // info-ok: once per start
            "state: trie key layout checked in {} ms",
            t_migrate.elapsed().as_millis()
        );
        let marker = self
            .rd()?
            .get(T::Meta, TRIEROOT_KEY)
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        if marker.as_deref() != Some(root.as_slice()) {
            let t0 = std::time::Instant::now();
            tracing::info!(
                // info-ok: once per start
                "state: trie rows are not those of the head: rebuilding them from the flat tables"
            );
            let got =
                rebuild(&self.env, &flat, root).map_err(|e| StoreError::Damaged(e.to_string()))?;
            if flat.failed() || got != root {
                return Err(bad("the state tables do not give the head's state root"));
            }
            let tx = self
                .env
                .write()
                .map_err(|e| StoreError::Damaged(e.to_string()))?;
            tx.put(T::Meta, TRIEROOT_KEY, root.as_slice())
                .and_then(|()| tx.commit())
                .map_err(|e| StoreError::Damaged(e.to_string()))?;
            tracing::info!(
                // info-ok: once per start
                "state: trie rows rebuilt in {} s, root {root}",
                t0.elapsed().as_secs()
            );
        }
        let hot = usize::try_from(u64::from(self.cfg.trie_cache_mb) << 20).unwrap_or(usize::MAX);
        let trie =
            StateTrie::persisted(Arc::new(MdbxRows(self.env.clone())), root).with_trie_cache(hot);
        let state = StateProvider::from_head_with(Flat::Disk(flat), base, chain, retention, trie)
            .with_source(Arc::new(ChangeRows(self.env.clone())));
        self.flat_ok(&state)?;
        Ok(state)
    }

    fn load_state(&mut self) -> Result<(), StoreError> {
        let Some(m) = self.manifest.clone() else {
            return Ok(());
        };
        let t0 = std::time::Instant::now();
        let (head_n, head_h) = (m.head_number, m.head_hash);
        let bad = |what: &str| StoreError::Damaged(format!("state tables: {what}"));
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let (head_header, base, hashes, base_hash, chain) = {
            let rd = self.rd()?;
            let head_header = self.header_at(&rd, head_n)?;
            if head_header.hash() != head_h {
                return Err(bad("the head header is not the head of the manifest"));
            }
            let base = match rd.first(T::BlockDiffs).map_err(db)? {
                Some((k, _)) => be_u64(&k).ok_or_else(|| bad("diff key"))?.saturating_sub(1),
                None => head_n,
            };
            let mut hashes = BTreeMap::new();
            for (k, v) in rd.range(T::CanonicalHeaders, &be(base), None).map_err(db)? {
                hashes.insert(
                    be_u64(&k).ok_or_else(|| bad("index key"))?,
                    B256::from_slice(&v),
                );
            }
            let base_hash = *hashes
                .get(&base)
                .ok_or_else(|| bad("no canonical hash at the base"))?;
            // the retained changesets, with the disk state (the memory state reads them below)
            let mut chain = Vec::new();
            if self.cfg.disk_state {
                for k in base + 1..=head_n {
                    let hash = *hashes
                        .get(&k)
                        .ok_or_else(|| bad("a hole in the canonical index"))?;
                    // only the hot window is read now; older blocks are read when a view needs them
                    let cs = if k + xone_state::HOT_BLOCKS > head_n {
                        Some(changeset_of(&rd, k)?)
                    } else {
                        None
                    };
                    chain.push((k, hash, cs));
                }
            }
            (head_header, base, hashes, base_hash, chain)
        };
        let state = if self.cfg.disk_state {
            self.disk_provider(
                head_header.state_root,
                (base, base_hash),
                chain,
                self.cfg.retention,
            )?
        } else {
            let rd = self.rd()?;
            let mut flat = MemFlat::default();
            for (k, v) in rd.range(T::HashedAccounts, &[], None).map_err(db)? {
                flat.set_hashed_account(
                    B256::from_slice(k.get(..32).ok_or_else(|| bad("account key"))?),
                    Some(dec_account(&v).ok_or_else(|| bad("account row"))?),
                );
            }
            for (k, v) in rd.range(T::HashedStorages, &[], None).map_err(db)? {
                flat.set_hashed_slot(
                    B256::from_slice(k.get(..32).ok_or_else(|| bad("slot key"))?),
                    B256::from_slice(k.get(32..64).ok_or_else(|| bad("slot key"))?),
                    U256::from_be_slice(&v),
                );
            }
            if flat_root(&flat) != head_header.state_root {
                return Err(bad("the flat state does not give the head's state root"));
            }
            for k in (base + 1..=head_n).rev() {
                changeset_of(&rd, k)?.revert(&mut flat);
            }
            let mut state = StateProvider::new(
                Flat::Mem(CowFlat::new(flat)),
                base,
                base_hash,
                self.cfg.retention,
            )
            .with_source(Arc::new(ChangeRows(self.env.clone())));
            for k in base + 1..=head_n {
                let diff = rd
                    .get(T::BlockDiffs, &be(k))
                    .map_err(db)?
                    .and_then(|b| dec_diff(&b))
                    .ok_or_else(|| bad("a block diff"))?;
                let (hash, parent) = (hashes.get(&k), hashes.get(&(k - 1)));
                let (Some(hash), Some(parent)) = (hash, parent) else {
                    return Err(bad("a hole in the canonical index"));
                };
                state
                    .commit_block(*hash, *parent, &diff)
                    .map_err(StoreError::State)?;
            }
            state
        };
        let rd = self.rd()?;
        tracing::info!(
            // info-ok: once per start
            "state: head {head_n} loaded from the tables in {} ms ({}, {} blocks of changesets)",
            t0.elapsed().as_millis(),
            if self.cfg.disk_state {
                "disk"
            } else {
                "memory"
            },
            head_n - base
        );
        let mut side = HashMap::new();
        for (_, v) in rd.range(T::SideBlocks, &[], None).map_err(db)? {
            let r = dec_record(&v).ok_or_else(|| bad("a side block"))?;
            side.insert(r.block.hash(), r);
        }
        let mut stateless = HashMap::new();
        for (_, v) in rd.range(T::Stateless, &[], None).map_err(db)? {
            let b = dec_block(&v).ok_or_else(|| bad("a stateless block"))?;
            stateless.insert(b.hash(), b);
        }
        drop(rd);
        (self.state, self.base, self.side, self.stateless) = (state, base, side, stateless);
        Ok(())
    }

    fn has_records(&self) -> bool {
        let Ok(rd) = self.rd() else { return true };
        [T::CanonicalHeaders, T::SideBlocks, T::Stateless, T::SegIdx]
            .iter()
            .any(|t| !rd.is_empty(*t).unwrap_or(true))
    }

    // ---- pruning (ADR-005 section 10)

    /// Removes whole chunk files below `floor`, a multiple of the chunk size, in the three steps of
    /// section 10. Readers stop seeing the blocks at the commit. `floor` must not be above the oldest
    /// openable block: pruning never takes a block whose state or changeset is still served.
    pub fn prune_to(&mut self, floor: u64) -> Result<(), StoreError> {
        use KillPoint::*;
        self.alive()?;
        let Some(old) = self.manifest.clone() else {
            return Err(StoreError::Unwind(floor));
        };
        if !floor.is_multiple_of(self.cfg.per_file)
            || floor <= old.entries[0].first_block
            || floor > self.base
        {
            return Err(StoreError::Unwind(floor));
        }
        self.step(PR1)?;
        // entries are in `Segment::ALL` order: headers, bodies, receipts
        let bodies_from = old.entries[1].first_block;
        let mut m = old;
        m.generation += 1;
        for e in &mut m.entries {
            e.first_block = floor;
        }
        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        let r = (|| -> R<()> {
            // before the body index rows go: they locate the transactions
            prune_tx_lookup(&tx, &self.segs, bodies_from, floor, &mut Lim::none())?;
            prune_log_index(&tx, &self.segs, bodies_from, floor, &mut Lim::none())?;
            let upto = be(floor);
            tx.scan_pages(T::CanonicalHeaders, &[], Some(&upto), SCAN_PAGE, |k, v| {
                tx.del(T::HeaderNumbers, v)?;
                tx.del(T::CanonicalHeaders, k)
            })?;
            for s in Segment::ALL {
                tx.del_range(T::SegIdx, &seg_key(s, 0), Some(&seg_key(s, floor)))?;
            }
            for t in [
                T::BlockDiffs,
                T::Aux,
                T::AccountChangeSets,
                slotcs::TABLE,
                T::TxStateHist,
                T::BlockAccessLists,
                T::ConsensusSnapshot,
            ] {
                tx.del_range(t, &[], Some(&upto))?;
            }
            histidx::prune_below(&tx, floor)?;
            Self::meta_rows(&tx, &m)
        })();
        r.map_err(|e| self.db_failed(&e))?;
        self.commit_steady(tx)?;
        self.generation = m.generation;
        self.manifest = Some(m.clone());
        self.step(PR2)?;
        self.unlink_below(&m, true)
    }

    /// Prunes `TxLookup` rows for canonical blocks strictly below `floor`, advancing in chunks
    /// of up to `batch` blocks from `max(bodies_from, tx_pruned_to)`. Returns the blocks scanned.
    pub fn prune_tx_lookup_below(&mut self, floor: u64, batch: u64) -> Result<u64, StoreError> {
        self.alive()?;
        let Some(m) = self.manifest.clone() else {
            return Ok(0);
        };
        let bodies_from = m.entries[1].first_block;
        let cap = floor.min(self.head.0);
        let rd = self.rd()?;
        let prev = rd
            .get(T::Meta, TX_PRUNED_TO_KEY)
            .map_err(|e| StoreError::Damaged(e.to_string()))?
            .and_then(|b| be_u64(&b))
            .unwrap_or(0);
        drop(rd);
        let from = prev.max(bodies_from);
        if from >= cap {
            return Ok(0);
        }
        let to = cap.min(from.saturating_add(batch.max(1)));
        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        let r = (|| -> R<()> {
            prune_tx_lookup(&tx, &self.segs, from, to, &mut Lim::none())?;
            tx.put(T::Meta, TX_PRUNED_TO_KEY, &be(to))
        })();
        r.map_err(|e| self.db_failed(&e))?;
        self.commit_steady(tx)?;
        Ok(to - from)
    }

    /// P-2 and P-3: unlinks chunk files wholly below the first retained block, then syncs.
    fn unlink_below(&mut self, m: &Manifest, points: bool) -> Result<(), StoreError> {
        let mut first = true;
        let doomed: Vec<_> = self
            .segs
            .orphans(m)
            .map_err(|e| self.seg_failed(&e))?
            .into_iter()
            .filter(|(s, c)| *c < self.segs.chunk(*s, m.head_number))
            .collect();
        for (s, c) in doomed {
            self.segs
                .remove_chunk(s, c)
                .map_err(|e| self.seg_failed(&e))?;
            if points && first {
                self.step(KillPoint::PR3)?;
            }
            first = false;
        }
        if points {
            self.step(KillPoint::PR4)?;
        }
        self.segs.sync_dirs().map_err(|_| self.sync_failed())?;
        if points {
            self.step(KillPoint::PR5)?;
        }
        Ok(())
    }
}

/// Reads of committed rows that do not go through the store's owner, so they never wait for an import
/// and an import never waits for them: each call is one MDBX read transaction, and a header is read
/// from its segment frame (CRC-checked) and checked against the canonical index. The node's history
/// reads what is below its memory window through it.
pub struct StoreReader<D: SegDir> {
    env: Arc<Env>,
    segs: std::sync::RwLock<Segs<D>>,
    /// The `frozen_xseg` row `segs` was loaded from.
    frozen_seen: std::sync::Mutex<Option<Vec<u8>>>,
}

impl<D: SegDir + Clone> MdbxStore<D> {
    /// `--db.segment-readers`: how many read handles of closed segment chunks stay open (0: none).
    /// Readers made after this call (`reader`) use the same budget.
    pub fn set_segment_readers(&mut self, n: usize) {
        self.segs.set_reader_budget(n);
    }

    pub fn reader(&self) -> StoreReader<D> {
        StoreReader {
            env: self.env.clone(),
            frozen_seen: std::sync::Mutex::new(None),
            segs: std::sync::RwLock::new({
                let mut s = Segs::new_with(
                    self.segs.dir.clone(),
                    self.cfg.per_file,
                    self.cfg.max_chunk_bytes,
                );
                s.set_reader_budget(self.segs.reader_budget());
                // frozen (XSEG v2) chunks live under `.seg.v2`: without the rows the reader opens the
                // missing `.seg` path and every block below the open chunk reads as absent
                s.load_frozen(&self.segs.frozen_rows());
                s
            }),
        }
    }

    /// The first closed chunk below `floor` that is not frozen and not in `skip`, with a handle on the segment
    /// directory: the caller builds its v2 file off the store lock
    /// ([`xone_db::segments::freeze::build_frozen`]) and hands the result to [`Self::publish_frozen`].
    pub fn freeze_next(
        &mut self,
        floor: u64,
        skip: &[(Segment, u64)],
    ) -> Result<Option<(FreezeJob, D)>, StoreError> {
        self.alive()?;
        if floor == 0 {
            return Ok(None);
        }
        for (s, c) in self.freeze_candidates(floor)? {
            if skip.contains(&(s, c)) {
                continue;
            }
            match self.segs.freeze_job(s, c) {
                Ok(job) => return Ok(Some((job, self.segs.dir.clone()))),
                Err(SegError::Io(e)) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(self.freeze_failed(e)),
            }
        }
        Ok(None)
    }

    /// Publishes a v2 file built off the store lock for `job`: the SegIdx rows and the frozen set in one
    /// commit, then the v1 file removed. When the chunk moved on since the job was picked (truncated,
    /// rewritten, removed, frozen, or another store open) nothing is published and the unpublished v2 file is
    /// removed, whatever the build returned: it read v1 with no lock, so a torn read of a chunk that was
    /// rewritten meanwhile is an old read, not damage, and the store goes on (false). A failed build of a
    /// chunk that is as the job saw it removes its files too and returns its error. True when the chunk is
    /// frozen now.
    pub fn publish_frozen(
        &mut self,
        job: &FreezeJob,
        built: Result<Frozen, SegError>,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let current = self
            .segs
            .freeze_job_current(job)
            .map_err(|e| self.seg_failed(&e))?;
        if !current {
            self.segs
                .drop_freeze_sidecar(job)
                .map_err(|e| self.seg_failed(&e))?;
            return Ok(false);
        }
        let frozen = match built {
            Ok(f) => f,
            Err(e) => {
                let _ = self.segs.drop_freeze_sidecar(job);
                return Err(self.freeze_failed(e));
            }
        };
        if let Some(xone_db::segments::Probe::Crash) = self.segs.dir.probe("K-freeze-3") {
            return Err(StoreError::Damaged("K-freeze-3".into()));
        }
        self.commit_frozen(frozen)?;
        Ok(true)
    }
}

impl<D: SegDir> StoreReader<D> {
    fn get(&self, t: T, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        self.env.read().map_err(db)?.get(t, key).map_err(db)
    }

    /// Contract code by hash from the persistent `Bytecodes` table, with no store lock. `Ok(None)`:
    /// the store holds no code with this hash; `Err`: the read itself failed.
    pub fn code(&self, hash: B256) -> Result<Option<Bytes>, StoreError> {
        Ok(self
            .get(T::Bytecodes, hash.as_slice())?
            .and_then(|b| coderec::decode(&hash, &b).ok().map(Bytes::from)))
    }

    /// The canonical hash of block `n`.
    pub fn hash(&self, n: u64) -> Result<Option<B256>, StoreError> {
        match self.get(T::CanonicalHeaders, &be(n))? {
            Some(b) if b.len() == 32 => Ok(Some(B256::from_slice(&b))),
            Some(_) => Err(bad_row("canonical index", n)),
            None => Ok(None),
        }
    }

    /// The number of canonical block `hash`.
    pub fn number(&self, hash: B256) -> Result<Option<u64>, StoreError> {
        self.get(T::HeaderNumbers, hash.as_slice())?
            .map(|b| be_u64(&b).ok_or_else(|| StoreError::Damaged(format!("number of {hash}"))))
            .transpose()
    }

    /// The header of canonical block `n`.
    pub fn header(&self, n: u64) -> Result<Option<Header>, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let rd = self.env.read().map_err(db)?;
        let Some(hash) = rd.get(T::CanonicalHeaders, &be(n)).map_err(db)? else {
            return Ok(None);
        };
        if hash.len() != 32 {
            return Err(bad_row("canonical index", n));
        }
        let start = rd
            .get(T::SegIdx, &seg_key(Segment::Headers, n))
            .map_err(db)?
            .and_then(|b| le_u64(&b))
            .ok_or_else(|| bad_row("header index", n))?;
        let h = self
            .seg_read(&rd, Segment::Headers, n, start)
            .and_then(|b| dec_header(&b).ok_or_else(|| bad_row("header", n)))?;
        if h.hash() != B256::from_slice(&hash) {
            return Err(bad_row("header (hash differs from the index)", n));
        }
        Ok(Some(h))
    }

    /// The frame of segment `s` of canonical block `n`, which must be `hash`: `Ok(None)` for a block
    /// that is not in the canonical index, has another hash, or whose rows the store does not hold
    /// (below the retention floor of a minimal node the index rows are deleted). One MDBX read
    /// transaction and the segment file, no store lock and no import lock, so a request for old blocks
    /// never waits for an import (geth-XDC `GetBodyRLP` reads the database with no chain lock,
    /// `core/blockchain_reader.go:130-146`).
    fn frame_of(&self, s: Segment, n: u64, hash: B256) -> Result<Option<Vec<u8>>, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let rd = self.env.read().map_err(db)?;
        if rd.get(T::CanonicalHeaders, &be(n)).map_err(db)?.as_deref() != Some(hash.as_slice()) {
            return Ok(None);
        }
        let Some(start) = rd
            .get(T::SegIdx, &seg_key(s, n))
            .map_err(db)?
            .and_then(|b| le_u64(&b))
        else {
            return Ok(None);
        };
        self.seg_read(&rd, s, n, start).map(Some)
    }

    /// A frame of a segment chunk. A chunk frozen since this reader was made lives in a `.seg.v2` file and
    /// its `.seg` is gone: the committed frozen set is read again when it has changed.
    fn seg_read(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        s: Segment,
        n: u64,
        start: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let row = rd.get(T::Meta, FROZEN_KEY).map_err(db)?;
        {
            let mut seen = self
                .frozen_seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *seen != row && (seen.is_some() || row.is_some()) {
                let rows = match row.as_deref() {
                    None => Vec::new(),
                    Some(b) => decode_frozen(b)
                        .ok_or_else(|| StoreError::Damaged("the frozen chunk row".into()))?,
                };
                let mut segs = self.segs.write().unwrap_or_else(PoisonError::into_inner);
                for (s, c) in rows {
                    if !segs.frozen_rows().contains(&(s, c)) {
                        segs.set_frozen(s, c);
                    }
                }
                *seen = row;
            }
        }
        let read = |segs: &Segs<D>| segs.read(s, n, start);
        let first = read(&self.segs.read().unwrap_or_else(PoisonError::into_inner));
        match first {
            Ok(b) => Ok(b),
            Err(e) => {
                // the store may have cut a chunk at its byte ceiling after this reader was made:
                // reload the cuts and read once more
                let mut segs = self.segs.write().unwrap_or_else(PoisonError::into_inner);
                if segs.reload_cuts() {
                    read(&segs).map_err(|e| StoreError::Damaged(e.to_string()))
                } else {
                    Err(StoreError::Damaged(e.to_string()))
                }
            }
        }
    }

    /// The total difficulty after canonical block `hash` (number `n`): `Ok(None)` when `n`
    /// is not canonical with that hash or the node does not know the exact value (an anchored
    /// datadir below the block its total difficulty was first known at, a datadir made before the
    /// index; an environment without the table reads as unknown).
    pub fn td(&self, n: u64, hash: B256) -> Result<Option<U256>, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let rd = self.env.read().map_err(db)?;
        if rd.get(T::CanonicalHeaders, &be(n)).map_err(db)?.as_deref() != Some(hash.as_slice()) {
            return Ok(None);
        }
        Ok(rd
            .get(T::TotalDifficulty, &be(n))
            .ok()
            .flatten()
            .map(|v| U256::from_be_slice(&v)))
    }

    /// The body of canonical block `hash` (number `n`), see [`Self::frame_of`].
    pub fn body(&self, n: u64, hash: B256) -> Result<Option<Body>, StoreError> {
        self.frame_of(Segment::Bodies, n, hash)?
            .map(|f| dec_body(&f).ok_or_else(|| bad_row("body", n)))
            .transpose()
    }

    /// The receipts of canonical block `hash` (number `n`), see [`Self::frame_of`].
    pub fn receipts(&self, n: u64, hash: B256) -> Result<Option<Vec<Bytes>>, StoreError> {
        self.frame_of(Segment::Receipts, n, hash)?
            .map(|f| dec_receipts(&f).ok_or_else(|| bad_row("receipts", n)))
            .transpose()
    }

    /// Block number and index of transaction `hash` in the canonical chain.
    pub fn tx(&self, hash: B256) -> Result<Option<(u64, u32)>, StoreError> {
        self.get(T::TxLookup, hash.as_slice())?
            .map(|b| {
                let n = be_u64(&b);
                let i = b
                    .get(8..12)
                    .and_then(|i| i.try_into().ok())
                    .map(u32::from_be_bytes);
                n.zip(i)
                    .ok_or_else(|| StoreError::Damaged(format!("transaction index row of {hash}")))
            })
            .transpose()
    }

    /// The row of block `n` in a block-keyed table.
    pub fn row(&self, t: T, n: u64) -> Result<Option<Vec<u8>>, StoreError> {
        self.get(t, &be(n))
    }

    /// Every row of a block-keyed table, ascending.
    pub fn rows(&self, t: T) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        self.rows_in(t, 0, None)
    }

    /// The first `limit` rows of a block-keyed table with `from <= number`, ascending: a seek, not a scan.
    pub fn rows_from(
        &self,
        t: T,
        from: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        self.env
            .read()
            .map_err(db)?
            .range_limit(t, &be(from), None, limit)
            .map_err(db)?
            .into_iter()
            .map(|(k, v)| Ok((be_u64(&k).ok_or_else(|| bad_row(t.name(), 0))?, v)))
            .collect()
    }

    /// The rows of a block-keyed table with `from <= number < to` (no upper bound for `None`), ascending.
    pub fn rows_in(
        &self,
        t: T,
        from: u64,
        to: Option<u64>,
    ) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        self.env
            .read()
            .map_err(db)?
            .range(t, &be(from), to.map(be).as_ref().map(|k| &k[..]))
            .map_err(db)?
            .into_iter()
            .map(|(k, v)| Ok((be_u64(&k).ok_or_else(|| bad_row(t.name(), 0))?, v)))
            .collect()
    }
}

fn bad_row(what: &str, n: u64) -> StoreError {
    StoreError::Damaged(format!("{what} row of block {n}"))
}

impl<D: SegDir> MdbxStore<D> {
    fn unwind_inner(&mut self, number: u64, blocks: Unwound) -> Result<(), StoreError> {
        use KillPoint::*;
        self.alive()?;
        self.end_batch()?;
        let head_n = self.head.0;
        let Some(old) = self.manifest.clone() else {
            return Err(StoreError::Unwind(number));
        };
        let target = self.canonical_hash(number);
        let openable = target.is_some_and(|h| self.state.at(h).is_ok());
        let (Some(target), true) = (target, openable) else {
            return Err(StoreError::Unwind(number));
        };
        if number >= head_n || number < old.entries[0].first_block {
            return Err(StoreError::Unwind(number));
        }
        // Store-level backstop behind Chain::set_head, Core::unwind_to and reorg::check_floor.
        if blocks == Unwound::Keep && self.committed.is_some_and(|c| number < c.number) {
            return Err(StoreError::Unwind(number));
        }
        // The new head's chunk becomes the active one again, and a frozen (v2) chunk is never
        // active: the unwind would succeed and the restart refuse with `SegmentMissing`.
        let frozen = self.segs.frozen_rows();
        if Segment::ALL
            .into_iter()
            .any(|s| frozen.contains(&(s, self.segs.chunk(s, number))))
        {
            return Err(StoreError::Unwind(number));
        }
        // U2 read-only: the new lengths and tail digests, and the blocks that stay as side blocks
        let (ends, dropped) = {
            let rd = self.rd()?;
            let mut ends = [(0u64, B256::ZERO); 3];
            for (i, s) in Segment::ALL.into_iter().enumerate() {
                let start = self
                    .seg_start(&rd, s, number)
                    .ok_or(StoreError::Unwind(number))?;
                let fr = xone_db::segments::frame(number, &self.read_seg(&rd, s, number)?);
                ends[i] = (
                    start + u64::try_from(fr.len()).unwrap_or(u64::MAX),
                    keccak256(&fr),
                );
            }
            let mut dropped = Vec::new();
            for k in (number + 1..=head_n).rev() {
                dropped.push(self.canonical_record(&rd, k)?);
            }
            (ends, dropped)
        };
        let mut manifest = old;
        manifest.generation += 1;
        manifest.head_number = number;
        manifest.head_hash = target;
        for (i, e) in manifest.entries.iter_mut().enumerate() {
            (e.last_block, e.len, e.tail_digest) = (number, ends[i].0, ends[i].1);
        }
        // U3 one transaction
        // The older changesets are read into the model before the rows go: the memory state goes
        // back after the transaction, and B-4 below compares all of them with the reverted rows.
        if self.state.hydrate_above(number).is_err() {
            return Err(self.fail_stop(Cause::Io));
        }
        // What the model undoes, taken before it goes back: B-4 compares it with the reverted rows.
        let model = self.state.changesets_above(number);
        // With the disk state the trie goes back first, so that its rows are in the transaction.
        let trie = if self.cfg.disk_state {
            if self.state.unwind_to(number).is_err() {
                return Err(self.fail_stop(Cause::Io));
            }
            let (root, rows) = self.state.trie_rows_now();
            // The trie went back through the changesets the model holds (decoded at commit or at
            // open). Before anything is written, its root must be the target header's: a wrong
            // changeset row would otherwise commit a wrong state, which no later open checks.
            let want = self
                .rd()
                .and_then(|rd| self.header_at(&rd, number))
                .map(|h| h.state_root);
            match want {
                Ok(want) if want == root => {}
                Ok(want) => return Err(self.unwind_root_mismatch(number, root, want)),
                Err(e @ StoreError::Damaged(_)) => return Err(self.unwind_damaged(e)),
                Err(e) => return Err(self.unwind_lost(e)),
            }
            Some((root, rows))
        } else {
            None
        };
        let env = self.env.clone();
        let done = (|| -> Result<(), StoreError> {
            let tx = env.write().map_err(|e| self.db_failed(&e))?;
            let mut reverted: Vec<(u64, Reverted)> = Vec::new();
            let r = (|| -> R<()> {
                let above = be(number + 1);
                for rec in &dropped {
                    let k = rec.block.number();
                    reverted.push((k, revert_block(&tx, k)?));
                    del_tx_lookup(&tx, &rec.block.body)?;
                    logindex::del(&tx, rec.block.number(), &rec.receipts)?;
                    tx.del(T::HeaderNumbers, rec.block.hash().as_slice())?;
                    if blocks == Unwound::Keep {
                        tx.put(T::SideBlocks, rec.block.hash().as_slice(), &enc_record(rec))?;
                    }
                }
                logindex::unwind_coverage(&tx, number)?;
                self.cut_deferred(&tx, number)?;
                for t in [
                    T::CanonicalHeaders,
                    T::TotalDifficulty,
                    T::BlockDiffs,
                    T::Aux,
                    T::TxStateHist,
                    T::BlockAccessLists,
                    T::ConsensusEpoch,
                    T::ConsensusSnapshot,
                    T::Rewards,
                    T::StagedHeaders,
                    T::StagedBodies,
                ] {
                    tx.del_range(t, &above, None)?;
                }
                for s in Segment::ALL {
                    tx.del_range(T::SegIdx, &seg_key(s, number + 1), Some(&[s.id() + 1]))?;
                }
                if let Some(c) = tx.get(T::Stages, Stage::Finish.name().as_bytes())? {
                    if be_u64(&c).is_some_and(|c| c > number) {
                        tx.put(T::Stages, Stage::Finish.name().as_bytes(), &be(number))?;
                    }
                }
                if let Some((root, rows)) = &trie {
                    write_flush(&tx, rows)?;
                    tx.put(T::Meta, TRIEROOT_KEY, root.as_slice())?;
                }
                Self::meta_rows(&tx, &manifest)
            })();
            r.map_err(|e| self.db_failed(&e))?;
            // B-4, inside the transaction and before it commits: the reverted rows against the
            // model's changesets, over canonical values. Logged and counted, never a stop (see
            // `check_reverted`): the unwind goes on.
            let check = check_reverted(&model, &reverted);
            if !check.mismatches.is_empty() {
                unwind_check::record_mismatch();
                tracing::error!(
                    "xone-db: unwind to {number}: the rows reverted differ from the model's changesets: {} (counted in xone_db_unwind_check_mismatches_total; the unwind goes on)",
                    check.mismatches.join("; ")
                );
            }
            if !check.normalised.is_empty() {
                unwind_check::record_normalised();
                tracing::error!(
                    "xone-db: unwind to {number}: the rows reverted differ from the model's changesets only by a nil value versus a missing key: {} (counted in xone_db_unwind_check_normalised_total; the unwind goes on)",
                    check.normalised.join("; ")
                );
            }
            self.step(U3a)?;
            self.commit_steady(tx)
        })();
        if let Err(e) = done {
            return Err(if trie.is_some() {
                self.unwind_lost(e)
            } else {
                e
            });
        }
        self.degraded = None;
        self.generation = manifest.generation;
        self.head = (number, target);
        self.manifest = Some(manifest.clone());
        self.segs.publish(&manifest);
        if self.cfg.disk_state {
            self.state.trie_finish();
        } else if self.state.unwind_to(number).is_err() {
            return Err(self.fail_stop(Cause::Io));
        }
        if blocks == Unwound::Keep {
            for rec in dropped {
                self.side.insert(rec.block.hash(), rec);
            }
        }
        self.step(U3b)?;
        // U4 cut the segments
        for (i, s) in Segment::ALL.into_iter().enumerate() {
            let chunk = self.segs.chunk(s, number);
            let cut = (|| -> Result<(), SegError> {
                self.segs.truncate(s, chunk, ends[i].0)?;
                for c in self.segs.chunks(s)? {
                    if c > chunk {
                        self.segs.remove_chunk(s, c)?;
                    }
                }
                Ok(())
            })();
            cut.map_err(|e| self.seg_failed(&e))?;
            self.segs
                .sync_chunk(s, chunk)
                .map_err(|_| self.sync_failed())?;
            if i == 0 {
                self.step(U4a)?;
            }
        }
        self.segs.sync_dirs().map_err(|_| self.sync_failed())?;
        self.step(U4b)
    }

    fn stage_row(&self, t: T, number: u64) -> Option<Vec<u8>> {
        self.rd().ok()?.get(t, &be(number)).ok()?
    }
}

/// The committed head number of the `chain.mdbx` at `path`, read-only: `None` when the file
/// does not exist or holds no committed block yet. Nothing is written.
pub fn stored_head(path: &Path) -> Result<Option<u64>, StoreError> {
    if !path.exists() {
        return Ok(None);
    }
    let env = Env::open_read_only(path).map_err(|e| StoreError::Damaged(e.to_string()))?;
    let rd = env.read().map_err(|e| StoreError::Damaged(e.to_string()))?;
    let row = rd
        .get(T::Meta, MANIFEST_KEY)
        .map_err(|e| StoreError::Damaged(e.to_string()))?;
    Ok(row
        .and_then(|b| Manifest::decode(&b).ok())
        .map(|m| m.head_number))
}

/// `xone db clear LogIndex`: empties the log index and its coverage, and has the next fresh head
/// rebuild it ([`MdbxStore::build_deferred_index`]) from the first block whose receipts are retained.
/// The `TxLookup` rows stay as they are.
pub fn clear_log_index(tx: &Wr) -> Result<(), MdbxError> {
    tx.clear(T::LogIndex)?;
    tx.del(T::Meta, logindex::META_KEY)?;
    let Some(m) = tx
        .get(T::Meta, MANIFEST_KEY)?
        .and_then(|b| Manifest::decode(&b).ok())
    else {
        return Ok(());
    };
    tx.put(T::Meta, LOGIDX_REBUILD_KEY, &be(m.entries[2].first_block))
}

/// The committed head header of the `chain.mdbx` at `path`, its rows read from `segs`.
/// Read-only: `None` before the first block.
pub fn stored_head_header<D: SegDir>(
    path: &Path,
    segs: &Segs<D>,
) -> Result<Option<Header>, StoreError> {
    if !path.exists() {
        return Ok(None);
    }
    let db = |e: MdbxError| StoreError::Damaged(e.to_string());
    let env = Env::open_read_only(path).map_err(db)?;
    let rd = env.read().map_err(db)?;
    let Some(m) = rd
        .get(T::Meta, MANIFEST_KEY)
        .map_err(db)?
        .and_then(|b| Manifest::decode(&b).ok())
    else {
        return Ok(None);
    };
    let n = m.head_number;
    let start = rd
        .get(T::SegIdx, &seg_key(Segment::Headers, n))
        .map_err(db)?
        .and_then(|b| le_u64(&b))
        .ok_or_else(|| bad_row("header index", n))?;
    let h = segs
        .read(Segment::Headers, n, start)
        .map_err(|e| StoreError::Damaged(e.to_string()))
        .and_then(|b| dec_header(&b).ok_or_else(|| bad_row("header", n)))?;
    if h.hash() != m.head_hash {
        return Err(bad_row("head header (hash differs from the manifest)", n));
    }
    Ok(Some(h))
}

impl<D: SegDir> MdbxStore<D> {
    /// Verified history below the current floors.
    pub fn backfill_history(
        &mut self,
        headers: &[Header],
        bodies: &[(u64, Body)],
        receipts: &[(u64, Vec<Bytes>)],
    ) -> Result<(), StoreError> {
        self.alive()?;
        let Some(old) = self.manifest.clone() else {
            return Err(StoreError::Damaged(
                "history backfill needs a segment manifest".into(),
            ));
        };
        if headers.is_empty() {
            return Ok(());
        }
        let from = headers[0].number;
        let to = headers.last().map(|h| h.number).unwrap_or(from);
        for (i, h) in headers.iter().enumerate() {
            if h.number != from + u64::try_from(i).unwrap_or(u64::MAX) {
                return Err(StoreError::Damaged(
                    "backfill headers are not consecutive".into(),
                ));
            }
        }
        if to + 1 != old.entries[0].first_block {
            return Err(StoreError::Damaged(format!(
                "backfill {from}..={to} is not immediately below header first_block {}",
                old.entries[0].first_block
            )));
        }
        // A class is written only when its floor moves with it: rows below a floor nothing owns
        // would be read as pruned while TxLookup and LogIndex name them.
        fn covers<X>(rows: &[(u64, X)], from: u64, to: u64, floor: u64) -> bool {
            !rows.is_empty()
                && rows.iter().map(|r| r.0).min() == Some(from)
                && rows.iter().map(|r| r.0).max() == Some(to)
                && to + 1 == floor
        }
        let bodies = if covers(bodies, from, to, old.entries[1].first_block) {
            bodies
        } else {
            &[]
        };
        let receipts = if covers(receipts, from, to, old.entries[2].first_block) {
            receipts
        } else {
            &[]
        };
        let body_map: BTreeMap<u64, &Body> = bodies.iter().map(|(n, b)| (*n, b)).collect();
        let rec_map: BTreeMap<u64, &Vec<Bytes>> = receipts.iter().map(|(n, r)| (*n, r)).collect();
        // Build new frames per (segment, chunk). Chunks are the real files, byte-ceiling cuts
        // included, not the block grid.
        let mut new_frames: [BTreeMap<u64, Vec<u8>>; 3] = Default::default();
        let mut starts: [BTreeMap<u64, u64>; 3] = Default::default();
        let segs = &self.segs;
        let mut put = |i: usize, n: u64, payload: &[u8]| {
            let c = segs.chunk(Segment::ALL[i], n);
            let buf = new_frames[i].entry(c).or_default();
            starts[i].insert(n, u64::try_from(buf.len()).unwrap_or(u64::MAX));
            buf.extend_from_slice(&frame(n, payload));
        };
        for h in headers {
            put(0, h.number, &header_rlp(h));
        }
        for (n, b) in bodies {
            put(1, *n, &body_rlp(b));
        }
        for (n, r) in receipts {
            put(2, *n, &receipts_rlp(r));
        }

        let mut m = old.clone();
        m.generation += 1;
        m.entries[0].first_block = from;
        if !bodies.is_empty() {
            m.entries[1].first_block = from;
        }
        if !receipts.is_empty() {
            m.entries[2].first_block = from;
        }
        // Write chunk files. A chunk below the first one holds no committed byte until the manifest
        // names it and is written in place. The chunk that holds the current first_block is staged
        // whole, new frames first, to a side file that replaces it only after the commit
        //; its SegIdx offsets shift, and when it is the head chunk so does its
        // committed length.
        let mut shift: [Option<(u64, u64)>; 3] = [None; 3];
        for (i, sg) in Segment::ALL.into_iter().enumerate() {
            let e = old.entries[i];
            let first_chunk = self.segs.chunk(sg, e.first_block);
            let head_chunk = self.segs.chunk(sg, e.last_block);
            for (c, buf) in &new_frames[i] {
                if *c == first_chunk && e.first_block > from {
                    let end = (*c == head_chunk).then_some(e.len);
                    let inserted = u64::try_from(buf.len()).unwrap_or(u64::MAX);
                    // streamed: the live chunk is never held in memory
                    self.segs
                        .stage_prepend(sg, *c, buf, end)
                        .map_err(|e| self.seg_failed(&e))?;
                    shift[i] = Some((*c, inserted));
                    if *c == head_chunk {
                        m.entries[i].len += inserted;
                    }
                } else if *c < first_chunk {
                    // A chunk below the floor is new: a frozen row left from before a prune must not
                    // name it, or a restart reads the v2 file that is not there.
                    self.segs
                        .remove_chunk(sg, *c)
                        .map_err(|e| self.seg_failed(&e))?;
                    self.segs
                        .write_chunk(sg, *c, buf)
                        .map_err(|e| self.seg_failed(&e))?;
                } else {
                    return Err(StoreError::Damaged(format!(
                        "backfill would overwrite the live chunk {c} of {sg:?}"
                    )));
                }
            }
        }
        self.segs.sync_dirs().map_err(|_| self.sync_failed())?;

        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        let segs = &self.segs;
        let r = (|| -> R<()> {
            for h in headers {
                tx.put(T::CanonicalHeaders, &be(h.number), h.hash().as_slice())?;
                tx.put(T::HeaderNumbers, h.hash().as_slice(), &be(h.number))?;
            }
            for (i, sg) in Segment::ALL.into_iter().enumerate() {
                if let Some((c, ins)) = shift[i] {
                    let first = old.entries[i].first_block;
                    let last = old.entries[i].last_block;
                    let mut n = first;
                    while n <= last && segs.chunk(sg, n) == c {
                        if let Some(v) = tx.get(T::SegIdx, &seg_key(sg, n))? {
                            if let Some(start) = le_u64(&v) {
                                tx.put(T::SegIdx, &seg_key(sg, n), &(start + ins).to_le_bytes())?;
                            }
                        }
                        n += 1;
                    }
                }
                for (n, off) in &starts[i] {
                    let at = HEADER_LEN + off;
                    tx.put(T::SegIdx, &seg_key(sg, *n), &at.to_le_bytes())?;
                }
            }
            for (n, b) in &body_map {
                put_tx_lookup(&tx, *n, b)?;
            }
            for (n, r) in &rec_map {
                logindex::put(&tx, *n, r)?;
            }
            let frozen = encode_frozen(&self.segs.frozen_rows());
            if tx
                .get(T::Meta, FROZEN_KEY)?
                .is_some_and(|row| *row != *frozen)
            {
                tx.put(T::Meta, FROZEN_KEY, &frozen)?;
            }
            Self::meta_rows(&tx, &m)
        })();
        r.map_err(|e| self.db_failed(&e))?;
        self.commit_steady(tx)?;
        self.generation = m.generation;
        self.manifest = Some(m.clone());
        // The manifest names the new layout now; a kill before these renames is finished at open
        // (`Segs::recover_rewrites`).
        for (sg, s) in Segment::ALL.into_iter().zip(shift) {
            if let Some((c, _)) = s {
                self.segs
                    .finish_rewrite(sg, c)
                    .map_err(|_| self.fail_stop(Cause::Io))?;
            }
        }
        self.segs.sync_dirs().map_err(|_| self.sync_failed())?;
        self.segs.publish(&m);
        Ok(())
    }
}

fn disk_block<'a, D: SegDir>(
    store: &'a MdbxStore<D>,
    hash: B256,
) -> Result<(u64, u64, xone_db::mdbx::Rd<'a>), Missing> {
    let header = store.header(hash).ok_or(Missing::Block(hash))?;
    if store.canonical_hash(header.number) != Some(hash) {
        return Err(Missing::Block(hash));
    }
    let (head_n, _) = store.head();
    let rd = store.env.read().map_err(|_| Missing::ReadFailed)?;
    Ok((header.number, head_n, rd))
}

fn disk_err(e: crate::store::StoreError) -> Missing {
    let _ = e;
    Missing::ReadFailed
}

fn disk_root<D: SegDir>(store: &MdbxStore<D>, hash: B256) -> Result<B256, Missing> {
    let (n, head, rd) = disk_block(store, hash)?;
    history::root_of_block(&rd, n, head).map_err(disk_err)
}

fn disk_walk_accounts<D: SegDir>(
    store: &MdbxStore<D>,
    hash: B256,
    on_account: &mut dyn FnMut(B256, Account),
) -> Result<(), Missing> {
    let (n, head, rd) = disk_block(store, hash)?;
    history::walk_accounts_at(&rd, n, head, on_account).map_err(disk_err)
}

fn disk_walk_slots<D: SegDir>(
    store: &MdbxStore<D>,
    hash: B256,
    on_slot: &mut dyn FnMut(B256, B256, U256),
) -> Result<(), Missing> {
    let (n, head, rd) = disk_block(store, hash)?;
    history::walk_slots_at(&rd, n, head, on_slot).map_err(disk_err)
}

/// The manifest row; no read transaction is a broken layout, not a missing manifest.
fn manifest_of(rd: Option<&Rd<'_>>) -> ManifestState {
    match rd.map(|rd| rd.get(T::Meta, MANIFEST_KEY)) {
        None | Some(Err(_)) => ManifestState::Invalid(DecodeError::BadLayout),
        Some(Ok(None)) => ManifestState::Missing,
        Some(Ok(Some(b))) => match Manifest::decode(&b) {
            Ok(m) => ManifestState::Ok(Box::new(m)),
            Err(e) => ManifestState::Invalid(e),
        },
    }
}

impl<D: SegDir> Store for MdbxStore<D> {
    fn head(&self) -> (u64, B256) {
        self.head
    }

    fn generation(&self) -> u64 {
        self.generation
    }

    fn canonical_hash(&self, number: u64) -> Option<B256> {
        let b = self
            .rd()
            .ok()?
            .get(T::CanonicalHeaders, &be(number))
            .ok()??;
        (b.len() == 32).then(|| B256::from_slice(&b))
    }

    fn header(&self, hash: B256) -> Option<Header> {
        if let Some(r) = self.side.get(&hash) {
            return Some(r.block.header.clone());
        }
        if let Some(b) = self.stateless.get(&hash) {
            return Some(b.header.clone());
        }
        let rd = self.rd().ok()?;
        if let Some(n) = self.canonical_number(&rd, hash) {
            return self.header_at(&rd, n).ok();
        }
        // The published head is this hash: read the segment by number even if
        // the HeaderNumbers row is not visible to this transaction.
        if self.head.1 == hash {
            return self.header_at(&rd, self.head.0).ok();
        }
        None
    }

    fn uncles(&self, hash: B256) -> Option<Vec<Header>> {
        if let Some(r) = self.side.get(&hash) {
            return Some(r.block.body.uncles.clone());
        }
        if let Some(b) = self.stateless.get(&hash) {
            return Some(b.body.uncles.clone());
        }
        let rd = self.rd().ok()?;
        let n = self.canonical_number(&rd, hash)?;
        Some(dec_body(&self.read_seg(&rd, Segment::Bodies, n).ok()?)?.uncles)
    }

    fn record(&self, hash: B256) -> Option<Record> {
        if let Some(r) = self.side.get(&hash) {
            return Some(r.clone());
        }
        let rd = self.rd().ok()?;
        let n = self.canonical_number(&rd, hash)?;
        self.canonical_record(&rd, n).ok()
    }

    fn stateless(&self, hash: B256) -> Option<Block> {
        self.stateless.get(&hash).cloned()
    }

    fn state_at(&self, hash: B256) -> Result<Box<dyn StateRead + '_>, Missing> {
        let pin = self.state.flat().pin();
        let mut diffs: Vec<&StateDiff> = Vec::new();
        let mut cur = hash;
        loop {
            match self.state.at(cur) {
                Ok(view) => {
                    let view = diffs.iter().rev().fold(view, |v, d| v.child(d));
                    return Ok(Box::new(PinnedState {
                        inner: view,
                        _pin: pin,
                    }));
                }
                Err(Missing::ReadFailed) => return Err(Missing::ReadFailed),
                Err(_) => {}
            }
            // A canonical block outside the retained window has no state: it is not a side block.
            let r = self.side.get(&cur).ok_or(Missing::Block(hash))?;
            diffs.push(&r.diff);
            cur = r.block.parent();
        }
    }

    fn snapshot_state(&self, hash: B256) -> Result<Box<dyn StateRead + Send>, Missing> {
        if let Some(v) = self.owned_state(hash) {
            return Ok(Box::new(v?));
        }
        if hash != self.head.1 {
            // fall back: copy the rows of a non-head (side or older) view
            return Ok(Box::new(crate::store::HashedMapState::from_rows(
                self.state_rows(hash)?,
            )));
        }
        match self.state.flat() {
            diskflat::Flat::Disk(src) => {
                let flat = diskflat::DiskFlat::new(src.env());
                let pin = flat.pin();
                Ok(Box::new(PinnedHead { flat, _pin: pin }))
            }
            diskflat::Flat::Mem(_) => unreachable!("memory state is answered above"),
        }
    }

    fn state_with<'a>(
        &'a self,
        base: B256,
        diff: &'a StateDiff,
    ) -> Option<Box<dyn StateRead + 'a>> {
        let view = self.state.at(base).ok()?.child(diff);
        Some(Box::new(PinnedState {
            inner: view,
            _pin: self.state.flat().pin(),
        }))
    }

    /// the rows of S5 are built under a read lock, so the next block reads the head state and its
    /// trie meanwhile (on disk state the head is the committed snapshot of the tables behind the caches, and
    /// the trie rows of the block are collected in S3, under the write lock); S1 to S4 and S6, S7 hold the
    /// write lock. The caller lets no writer in
    /// between (a writer waiting for this transaction while it held the write lock would wait forever).
    fn commit_through(
        lock: &std::sync::RwLock<Self>,
        rec: &Record,
        committed: Option<Link>,
    ) -> Result<(), StoreError> {
        let w = || lock.write().unwrap_or_else(PoisonError::into_inner);
        let mut g = w();
        g.commit_checks(rec)?;
        let st = g.commit_stage(rec, None)?;
        let env = g.env.clone();
        drop(g);
        let tx = match env.write() {
            Ok(tx) => tx,
            Err(e) => return Err(w().db_failed(&e)),
        };
        let rows = lock
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .commit_rows(
                &tx,
                rec,
                &st.staged,
                &st.manifest,
                committed.as_ref(),
                None,
                st.new_base,
                st.trie.as_ref(),
                &st.keys,
                &st.roots,
            );
        let mut g = w();
        let cs = rows.map_err(|e| g.db_failed(&e))?;
        g.commit_finish(tx, rec, committed, None, st, cs)
    }

    fn code(&self, hash: B256) -> Option<Bytes> {
        MdbxStore::code(self, hash)
    }

    fn committed(&self) -> Option<Link> {
        self.committed
    }

    fn stateless_children(&self, parent: B256) -> usize {
        self.stateless
            .values()
            .filter(|b| b.parent() == parent)
            .count()
    }

    fn side_hashes_at(&self, number: u64) -> Vec<(B256, bool)> {
        let mut v: Vec<(B256, bool)> = self
            .side
            .iter()
            .filter(|(_, r)| r.block.header.number == number)
            .map(|(h, _)| (*h, true))
            .chain(
                self.stateless
                    .iter()
                    .filter(|(_, b)| b.header.number == number)
                    .map(|(h, _)| (*h, false)),
            )
            .collect();
        v.sort();
        v
    }

    fn readers(&self) -> Option<xone_db::mdbx::ReaderStats> {
        self.env.long_readers(xone_db::mdbx::LONG_READER);
        Some(self.env.readers())
    }

    fn table_stats(&self) -> Option<Vec<(&'static str, u64, u64)>> {
        let rd = self.env.read().ok()?;
        Some(
            T::ALL
                .iter()
                .filter_map(|t| {
                    rd.stat_in(t.name())
                        .ok()
                        .map(|s| (t.name(), s.entries, s.bytes()))
                })
                .collect(),
        )
    }

    fn log_index_hint(
        &self,
        from: u64,
        to: u64,
        addrs: &[alloy_primitives::Address],
        topics: &[Vec<B256>],
    ) -> Option<(Vec<u64>, (u64, u64))> {
        let rd = self.rd().ok()?;
        logindex::hint(&rd, from, to, addrs, topics).ok().flatten()
    }

    fn state_read_failures(&self) -> u64 {
        match self.state.flat() {
            Flat::Disk(f) => f.failures(),
            Flat::Mem(_) => 0,
        }
    }

    fn durability(&self) -> Durability {
        match (self.dead, self.degraded, self.reconciling) {
            (Some(Dead::Failed(c)), _, _) => Durability::Degraded(c),
            (Some(Dead::Crashed(_)), _, _) => Durability::Degraded(Cause::Io),
            (Some(Dead::Damaged), _, _) => Durability::Degraded(Cause::StateMismatch),
            (None, Some(c), _) => Durability::Degraded(c),
            (None, None, true) => Durability::Degraded(Cause::Reconciling),
            (None, None, false) if self.deferred.is_some() => {
                Durability::Degraded(Cause::GroupCommit)
            }
            (None, None, false) => Durability::Durable,
        }
    }

    fn first_volatile(&self) -> Option<u64> {
        self.deferred
    }

    fn make_steady(&mut self) -> Result<(), StoreError> {
        MdbxStore::steady(self)
    }

    fn set_durable(&mut self) -> Result<(), StoreError> {
        if self.cfg.group_commit.is_some() {
            self.sync_each_fallback = true;
            self.cfg.group_commit = None;
            self.defer_side = false;
        }
        // a node that signs writes one transaction per block
        self.batch = None;
        self.alive()?;
        self.sync_deferred()?;
        self.sync_env()?;
        self.end_batch()
    }

    fn seed_td(&mut self, n: u64, hash: B256, td: U256) -> Result<(), StoreError> {
        self.alive()?;
        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        let r = (|| -> R<bool> {
            if tx.get(T::CanonicalHeaders, &be(n))?.as_deref() != Some(hash.as_slice())
                || tx.get(T::TotalDifficulty, &be(n))?.is_some()
            {
                return Ok(false);
            }
            put_td(&tx, n, td)?;
            Ok(true)
        })();
        match r {
            Ok(true) => self.commit_steady(tx),
            Ok(false) => Ok(()),
            Err(e) => Err(self.db_failed(&e)),
        }
    }

    fn queue_tx_state(&mut self, number: u64, diffs: Vec<StateDiff>) {
        if let Ok(mut g) = self.pending_tx_state.lock() {
            *g = Some((number, diffs));
        }
    }

    fn queue_bal(&mut self, number: u64, hash: B256, raw: Bytes) {
        if let Ok(mut g) = self.pending_bal.lock() {
            *g = Some((number, hash, raw));
        }
    }

    fn bal(&self, number: u64, hash: B256) -> Result<Option<Bytes>, StoreError> {
        let rd = self.rd()?;
        rd.get(T::BlockAccessLists, &bal_key(number, &hash))
            .map(|v| v.map(Bytes::from))
            .map_err(|e| StoreError::Damaged(e.to_string()))
    }

    fn tx_state(&self, number: u64) -> Result<Option<Vec<StateDiff>>, StoreError> {
        let rd = self.rd()?;
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        match rd.get(T::TxStateHist, &be(number)).map_err(db)? {
            None => Ok(None),
            Some(b) => dec_tx_state(&b)
                .ok_or_else(|| StoreError::Damaged(format!("tx state of block {number}")))
                .map(Some),
        }
    }

    fn commit_block(&mut self, rec: &Record, committed: Option<Link>) -> Result<(), StoreError> {
        self.commit_checks(rec)?;
        self.commit_inner(rec, committed, None)
    }

    fn unwind_to(&mut self, number: u64, blocks: Unwound) -> Result<(), StoreError> {
        self.unwind_inner(number, blocks)
    }

    fn put_side(&mut self, rec: &Record) -> Result<(), StoreError> {
        self.alive()?;
        for a in rec.diff.accounts.values().flatten() {
            a.balance.check_legal().map_err(CommitError::from)?;
        }
        let (hash, enc) = (rec.block.hash(), enc_record(rec));
        self.small_txn(
            |tx| {
                tx.put(T::SideBlocks, hash.as_slice(), &enc)?;
                tx.del(T::Stateless, hash.as_slice())
            },
            |s| {
                s.stateless.remove(&hash);
                s.side.insert(hash, rec.clone());
            },
        )
    }

    fn prune_side(&mut self, below: u64) -> Result<usize, StoreError> {
        let old: Vec<B256> = self
            .side
            .iter()
            .filter(|(_, r)| r.block.header.number <= below)
            .map(|(h, _)| *h)
            .chain(
                self.stateless
                    .iter()
                    .filter(|(_, b)| b.header.number <= below)
                    .map(|(h, _)| *h),
            )
            .collect();
        if old.is_empty() {
            return Ok(0);
        }
        self.small_txn(
            |tx| {
                for h in &old {
                    tx.del(T::SideBlocks, h.as_slice())?;
                    tx.del(T::Stateless, h.as_slice())?;
                }
                Ok(())
            },
            |s| {
                for h in &old {
                    s.side.remove(h);
                    s.stateless.remove(h);
                }
            },
        )?;
        Ok(old.len())
    }

    fn side_count(&self) -> usize {
        self.side.len() + self.stateless.len()
    }

    fn engine_tags(&self) -> (Option<B256>, Option<B256>) {
        let Ok(rd) = self.rd() else {
            return (None, None);
        };
        let get = |k: &[u8]| {
            let v = rd.get(T::Meta, k).ok().flatten()?;
            <[u8; 32]>::try_from(&*v).ok().map(B256::from)
        };
        (get(SAFE_KEY), get(FINALIZED_KEY))
    }

    fn put_engine_tags(
        &mut self,
        safe: Option<B256>,
        finalized: Option<B256>,
    ) -> Result<(), StoreError> {
        self.small_txn(
            |tx| {
                for (k, h) in [(SAFE_KEY, safe), (FINALIZED_KEY, finalized)] {
                    match h {
                        Some(h) => tx.put(T::Meta, k, h.as_slice())?,
                        None => tx.del(T::Meta, k)?,
                    }
                }
                Ok(())
            },
            |_| {},
        )
    }

    fn put_stateless(&mut self, block: &Block) -> Result<(), StoreError> {
        let (hash, enc) = (block.hash(), enc_block(block));
        self.small_txn(
            |tx| tx.put(T::Stateless, hash.as_slice(), &enc),
            |s| {
                s.stateless.insert(hash, block.clone());
            },
        )
    }

    fn checkpoint(&self, stage: Stage) -> u64 {
        match stage {
            Stage::Execution => self.head.0,
            s => self
                .rd()
                .ok()
                .and_then(|rd| rd.get(T::Stages, s.name().as_bytes()).ok()?)
                .and_then(|b| be_u64(&b))
                .unwrap_or(0),
        }
    }

    fn staged_header(&self, number: u64) -> Option<Header> {
        dec_header(&self.stage_row(T::StagedHeaders, number)?)
    }

    fn staged_body(&self, number: u64) -> Option<Body> {
        dec_body(&self.stage_row(T::StagedBodies, number)?)
    }

    fn stage_headers(&mut self, headers: &[Header]) -> Result<(), StoreError> {
        self.small_txn(
            |tx| {
                for h in headers {
                    tx.put(T::StagedHeaders, &be(h.number), &header_rlp(h))?;
                }
                match headers.last() {
                    Some(h) => tx.put(T::Stages, Stage::Headers.name().as_bytes(), &be(h.number)),
                    None => Ok(()),
                }
            },
            |_| (),
        )
    }

    fn stage_bodies(&mut self, from: u64, bodies: &[Body]) -> Result<(), StoreError> {
        self.small_txn(
            |tx| {
                for (n, b) in (from..).zip(bodies) {
                    tx.put(T::StagedBodies, &be(n), &body_rlp(b))?;
                }
                match u64::try_from(bodies.len()) {
                    Ok(len) if len > 0 => tx.put(
                        T::Stages,
                        Stage::Bodies.name().as_bytes(),
                        &be(from + len - 1),
                    ),
                    _ => Ok(()),
                }
            },
            |_| (),
        )
    }

    fn set_checkpoint(&mut self, stage: Stage, number: u64) -> Result<(), StoreError> {
        self.small_txn(
            |tx| tx.put(T::Stages, stage.name().as_bytes(), &be(number)),
            |_| (),
        )
    }

    fn finish(&mut self, up_to: u64) -> Result<(), StoreError> {
        self.small_txn(
            |tx| {
                let below = be(up_to + 1);
                tx.del_range(T::StagedHeaders, &[], Some(&below))?;
                tx.del_range(T::StagedBodies, &[], Some(&below))?;
                tx.put(T::Stages, Stage::Finish.name().as_bytes(), &be(up_to))
            },
            |_| (),
        )
    }

    fn unwind_stages(&mut self, number: u64) -> Result<(), StoreError> {
        self.small_txn(
            |tx| {
                let above = be(number + 1);
                tx.del_range(T::StagedHeaders, &above, None)?;
                tx.del_range(T::StagedBodies, &above, None)?;
                for (k, v) in tx.range(T::Stages, &[], None)? {
                    if be_u64(&v).is_some_and(|c| c > number) {
                        tx.put(T::Stages, &k, &be(number))?;
                    }
                }
                Ok(())
            },
            |_| (),
        )
    }

    fn state_rows(&self, hash: B256) -> Result<StateRows, Missing> {
        let never = std::sync::atomic::AtomicBool::new(false);
        // `never` is not set: `None` cannot come back
        self.state_rows_cancel(hash, &never)?
            .ok_or(Missing::Block(hash))
    }

    fn state_rows_cancel(
        &self,
        hash: B256,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<StateRows>, Missing> {
        if self.cfg.disk_state {
            // the in-memory copy is refused on disk state; snap/1 is served through snapserve windows (DiskSnap) instead
            return Err(Missing::Block(hash));
        }
        let Some((accounts, storage)) = self.state.rows_at_cancel(hash, cancel)? else {
            return Ok(None);
        };
        self.state_copies
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Some(StateRows { accounts, storage }))
    }

    fn walk_accounts_from(
        &self,
        hash: B256,
        start: B256,
        f: &mut dyn FnMut(B256, Account) -> bool,
    ) -> Result<(), Missing> {
        if self.cfg.disk_state {
            // as `state_rows`: a node on disk state does not serve this read
            return Err(Missing::Block(hash));
        }
        self.state.walk_accounts_from(hash, start, f)
    }

    fn walk_slots_from(
        &self,
        hash: B256,
        ha: B256,
        start: B256,
        f: &mut dyn FnMut(B256, U256) -> bool,
    ) -> Result<(), Missing> {
        if self.cfg.disk_state {
            return Err(Missing::Block(hash));
        }
        self.state.walk_slots_from(hash, ha, start, f)
    }

    fn walk_state_page(
        &self,
        hash: B256,
        start: B256,
        max: usize,
        f: &mut dyn FnMut(xone_state::StateRow) -> bool,
    ) -> Result<Option<B256>, Missing> {
        if self.cfg.disk_state {
            return snapserve::view(self, hash)?.walk_state_page(start, max, f);
        }
        self.state.walk_state_page(hash, start, max, f)
    }

    fn state_root_of_block(&self, hash: B256) -> Result<B256, Missing> {
        if !self.cfg.disk_state {
            let mut rows = self.state_rows(hash)?;
            rows.accounts.sort_unstable_by_key(|(h, _)| *h);
            rows.storage.sort_unstable_by_key(|(a, k, _)| (*a, *k));
            return Ok(xone_state::trie::root_of_sorted_rows(
                &rows.accounts,
                &rows.storage,
            ));
        }
        disk_root(self, hash)
    }

    fn walk_hashed_accounts(
        &self,
        hash: B256,
        on_account: &mut dyn FnMut(B256, Account),
    ) -> Result<(), Missing> {
        if !self.cfg.disk_state {
            let mut rows = self.state_rows(hash)?;
            rows.accounts.sort_unstable_by_key(|(h, _)| *h);
            for (h, a) in rows.accounts {
                on_account(h, a);
            }
            return Ok(());
        }
        disk_walk_accounts(self, hash, on_account)
    }

    fn walk_hashed_slots(
        &self,
        hash: B256,
        on_slot: &mut dyn FnMut(B256, B256, U256),
    ) -> Result<(), Missing> {
        if !self.cfg.disk_state {
            let mut rows = self.state_rows(hash)?;
            rows.storage.sort_unstable_by_key(|(a, k, _)| (*a, *k));
            for (a, k, v) in rows.storage {
                on_slot(a, k, v);
            }
            return Ok(());
        }
        disk_walk_slots(self, hash, on_slot)
    }

    fn snap_block(&self, hash: B256) -> Result<(u64, B256), Missing> {
        let header = self.header(hash).ok_or(Missing::Block(hash))?;
        if self.canonical_hash(header.number) != Some(hash) {
            return Err(Missing::Block(hash));
        }
        Ok((header.number, header.state_root))
    }

    fn preimage(&self, hash: B256) -> Option<Bytes> {
        let rd = self.env.read().ok()?;
        rd.get(T::Preimages, hash.as_slice()).ok()?.map(Bytes::from)
    }

    fn anchor(&self) -> Option<Bytes> {
        self.anchor.clone()
    }

    fn install_snapshot(&mut self, mut s: Install) -> Result<(), StoreError> {
        self.alive()?;
        self.end_batch()?;
        if self.manifest.is_some() || self.generation != 0 || self.has_records() {
            return Err(StoreError::NotEmpty);
        }
        let bad = StoreError::BadInstall;
        if self.archive {
            // an archive holds the state of every block from genesis: nothing below a pivot
            return Err(bad("an archive datadir starts at genesis"));
        }
        let (Some(pivot), Some(top)) = (s.records.last(), s.headers.last()) else {
            return Err(bad("no blocks"));
        };
        if pivot.block.hash() != top.hash() || s.headers.len() < s.records.len() {
            return Err(bad("the last header is not the last record"));
        }
        if !s
            .headers
            .windows(2)
            .all(|w| w[1].number == w[0].number + 1 && w[1].parent_hash == w[0].hash())
            || !s.records.windows(2).all(|w| {
                w[1].block.number() == w[0].block.number() + 1
                    && w[1].block.parent() == w[0].block.hash()
            })
        {
            return Err(bad("blocks are not consecutive and linked"));
        }
        let (number, hash) = (pivot.block.number(), pivot.block.hash());
        if s.rows_in_tables && !self.cfg.disk_state {
            return Err(bad("rows in the tables need the disk state"));
        }
        let mut flat = MemFlat::default();
        for (a, x) in &s.state.accounts {
            x.balance.check_legal().map_err(CommitError::from)?;
            if !self.cfg.disk_state {
                flat.set_hashed_account(*a, Some(x.clone()));
            }
        }
        if !self.cfg.disk_state {
            for (a, k, v) in &s.state.storage {
                flat.set_hashed_slot(*a, *k, *v);
            }
        }
        // the root is streamed over the sorted rows: hashing `flat` would copy the whole state again
        s.state.accounts.sort_unstable_by_key(|(h, _)| *h);
        s.state.storage.sort_unstable_by_key(|(a, k, _)| (*a, *k));
        if s.state.accounts.windows(2).any(|w| w[0].0 == w[1].0)
            || s.state
                .storage
                .windows(2)
                .any(|w| (w[0].0, w[0].1) == (w[1].0, w[1].1))
        {
            return Err(bad("duplicate state rows"));
        }
        let got = if s.rows_in_tables {
            // The rows are in the tables already. The download's last pass built the trie rows
            // and computed this root, and marked the rows with it: that is the check, not a
            // second pass over every slot. Without the marker the root is streamed from the rows.
            let marked = self
                .rd()?
                .get(T::Meta, TRIEROOT_KEY)
                .map_err(|e| StoreError::Damaged(e.to_string()))?;
            match marked.as_deref() {
                Some(m) if m == pivot.block.header.state_root.as_slice() => {
                    pivot.block.header.state_root
                }
                _ => snapstate::SnapState::state_root_of(&self.env)
                    .map_err(|e| StoreError::Damaged(e.0))?,
            }
        } else {
            root_of_sorted_rows(&s.state.accounts, &s.state.storage)
        };
        if got != pivot.block.header.state_root {
            return Err(bad("the state does not give the pivot's state root"));
        }
        let (h_first, r_first) = (s.headers[0].number, s.records[0].block.number());
        let per = self.cfg.per_file;
        // Frames per segment and chunk; `starts[i][n]` is the frame offset inside its chunk.
        let mut chunks: [BTreeMap<u64, Vec<u8>>; 3] = Default::default();
        let mut starts: [BTreeMap<u64, u64>; 3] = Default::default();
        let mut put = |i: usize, n: u64, payload: &[u8]| {
            let buf = chunks[i].entry(chunk_of(n, per)).or_default();
            starts[i].insert(n, HEADER_LEN + u64::try_from(buf.len()).unwrap_or(u64::MAX));
            buf.extend_from_slice(&frame(n, payload));
        };
        for h in &s.headers {
            put(0, h.number, &header_rlp(h));
        }
        for r in &s.records {
            put(1, r.block.number(), &body_rlp(&r.block.body));
            put(2, r.block.number(), &receipts_rlp(&r.receipts));
        }
        let mut entries = [SegmentEntry {
            segment: Segment::Headers,
            first_block: 0,
            last_block: number,
            len: 0,
            tail_digest: B256::ZERO,
        }; 3];
        for (i, sg) in Segment::ALL.into_iter().enumerate() {
            for (c, buf) in &chunks[i] {
                self.segs
                    .write_chunk(sg, *c, buf)
                    .map_err(|e| self.seg_failed(&e))?;
            }
            let (_, last) = chunks[i].iter().next_back().ok_or(bad("no frames"))?;
            let at = starts[i][&number];
            entries[i] = SegmentEntry {
                segment: sg,
                first_block: if i == 0 { h_first } else { r_first },
                last_block: number,
                len: HEADER_LEN + u64::try_from(last.len()).unwrap_or(u64::MAX),
                tail_digest: keccak256(&last[usize::try_from(at - HEADER_LEN).unwrap_or(0)..]),
            };
        }
        self.segs.sync_dirs().map_err(|_| self.sync_failed())?;
        let manifest = Manifest {
            generation: 1,
            head_number: number,
            head_hash: hash,
            entries,
        };
        let t_install = std::time::Instant::now();
        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        let r = (|| -> R<()> {
            for (a, x) in &s.state.accounts {
                put_account(&tx, a, &x.rlp())?;
            }
            for (a, k, v) in &s.state.storage {
                put_slot(&tx, a, k, &v.to_be_bytes::<32>())?;
            }
            for (h, p) in &s.preimages {
                // kept only when it proves itself, with the length of an address or of a slot
                if keccak256(p) == *h && matches!(p.len(), 20 | 32) {
                    tx.put(T::Preimages, h.as_slice(), p)?;
                }
            }
            for h in &s.headers {
                tx.put(T::CanonicalHeaders, &be(h.number), h.hash().as_slice())?;
                tx.put(T::HeaderNumbers, h.hash().as_slice(), &be(h.number))?;
                tx.put(
                    T::SegIdx,
                    &seg_key(Segment::Headers, h.number),
                    &starts[0][&h.number].to_le_bytes(),
                )?;
            }
            for r in &s.records {
                let n = r.block.number();
                for (i, sg) in [(1, Segment::Bodies), (2, Segment::Receipts)] {
                    tx.put(T::SegIdx, &seg_key(sg, n), &starts[i][&n].to_le_bytes())?;
                }
                put_tx_lookup(&tx, n, &r.block.body)?;
                logindex::put(&tx, n, &r.receipts)?;
            }
            tx.put(T::Meta, HISTORY_KEY, &[1])?;
            // a download's cursors are done with
            tx.clear(T::SnapProgress)?;
            if !s.anchor.is_empty() {
                tx.put(T::Meta, ANCHOR_KEY, &s.anchor)?;
            }
            Self::meta_rows(&tx, &manifest)
        })();
        r.map_err(|e| self.db_failed(&e))?;
        let t_rows = t_install.elapsed();
        self.commit_steady(tx)?;
        tracing::info!(
            // info-ok: once per install
            "state: install rows {} ms, commit {} ms",
            t_rows.as_millis(),
            t_install.elapsed().saturating_sub(t_rows).as_millis()
        );
        self.generation = 1;
        self.manifest = Some(manifest.clone());
        self.head = (number, hash);
        self.base = number;
        self.state = if self.cfg.disk_state {
            // the rows of the trie are built from the tables just committed
            let root = s.headers.last().map_or(B256::ZERO, |h| h.state_root);
            self.disk_provider(root, (number, hash), Vec::new(), s.retention)?
        } else {
            StateProvider::new(Flat::Mem(CowFlat::new(flat)), number, hash, s.retention)
                .with_source(Arc::new(ChangeRows(self.env.clone())))
        };
        self.anchor = (!s.anchor.is_empty()).then_some(s.anchor);
        self.segs.publish(&manifest);
        self.reconciling = false;
        Ok(())
    }

    fn prune_parts(
        &mut self,
        headers_from: u64,
        bodies_from: u64,
        receipts_from: u64,
    ) -> Result<(), StoreError> {
        use KillPoint::*;
        self.alive()?;
        let (head, _) = self.head;
        let Some(old) = self.manifest.clone() else {
            return Err(StoreError::Unwind(0));
        };
        if headers_from > bodies_from.min(receipts_from)
            || bodies_from > head
            || receipts_from > head
        {
            return Err(StoreError::Prune {
                headers_from,
                records_from: bodies_from.max(receipts_from),
                head,
            });
        }
        // A bounded call moves each floor at most `step` blocks, so the index rows that go with
        // the floor move (up to 5 a block) stay within the budget too; the next call goes on.
        let step = self.prune_budget.map_or(u64::MAX, |(rows, _)| {
            u64::try_from(rows / 5).unwrap_or(u64::MAX).max(1)
        });
        let [h_from, b_from, r_from] = xone_db::prune_floors(
            old.entries.map(|e| e.first_block),
            [headers_from, bodies_from, receipts_from],
            step,
        );
        let lookup_from = old.entries[1].first_block;
        let logs_from = old.entries[2].first_block;
        self.step(PR1)?;
        let mut receipt_keep = self.read_receipt_keep();
        if !receipt_keep.addresses.is_empty() && logs_from < r_from {
            let env = self.env.clone();
            let stx = env.write().map_err(|e| self.db_failed(&e))?;
            self.stash_selective_receipts(&stx, logs_from, r_from, &mut receipt_keep, head)?;
            self.commit_steady(stx)?;
        }
        let mut m = old;
        m.generation += 1;
        for (i, e) in m.entries.iter_mut().enumerate() {
            e.first_block = [h_from, b_from, r_from][i];
        }
        let env = self.env.clone();
        let tx = env.write().map_err(|e| self.db_failed(&e))?;
        let mut lim = self.prune_budget.map_or(Lim::none(), |(rows, t)| Lim {
            rows,
            deadline: Some(std::time::Instant::now() + t),
        });
        let r = (|| -> R<bool> {
            // resume where an earlier bounded call stopped; the floors move only at the end
            let cur = |k: &[u8]| -> R<u64> {
                Ok(tx.get(T::Meta, k)?.and_then(|b| be_u64(&b)).unwrap_or(0))
            };
            // before the body index rows go: they locate the transactions
            let lk = prune_tx_lookup(
                &tx,
                &self.segs,
                lookup_from.max(cur(PRUNE_LOOKUP_CURSOR_KEY)?),
                b_from,
                &mut lim,
            )?;
            let lg = prune_log_index(
                &tx,
                &self.segs,
                logs_from.max(cur(PRUNE_LOG_CURSOR_KEY)?),
                r_from,
                &mut lim,
            )?;
            tx.put(T::Meta, PRUNE_LOOKUP_CURSOR_KEY, &be(lk))?;
            tx.put(T::Meta, PRUNE_LOG_CURSOR_KEY, &be(lg))?;
            if lk < b_from || lg < r_from {
                return Ok(false);
            }
            // The last stage is bounded by the same budget: rows go in key order
            // and a call that runs out returns before the floors move; the next call goes on.
            let upto = be(b_from.min(r_from));
            let mut tables = vec![T::BlockDiffs, T::Aux];
            // An archive's history index locates prior values in the changesets at every past
            // height, as on the commit path: a body or receipt window does not drop them.
            if !self.archive {
                tables.extend([T::AccountChangeSets, slotcs::TABLE]);
                // same transaction as the first deletion: rows below `upto` may be half gone
                // after a budgeted call, while the manifest floors still say they exist
                let below = cur(PRUNE_CS_BELOW_KEY)?.max(b_from.min(r_from));
                tx.put(T::Meta, PRUNE_CS_BELOW_KEY, &be(below))?;
            }
            for t in tables {
                if !del_below(&tx, t, &[], &upto, &mut lim, |_, _| Ok(()))? {
                    return Ok(false);
                }
            }
            // `ConsensusEpoch` stays: 48 bytes an epoch, and `XDPoS_getBlockInfoByEpochNum` reads it
            let upto = be(h_from);
            if !del_below(&tx, T::ConsensusSnapshot, &[], &upto, &mut lim, |_, _| {
                Ok(())
            })? {
                return Ok(false);
            }
            // The canonical and index rows go in the same transaction as the floor move, not under
            // the budget: above the old floor a read and the start-up window load them, and a
            // restart between two calls refused the datadir ("no index row for Bodies of block 0").
            // A bounded call moved each floor at most `step` blocks (above), so these stay bounded.
            tx.scan_pages(T::CanonicalHeaders, &[], Some(&upto), SCAN_PAGE, |k, v| {
                tx.del(T::HeaderNumbers, v)?;
                tx.del(T::CanonicalHeaders, k)
            })?;
            for s in Segment::ALL {
                let f = match s {
                    Segment::Headers => h_from,
                    Segment::Bodies => b_from,
                    Segment::Receipts => r_from,
                };
                tx.del_range(T::SegIdx, &seg_key(s, 0), Some(&seg_key(s, f)))?;
            }
            Self::meta_rows(&tx, &m)?;
            Ok(true)
        })();
        let done = r.map_err(|e| self.db_failed(&e))?;
        self.commit_steady(tx)?;
        if !done {
            return Ok(());
        }
        self.generation = m.generation;
        self.manifest = Some(m.clone());
        self.step(PR2)?;
        self.unlink_below(&m, true)
    }

    fn set_prune_budget(&mut self, limit: Option<(usize, std::time::Duration)>) {
        self.prune_budget = limit;
    }

    fn receipt_keep(&self) -> ReceiptKeep {
        self.read_receipt_keep()
    }

    fn selective_receipts(&self, n: u64) -> Option<Vec<SelectiveReceipt>> {
        let rows = self.rd().ok()?.prefix(T::SelectiveReceipts, &be(n)).ok()?;
        rows.iter()
            .map(|(k, v)| {
                let i = u32::from_be_bytes(k.get(8..12)?.try_into().ok()?);
                dec_selective(u64::from(i), v)
            })
            .collect()
    }

    fn set_retain_logs(&mut self, rules: Vec<(alloy_primitives::Address, Window)>) {
        let mut k = self.read_receipt_keep();
        let first = self
            .manifest
            .as_ref()
            .map_or(0, |m| m.entries[2].first_block);
        k.addresses = rules.iter().map(|(a, _)| *a).collect();
        for (a, window) in rules {
            // a new windowed address is complete only from the receipts that still exist
            match k.windows.get_mut(&a) {
                Some(w) => w.window = window,
                None if window != Window::Full => {
                    k.windows.insert(
                        a,
                        AddrWindow {
                            window,
                            floor: first,
                        },
                    );
                }
                None => {}
            }
        }
        let bytes = encode_receipt_keep(&k);
        let _ = self.small_txn(|tx| tx.put(T::Meta, RECEIPT_KEEP_KEY, &bytes), |_| ());
    }

    fn backfill_history(
        &mut self,
        headers: &[Header],
        bodies: &[(u64, Body)],
        receipts: &[(u64, Vec<Bytes>)],
    ) -> Result<(), StoreError> {
        MdbxStore::backfill_history(self, headers, bodies, receipts)
    }

    fn build_deferred_index(&mut self, max: usize) -> Result<usize, StoreError> {
        MdbxStore::build_deferred_index(self, max)
    }

    fn freeze_below(&mut self, floor: u64) -> Result<usize, StoreError> {
        self.alive()?;
        if floor == 0 {
            return Ok(0);
        }
        let mut done = 0usize;
        for (s, c) in self.freeze_candidates(floor)? {
            if let Err(e) = self.freeze_one(s, c) {
                // a missing file is skipped; anything else stops
                let msg = e.to_string();
                if msg.contains("NotFound") || msg.contains("empty chunk") {
                    continue;
                }
                return Err(e);
            }
            done += 1;
        }
        Ok(done)
    }

    fn manifest_state(&self) -> ManifestState {
        manifest_of(self.rd().as_ref().ok())
    }

    fn scan(&self) -> Scan {
        let rd = self.rd();
        let mut manifest = manifest_of(rd.as_ref().ok());
        let tails = match &rd {
            Ok(rd) => self.segs.scan(&manifest, |s, n| self.seg_start(rd, s, n)),
            Err(_) => Ok(xone_db::segments::Scanned {
                tails: Segment::ALL
                    .iter()
                    .map(|s| SegmentTail {
                        segment: *s,
                        present: false,
                        file_len: 0,
                        committed_tail_ok: false,
                        ahead_frames: 0,
                    })
                    .collect(),
                header_version: None,
            }),
        };
        let tails = match tails {
            Ok(t) => t,
            // A read error at start-up is a refusal, not an empty datadir.
            Err(_) => {
                manifest = ManifestState::Invalid(DecodeError::BadLayout);
                xone_db::segments::Scanned {
                    tails: Vec::new(),
                    header_version: None,
                }
            }
        };
        if let (ManifestState::Ok(_), Some(v)) = (&manifest, tails.header_version) {
            manifest = ManifestState::Invalid(DecodeError::Version(v));
        }
        Scan {
            generation: self.generation,
            manifest,
            tails: tails.tails,
            has_records: self.has_records(),
        }
    }

    fn repair(&mut self, actions: &[Action]) -> Result<(), StoreError> {
        use KillPoint::*;
        self.alive()?;
        self.end_batch()?;
        if let Some(m) = self.manifest.clone() {
            // Orphan chunk files (a kill between K09 and K16, an unwind below a chunk, or a prune that
            // stopped before its unlinks) carry no committed data.
            let orphans = self.segs.orphans(&m).map_err(|e| self.seg_failed(&e))?;
            for (s, c) in &orphans {
                self.segs
                    .remove_chunk(*s, *c)
                    .map_err(|e| self.seg_failed(&e))?;
            }
            for a in actions {
                let e = xone_db::segments::entry(&m, a.segment);
                let chunk = self.segs.chunk(e.segment, e.last_block);
                if a.quarantine {
                    self.segs
                        .quarantine(a.segment, chunk, a.to_len, &format!("g{}", m.generation))
                        .map_err(|e| self.seg_failed(&e))?;
                    self.step(RP3)?;
                }
                self.segs
                    .truncate(a.segment, chunk, a.to_len)
                    .map_err(|e| self.seg_failed(&e))?;
                self.step(RP1)?;
                self.segs
                    .sync_chunk(a.segment, chunk)
                    .map_err(|_| self.sync_failed())?;
                self.step(RP2)?;
            }
            if !orphans.is_empty() || !actions.is_empty() {
                self.segs.sync_dirs().map_err(|_| self.sync_failed())?;
            }
        }
        // K-freeze-1..4: a committed freeze keeps no v1 file; an uncommitted one keeps no sidecar.
        if self
            .segs
            .drop_freeze_leftovers()
            .map_err(|e| self.seg_failed(&e))?
            > 0
        {
            self.segs.sync_dirs().map_err(|_| self.sync_failed())?;
        }
        // An old datadir can hold the retired intent journal; it was an input log, never replayed.
        self.segs
            .dir
            .remove(JOURNAL_TMP)
            .and_then(|()| self.segs.dir.remove(JOURNAL))
            .and_then(|()| self.segs.dir.sync("journal"))
            .map_err(|_| self.sync_failed())?;
        self.load_state()?;
        self.reconciling = false;
        Ok(())
    }
}

/// [`MdbxStore::set_defer_side_writes`]: a side write joins the deferred group only while blocks are
/// deferred. With none deferred (just after a steady point, or with group commit off) it stays a
/// steady commit of its own, as before.
fn side_joins_group(defer_side: bool, deferred: Option<u64>) -> bool {
    defer_side && deferred.is_some()
}

/// [`MdbxStore::set_defer_side_writes`]: the steady point of a deferred group, taken before the
/// next block commit starts once the group commit period has passed.
fn steady_before_block(
    defer_side: bool,
    defer: bool,
    deferred: Option<u64>,
    period: Option<std::time::Duration>,
    since_steady: std::time::Duration,
) -> bool {
    defer_side && defer && deferred.is_some() && period.is_some_and(|t| since_steady >= t)
}

#[cfg(test)]
mod defer_side_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn side_writes_join_only_a_deferred_group_when_enabled() {
        assert!(side_joins_group(true, Some(7)));
        // nothing deferred: the side write is steady itself (a block before it is already steady)
        assert!(!side_joins_group(true, None));
        // XDC and every node without the setting: unchanged, always steady
        assert!(!side_joins_group(false, Some(7)));
        assert!(!side_joins_group(false, None));
    }

    #[test]
    fn the_steady_point_moves_before_the_next_block_only_when_enabled() {
        let p = Some(Duration::from_secs(1));
        assert!(steady_before_block(
            true,
            true,
            Some(3),
            p,
            Duration::from_secs(2)
        ));
        assert!(!steady_before_block(
            true,
            true,
            Some(3),
            p,
            Duration::from_millis(10)
        ));
        assert!(!steady_before_block(
            true,
            true,
            None,
            p,
            Duration::from_secs(2)
        ));
        // the first commit of a datadir (not deferred) is steady on its own path
        assert!(!steady_before_block(
            true,
            false,
            Some(3),
            p,
            Duration::from_secs(2)
        ));
        assert!(!steady_before_block(
            false,
            true,
            Some(3),
            p,
            Duration::from_secs(2)
        ));
        assert!(!steady_before_block(
            true,
            true,
            Some(3),
            None,
            Duration::from_secs(2)
        ));
    }
}

#[cfg(test)]
mod frozen_reader_tests {
    use super::*;

    fn freeze_store(tag: &str) -> (tempfile::TempDir, MdbxStore<xone_db::segments::OsDir>) {
        let dir = tempfile::Builder::new().prefix(tag).tempdir().unwrap();
        let seg = xone_db::segments::OsDir::open(dir.path()).unwrap();
        let store = MdbxStore::open(
            &dir.path().join("chain.mdbx"),
            seg,
            Config {
                retention: 8,
                per_file: 4,
                max_chunk_bytes: 0,
                preimages: Preimages::default(),
                readahead: Default::default(),
                group_commit: None,
                disk_state: false,
                cache_mb: 0,
                trie_cache_mb: 0,
                geometry: Default::default(),
            },
        )
        .unwrap();
        (dir, store)
    }

    fn frames_from(first: u64, tag: &[u8]) -> Vec<u8> {
        let mut f = frame(first, tag);
        f.extend_from_slice(&frame(first + 1, tag));
        f
    }

    /// A v2 file built off the store lock is published (index rows and frozen set in one commit, v1
    /// removed) only while its chunk is as the job saw it; otherwise, or when the build failed, nothing is
    /// frozen, the unpublished v2 file is removed and the store stays alive.
    #[test]
    fn a_chunk_built_off_the_lock_is_published_only_while_it_is_current() {
        use xone_db::segments::freeze::{build_frozen, v2_path};
        let (_dir, mut store) = freeze_store("publish");
        let (h, b) = (Segment::Headers, Segment::Bodies);
        store.segs.write_chunk(h, 0, &frames_from(0, b"h")).unwrap();
        let job = store.segs.freeze_job(h, 0).unwrap();
        let built = build_frozen(&store.segs.dir.clone(), &job, &Default::default());
        assert!(store.publish_frozen(&job, built).unwrap());
        assert_eq!(store.segs.frozen_rows(), vec![(h, 0)]);
        let has = |s: &MdbxStore<xone_db::segments::OsDir>, name: &str| {
            s.segs.dir.open(name).unwrap().is_some()
        };
        assert!(!has(&store, &chunk_path(h, 0)), "v1 removed");
        assert!(has(&store, &v2_path(h, 0)));
        let rd = store.env.read().unwrap();
        assert!(rd.get(T::SegIdx, &seg_key(h, 1)).unwrap().is_some());
        let meta = rd.get(T::Meta, FROZEN_KEY).unwrap().unwrap();
        assert_eq!(decode_frozen(&meta), Some(vec![(h, 0)]));
        drop(rd);

        // rewritten while its build ran: not published, its v2 file removed, v1 kept
        store.segs.write_chunk(b, 0, &frames_from(0, b"b")).unwrap();
        let job = store.segs.freeze_job(b, 0).unwrap();
        let built = build_frozen(&store.segs.dir.clone(), &job, &Default::default());
        store.segs.write_chunk(b, 0, &frames_from(0, b"B")).unwrap();
        assert!(!store.publish_frozen(&job, built).unwrap());
        assert_eq!(store.segs.frozen_rows(), vec![(h, 0)]);
        assert!(!has(&store, &v2_path(b, 0)) && has(&store, &chunk_path(b, 0)));

        // a failed build freezes nothing and does not stop the store
        let job = store.segs.freeze_job(b, 0).unwrap();
        let failed = Err(SegError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty chunk",
        )));
        assert!(store.publish_frozen(&job, failed).is_err());
        assert!(store.alive().is_ok());
        assert_eq!(store.segs.frozen_rows(), vec![(h, 0)]);
        assert!(!has(&store, &v2_path(b, 0)) && has(&store, &chunk_path(b, 0)));
    }

    /// A build reads v1 with no store lock, so a chunk that is rewritten, cut or removed meanwhile can
    /// make it fail with a torn read. The job is stale then and the store goes on: the old read is dropped
    /// with its v2 file, whatever the build returned. Fails on a publish that looks at the error first.
    #[test]
    fn a_stale_job_is_dropped_whatever_its_build_returned() {
        use xone_db::segments::freeze::{build_frozen, v2_path};
        type Moved = fn(&mut MdbxStore<xone_db::segments::OsDir>);
        type Build = fn() -> Option<SegError>;
        let (_dir, mut store) = freeze_store("stale");
        let h = Segment::Headers;
        let moves: [(&str, Moved); 3] = [
            ("rewritten", |s| {
                s.segs
                    .write_chunk(Segment::Headers, 0, &frames_from(0, b"X"))
                    .unwrap();
            }),
            ("cut", |s| {
                let f = s
                    .segs
                    .dir
                    .open(&chunk_path(Segment::Headers, 0))
                    .unwrap()
                    .unwrap();
                let to = f.size().unwrap() - u64::try_from(frame(1, b"h").len()).unwrap();
                s.segs.truncate(Segment::Headers, 0, to).unwrap();
            }),
            ("removed", |s| {
                s.segs.remove_chunk(Segment::Headers, 0).unwrap()
            }),
        ];
        let builds: [(&str, Build); 6] = [
            ("built", || None),
            ("corrupt", || Some(SegError::Corrupt(0))),
            ("eof", || {
                Some(SegError::Io(io::ErrorKind::UnexpectedEof.into()))
            }),
            ("not found", || {
                Some(SegError::Io(io::ErrorKind::NotFound.into()))
            }),
            ("panicked", || {
                Some(SegError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the freeze build panicked",
                )))
            }),
            ("out of space", || {
                Some(SegError::Io(io::Error::from_raw_os_error(28)))
            }),
        ];
        for (moved, mv) in moves {
            for (what, build) in builds {
                store.segs.write_chunk(h, 0, &frames_from(0, b"h")).unwrap();
                let job = store.segs.freeze_job(h, 0).unwrap();
                let first = build_frozen(&store.segs.dir.clone(), &job, &Default::default());
                assert!(store.segs.dir.open(&v2_path(h, 0)).unwrap().is_some());
                mv(&mut store);
                let built = build().map_or(first, Err);
                assert!(
                    !store.publish_frozen(&job, built).unwrap(),
                    "{moved}, {what}: nothing is published"
                );
                assert!(store.alive().is_ok(), "{moved}, {what}: the store stopped");
                assert!(store.segs.frozen_rows().is_empty());
                assert!(
                    store.segs.dir.open(&v2_path(h, 0)).unwrap().is_none(),
                    "{moved}, {what}: the v2 file stays"
                );
            }
        }
    }

    /// A failed build of a chunk that is as the job saw it removes the v2 file it left. A kind of
    /// failure that is not damage leaves the store alive; damage of the chunk still stops it.
    #[test]
    fn a_failed_build_of_a_current_job_removes_its_v2_file() {
        use xone_db::segments::freeze::{build_frozen, v2_path};
        let (_dir, mut store) = freeze_store("failed");
        let h = Segment::Headers;
        store.segs.write_chunk(h, 0, &frames_from(0, b"h")).unwrap();
        let job = store.segs.freeze_job(h, 0).unwrap();
        let leave_v2 = |s: &MdbxStore<xone_db::segments::OsDir>| {
            let _ = build_frozen(&s.segs.dir.clone(), &job, &Default::default()).unwrap();
            assert!(s.segs.dir.open(&v2_path(h, 0)).unwrap().is_some());
        };
        let gone = |s: &MdbxStore<xone_db::segments::OsDir>| {
            s.segs.dir.open(&v2_path(h, 0)).unwrap().is_none()
                && s.segs.dir.open(&chunk_path(h, 0)).unwrap().is_some()
        };
        for kind in [io::ErrorKind::InvalidData, io::ErrorKind::Interrupted] {
            leave_v2(&store);
            let failed = Err(SegError::Io(kind.into()));
            assert!(store.publish_frozen(&job, failed).is_err(), "{kind:?}");
            assert!(store.alive().is_ok(), "{kind:?} is not damage");
            assert!(gone(&store), "{kind:?}: the v2 file stays");
        }
        leave_v2(&store);
        assert!(store
            .publish_frozen(&job, Err(SegError::Corrupt(0)))
            .is_err());
        assert!(store.alive().is_err(), "a damaged chunk stops the store");
        assert!(gone(&store), "the v2 file of a damaged chunk stays");
    }

    /// The next chunk to freeze off the lock is the first closed one below the floor that is not
    /// frozen and not skipped; the active chunk and a chunk that ends above the floor are never picked.
    #[test]
    fn freeze_next_picks_the_first_closed_chunk_below_the_floor() {
        let (_dir, mut store) = freeze_store("next");
        let h = Segment::Headers;
        for c in [0, 4, 8] {
            store.segs.write_chunk(h, c, &frames_from(c, b"h")).unwrap();
        }
        store.head = (9, B256::ZERO);
        let pick = |s: &mut MdbxStore<_>, floor, skip: &[(Segment, u64)]| {
            s.freeze_next(floor, skip)
                .unwrap()
                .map(|(j, _)| (j.segment, j.chunk))
        };
        assert_eq!(pick(&mut store, 9, &[]), Some((h, 0)));
        assert_eq!(pick(&mut store, 9, &[(h, 0)]), Some((h, 4)));
        assert_eq!(pick(&mut store, 9, &[(h, 0), (h, 4)]), None, "8 is active");
        assert_eq!(pick(&mut store, 5, &[(h, 0)]), None, "4..8 ends above 5");
        assert_eq!(pick(&mut store, 0, &[]), None);
        store.segs.set_frozen(h, 0);
        assert_eq!(pick(&mut store, 9, &[]), Some((h, 4)));
    }

    /// A failed unwind transaction after the disk state moved is fail-stop, even for the otherwise
    /// recoverable `NoSpace`, and leaves no same-boot marker: a restart reopens.
    #[test]
    fn a_full_map_after_the_disk_state_unwound_stops_the_store() {
        let dir = std::env::temp_dir().join(format!("xone-unwind-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let open = || {
            MdbxStore::open(
                &dir.join("chain.mdbx"),
                xone_db::segments::OsDir::open(&dir).unwrap(),
                Config {
                    retention: 8,
                    per_file: 4,
                    max_chunk_bytes: 0,
                    preimages: Preimages::default(),
                    readahead: Default::default(),
                    group_commit: None,
                    disk_state: true,
                    cache_mb: 0,
                    trie_cache_mb: 0,
                    geometry: Default::default(),
                },
            )
        };
        let mut store = open().unwrap();
        let e = store.db_failed(&MdbxError::map_full());
        assert_eq!(e, StoreError::Degraded(Cause::NoSpace));
        assert!(store.alive().is_ok(), "a plain full map is recoverable");
        let e = store.unwind_lost(e);
        assert_eq!(e, StoreError::Degraded(Cause::NoSpace));
        assert_eq!(store.alive(), Err(StoreError::Degraded(Cause::NoSpace)));
        drop(store);
        assert!(open().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A root mismatch on an unwind stops the store with `Damaged`, and leaves no same-boot marker.
    #[test]
    fn an_unwind_root_mismatch_stops_the_store_without_the_fsync_guard() {
        let dir = std::env::temp_dir().join(format!("xone-unwind-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let open = || {
            MdbxStore::open(
                &dir.join("chain.mdbx"),
                xone_db::segments::OsDir::open(&dir).unwrap(),
                Config {
                    retention: 8,
                    per_file: 4,
                    max_chunk_bytes: 0,
                    preimages: Preimages::default(),
                    readahead: Default::default(),
                    group_commit: None,
                    disk_state: true,
                    cache_mb: 0,
                    trie_cache_mb: 0,
                    geometry: Default::default(),
                },
            )
        };
        let mut store = open().unwrap();
        let (got, want) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let e = store.unwind_root_mismatch(3, got, want);
        assert!(
            matches!(&e, StoreError::Damaged(m) if m.contains("unwind to block 3")
                && m.contains(&got.to_string()) && m.contains(&want.to_string())),
            "{e:?}"
        );
        assert!(
            matches!(store.alive(), Err(StoreError::Damaged(_))),
            "{:?}",
            store.alive()
        );
        assert_eq!(
            store.durability(),
            Durability::Degraded(Cause::StateMismatch)
        );
        drop(store);
        assert!(
            open().is_ok(),
            "no FSYNC_FAILED marker: the same boot reopens"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A full map at the commit is the recoverable `NoSpace` of a write: no same-boot marker, so a
    /// restart with a larger `--db.max-size` opens the store. Another commit error stays fail-stop.
    #[test]
    fn a_full_map_at_the_commit_does_not_block_the_restart() {
        let dir = std::env::temp_dir().join(format!("xone-commit-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let open = || {
            MdbxStore::open(
                &dir.join("chain.mdbx"),
                xone_db::segments::OsDir::open(&dir).unwrap(),
                Config {
                    retention: 8,
                    per_file: 4,
                    max_chunk_bytes: 0,
                    preimages: Preimages::default(),
                    readahead: Default::default(),
                    group_commit: None,
                    disk_state: false,
                    cache_mb: 0,
                    trie_cache_mb: 0,
                    geometry: Default::default(),
                },
            )
        };
        let mut store = open().unwrap();
        let e = store.commit_failed(&MdbxError::map_full());
        assert_eq!(e, StoreError::Degraded(Cause::NoSpace));
        drop(store);
        let mut store = open().unwrap();
        let e = store.commit_failed(&MdbxError::busy());
        assert_eq!(e, StoreError::Degraded(Cause::FsyncFailed));
        drop(store);
        assert!(matches!(open(), Err(OpenError::FsyncFailedSameBoot(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `StoreReader` made after `compact-history` / `freeze_below` must open the `.seg.v2` file of a
    /// frozen chunk, not the missing `.seg` one: otherwise every block of a frozen chunk reads as absent.
    #[test]
    fn a_reader_knows_the_frozen_chunks_of_its_store() {
        let dir = std::env::temp_dir().join(format!("xone-frozen-reader-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seg = xone_db::segments::OsDir::open(&dir).unwrap();
        let mut store = MdbxStore::open(
            &dir.join("chain.mdbx"),
            seg,
            Config {
                retention: 8,
                per_file: 4,
                max_chunk_bytes: 0,
                preimages: Preimages::default(),
                readahead: Default::default(),
                group_commit: None,
                disk_state: false,
                cache_mb: 0,
                trie_cache_mb: 0,
                geometry: Default::default(),
            },
        )
        .unwrap();
        store.segs.load_frozen(&[(Segment::Headers, 0)]);
        let r = store.reader();
        let path = |r: &StoreReader<_>, s| r.segs.read().unwrap().file_path(s, 0);
        assert_eq!(
            r.segs.read().unwrap().frozen_rows(),
            store.segs.frozen_rows()
        );
        assert!(path(&r, Segment::Headers).ends_with(".seg.v2"));
        assert!(path(&r, Segment::Bodies).ends_with(".seg"));
        // a chunk frozen after the reader was made is known at its next read
        let env = store.env.clone();
        let tx = env.write().unwrap();
        tx.put(
            T::Meta,
            FROZEN_KEY,
            &encode_frozen(&[(Segment::Headers, 0), (Segment::Bodies, 0)]),
        )
        .unwrap();
        store.commit_steady(tx).unwrap();
        assert!(path(&r, Segment::Bodies).ends_with(".seg"));
        let _ = r.seg_read(&r.env.read().unwrap(), Segment::Bodies, 0, 0);
        assert!(path(&r, Segment::Bodies).ends_with(".seg.v2"));
        drop((r, store));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod consensus_probe_tests {
    use super::*;

    /// `reward_rows` tests the `Rewards` table for rows with `consensus_range(0, 0)`.
    /// That must read one row past 0, not the table: rows only far above 0 still show.
    #[test]
    fn a_zero_range_reads_one_row_past_it() {
        let dir = std::env::temp_dir().join(format!("xone-consensus-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seg = xone_db::segments::OsDir::open(&dir).unwrap();
        let mut store = MdbxStore::open(
            &dir.join("chain.mdbx"),
            seg,
            Config {
                retention: 8,
                per_file: 4,
                max_chunk_bytes: 0,
                preimages: Preimages::default(),
                readahead: Default::default(),
                group_commit: None,
                disk_state: false,
                cache_mb: 0,
                trie_cache_mb: 0,
                geometry: Default::default(),
            },
        )
        .unwrap();
        assert!(store.consensus_range(T::Rewards, 0, 0).unwrap().is_empty());
        for n in 1..=200u64 {
            store.put_consensus(T::Rewards, n * 900, b"r").unwrap();
        }
        assert_eq!(
            store.consensus_range(T::Rewards, 0, 0).unwrap(),
            vec![(900, b"r".to_vec())]
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(16))]

        /// Property: for any rows and any `from <= to`, `consensus_range` answers
        /// the rows inside `from..=to` and then at most the first row above `to`, never more.
        #[test]
        fn consensus_range_reads_the_bound_and_one_row_past_it(
            keys in proptest::collection::btree_set(0u64..5_000, 0..24),
            from in 0u64..5_000,
            span in 0u64..2_000,
        ) {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let to = from + span;
            let dir = std::env::temp_dir().join(format!(
                "xone-consensus-prop-{}-{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let seg = xone_db::segments::OsDir::open(&dir).unwrap();
            let mut store = MdbxStore::open(
                &dir.join("chain.mdbx"),
                seg,
                Config {
                    retention: 8,
                    per_file: 4,
                    max_chunk_bytes: 0,
                    preimages: Preimages::default(),
                    readahead: Default::default(),
                    group_commit: None,
                    disk_state: false,
                    cache_mb: 0,
                    trie_cache_mb: 0,
                    geometry: Default::default(),
                },
            )
            .unwrap();
            for k in &keys {
                store.put_consensus(T::Rewards, *k, b"r").unwrap();
            }
            let mut want: Vec<u64> = keys.iter().copied().filter(|k| (from..=to).contains(k)).collect();
            want.extend(keys.iter().copied().find(|k| *k > to));
            let got: Vec<u64> = store
                .consensus_range(T::Rewards, from, to)
                .unwrap()
                .into_iter()
                .map(|r| r.0)
                .collect();
            drop(store);
            let _ = std::fs::remove_dir_all(&dir);
            proptest::prop_assert_eq!(got, want);
        }
    }
}

#[cfg(test)]
mod tx_lookup_tests {
    use super::*;

    #[test]
    fn lookup_value_names_its_block() {
        let v = [&be(42)[..], &7u32.to_be_bytes()].concat();
        assert_eq!(tx_lookup_block(&v), Some(42));
        assert_eq!(tx_lookup_block(&v[..7]), None);
    }

    fn body_with(txs: impl IntoIterator<Item = Vec<u8>>) -> Body {
        Body {
            transactions: txs.into_iter().map(Bytes::from).collect(),
            uncles: vec![],
            withdrawals: None,
        }
    }

    fn env_at(tag: &str) -> (std::path::PathBuf, Env) {
        let dir = std::env::temp_dir().join(format!(
            "xone-txlookup-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.mdbx");
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_geometry(&path, &names, true, Default::default()).unwrap();
        (dir, env)
    }

    /// Sorted puts write the same rows as one-by-one upserts, including a repeated hash
    /// (the later index wins), and the rows are still there after the env is reopened.
    #[test]
    fn sorted_lookup_rows_match_one_by_one_and_survive_a_reopen() {
        let mut txs: Vec<Vec<u8>> = (0u32..64).map(|i| i.to_be_bytes().to_vec()).collect();
        txs.push(txs[7].clone());
        let body = body_with(txs);
        let expect: std::collections::BTreeMap<_, Vec<u8>> = body
            .transactions
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let i = u32::try_from(i).unwrap();
                (keccak256(t), [&be(9)[..], &i.to_be_bytes()].concat())
            })
            .collect();
        assert_eq!(expect.len(), 64);
        let (dir, env) = env_at("sort");
        let path = dir.join("chain.mdbx");
        {
            let tx = env.write().unwrap();
            put_tx_lookup(&tx, 9, &body).unwrap();
            tx.commit().unwrap();
        }
        let check = |env: &Env| {
            let rd = env.read().unwrap();
            for (k, v) in &expect {
                assert_eq!(
                    rd.get(T::TxLookup, k.as_slice()).unwrap().as_deref(),
                    Some(v.as_slice())
                );
            }
        };
        check(&env);
        drop(env);
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_geometry(&path, &names, true, Default::default()).unwrap();
        check(&env);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A hegota-devnet-0 frame transaction is indexed under EIP-8141's identifying hash, the hash
    /// JSON-RPC looks it up by, and its row goes with the block's.
    #[test]
    fn a_hegota0_transaction_is_indexed_by_its_identifying_hash() {
        use xone_evm::frame::{Frame, FrameTx, Mode, Profile};
        let mut claim = vec![0u8; 64];
        claim[31] = 1;
        claim.extend_from_slice(&[9; 65]);
        let f = FrameTx {
            chain_id: 1,
            profile: Profile::Hegota0,
            nonce_keys: vec![],
            nonce_seq: 0,
            sender: alloy_primitives::Address::repeat_byte(0x11),
            frames: vec![Frame {
                mode: Mode::Proof,
                flags: 0,
                to: Some(alloy_primitives::Address::repeat_byte(0x81)),
                execution_gas: 5_000,
                state_gas: 0,
                value: alloy_primitives::U256::ZERO,
                data: claim.into(),
            }],
            max_fee: alloy_primitives::Bytes::from_static(&[1]),
            max_priority_fee: alloy_primitives::Bytes::new(),
            blob_hashes: vec![],
        };
        let raw = f.encode();
        let id = f.identifying_hash();
        assert_ne!(id, keccak256(&raw));
        let body = body_with(vec![vec![0xc0], raw.clone()]);
        let (dir, env) = env_at("proof");
        {
            let tx = env.write().unwrap();
            put_tx_lookup(&tx, 9, &body).unwrap();
            tx.commit().unwrap();
        }
        {
            let rd = env.read().unwrap();
            let row = [&be(9)[..], &1u32.to_be_bytes()].concat();
            assert_eq!(
                rd.get(T::TxLookup, id.as_slice()).unwrap().as_deref(),
                Some(row.as_slice())
            );
            assert_eq!(
                rd.get(T::TxLookup, keccak256(&raw).as_slice()).unwrap(),
                None
            );
            assert!(rd
                .get(T::TxLookup, keccak256([0xc0]).as_slice())
                .unwrap()
                .is_some());
        }
        {
            let tx = env.write().unwrap();
            del_tx_lookup(&tx, &body).unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            env.read().unwrap().get(T::TxLookup, id.as_slice()).unwrap(),
            None
        );
        drop(env);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod write_diff_ordered_tests {
    use super::*;
    use alloy_primitives::Address;

    fn addr(i: u8) -> Address {
        Address::repeat_byte(i)
    }

    fn acc(nonce: u64, balance: u64) -> Account {
        Account {
            nonce,
            balance: xone_primitives::WideBalance::from(U256::from(balance)),
            ..Account::default()
        }
    }

    fn slot(i: u8) -> B256 {
        B256::repeat_byte(i)
    }

    fn env_at(tag: &str) -> (std::path::PathBuf, Env) {
        let dir = std::env::temp_dir().join(format!(
            "xone-writediff-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.mdbx");
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_geometry(&path, &names, true, Default::default()).unwrap();
        (dir, env)
    }

    fn dump(rd: &Rd, t: T) -> BTreeMap<Vec<u8>, Vec<u8>> {
        rd.prefix(t, &[]).unwrap().into_iter().collect()
    }

    fn dump_tables(env: &Env) -> BTreeMap<&'static str, BTreeMap<Vec<u8>, Vec<u8>>> {
        let rd = env.read().unwrap();
        [
            T::HashedAccounts,
            T::HashedStorages,
            T::AccountChangeSets,
            slotcs::TABLE,
            T::AccountHistory,
            T::StorageHistory,
            T::Preimages,
        ]
        .into_iter()
        .map(|t| (t.name(), dump(&rd, t)))
        .collect()
    }

    /// The previous one-by-one upsert path, kept so the ordered writer can be checked against it.
    fn write_diff_one_by_one(
        tx: &Wr,
        n: u64,
        d: &StateDiff,
        archive: bool,
        keep: Preimages,
    ) -> R<()> {
        let index = archive && histidx::published_tx(tx);
        let slot_cs = |ha: &B256, hs: &B256, prior: &[u8]| -> R<()> {
            tx.put(slotcs::TABLE, &slotcs::key(n, ha, hs), prior)?;
            if archive {
                if index {
                    histidx::append_height(tx, T::StorageHistIdx, &hist_skey(ha, hs, 0)[..64], n)?;
                } else {
                    tx.put(T::StorageHistory, &hist_skey(ha, hs, n), prior)?;
                }
            }
            Ok(())
        };
        for (a, new) in &d.accounts {
            let ha = keccak256(a);
            let prior = match tx.get(T::HashedAccounts, ha.as_slice())? {
                None => vec![0],
                Some(r) => [&[1][..], &r].concat(),
            };
            tx.put(T::AccountChangeSets, &cs_key(n, &ha), &prior)?;
            if archive {
                if index {
                    histidx::append_height(tx, T::AccountHistIdx, ha.as_slice(), n)?;
                } else {
                    tx.put(T::AccountHistory, &hist_key(&ha, n), &prior)?;
                }
            }
            if new.is_none() || d.wiped.contains(a) {
                tx.scan_prefix(T::HashedStorages, ha.as_slice(), SCAN_PAGE, |k, v| {
                    let hs = B256::from_slice(&k[32..]);
                    slot_cs(&ha, &hs, &enc_slot_value(U256::from_be_slice(v)))?;
                    del_slot(tx, &ha, &hs)
                })?;
            }
            if new.is_some() {
                put_preimage(tx, a.as_slice(), keep)?;
            }
        }
        for ((a, s), v) in &d.storage {
            if matches!(d.accounts.get(a), Some(None)) {
                continue;
            }
            let (ha, hs) = (keccak256(a), keccak256(s));
            let prior = tx
                .get(T::HashedStorages, &hashed_skey(&ha, &hs))?
                .unwrap_or_else(|| vec![0; 32]);
            if !d.wiped.contains(a) || tx.get(slotcs::TABLE, &slotcs::key(n, &ha, &hs))?.is_none() {
                slot_cs(&ha, &hs, &enc_slot_value(U256::from_be_slice(&prior)))?;
            }
            if v.is_zero() {
                del_slot(tx, &ha, &hs)?;
            } else {
                put_slot(tx, &ha, &hs, &v.to_be_bytes::<32>())?;
                put_preimage(tx, a.as_slice(), keep)?;
                put_preimage(tx, s.as_slice(), keep)?;
            }
        }
        for (a, new) in &d.accounts {
            let ha = keccak256(a);
            match new {
                Some(x) => put_account(tx, &ha, &x.rlp())?,
                None => del_account(tx, &ha)?,
            }
        }
        Ok(())
    }

    fn mixed_block1() -> StateDiff {
        let mut d = StateDiff::default();
        d.accounts.insert(addr(1), Some(acc(1, 100)));
        d.accounts.insert(addr(2), Some(acc(2, 200)));
        d.accounts.insert(addr(7), Some(acc(7, 700)));
        d.storage.insert((addr(1), slot(1)), U256::from(11));
        d.storage.insert((addr(1), slot(9)), U256::from(19));
        d.storage.insert((addr(2), slot(3)), U256::from(23));
        d
    }

    fn mixed_block2() -> StateDiff {
        let mut d = StateDiff::default();
        // recreate addr(1): wipe prior slots, then write a new one
        d.accounts.insert(addr(1), Some(acc(3, 101)));
        d.wiped.insert(addr(1));
        d.storage.insert((addr(1), slot(4)), U256::from(14));
        // update and zero slots on addr(2)
        d.accounts.insert(addr(2), Some(acc(3, 201)));
        d.storage.insert((addr(2), slot(3)), U256::ZERO);
        d.storage.insert((addr(2), slot(5)), U256::from(25));
        // delete addr(7)
        d.accounts.insert(addr(7), None);
        // new account
        d.accounts.insert(addr(9), Some(acc(1, 900)));
        d.storage.insert((addr(9), slot(2)), U256::from(92));
        d
    }

    fn apply_seq(env: &Env, write: impl Fn(&Wr, u64, &StateDiff, bool, Preimages) -> R<()>) {
        let tx = env.write().unwrap();
        write(&tx, 1, &mixed_block1(), true, Preimages::All).unwrap();
        tx.commit().unwrap();
        let tx = env.write().unwrap();
        write(&tx, 2, &mixed_block2(), true, Preimages::All).unwrap();
        tx.commit().unwrap();
    }

    /// The fixed-size row keys are the same bytes the concatenated keys were.
    #[test]
    fn fixed_size_row_keys_keep_the_concatenated_bytes() {
        let (ha, hs, n) = (
            B256::repeat_byte(0xa1),
            B256::repeat_byte(0x5e),
            0x0102_0304_0506_0708u64,
        );
        let k: [u8; 40] = cs_key(n, &ha);
        assert_eq!(k.to_vec(), [&n.to_be_bytes()[..], ha.as_slice()].concat());
        let k: [u8; 40] = hist_key(&ha, n);
        assert_eq!(k.to_vec(), [ha.as_slice(), &n.to_be_bytes()[..]].concat());
        let k: [u8; 72] = hist_skey(&ha, &hs, n);
        assert_eq!(
            k.to_vec(),
            [ha.as_slice(), hs.as_slice(), &n.to_be_bytes()[..]].concat()
        );
        let k: [u8; 64] = hashed_skey(&ha, &hs);
        assert_eq!(k.to_vec(), [ha.as_slice(), hs.as_slice()].concat());
        let k: [u8; 72] = slotcs::key(n, &ha, &hs);
        assert_eq!(
            k.to_vec(),
            [&n.to_be_bytes()[..], ha.as_slice(), hs.as_slice()].concat()
        );
    }

    /// Sorted puts write the same rows as one-by-one upserts, including a wipe, a
    /// recreate, a zero slot and a delete, and the rows are still there after a reopen.
    #[test]
    fn sorted_write_diff_matches_one_by_one_and_survives_a_reopen() {
        let (dir_new, env_new) = env_at("ordered");
        let (dir_old, env_old) = env_at("onebyone");
        apply_seq(&env_new, write_diff);
        apply_seq(&env_old, write_diff_one_by_one);
        let want = dump_tables(&env_old);
        assert_eq!(dump_tables(&env_new), want);
        let path = dir_new.join("chain.mdbx");
        drop(env_new);
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_geometry(&path, &names, true, Default::default()).unwrap();
        assert_eq!(dump_tables(&env), want);
        let _ = std::fs::remove_dir_all(&dir_new);
        let _ = std::fs::remove_dir_all(&dir_old);
    }

    /// The changeset `write_diff_keys` returns (the one the state model takes) is the one
    /// its rows hold and the one the memory flat state derives, across a wipe, a recreate, a zero
    /// slot and a delete.
    #[test]
    fn returned_changeset_is_the_written_one() {
        for archive in [false, true] {
            let (dir, env) = env_at(if archive { "cs-archive" } else { "cs-full" });
            let mut flat = xone_state::MemFlat::default();
            for (n, d) in [(1, mixed_block1()), (2, mixed_block2())] {
                let tx = env.write().unwrap();
                let got = write_diff_keys(
                    &tx,
                    n,
                    &d,
                    &d.key_hashes(),
                    &BTreeMap::new(),
                    archive,
                    Preimages::All,
                )
                .unwrap();
                tx.commit().unwrap();
                assert_eq!(
                    got,
                    changeset_of(&env.read().unwrap(), n).unwrap(),
                    "block {n}"
                );
                assert_eq!(got, d.apply(&mut flat).unwrap(), "block {n}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// `Preimages::Required` still drops 32-byte slot keys and keeps address keys.
    #[test]
    fn required_preimages_drop_slot_keys() {
        let (dir, env) = env_at("required");
        let tx = env.write().unwrap();
        write_diff(&tx, 1, &mixed_block1(), false, Preimages::Required).unwrap();
        tx.commit().unwrap();
        let rd = env.read().unwrap();
        let rows = dump(&rd, T::Preimages);
        assert!(!rows.is_empty());
        for v in rows.values() {
            assert_eq!(v.len(), 20, "only address preimages are kept");
        }
        let (dir2, env2) = env_at("required-old");
        let tx = env2.write().unwrap();
        write_diff_one_by_one(&tx, 1, &mixed_block1(), false, Preimages::Required).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            dump(&env.read().unwrap(), T::Preimages),
            dump(&env2.read().unwrap(), T::Preimages)
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }
}

#[cfg(test)]
mod schema_marker_tests {
    use super::*;

    #[test]
    fn absent_marker_selects_the_legacy_migration() {
        assert_eq!(parse_schema(None).unwrap(), SchemaMarker::Absent);
    }

    #[test]
    fn current_marker_opens() {
        let b = SCHEMA.to_le_bytes();
        assert_eq!(
            parse_schema(Some(&b)).unwrap(),
            SchemaMarker::Version(SCHEMA)
        );
    }

    #[test]
    fn malformed_marker_is_not_absence() {
        for b in [&[][..], &[2][..], &[2, 0, 0, 0, 0, 0, 0, 0, 0][..]] {
            assert!(matches!(
                parse_schema(Some(b)),
                Err(OpenError::SchemaMarker(_))
            ));
        }
        assert!(matches!(
            parse_schema(Some(&0u64.to_le_bytes())),
            Err(OpenError::SchemaMarker(8))
        ));
    }

    /// a new datadir is version 5 in either TrieNodes layout (DUP_SORT, or the unique-key
    /// table of an older datadir); a version 3 or 4 datadir that holds trie rows (fixed-width path
    /// keys) is refused with nothing written, and one without trie rows opens and takes the marker.
    #[test]
    fn the_marker_follows_the_trie_path_layout() {
        let dir_of = |tag: &str| {
            let dir = std::env::temp_dir().join(format!(
                "xone-schema-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        };
        let open_at = |dir: &std::path::Path| {
            let seg = xone_db::segments::OsDir::open(dir).unwrap();
            MdbxStore::open(
                &dir.join("chain.mdbx"),
                seg,
                Config {
                    retention: 8,
                    per_file: 4,
                    max_chunk_bytes: 0,
                    preimages: Preimages::default(),
                    readahead: Default::default(),
                    group_commit: None,
                    disk_state: false,
                    cache_mb: 0,
                    trie_cache_mb: 0,
                    geometry: Default::default(),
                },
            )
        };
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        // what an older build left: a marker and, maybe, one trie row under a fixed-width key
        let older = |tag: &str, unique: bool, v: u64, row: bool| {
            let dir = dir_of(tag);
            let env = if unique {
                Env::open_unique_trie_nodes(&dir.join("chain.mdbx"), &names).unwrap()
            } else {
                Env::open(&dir.join("chain.mdbx"), &names).unwrap()
            };
            let tx = env.write().unwrap();
            tx.put(T::Meta, SCHEMA_KEY, &v.to_le_bytes()).unwrap();
            if row {
                let mut fixed = vec![0u8, 0x80];
                fixed.extend_from_slice(&[0x12; 32]);
                fixed.push(3);
                if unique {
                    tx.put(T::TrieNodes, &fixed, &[0xc0]).unwrap();
                } else {
                    // the DUP_SORT layout of this build takes no fixed-width key; the refusal
                    // looks at whether the table holds rows, not at their keys
                    let k = xone_state::pathpack::pack_key_nibs(&[0], &[1, 2, 3]);
                    tx.put(T::TrieNodes, &k, &[0xc0]).unwrap();
                }
            }
            tx.commit().unwrap();
            drop(env);
            dir
        };
        let marker = |dir: &std::path::Path| {
            let env = Env::open_read_only(&dir.join("chain.mdbx")).unwrap();
            let rd = env.read().unwrap();
            (
                rd.get(T::Meta, SCHEMA_KEY)
                    .unwrap()
                    .and_then(|b| le_u64(&b)),
                rd.entries(T::TrieNodes).unwrap(),
            )
        };
        let s = open_at(&dir_of("new")).unwrap();
        let v = s.env.read().unwrap().get(T::Meta, SCHEMA_KEY).unwrap();
        assert_eq!(
            (s.env.trie_nodes_dup(), v.and_then(|b| le_u64(&b))),
            (true, Some(SCHEMA))
        );
        assert_eq!(SCHEMA, 6);
        // a version 5 datadir with trie rows opens as it is and takes the marker; its rows
        // read the same
        let d = older("v5-rows", false, SCHEMA_V5, true);
        let s5 = open_at(&d).unwrap();
        let k = xone_state::pathpack::pack_key_nibs(&[0], &[1, 2, 3]);
        assert_eq!(
            s5.env.read().unwrap().get(T::TrieNodes, &k).unwrap(),
            Some(vec![0xc0])
        );
        drop(s5);
        assert_eq!(marker(&d), (Some(SCHEMA), 1));
        for (tag, unique, v) in [("v3", true, SCHEMA_V3), ("v4", false, SCHEMA_V4)] {
            // without trie rows: opens and takes the new marker, the layout kept
            let d = older(&format!("{tag}-empty"), unique, v, false);
            let s = open_at(&d).unwrap();
            assert_eq!(s.env.trie_nodes_dup(), !unique);
            drop(s);
            assert_eq!(marker(&d), (Some(SCHEMA), 0));
            // with trie rows: refused, named, and nothing written
            let d = older(&format!("{tag}-rows"), unique, v, true);
            match open_at(&d) {
                Err(OpenError::TrieLayout(got)) => assert_eq!(got, v),
                Err(e) => panic!("{tag}: {e}"),
                Ok(_) => panic!("{tag}: opened a datadir of fixed-width trie keys"),
            }
            assert_eq!(marker(&d), (Some(v), 1), "{tag}: the datadir is unchanged");
            let msg = OpenError::TrieLayout(v).to_string();
            assert!(
                msg.contains("schema 4") || msg.contains("schema 3"),
                "{msg}"
            );
            assert!(msg.contains("Nothing was changed"), "{msg}");
        }
        // a build that reads up to 5 refuses the 6 (`parse_schema`: `v > SCHEMA`)
    }

    #[test]
    fn future_marker_is_refused() {
        let b = (SCHEMA + 1).to_le_bytes();
        assert!(matches!(parse_schema(Some(&b)), Err(OpenError::Schema(v)) if v == SCHEMA + 1));
    }
}

#[cfg(test)]
mod resumable_migrate_tests {
    use super::*;
    use alloy_primitives::{keccak256, Address, B256};

    fn env_at(tag: &str) -> (std::path::PathBuf, Env) {
        let dir = std::env::temp_dir().join(format!(
            "xone-migrate-v1-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.mdbx");
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_geometry(&path, &names, true, Default::default()).unwrap();
        (dir, env)
    }

    fn seed_v1(env: &Env) -> (Vec<Address>, B256) {
        let addrs: Vec<Address> = (1u8..=4).map(Address::repeat_byte).collect();
        let slot = B256::repeat_byte(9);
        let tx = env.write().unwrap();
        for (i, a) in addrs.iter().enumerate() {
            let b = u8::try_from(i).unwrap();
            tx.put(T::PlainAccounts, a.as_slice(), &[b + 1]).unwrap();
            let mut sk = a.to_vec();
            sk.extend_from_slice(slot.as_slice());
            tx.put(T::PlainStorage, &sk, &[0xaa, b]).unwrap();
            let mut ck = 7u64.to_be_bytes().to_vec();
            ck.extend_from_slice(a.as_slice());
            tx.put(T::AccountChangeSets, &ck, &[0xbb, b]).unwrap();
            let mut sck = 7u64.to_be_bytes().to_vec();
            sck.extend_from_slice(a.as_slice());
            sck.extend_from_slice(slot.as_slice());
            tx.put(slotcs::TABLE, &sck, &[0xcc, b]).unwrap();
        }
        tx.commit().unwrap();
        (addrs, slot)
    }

    fn schema_of(env: &Env) -> SchemaMarker {
        let rd = env.read().unwrap();
        parse_schema(rd.get(T::Meta, SCHEMA_KEY).unwrap().as_deref()).unwrap()
    }

    #[test]
    fn a_crash_mid_migration_resumes_and_finishes() {
        let (dir, env) = env_at("resume");
        let (addrs, slot) = seed_v1(&env);
        let tx = env.write().unwrap();
        // one row, then commit, as a crash would leave the first batch only
        assert!(!migrate_v1_step(&tx, 1).unwrap());
        tx.commit().unwrap();
        assert_eq!(schema_of(&env), SchemaMarker::Absent);
        let rd = env.read().unwrap();
        assert!(rd.get(T::Meta, MIGRATE_KEY).unwrap().is_some());
        // first address is the lowest, so it was copied
        let first = keccak256(addrs[0]);
        assert!(rd
            .get(T::HashedAccounts, first.as_slice())
            .unwrap()
            .is_some());
        // later addresses are still waiting
        let last = keccak256(*addrs.last().unwrap());
        assert!(rd
            .get(T::HashedAccounts, last.as_slice())
            .unwrap()
            .is_none());
        drop(rd);

        migrate_v1_batched(&env, 2).unwrap();
        assert_eq!(schema_of(&env), SchemaMarker::Version(SCHEMA_V2));
        let rd = env.read().unwrap();
        assert!(rd.get(T::Meta, MIGRATE_KEY).unwrap().is_none());
        for a in &addrs {
            let ha = keccak256(a);
            assert!(rd.get(T::HashedAccounts, ha.as_slice()).unwrap().is_some());
            let sk = [ha.as_slice(), keccak256(slot).as_slice()].concat();
            assert!(rd.get(T::HashedStorages, &sk).unwrap().is_some());
            let mut ack = 7u64.to_be_bytes().to_vec();
            ack.extend_from_slice(ha.as_slice());
            assert!(rd.get(T::AccountChangeSets, &ack).unwrap().is_some());
            let mut sck = 7u64.to_be_bytes().to_vec();
            sck.extend_from_slice(ha.as_slice());
            sck.extend_from_slice(keccak256(slot).as_slice());
            assert!(rd.get(slotcs::TABLE, &sck).unwrap().is_some());
            assert!(rd.get(T::PlainAccounts, a.as_slice()).unwrap().is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_small_datadir_still_migrates_in_one_transaction() {
        let (dir, env) = env_at("one-txn");
        let (addrs, _) = seed_v1(&env);
        migrate_v1_batched(&env, MIGRATE_BATCH).unwrap();
        assert_eq!(schema_of(&env), SchemaMarker::Version(SCHEMA_V2));
        let rd = env.read().unwrap();
        assert_eq!(
            rd.range(T::HashedAccounts, &[], None).unwrap().len(),
            addrs.len()
        );
        assert!(rd.range(T::PlainAccounts, &[], None).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod receipt_keep_codec_tests {
    use super::*;

    #[test]
    fn an_old_blob_decodes_and_a_windowed_one_round_trips() {
        let a = alloy_primitives::Address::repeat_byte(7);
        // the layout written before windows: tag 1, full_from, selective_from, count, addresses
        let mut old = vec![1u8];
        old.extend_from_slice(&90u64.to_be_bytes());
        old.extend_from_slice(&u64::MAX.to_be_bytes());
        old.extend_from_slice(&1u16.to_be_bytes());
        old.extend_from_slice(a.as_slice());
        let k = decode_receipt_keep(&old).unwrap();
        assert_eq!((k.full_from, k.selective_from), (90, None));
        assert!(k.addresses.contains(&a) && k.windows.is_empty());
        assert_eq!(encode_receipt_keep(&k), old, "no windows: bytes unchanged");
        let mut w = k.clone();
        w.windows.insert(
            a,
            AddrWindow {
                window: Window::Distance(5),
                floor: 12,
            },
        );
        assert_eq!(decode_receipt_keep(&encode_receipt_keep(&w)), Some(w));
    }

    // Whatever `parse_retain_logs` accepts survives encode then decode (the u16 counts cannot truncate it).
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn parser_accepted_rules_round_trip(
            rules in proptest::collection::vec((1u32..400, 0u8..3, 0u64..1000), 0..40),
            full_from in 0u64..u64::MAX,
            sel in proptest::option::of(0u64..u64::MAX),
        ) {
            let s = rules
                .iter()
                .map(|(a, m, n)| {
                    let m = match m { 0 => "full".to_string(), 1 => format!("distance:{n}"), _ => format!("before:{n}") };
                    format!("0x{a:040x}:{m}")
                })
                .collect::<Vec<_>>()
                .join(",");
            let rules = crate::bootstrap::retention::parse_retain_logs(&s).unwrap();
            let mut k = ReceiptKeep::new(rules.iter().map(|(a, _)| *a).collect(), full_from);
            k.selective_from = sel;
            for (a, window) in rules {
                if window != Window::Full {
                    k.windows.insert(a, AddrWindow { window, floor: 3 });
                }
            }
            proptest::prop_assert_eq!(decode_receipt_keep(&encode_receipt_keep(&k)), Some(k));
        }
    }

    #[test]
    fn the_largest_accepted_keep_round_trips() {
        let addresses = (0..u32::from(u16::MAX))
            .map(|i| {
                let mut b = [0u8; 20];
                b[16..].copy_from_slice(&i.to_be_bytes());
                alloy_primitives::Address::from(b)
            })
            .collect();
        let k = ReceiptKeep::new(addresses, 5);
        assert_eq!(decode_receipt_keep(&encode_receipt_keep(&k)), Some(k));
    }
}

#[cfg(test)]
mod selective_row_tests {
    use super::*;

    #[test]
    fn format_1_round_trips_and_an_old_bare_receipt_is_refused() {
        let (b, t) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let row = enc_selective(b, t, 7, &[0xc0, 0x01]);
        let r = dec_selective(3, &row).unwrap();
        assert_eq!((r.block, r.tx_hash, r.log_offset, r.tx_index), (b, t, 7, 3));
        assert_eq!(r.receipt.as_ref(), &[0xc0, 0x01]);
        // old format: the bare consensus receipt (list or typed), never `0xff`-prefixed
        assert!(dec_selective(0, &[0xf9, 0x01, 0x02]).is_none());
        assert!(dec_selective(0, &[0x02, 0xf8, 0x01]).is_none());
    }
}

#[cfg(test)]
mod state_copy_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // test code
    use super::*;
    use xone_db::segments::OsDir;

    fn store(tag: &str, disk_state: bool) -> (std::path::PathBuf, MdbxStore<OsDir>) {
        let dir = std::env::temp_dir().join(format!("xone-statecopy-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: None,
            disk_state,
            cache_mb: 0,
            trie_cache_mb: 0,
            geometry: Default::default(),
        };
        let mut s =
            MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(&dir).unwrap(), cfg).unwrap();
        let (g, flat, _) = crate::xdc::genesis(xone_chainspec::Network::Apothem).unwrap();
        s.init_anchor(g, flat).unwrap();
        (dir, s)
    }

    /// The head flat state is in memory exactly when `disk_state` is off; a disk store answers
    /// `head_flat` with an error, never a panic.
    #[test]
    fn head_flat_is_an_error_on_the_disk_state() {
        for disk in [false, true] {
            let (dir, s) = store(if disk { "hf-disk" } else { "hf-mem" }, disk);
            assert_eq!(s.disk_state(), disk);
            assert_eq!(s.head_flat().is_err(), disk);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A page of accounts or of one account's slots reads the rows it returns: it is the same
    /// rows, in key order from `start`, as the whole-state read, and it makes no state copy.
    #[test]
    fn a_page_walk_reads_from_start_and_copies_nothing() {
        let (dir, s) = store("page", false);
        let (_, head) = s.head();
        let mut all = Store::state_rows(&s, head).unwrap();
        all.accounts.sort_unstable_by_key(|(h, _)| *h);
        assert!(all.accounts.len() > 3, "the genesis state has accounts");
        let copies = s.state_copies();

        let start = all.accounts[1].0;
        let mut got = Vec::new();
        Store::walk_accounts_from(&s, head, start, &mut |h, a| {
            got.push((h, a));
            got.len() < 3
        })
        .unwrap();
        assert_eq!(got, all.accounts[1..4].to_vec());

        let (ha, _, _) = *all.storage.first().expect("the genesis state has slots");
        let mut slots: Vec<_> = all
            .storage
            .iter()
            .filter(|(a, _, _)| *a == ha)
            .map(|(_, k, v)| (*k, *v))
            .collect();
        slots.sort_unstable_by_key(|(k, _)| *k);
        let mut walked = Vec::new();
        Store::walk_slots_from(&s, head, ha, B256::ZERO, &mut |k, v| {
            walked.push((k, v));
            true
        })
        .unwrap();
        assert_eq!(walked, slots);
        let from = slots.len() / 2;
        let mut after = Vec::new();
        Store::walk_slots_from(&s, head, ha, slots[from].0, &mut |k, v| {
            after.push((k, v));
            true
        })
        .unwrap();
        assert_eq!(after, slots[from..].to_vec());

        assert_eq!(
            s.state_copies(),
            copies,
            "a page walk must not copy the whole state"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Each whole-state read of an in-memory state is one counted copy, so a caller that shares
    /// one read view can show it made a single copy; a disk-state store makes none.
    #[test]
    fn every_state_rows_read_counts_one_copy() {
        let (dir, s) = store("counted", false);
        let (_, head) = s.head();
        assert_eq!(s.state_copies(), 0, "a new store has made no copy");
        let first = Store::state_rows(&s, head).unwrap();
        assert!(!first.accounts.is_empty(), "the genesis state has accounts");
        assert_eq!(s.state_copies(), 1);
        Store::state_rows(&s, head).unwrap();
        assert_eq!(s.state_copies(), 2);
        // a cancelled read stops mid-copy: no rows, no counted copy
        let cancel = std::sync::atomic::AtomicBool::new(true);
        assert!(s.state.rows_at_cancel(head, &cancel).unwrap().is_none());
        assert!(Store::state_rows_cancel(&s, head, &cancel)
            .unwrap()
            .is_none());
        assert_eq!(s.state_copies(), 2, "a cancelled read is not a copy");
        drop(s);
        let _ = std::fs::remove_dir_all(dir);

        let (dir, s) = store("disk", true);
        let (_, head) = s.head();
        assert!(Store::state_rows(&s, head).is_err());
        assert_eq!(s.state_copies(), 0, "a refused read copies nothing");
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// The comparison of the rows an unwind reverted with the model's changesets.
#[cfg(test)]
mod revert_check_tests {
    use super::*;

    fn reverted(accounts: &[(u8, Option<Account>)], storage: &[((u8, u8), u64)]) -> Reverted {
        Reverted {
            accounts: accounts
                .iter()
                .map(|(a, v)| (B256::repeat_byte(*a), v.clone()))
                .collect(),
            storage: storage
                .iter()
                .map(|((a, s), v)| {
                    (
                        (B256::repeat_byte(*a), B256::repeat_byte(*s)),
                        U256::from(*v),
                    )
                })
                .collect(),
        }
    }

    fn model(n: u64, r: &Reverted) -> (u64, Arc<ChangeSet>) {
        let cs = ChangeSet {
            accounts: r.accounts.clone(),
            storage: r.storage.clone(),
            ..ChangeSet::default()
        };
        (n, Arc::new(cs))
    }

    fn acc(nonce: u64) -> Account {
        Account {
            nonce,
            ..Account::default()
        }
    }

    #[test]
    fn equal_changesets_pass_and_each_difference_is_named() {
        let r = reverted(&[(1, Some(acc(3))), (2, None)], &[((1, 1), 7), ((1, 2), 5)]);
        let ok = [model(6, &r), model(5, &Reverted::default())];
        let rows = [(6, r), (5, Reverted::default())];
        assert_eq!(check_reverted(&ok, &rows), RevertCheck::default());
        assert_eq!(check_reverted(&[], &[]), RevertCheck::default());

        // a prior value that differs: the log carries both raw values
        let bad = reverted(&[(1, Some(acc(3))), (2, None)], &[((1, 1), 8), ((1, 2), 5)]);
        let c = check_reverted(&[model(6, &bad), ok[1].clone()], &rows);
        let e = c.mismatches.join("; ");
        assert!(
            e.contains("block 6 storage changeset")
                && e.contains("differs")
                && e.contains("reverted=")
                && e.contains("model="),
            "{e}"
        );
        assert!(c.normalised.is_empty(), "{:?}", c.normalised);

        // a row the model lacks, and a row the table lacks (non-nil, so a real mismatch)
        let fewer = reverted(&[(1, Some(acc(3))), (2, None)], &[((1, 1), 7)]);
        let c = check_reverted(&[model(6, &fewer), ok[1].clone()], &rows);
        let e = c.mismatches.join("; ");
        assert!(
            e.contains("only in the reverted rows") && e.contains("reverted="),
            "{e}"
        );
        let more = reverted(
            &[(1, Some(acc(3))), (2, None)],
            &[((1, 1), 7), ((1, 2), 5), ((1, 3), 1)],
        );
        let c = check_reverted(&[model(6, &more), ok[1].clone()], &rows);
        let e = c.mismatches.join("; ");
        assert!(
            e.contains("only in the model") && e.contains("model="),
            "{e}"
        );

        // an account that differs, and one absent against present
        let acc_bad = reverted(&[(1, Some(acc(4))), (2, None)], &[((1, 1), 7), ((1, 2), 5)]);
        let c = check_reverted(&[model(6, &acc_bad), ok[1].clone()], &rows);
        let e = c.mismatches.join("; ");
        assert!(
            e.contains("block 6 account changeset") && e.contains("reverted="),
            "{e}"
        );
        let gone = reverted(&[(1, None), (2, None)], &[((1, 1), 7), ((1, 2), 5)]);
        assert!(!check_reverted(&[model(6, &gone), ok[1].clone()], &rows)
            .mismatches
            .is_empty());
    }

    #[test]
    fn a_missing_extra_or_misordered_block_fails() {
        let r = reverted(&[], &[((1, 1), 7)]);
        let rows = [(6, reverted(&[], &[((1, 1), 7)])), (5, Reverted::default())];
        // the model holds fewer blocks than were reverted, and more; log-only
        let c = check_reverted(&[model(6, &r)], &rows);
        let e = c.mismatches.join("; ");
        assert!(e.contains("1 changesets above the target, 2 blocks"), "{e}");
        assert!(c.normalised.is_empty());
        let three = [model(6, &r), model(5, &Reverted::default()), model(4, &r)];
        assert!(!check_reverted(&three, &rows).mismatches.is_empty());
        // the same count, a different block number
        let c = check_reverted(&[model(6, &r), model(4, &Reverted::default())], &rows);
        let e = c.mismatches.join("; ");
        assert!(e.contains("not the reverted block"), "{e}");
    }

    #[test]
    fn nil_values_and_missing_keys_are_counted_as_normalised() {
        // zero slot against an absent one, an absent account against a missing one:
        // not a real mismatch, but counted and logged with the raw values
        let rows = reverted(&[(1, None), (2, Some(acc(1)))], &[((1, 1), 7), ((1, 2), 0)]);
        let model_side = reverted(&[(2, Some(acc(1)))], &[((1, 1), 7)]);
        let c = check_reverted(&[model(6, &model_side)], &[(6, rows)]);
        assert!(c.mismatches.is_empty(), "{:?}", c.mismatches);
        let n = c.normalised.join("; ");
        assert!(
            n.contains("only in the reverted rows")
                && n.contains("reverted=")
                && n.contains("model=absent"),
            "{n}"
        );
        // and the other way round
        let rows = reverted(&[(2, Some(acc(1)))], &[((1, 1), 7)]);
        let model_side = reverted(&[(1, None), (2, Some(acc(1)))], &[((1, 1), 7), ((1, 2), 0)]);
        let c = check_reverted(&[model(6, &model_side)], &[(6, rows)]);
        assert!(c.mismatches.is_empty(), "{:?}", c.mismatches);
        let n = c.normalised.join("; ");
        assert!(
            n.contains("only in the model") && n.contains("reverted=absent"),
            "{n}"
        );
        // a zero slot against a non-zero one is a real difference, with both values
        let rows = reverted(&[], &[((1, 1), 0)]);
        let model_side = reverted(&[], &[((1, 1), 3)]);
        let c = check_reverted(&[model(6, &model_side)], &[(6, rows)]);
        let e = c.mismatches.join("; ");
        assert!(
            e.contains("differs") && e.contains("reverted=") && e.contains("model="),
            "{e}"
        );
        assert!(c.normalised.is_empty());
    }

    #[test]
    fn a_mismatch_and_a_normalised_diff_are_counted() {
        let before_m = unwind_check::mismatches();
        let before_n = unwind_check::normalised();
        unwind_check::record_mismatch();
        unwind_check::record_normalised();
        assert!(unwind_check::mismatches() > before_m);
        assert!(unwind_check::normalised() > before_n);
    }
}
