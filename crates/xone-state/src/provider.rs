//! `StateProvider`: opens the post-state of a block as a read-only [`StateView`].
//!
//! The flat tables hold the head. The post-state of an older retained block is the flat value,
//! except where a later block's changeset holds a previous value: the lowest later changeset that
//! touches a key has the value as it was right after the block being opened. No replay, no copy.
//! A block on a side branch is a canonical parent view plus the diff of the side blocks above it
//! ([`StateView::child`]); nothing is written to the flat tables for it, and `at` opens canonical
//! blocks only.
//!
//! ponytail: a read scans the changesets above the opened block (at most `retention`), and the
//! changesets are unbounded or in memory. An index per key comes with the MDBX binding, together
//! with the open-latency target.

use crate::{
    changeset::{ChangeSet, KeyHashes, StateDiff},
    flat::{FlatRead, FlatWrite},
    mpt::{Flush, StateTrie, Undo},
    Account,
};
use alloy_primitives::{keccak256, Address, B256, U256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
};
use xone_primitives::WideBalanceError;

/// A state that cannot be opened: unknown hash, or outside the retained window.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Missing {
    #[error("no state for block hash {0}")]
    Block(B256),
    #[error("block number {0} is outside the retained window")]
    Number(u64),
    /// The state is a view that cannot compute a root (see [`StateRead::root_with`]).
    #[error("this state cannot compute a state root")]
    NoRoot,
    /// A read of the backing store failed while the state was read: an answer given during the
    /// read may be a default (absent account, zero slot), not the stored value.
    #[error("a read of the state store failed")]
    ReadFailed,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CommitError {
    #[error("parent {parent} is not the head {head}")]
    NotExtending { head: B256, parent: B256 },
    #[error("block {0} is already known")]
    Known(B256),
    #[error(transparent)]
    Missing(#[from] Missing),
    #[error(transparent)]
    Balance(#[from] WideBalanceError),
}

/// Reads of one state. There is no mutating method: this is the only thing the executor's
/// prewarm and parallel readers receive.
pub trait StateRead {
    /// This view as a `Sync` reader, when it is one: parallel workers then read it directly.
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        None
    }
    fn account(&self, address: Address) -> Option<Account>;
    /// Zero when absent.
    fn storage(&self, address: Address, slot: B256) -> U256;
    /// The state root after `diff` on top of this state. Only the head view of a provider can
    /// compute it (the `StateRead` impl of [`StateView`]); any other state is [`Missing::NoRoot`].
    fn root_with(&self, _diff: &StateDiff) -> Result<B256, Missing> {
        Err(Missing::NoRoot)
    }

    /// like [`Self::root_with`], but a view with side overlays composes them with `diff`
    /// and asks the trie of the canonical block below them. Only [`SideRoots`] calls it, and only
    /// the Engine API path (Ethereum rules) wraps a state in it.
    fn root_with_side(&self, diff: &StateDiff) -> Result<B256, Missing> {
        self.root_with(diff)
    }

    /// A bounded root worker on this view's immutable parent rows.
    /// Default is none: only the head view of a provider has a persisted trie.
    fn root_task(&self) -> Option<crate::RootTask> {
        None
    }

    /// warm the parent rows of `keys` (an account, and a slot of it when `Some`) before
    /// execution reads them. Never changes a read result; the default does nothing.
    fn warm(&self, _keys: &[(Address, Option<B256>)]) {}

    /// Whether the executor may read keys ahead of use to fill caches. A view that records every
    /// read as a demand (a witness: an absent node is a failed block) returns false.
    fn read_ahead(&self) -> bool {
        true
    }
}

/// The head's incremental trie, and the diffs whose root was asked for but that are not committed,
/// oldest first: the trie already holds them, with what each overwrote, so the commit of the same
/// diff costs nothing. Two are held while a block's root is asked over its parent's diff before that
/// parent is committed.
struct Head {
    trie: StateTrie,
    pending: Vec<(StateDiff, B256, Undo, KeyHashes)>,
}

impl Head {
    /// The trie of the committed head.
    fn settle(&mut self) {
        while let Some((_, _, undo, _)) = self.pending.pop() {
            self.trie.undo(undo);
        }
    }

    fn apply(&mut self, diff: &StateDiff) -> B256 {
        self.apply_keys(diff, diff.key_hashes())
    }

    fn apply_keys(&mut self, diff: &StateDiff, keys: KeyHashes) -> B256 {
        let h = &keys.diff;
        let (root, undo) = self.trie.apply_with(&h.accounts, &h.storage, &h.wiped);
        self.pending.push((diff.clone(), root, undo, keys));
        root
    }

    /// [`Self::apply_keys`] for a held diff whose paths [`StateTrie::finish_keeping`] kept: no
    /// rows are warmed.
    fn reapply_keys(&mut self, diff: &StateDiff, keys: KeyHashes) -> B256 {
        let h = &keys.diff;
        let (root, undo) = self.trie.reapply_with(&h.accounts, &h.storage, &h.wiped);
        self.pending.push((diff.clone(), root, undo, keys));
        root
    }

    fn root_with(&mut self, diff: &StateDiff) -> B256 {
        if let [(d, root, _, _)] = self.pending.as_slice() {
            if d == diff {
                return *root;
            }
        }
        self.settle();
        self.apply(diff)
    }

    fn root_with_keys(&mut self, diff: &StateDiff, keys: &KeyHashes) -> B256 {
        if let [(d, root, _, _)] = self.pending.as_slice() {
            if d == diff {
                return *root;
            }
        }
        self.settle();
        self.apply_keys(diff, keys.clone())
    }

    /// the root after `parent` then `diff` on top of the head, `parent` being the diff of a block
    /// not committed yet. Each is applied on its own, in the order commits apply them, and `parent`
    /// stays held for its own commit.
    fn root_over(&mut self, parent: &StateDiff, diff: &StateDiff) -> B256 {
        match self.pending.as_slice() {
            [(p, _, _, _), (d, root, _, _)] if p == parent && d == diff => return *root,
            [(p, _, _, _)] if p == parent => return self.apply(diff),
            [(p, _, _, _), _] if p == parent => {
                if let Some((_, _, undo, _)) = self.pending.pop() {
                    self.trie.undo(undo);
                }
                return self.apply(diff);
            }
            _ => {}
        }
        self.settle();
        self.apply(parent);
        self.apply(diff)
    }

    fn pending_keys(&self, diff: &StateDiff) -> Option<KeyHashes> {
        self.pending
            .iter()
            .find(|(d, _, _, _)| d == diff)
            .map(|(_, _, _, k)| k.clone())
    }
}

/// Blocks whose changeset stays in memory. Older openable blocks (up to `retention`) keep only their
/// hash: their changeset comes from the [`ChangeSetSource`] when a read or an unwind needs it.
pub const HOT_BLOCKS: u64 = 128;

/// Where the changesets of the blocks older than [`HOT_BLOCKS`] are read from: the store's
/// per-block changeset rows.
pub trait ChangeSetSource: Send + Sync {
    /// The changeset of canonical block `number`, or `None` when the rows are missing or damaged.
    fn changeset(&self, number: u64) -> Option<ChangeSet>;

    /// Whether the rows of canonical block `number` can be read (not under a prune floor).
    fn readable(&self, number: u64) -> bool {
        self.changeset(number).is_some()
    }

    /// The prior of account `ha` in the first of `blocks` (ascending canonical numbers, the last
    /// one with hash `top`) whose changeset touches it: the account right after `blocks[0] - 1`.
    /// `Ok(None)` when no block touches it. `Err` when a block's rows are missing, or the chain
    /// no longer has `top` there (an unwind below it since the list was taken).
    /// The default reads whole changesets; a store answers with one point read a block.
    fn first_account_prior(
        &self,
        blocks: &[u64],
        top: B256,
        ha: B256,
    ) -> Result<Option<Option<Account>>, Missing> {
        let _ = top;
        for n in blocks {
            let cs = self.changeset(*n).ok_or(Missing::ReadFailed)?;
            if let Some(a) = cs.accounts.get(&ha) {
                return Ok(Some(a.clone()));
            }
        }
        Ok(None)
    }

    /// The changesets of `blocks` (ascending canonical numbers, the last one with hash `top`)
    /// merged into one: the first row of a key wins, which is its value right after
    /// `blocks[0] - 1`. `Err` as [`Self::first_account_prior`]. The default reads each block's
    /// changeset; a store scans the rows of all of them in one read.
    fn merged(&self, blocks: &[u64], top: B256) -> Result<ChangeSet, Missing> {
        let _ = top;
        let mut m = ChangeSet::default();
        for n in blocks {
            let cs = self.changeset(*n).ok_or(Missing::ReadFailed)?;
            for (k, v) in cs.accounts {
                m.accounts.entry(k).or_insert(v);
            }
            for (k, v) in cs.storage {
                m.storage.entry(k).or_insert(v);
            }
            m.wiped.extend(cs.wiped);
        }
        Ok(m)
    }

    /// [`Self::first_account_prior`] for slot `hs` of account `ha`. A wipe lists the prior of
    /// every slot it cleared, so the first row of the slot is its value.
    fn first_slot_prior(
        &self,
        blocks: &[u64],
        top: B256,
        ha: B256,
        hs: B256,
    ) -> Result<Option<U256>, Missing> {
        let _ = top;
        for n in blocks {
            let cs = self.changeset(*n).ok_or(Missing::ReadFailed)?;
            if let Some(v) = cs.storage.get(&(ha, hs)) {
                return Ok(Some(*v));
            }
        }
        Ok(None)
    }
}

/// The cold blocks above a view's block, read key by key from the source when a key is asked
/// no merge of every cold changeset for a point read. A failed read answers as absent
/// and is recorded ([`Self::failed`]).
#[derive(Clone)]
pub struct ColdKeys {
    source: Arc<dyn ChangeSetSource>,
    /// Ascending; never empty.
    blocks: Arc<[u64]>,
    /// Hash of the last block of `blocks`.
    top: B256,
    failed: Arc<AtomicBool>,
}

impl ColdKeys {
    fn account(&self, ha: B256) -> Option<Option<Account>> {
        self.source
            .first_account_prior(&self.blocks, self.top, ha)
            .unwrap_or_else(|_| {
                self.failed.store(true, Ordering::Relaxed);
                None
            })
    }

    fn storage(&self, ha: B256, hs: B256) -> Option<U256> {
        self.source
            .first_slot_prior(&self.blocks, self.top, ha, hs)
            .unwrap_or_else(|_| {
                self.failed.store(true, Ordering::Relaxed);
                None
            })
    }

    /// A read of the cold rows failed: an answer given may be a default, not the state.
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }
}

/// A merged cold changeset and what it covers: the cold blocks above `number` up to `top`
/// (`count` of them, `top` with its hash).
struct ColdCache {
    number: u64,
    top: (u64, B256),
    count: usize,
    merged: Arc<ChangeSet>,
}

pub struct StateProvider<F> {
    flat: F,
    head: Mutex<Head>,
    retention: u64,
    /// Oldest openable block.
    base: (u64, B256),
    /// Blocks above `base`, each with the changeset that undoes it (shared with owned views).
    /// `None`: older than the hot window, read from `source`.
    chain: BTreeMap<u64, (B256, Option<Arc<ChangeSet>>)>,
    source: Option<Arc<dyn ChangeSetSource>>,
    hot: u64,
    by_hash: HashMap<B256, u64>,
    /// The last merged cold changeset. A read at a lower block or a higher head reads only the cold
    /// blocks it adds.
    cold_cache: Mutex<Option<ColdCache>>,
}

impl<F> StateProvider<F> {
    /// The changesets the model holds for the canonical blocks above `number`, newest first: what
    /// [`Self::unwind_to`] would undo. A store compares them with the rows it reverts.
    /// Only the changesets in memory: call [`Self::hydrate_above`] first to include the older ones.
    pub fn changesets_above(&self, number: u64) -> Vec<(u64, Arc<ChangeSet>)> {
        self.chain
            .range(number.saturating_add(1)..)
            .rev()
            .filter_map(|(n, (_, cs))| cs.as_ref().map(|cs| (*n, Arc::clone(cs))))
            .collect()
    }

    /// Reads the changeset of every block above `number` from the source into memory. Fails, with
    /// nothing changed, when a row is missing. The next [`Self::unwind_to`] then reads no row.
    pub fn hydrate_above(&mut self, number: u64) -> Result<(), Missing> {
        self.hydrate_from(number.saturating_add(1))
    }

    fn hydrate_from(&mut self, from: u64) -> Result<(), Missing> {
        let cold: Vec<u64> = self
            .chain
            .range(from..)
            .filter(|(_, (_, cs))| cs.is_none())
            .map(|(n, _)| *n)
            .collect();
        let src = self.source.as_ref();
        let loaded = cold
            .iter()
            .map(|n| {
                src.and_then(|s| s.changeset(*n))
                    .map(|cs| (*n, Arc::new(cs)))
                    .ok_or(Missing::ReadFailed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (n, cs) in loaded {
            if let Some(e) = self.chain.get_mut(&n) {
                e.1 = Some(cs);
            }
        }
        Ok(())
    }

    /// The changesets in memory above `number`, oldest first.
    fn hot_above(&self, number: u64) -> impl DoubleEndedIterator<Item = &Arc<ChangeSet>> {
        self.chain
            .range(number.saturating_add(1)..)
            .filter_map(|(_, (_, cs))| cs.as_ref())
    }

    /// The cold blocks above `number` for lazy reads (`None` when none is cold). Fails when there is
    /// no source or the lowest block's rows are gone (under a prune floor), as a merge would.
    fn cold_keys(&self, number: u64) -> Result<Option<ColdKeys>, Missing> {
        let blocks: Vec<u64> = self
            .chain
            .range(number.saturating_add(1)..)
            .filter(|(_, (_, cs))| cs.is_none())
            .map(|(n, _)| *n)
            .collect();
        let (Some(&lo), Some(&hi)) = (blocks.first(), blocks.last()) else {
            return Ok(None);
        };
        let source = self.source.as_ref().ok_or(Missing::ReadFailed)?;
        if !source.readable(lo) {
            return Err(Missing::ReadFailed);
        }
        Ok(Some(ColdKeys {
            source: Arc::clone(source),
            blocks: blocks.into(),
            top: self.chain[&hi].0,
            failed: Arc::new(AtomicBool::new(false)),
        }))
    }

    /// The changesets above `number` that are not in memory, read from the source and merged into
    /// one: the oldest prior of a key wins, which is the state after `number`. `None` when none
    /// is cold. Applying it is the same as applying each block's changeset, newest first.
    fn cold_above(&self, number: u64) -> Result<Option<Arc<ChangeSet>>, Missing> {
        let nums: Vec<u64> = self
            .chain
            .range(number.saturating_add(1)..)
            .filter(|(_, (_, cs))| cs.is_none())
            .map(|(n, _)| *n)
            .collect();
        let Some(&top_n) = nums.last() else {
            return Ok(None);
        };
        let top = (top_n, self.chain[&top_n].0);
        let mut slot = self
            .cold_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // the cache covers (c.number, c.top]: it holds when this read starts at or below it, ends
        // at or above it, and the chain still has the same cold blocks there (the top hash fixes
        // the ancestry)
        let reuse = slot.take().filter(|c| {
            c.number >= number
                && c.top.0 <= top_n
                && self
                    .chain
                    .get(&c.top.0)
                    .is_some_and(|(h, cs)| *h == c.top.1 && cs.is_none())
                && nums
                    .iter()
                    .filter(|n| **n > c.number && **n <= c.top.0)
                    .count()
                    == c.count
        });
        let (mut merged, from) = match reuse {
            Some(c) if c.number == number && c.top == top => {
                let hit = Arc::clone(&c.merged);
                *slot = Some(c);
                return Ok(Some(hit));
            }
            // a unique `Arc` is reused as is; a view that still holds it makes this a copy
            Some(c) => (
                Arc::try_unwrap(c.merged).unwrap_or_else(|a| (*a).clone()),
                Some((c.number, c.top.0)),
            ),
            None => (ChangeSet::default(), None),
        };
        // the cold blocks in (lo, hi] merged by the source, in one read
        let segment = |lo: u64, hi: u64| -> Result<Option<ChangeSet>, Missing> {
            let blocks: Vec<u64> = nums
                .iter()
                .copied()
                .filter(|n| *n > lo && *n <= hi)
                .collect();
            let Some(top) = blocks.last().map(|n| self.chain[n].0) else {
                return Ok(None);
            };
            let src = self.source.as_ref().ok_or(Missing::ReadFailed)?;
            src.merged(&blocks, top).map(Some)
        };
        let (lo_end, hi_start) = from.unwrap_or((number, number));
        // newer than the cache: the cache's priors win
        if let Some(cs) = segment(hi_start, u64::MAX)? {
            for (k, v) in cs.accounts {
                merged.accounts.entry(k).or_insert(v);
            }
            for (k, v) in cs.storage {
                merged.storage.entry(k).or_insert(v);
            }
            merged.wiped.extend(cs.wiped);
        }
        // older than the cache: their priors are older, so they beat the cache
        if let Some(cs) = segment(number, lo_end)? {
            merged.accounts.extend(cs.accounts);
            merged.storage.extend(cs.storage);
            merged.wiped.extend(cs.wiped);
        }
        let merged = Arc::new(merged);
        *slot = Some(ColdCache {
            number,
            top,
            count: nums.len(),
            merged: Arc::clone(&merged),
        });
        Ok(Some(merged))
    }

    /// [`Self::cold_above`] without the cache. `each` sees every row set read and returns false to
    /// stop early (the result is then `None`).
    fn cold_merge(
        &self,
        number: u64,
        mut each: impl FnMut(&ChangeSet) -> bool,
    ) -> Result<Option<Arc<ChangeSet>>, Missing> {
        let mut merged: Option<ChangeSet> = None;
        for (n, _) in self
            .chain
            .range(number.saturating_add(1)..)
            .filter(|(_, (_, cs))| cs.is_none())
        {
            let cs = self
                .source
                .as_ref()
                .and_then(|s| s.changeset(*n))
                .ok_or(Missing::ReadFailed)?;
            if !each(&cs) {
                return Ok(None);
            }
            let m = merged.get_or_insert_with(ChangeSet::default);
            for (k, v) in cs.accounts {
                m.accounts.entry(k).or_insert(v);
            }
            for (k, v) in cs.storage {
                m.storage.entry(k).or_insert(v);
            }
            m.wiped.extend(cs.wiped);
        }
        Ok(merged.map(Arc::new))
    }

    pub fn head(&self) -> (u64, B256) {
        self.chain
            .last_key_value()
            .map_or(self.base, |(n, (h, _))| (*n, *h))
    }

    fn head_trie(&self) -> MutexGuard<'_, Head> {
        self.head.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn root_with(&self, diff: &StateDiff) -> B256 {
        self.head_trie().root_with(diff)
    }

    /// The key hashes from a state-root that already applied `diff` on the head trie.
    pub fn pending_key_hashes(&self, diff: &StateDiff) -> Option<KeyHashes> {
        self.head_trie().pending_keys(diff)
    }

    /// State root after `diff` on top of canonical block `number`, which may be below the head
    /// but must be in the retained window. The prior values of the keys changed above `number`
    /// then `diff` are applied to a scratch copy of the head trie, so the committed head is
    /// unchanged.
    fn root_with_at(
        &self,
        number: u64,
        cold: Option<Arc<ChangeSet>>,
        diff: &StateDiff,
    ) -> Result<B256, Missing> {
        let head_n = self.head().0;
        if number == head_n {
            return Ok(self.root_with(diff));
        }
        if number < self.base.0 || number > head_n {
            return Err(Missing::Number(number));
        }
        // the prior value of every key changed above `number`, merged before the head-trie lock:
        // the oldest change of a key last, so it wins (as `proofs_at` does). One apply instead of
        // one per block.
        let (accounts, storage) = merged_priors(self.hot_above(number), cold.as_deref());
        let hashed = diff.hashed();
        let mut h = self.head_trie();
        h.settle();
        // a copy that shares the head's nodes: the applies copy only the paths they change and
        // nothing is undone or hashed again in the head. It is used under the lock: a head
        // change while it lives would copy every node the two share.
        let mut t = h.trie.scratch();
        t.root_after(&accounts, &storage, &std::collections::BTreeSet::new());
        let root = t.root_after(&hashed.accounts, &hashed.storage, &hashed.wiped);
        drop(h);
        // its own nodes are freed outside the lock
        drop(t);
        Ok(root)
    }

    /// The `eth_getProof` of each target at canonical block `hash` (state root `root`), from the
    /// head trie with the changesets above the block undone, never a copy of the state. The
    /// changesets are merged into the prior value of each changed key first (outside the head-trie
    /// lock, checking `cancel`), then applied once and undone once, as `disk_proofs_at` does, so
    /// block import waits for one root computation over at most [`PROOF_UNDO_ROWS`] changes.
    /// `Ok(None)`: not a canonical block of the window. `Err`: too far below the head, cancelled,
    /// or a proof that does not match `root`.
    #[allow(clippy::type_complexity)]
    pub fn proofs_at(
        &self,
        hash: B256,
        root: B256,
        targets: &[(Address, Vec<B256>)],
        cancel: &AtomicBool,
    ) -> Result<Option<Vec<(Address, crate::trie::AccountProof)>>, String> {
        let Some(&number) = self.by_hash.get(&hash) else {
            return Ok(None);
        };
        // the prior values of every key changed above `number`: the oldest change of a key last
        let mut accounts = BTreeMap::new();
        let mut storage = BTreeMap::new();
        let mut rows = 0usize;
        let too_far = format!(
            "more than {PROOF_UNDO_ROWS} state changes between block {number} and the head: too far below the head to prove"
        );
        let mut check = |n: usize| {
            if cancel.load(Ordering::Relaxed) {
                return Err("cancelled".to_string());
            }
            rows += n;
            if rows > PROOF_UNDO_ROWS {
                return Err(too_far.clone());
            }
            Ok(())
        };
        for cs in self.hot_above(number).rev() {
            check(cs.accounts.len() + cs.storage.len())?;
            accounts.extend(cs.accounts.iter().map(|(k, v)| (*k, v.clone())));
            storage.extend(cs.storage.iter().map(|(k, v)| (*k, *v)));
        }
        // the cold rows are the oldest, so their prior values go in last; each block's rows are
        // counted and `cancel` is checked before the next one is read
        let mut stop = None;
        let cold = self
            .cold_merge(number, |cs| {
                stop = check(cs.accounts.len() + cs.storage.len()).err();
                stop.is_none()
            })
            .map_err(|e| e.to_string())?;
        if let Some(e) = stop {
            return Err(e);
        }
        if let Some(cs) = cold {
            accounts.extend(cs.accounts.iter().map(|(k, v)| (*k, v.clone())));
            storage.extend(cs.storage.iter().map(|(k, v)| (*k, *v)));
        }
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let mut h = self.head_trie();
        // ponytail: drops an uncommitted pending root, so the block being imported recomputes it
        // once; re-applying it here would cost the same.
        h.settle();
        let (_, undo) = h.trie.apply(&accounts, &storage);
        // the head is restored even if a proof panics, so import never continues on the undone trie
        let r = Restore {
            trie: &mut h.trie,
            undo: Some(undo),
        };
        targets
            .iter()
            .map(|(a, slots)| r.trie.proof(root, *a, slots).map(|p| (*a, p)))
            .collect::<Result<_, _>>()
            .map(Some)
            .map_err(|e| format!("state trie: {e}"))
    }
}

/// The prior value of each key the changesets above a block change: `hot` oldest first, then
/// `cold` (the merged changesets older than `hot`). The oldest change of a key wins, so applying
/// the result once equals applying each changeset, newest first.
#[allow(clippy::type_complexity)]
fn merged_priors<'a>(
    hot: impl Iterator<Item = &'a Arc<ChangeSet>>,
    cold: Option<&ChangeSet>,
) -> (
    BTreeMap<B256, Option<Account>>,
    BTreeMap<(B256, B256), U256>,
) {
    // the cold changes are the oldest, so they win: a copy of them, then each hot change of a
    // key not yet there, oldest first
    let (mut accounts, mut storage) = cold.map_or_else(Default::default, |c| {
        (c.accounts.clone(), c.storage.clone())
    });
    for cs in hot {
        for (k, v) in &cs.accounts {
            accounts.entry(*k).or_insert_with(|| v.clone());
        }
        for (k, v) in &cs.storage {
            storage.entry(*k).or_insert(*v);
        }
    }
    (accounts, storage)
}

/// Most state changes [`StateProvider::proofs_at`] (and the disk-state proof) undoes for one proof.
pub const PROOF_UNDO_ROWS: usize = 1_000_000;

/// Undoes `undo` on `trie` when dropped, a panic included.
struct Restore<'a> {
    trie: &'a mut StateTrie,
    undo: Option<Undo>,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        if let Some(u) = self.undo.take() {
            self.trie.undo(u);
        }
    }
}

impl<F: FlatWrite> StateProvider<F> {
    /// `flat` is the post-state of block (`number`, `hash`). `retention` is the number of blocks
    /// above the oldest openable one that keep a changeset.
    pub fn new(flat: F, number: u64, hash: B256, retention: u64) -> Self {
        Self::with_opaque(flat, number, hash, retention, &BTreeMap::new())
    }

    /// [`Self::new`] over a pruned state: the accounts in `opaque` have no slots in `flat`, only a
    /// storage root. For tests that commit a window of a large state.
    pub fn with_opaque(
        flat: F,
        number: u64,
        hash: B256,
        retention: u64,
        opaque: &BTreeMap<Address, B256>,
    ) -> Self {
        let trie = StateTrie::from_flat_pruned(&flat, opaque);
        Self {
            flat,
            head: Mutex::new(Head {
                trie,
                pending: Vec::new(),
            }),
            retention,
            base: (number, hash),
            chain: BTreeMap::new(),
            source: None,
            hot: HOT_BLOCKS,
            by_hash: HashMap::from([(hash, number)]),
            cold_cache: Mutex::new(None),
        }
    }

    /// Older changesets than [`HOT_BLOCKS`] are dropped from memory as blocks commit and read from
    /// `source` when needed. The source must hold a block's changeset before the block is
    /// [`HOT_BLOCKS`] deep (the store commits the rows first). `from_head` entries given as `None`
    /// are read from it.
    #[must_use]
    pub fn with_source(mut self, source: Arc<dyn ChangeSetSource>) -> Self {
        self.source = Some(source);
        self
    }

    /// A smaller or larger hot window than [`HOT_BLOCKS`]. For tests.
    #[must_use]
    pub fn with_hot_blocks(mut self, hot: u64) -> Self {
        self.hot = hot;
        self
    }

    /// The head state, read-only. For the reference root (`crate::trie::flat_root`) and tests.
    pub fn flat(&self) -> &F {
        &self.flat
    }

    /// The state root of the head, from the incremental trie.
    pub fn root(&self) -> B256 {
        let mut h = self.head_trie();
        h.settle();
        h.trie.root()
    }

    /// The state of a datadir whose tables hold the head: `flat` reads them, `chain` lists the
    /// blocks above `base` (oldest first) with the changeset each one wrote. No replay: the
    /// changesets are the ones the store persisted.
    pub fn from_head(
        flat: F,
        base: (u64, B256),
        chain: Vec<(u64, B256, Option<ChangeSet>)>,
        retention: u64,
    ) -> Self {
        let trie = StateTrie::from_flat(&flat);
        Self::from_head_with(flat, base, chain, retention, trie)
    }

    /// [`Self::from_head`] with a trie that is already built (a persisted one: nothing is read
    /// from the flat state).
    pub fn from_head_with(
        flat: F,
        base: (u64, B256),
        chain: Vec<(u64, B256, Option<ChangeSet>)>,
        retention: u64,
        trie: StateTrie,
    ) -> Self {
        let by_hash = std::iter::once((base.1, base.0))
            .chain(chain.iter().map(|(n, h, _)| (*h, *n)))
            .collect();
        Self {
            flat,
            head: Mutex::new(Head {
                trie,
                pending: Vec::new(),
            }),
            retention,
            base,
            chain: chain
                .into_iter()
                .map(|(n, h, cs)| (n, (h, cs.map(Arc::new))))
                .collect(),
            source: None,
            hot: HOT_BLOCKS,
            by_hash,
            cold_cache: Mutex::new(None),
        }
    }

    /// The state root after `diff` on top of the head, and the trie rows that go with it (a
    /// persisted trie): what the store writes in the block's transaction. Changes no row.
    pub fn trie_rows(&mut self, diff: &StateDiff) -> (B256, Flush) {
        self.trie_rows_keys(diff, &diff.key_hashes())
    }

    /// [`Self::trie_rows`] using already-computed key hashes, so the trie does not hash again.
    pub fn trie_rows_keys(&mut self, diff: &StateDiff, keys: &KeyHashes) -> (B256, Flush) {
        let h = self.head.get_mut().unwrap_or_else(PoisonError::into_inner);
        let root = h.root_with_keys(diff, keys);
        (root, h.trie.collect())
    }

    /// the storage roots in the head trie's leaves of the accounts whose slots `keys.diff`
    /// changes. The diff carries the root the executor read, the one before the block.
    pub fn storage_roots(&mut self, keys: &KeyHashes) -> BTreeMap<B256, B256> {
        let h = self.head.get_mut().unwrap_or_else(PoisonError::into_inner);
        let d = &keys.diff;
        let mut out = BTreeMap::new();
        for ha in d.storage.keys().map(|k| k.0).chain(d.wiped.iter().copied()) {
            // a deleted account has no leaf; one the diff does not list (an XDC system write to
            // its slots) still has a new root
            if out.contains_key(&ha) || matches!(d.accounts.get(&ha), Some(None)) {
                continue;
            }
            if let Some(r) = h.trie.leaf_storage_root(ha) {
                out.insert(ha, r);
            }
        }
        out
    }

    /// The head's root and the trie rows of the trie as it is now (after an unwind).
    pub fn trie_rows_now(&mut self) -> (B256, Flush) {
        let h = self.head.get_mut().unwrap_or_else(PoisonError::into_inner);
        h.settle();
        let root = h.trie.root();
        (root, h.trie.collect())
    }

    /// The rows of [`Self::trie_rows`] are committed: prune the trie to its top levels.
    pub fn trie_finish(&mut self) {
        let h = self.head.get_mut().unwrap_or_else(PoisonError::into_inner);
        if h.pending.is_empty() || !h.trie.is_persisted() {
            h.trie.finish();
            return;
        }
        // a diff is held over the committed head (--sync.overlap: the next block's root). Skipping
        // the finish kept every node dirty since the last one, so each flush wrote them all again:
        // take the held diffs out, finish, and apply them again on the committed trie.
        let held: Vec<_> = std::mem::take(&mut h.pending)
            .into_iter()
            .rev()
            .map(|(d, _, undo, k)| {
                h.trie.undo(undo);
                (d, k)
            })
            .collect();
        // keep the nodes the held diffs walk: applying them again then reads no row back (
        // a plain finish pruned them, and the re-apply loaded every one again from disk)
        let mut accounts = std::collections::BTreeSet::new();
        let mut slots: BTreeMap<B256, Vec<B256>> = BTreeMap::new();
        for (_, k) in &held {
            let d = &k.diff;
            accounts.extend(d.accounts.keys().chain(d.wiped.iter()).copied());
            for (ha, hs) in d.storage.keys() {
                accounts.insert(*ha);
                slots.entry(*ha).or_default().push(*hs);
            }
        }
        for v in slots.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
        let accounts: Vec<B256> = accounts.into_iter().collect();
        h.trie.finish_keeping(&accounts, &slots);
        for (d, k) in held.into_iter().rev() {
            h.reapply_keys(&d, k);
        }
    }

    /// The kept-trie cache of the head trie.
    pub fn trie_cache_stats(&self) -> crate::mpt::TrieCacheStats {
        self.head_trie().trie.trie_cache_stats()
    }

    /// Hashed accounts of the kept storage tries, most recently written first, at most `max`.
    pub fn kept_trie_keys(&self, max: usize) -> Vec<B256> {
        self.head_trie().trie.kept_tries(max)
    }

    /// Loads `keys` into the kept-trie cache until `deadline`. The state root is unchanged.
    pub fn preload_kept_tries(&self, keys: &[B256], deadline: std::time::Instant) -> usize {
        let mut n = 0;
        let mut head = self.head_trie();
        for ha in keys {
            if std::time::Instant::now() >= deadline {
                break;
            }
            if head.trie.preload_kept(*ha, deadline) {
                n += 1;
            }
        }
        n
    }

    /// A trie node row was missing or wrong when it was loaded.
    pub fn trie_failed(&self) -> bool {
        self.head_trie().trie.failed()
    }

    fn can_extend(&self, hash: B256, parent: B256) -> Result<u64, CommitError> {
        let (number, head) = self.head();
        if parent != head {
            return Err(CommitError::NotExtending { head, parent });
        }
        if self.at(hash).is_ok() {
            return Err(CommitError::Known(hash));
        }
        Ok(number)
    }

    /// The root after `diff` on top of the head, without committing it.
    /// Writes the next canonical block and keeps its changeset (one commit).
    pub fn commit_block(
        &mut self,
        hash: B256,
        parent: B256,
        diff: &StateDiff,
    ) -> Result<(), CommitError> {
        let number = self.can_extend(hash, parent)?;
        let cs = diff.apply(&mut self.flat)?;
        self.advance(number, hash, diff, cs);
        Ok(())
    }

    /// [`Self::commit_block`] for a block whose rows and changeset `cs` are already in the tables
    /// behind the flat state (the store commits first): the flat state is brought in line, nothing
    /// is read from it. Fails, before any change, on a balance above the legal bound.
    pub fn commit_written(
        &mut self,
        hash: B256,
        parent: B256,
        diff: &StateDiff,
        cs: ChangeSet,
    ) -> Result<(), CommitError> {
        let number = self.can_extend(hash, parent)?;
        for a in diff.accounts.values().flatten() {
            a.balance.check_legal()?;
        }
        self.flat.note_preimages(diff);
        self.flat.commit_written(&diff.hashed(), &cs);
        self.advance(number, hash, diff, cs);
        Ok(())
    }

    fn advance(&mut self, number: u64, hash: B256, diff: &StateDiff, cs: ChangeSet) {
        let h = self.head.get_mut().unwrap_or_else(PoisonError::into_inner);
        if h.pending.first().is_some_and(|(d, _, _, _)| d == diff) {
            // the oldest held diff is this block's: it stays applied, and a diff held over it stays valid
            let _ = h.pending.remove(0);
        } else {
            h.settle();
            let hd = diff.hashed();
            h.trie.apply_with(&hd.accounts, &hd.storage, &hd.wiped);
        }
        self.chain.insert(number + 1, (hash, Some(Arc::new(cs))));
        self.by_hash.insert(hash, number + 1);
        if self.source.is_some() {
            // the block that just left the hot window: its rows are in the source
            if let Some(e) = (number + 1)
                .checked_sub(self.hot)
                .and_then(|k| self.chain.get_mut(&k))
            {
                e.1 = None;
            }
        }
        while u64::try_from(self.chain.len()).unwrap_or(u64::MAX) > self.retention {
            if let Some((n, (h, _))) = self.chain.pop_first() {
                self.by_hash.remove(&self.base.1);
                self.base = (n, h);
            }
        }
    }

    /// Reverts every block above `number`. The head moves to `number`.
    pub fn unwind_to(&mut self, number: u64) -> Result<(), Missing> {
        if number < self.base.0 || number > self.head().0 {
            return Err(Missing::Number(number));
        }
        // every changeset to undo in memory first: a missing row fails before anything changes
        self.hydrate_above(number)?;
        let h = self.head.get_mut().unwrap_or_else(PoisonError::into_inner);
        h.settle();
        while let Some((n, (hash, cs))) = self.chain.pop_last() {
            if n <= number {
                self.chain.insert(n, (hash, cs));
                break;
            }
            if let Some(cs) = cs {
                cs.revert(&mut self.flat);
                h.trie.apply(&cs.accounts, &cs.storage);
            }
            self.by_hash.remove(&hash);
        }
        // the cached merge may cover blocks just undone: their rows can come back different
        // under the same hash, and the cache checks only the top hash and the block count
        *self
            .cold_cache
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner) = None;
        if let Some(from) = number.checked_sub(self.hot).map(|k| k + 1) {
            // the blocks below the new head are the hot window again; a row that is missing stays cold
            let _ = self.hydrate_from(from);
        }
        Ok(())
    }

    /// The accounts and the non-zero slots of the post-state of canonical block `hash`, by hashed
    /// key: the head tables, and the keys that a later changeset touches (an account deleted after
    /// the block is only there). Any order. A side block is [`Missing::Block`].
    #[allow(clippy::type_complexity)]
    pub fn rows_at(
        &self,
        hash: B256,
    ) -> Result<(Vec<(B256, Account)>, Vec<(B256, B256, U256)>), Missing> {
        let never = std::sync::atomic::AtomicBool::new(false);
        // `never` is not set: `None` cannot come back
        self.rows_at_cancel(hash, &never)?
            .ok_or(Missing::Block(hash))
    }

    /// [`Self::rows_at`] that stops with `Ok(None)` once `cancel` is set, between rows: a request
    /// that gave up does not finish the whole-state copy.
    /// ponytail: whole state in memory, the MDBX binding streams cursors.
    #[allow(clippy::type_complexity)]
    pub fn rows_at_cancel(
        &self,
        hash: B256,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<(Vec<(B256, Account)>, Vec<(B256, B256, U256)>)>, Missing> {
        let go = || !cancel.load(std::sync::atomic::Ordering::Relaxed);
        let view = self.at_merged(hash)?;
        if !view.overlays.is_empty() {
            return Err(Missing::Block(hash));
        }
        let mut addrs: std::collections::BTreeSet<B256> = self
            .flat
            .hashed_accounts()
            .take_while(|_| go())
            .map(|(a, _)| a)
            .collect();
        let mut slots: std::collections::BTreeSet<(B256, B256)> = Default::default();
        for cs in view.undo() {
            addrs.extend(cs.accounts.keys());
            slots.extend(cs.storage.keys());
        }
        let accounts: Vec<_> = addrs
            .into_iter()
            .take_while(|_| go())
            .filter_map(|a| view.hashed_account(a).map(|x| (a, x)))
            .collect();
        for (a, _) in accounts.iter().take_while(|_| go()) {
            slots.extend(self.flat.hashed_slots(*a).map(|(s, _)| (*a, s)));
        }
        let live: std::collections::BTreeSet<B256> = accounts.iter().map(|(a, _)| *a).collect();
        let storage = slots
            .into_iter()
            .take_while(|_| go())
            .filter(|(a, _)| live.contains(a))
            .filter_map(|(a, s)| {
                let v = view.hashed_storage(a, s);
                (!v.is_zero()).then_some((a, s, v))
            })
            .collect();
        // a cancel seen at any step above cut a walk short: those rows are not the state
        Ok(go().then_some((accounts, storage)))
    }

    /// Calls `f` for each account of the post-state of canonical block `hash` at or above `start`,
    /// in hashed-key order, until `f` returns `false`. Reads the flat tables from `start` and the
    /// keys a later changeset touches: the work is the rows `f` asks for, not the whole state.
    /// A side block is [`Missing::Block`].
    pub fn walk_accounts_from(
        &self,
        hash: B256,
        start: B256,
        f: &mut dyn FnMut(B256, Account) -> bool,
    ) -> Result<(), Missing> {
        let view = self.at_merged(hash)?;
        if !view.overlays.is_empty() {
            return Err(Missing::Block(hash));
        }
        // keys a later block changed: held for the retained window only
        let later: std::collections::BTreeSet<B256> = view
            .undo()
            .flat_map(|c| c.accounts.keys().copied())
            .filter(|a| *a >= start)
            .collect();
        let mut later = later.into_iter().peekable();
        let mut flat = self
            .flat
            .hashed_accounts_from(start)
            .map(|(a, _)| a)
            .peekable();
        loop {
            let key = match (flat.peek().copied(), later.peek().copied()) {
                (None, None) => return Ok(()),
                (Some(a), None) => {
                    flat.next();
                    a
                }
                (None, Some(b)) => {
                    later.next();
                    b
                }
                (Some(a), Some(b)) => {
                    if a <= b {
                        flat.next();
                        if a == b {
                            later.next();
                        }
                        a
                    } else {
                        later.next();
                        b
                    }
                }
            };
            if let Some(acc) = view.hashed_account(key) {
                if !f(key, acc) {
                    return Ok(());
                }
            }
        }
    }

    /// Calls `f` for each non-zero slot of account `ha` in the post-state of canonical block
    /// `hash` at or above `start`, in hashed-key order, until `f` returns `false`. An account
    /// that is absent at `hash` has no slots.
    pub fn walk_slots_from(
        &self,
        hash: B256,
        ha: B256,
        start: B256,
        f: &mut dyn FnMut(B256, U256) -> bool,
    ) -> Result<(), Missing> {
        let view = self.at_merged(hash)?;
        if !view.overlays.is_empty() {
            return Err(Missing::Block(hash));
        }
        if view.hashed_account(ha).is_none() {
            return Ok(());
        }
        let later: std::collections::BTreeSet<B256> = view
            .undo()
            .flat_map(|c| {
                c.storage
                    .range((ha, B256::ZERO)..=(ha, B256::repeat_byte(0xff)))
                    .map(|((_, s), _)| *s)
            })
            .filter(|s| *s >= start)
            .collect();
        let mut later = later.into_iter().peekable();
        let mut flat = self
            .flat
            .hashed_slots(ha)
            .map(|(s, _)| s)
            .skip_while(|s| *s < start)
            .peekable();
        loop {
            let key = match (flat.peek().copied(), later.peek().copied()) {
                (None, None) => return Ok(()),
                (Some(a), None) => {
                    flat.next();
                    a
                }
                (None, Some(b)) => {
                    later.next();
                    b
                }
                (Some(a), Some(b)) => {
                    if a <= b {
                        flat.next();
                        if a == b {
                            later.next();
                        }
                        a
                    } else {
                        later.next();
                        b
                    }
                }
            };
            let v = view.hashed_storage(ha, key);
            if !v.is_zero() && !f(key, v) {
                return Ok(());
            }
        }
    }

    /// Walks up to `max` accounts of the post-state of canonical block `hash` at or above `start`,
    /// each followed by its non-zero slots, in hashed-key order. The view and the later-changeset
    /// key sets are built once for the page, not per account. `Ok(Some(k))`: the page is full and
    /// the next page starts at account `k`; `Ok(None)`: the state ended or `f` returned `false`.
    /// A block that left the window (or a side block) is [`Missing::Block`].
    pub fn walk_state_page(
        &self,
        hash: B256,
        start: B256,
        max: usize,
        f: &mut dyn FnMut(StateRow) -> bool,
    ) -> Result<Option<B256>, Missing> {
        let view = self.at_merged(hash)?;
        if !view.overlays.is_empty() {
            return Err(Missing::Block(hash));
        }
        let mut later_acc = std::collections::BTreeSet::new();
        let mut later_slot = std::collections::BTreeSet::new();
        for c in view.undo() {
            later_acc.extend(c.accounts.keys().copied().filter(|a| *a >= start));
            later_slot.extend(c.storage.keys().filter(|(a, _)| *a >= start).copied());
        }
        let accounts = merge_sorted(
            self.flat.hashed_accounts_from(start).map(|(a, _)| a),
            later_acc.into_iter(),
        );
        let mut taken = 0;
        for ha in accounts {
            let Some(acc) = view.hashed_account(ha) else {
                continue;
            };
            if taken == max {
                return Ok(Some(ha));
            }
            taken += 1;
            if !f(StateRow::Account(ha, acc)) {
                return Ok(None);
            }
            let later = later_slot
                .range((ha, B256::ZERO)..=(ha, B256::repeat_byte(0xff)))
                .map(|(_, s)| *s);
            for k in merge_sorted(self.flat.hashed_slots(ha).map(|(s, _)| s), later) {
                let v = view.hashed_storage(ha, k);
                if !v.is_zero() && !f(StateRow::Slot(k, v)) {
                    return Ok(None);
                }
            }
        }
        Ok(None)
    }

    /// The post-state of canonical block `hash` (inside the retained window). A block that is not
    /// canonical is [`Missing::Block`]: stack its diff with [`StateView::child`].
    pub fn at(&self, hash: B256) -> Result<StateView<'_, F>, Missing> {
        let &number = self.by_hash.get(&hash).ok_or(Missing::Block(hash))?;
        Ok(StateView {
            provider: self,
            number,
            keys: self.cold_keys(number)?,
            cold: None,
            overlays: Vec::new(),
        })
    }

    /// [`Self::at`] with the cold changesets merged now: for the walks, which read every changed
    /// key.
    fn at_merged(&self, hash: B256) -> Result<StateView<'_, F>, Missing> {
        let mut v = self.at(hash)?;
        v.cold = v.merged()?;
        Ok(v)
    }

    /// [`Self::at`] as an [`OwnedView`] over `flat`, a snapshot of this provider's flat state
    /// taken with no commit in between. It shares the changesets above the block (one pointer
    /// each, none for the head) and copies only side diffs.
    pub fn owned_at<G>(&self, hash: B256, flat: G) -> Result<OwnedView<G>, Missing> {
        let v = self.at(hash)?;
        Ok(OwnedView {
            flat,
            cold: v.keys,
            undo: self.hot_above(v.number).cloned().collect(),
            overlays: v.overlays.into_iter().cloned().collect(),
        })
    }
}

/// A read-only state. It borrows the provider, so the provider cannot commit or unwind while a
/// view is alive, and it has no method that writes:
///
/// ```compile_fail,E0502
/// use alloy_primitives::B256;
/// use xone_state::{MemFlat, StateDiff, StateProvider};
/// let mut p = StateProvider::new(MemFlat::default(), 0, B256::ZERO, 8);
/// let view = p.at(B256::ZERO).unwrap();
/// p.commit_block(B256::repeat_byte(1), B256::ZERO, &StateDiff::default()).unwrap();
/// let _ = view.number();
/// ```
///
/// ```compile_fail,E0599
/// use alloy_primitives::{Address, B256};
/// use xone_state::{MemFlat, StateProvider};
/// let p = StateProvider::new(MemFlat::default(), 0, B256::ZERO, 8);
/// let mut view = p.at(B256::ZERO).unwrap();
/// view.set_account(Address::ZERO, None);
/// ```
pub struct StateView<'a, F> {
    provider: &'a StateProvider<F>,
    number: u64,
    /// The changesets above `number` that are not in memory, read key by key.
    keys: Option<ColdKeys>,
    /// The same changesets merged (see `cold_above`), in a view opened for a walk, which reads
    /// every changed key; point reads then use it too.
    cold: Option<Arc<ChangeSet>>,
    /// Side diffs above the canonical block `number`, newest first.
    overlays: Vec<&'a StateDiff>,
}

impl<'a, F> StateView<'a, F> {
    /// The cold changesets merged (the provider caches the last merge).
    fn merged(&self) -> Result<Option<Arc<ChangeSet>>, Missing> {
        match (&self.cold, &self.keys) {
            (Some(c), _) => Ok(Some(Arc::clone(c))),
            (None, None) => Ok(None),
            (None, Some(_)) => self.provider.cold_above(self.number),
        }
    }

    /// The changesets above the block, oldest first: the cold ones merged into one, then the hot
    /// ones. Only a view from `at_merged` has the cold ones here.
    fn undo(&self) -> impl Iterator<Item = &ChangeSet> {
        self.cold
            .iter()
            .map(|c| &**c)
            .chain(self.provider.hot_above(self.number).map(|c| &**c))
    }

    /// What a point read consults below the side overlays: the cold rows key by key unless this
    /// view holds them merged, then the changesets in [`Self::undo`].
    fn lazy(&self) -> (Option<&ColdKeys>, impl Iterator<Item = &ChangeSet>) {
        let keys = if self.cold.is_some() {
            None
        } else {
            self.keys.as_ref()
        };
        (keys, self.undo())
    }

    /// A read of the cold rows failed: an answer given may be a default, not the state.
    pub fn read_failed(&self) -> bool {
        self.keys.as_ref().is_some_and(ColdKeys::failed)
    }

    /// Number of the canonical block this view stands on (its side ancestors not counted).
    pub fn number(&self) -> u64 {
        self.number
    }

    /// The state after applying `diff` on top of this one. `self` is consumed, not changed.
    pub fn child(mut self, diff: &'a StateDiff) -> Self {
        self.overlays.insert(0, diff);
        self
    }
}

impl<F: FlatRead> StateRead for StateView<'_, F> {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        Some(self)
    }
    /// The state root after `diff` on top of this view, from the head's incremental trie: only the
    /// paths `diff` touches are hashed again, and the committed state is not changed. A commit of the
    /// same diff keeps the work. Only the head view has its trie at hand: a view with side overlays
    /// or an older canonical block is [`Missing::Number`].
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        if !self.overlays.is_empty() {
            return Err(Missing::NoRoot);
        }
        // a retained canonical parent (the highest-QC block while the head has no QC)
        // must still be able to compute a state root, so a leader can build a sibling.
        self.provider
            .root_with_at(self.number, self.merged()?, diff)
    }

    fn root_with_side(&self, diff: &StateDiff) -> Result<B256, Missing> {
        if self.overlays.is_empty() {
            return self.root_with(diff);
        }
        // a block over the head's child that is not committed yet: the parent's diff stays in the trie
        if let [parent] = self.overlays.as_slice() {
            if self.number == self.provider.head().0 {
                return Ok(self.provider.head_trie().root_over(parent, diff));
            }
        }
        // overlays are newest first: compose oldest first, then the block's own diff
        let combined = self
            .overlays
            .iter()
            .rev()
            .fold(StateDiff::default(), |acc, d| acc.then(d))
            .then(diff);
        self.provider
            .root_with_at(self.number, self.merged()?, &combined)
    }

    fn root_task(&self) -> Option<crate::RootTask> {
        if !self.overlays.is_empty() || self.number != self.provider.head().0 {
            return None;
        }
        let rows = self.provider.head_trie().trie.rows()?;
        Some(crate::RootTask::spawn(rows))
    }

    fn warm(&self, keys: &[(Address, Option<B256>)]) {
        let hashed: Vec<(B256, Option<B256>)> = keys
            .iter()
            .map(|(a, s)| (keccak256(a), s.map(keccak256)))
            .collect();
        self.provider.flat.warm(&hashed);
    }

    fn account(&self, address: Address) -> Option<Account> {
        let (keys, undo) = self.lazy();
        read_account(
            self.overlays.iter().copied(),
            keys,
            undo,
            &self.provider.flat,
            address,
        )
    }

    fn storage(&self, address: Address, slot: B256) -> U256 {
        let (keys, undo) = self.lazy();
        read_storage(
            self.overlays.iter().copied(),
            keys,
            undo,
            &self.provider.flat,
            address,
            slot,
        )
    }
}

impl<F: FlatRead> StateView<'_, F> {
    /// The canonical state at `self.number`, by hashed key (side overlays not consulted).
    fn hashed_account(&self, ha: B256) -> Option<Account> {
        for cs in self.undo() {
            if let Some(old) = cs.accounts.get(&ha) {
                return old.clone();
            }
        }
        self.provider.flat.hashed_account(ha)
    }

    fn hashed_storage(&self, ha: B256, hs: B256) -> U256 {
        for cs in self.undo() {
            if let Some(old) = cs.storage.get(&(ha, hs)) {
                return *old;
            }
        }
        self.provider.flat.hashed_storage(ha, hs)
    }
}

/// An account read through side `overlays` (newest first), then the `cold` rows key by key (the
/// oldest blocks above the view), then the `undo` changesets of the blocks above the view (oldest
/// first), then the flat state.
fn read_account<'a>(
    mut overlays: impl Iterator<Item = &'a StateDiff>,
    cold: Option<&ColdKeys>,
    undo: impl Iterator<Item = &'a ChangeSet>,
    flat: &impl FlatRead,
    address: Address,
) -> Option<Account> {
    if let Some(a) = overlays.find_map(|d| d.accounts.get(&address)) {
        return a.clone();
    }
    let ha = keccak256(address);
    if let Some(old) = cold.and_then(|c| c.account(ha)) {
        return old;
    }
    for cs in undo {
        if let Some(old) = cs.accounts.get(&ha) {
            return old.clone();
        }
    }
    flat.hashed_account(ha)
}

/// A slot read in the order of [`read_account`].
fn read_storage<'a>(
    overlays: impl Iterator<Item = &'a StateDiff>,
    cold: Option<&ColdKeys>,
    undo: impl Iterator<Item = &'a ChangeSet>,
    flat: &impl FlatRead,
    address: Address,
    slot: B256,
) -> U256 {
    for d in overlays {
        if matches!(d.accounts.get(&address), Some(None)) {
            return U256::ZERO;
        }
        if let Some(v) = d.storage.get(&(address, slot)) {
            return *v;
        }
        // deleted and created again by this block: nothing from below it
        if d.wiped.contains(&address) {
            return U256::ZERO;
        }
    }
    let (ha, hs) = (keccak256(address), keccak256(slot));
    if let Some(old) = cold.and_then(|c| c.storage(ha, hs)) {
        return old;
    }
    for cs in undo {
        if let Some(old) = cs.storage.get(&(ha, hs)) {
            return *old;
        }
    }
    flat.hashed_storage(ha, hs)
}

/// A [`StateView`] that owns what it reads: a snapshot of the flat state, the changesets of the
/// blocks above it and its side diffs. It borrows nothing, so an RPC call reads it with no store
/// lock held while blocks commit. It computes no state root.
pub struct OwnedView<G> {
    flat: G,
    /// The blocks above this one that were cold when it was taken, read key by key.
    cold: Option<ColdKeys>,
    /// Changesets of the hot blocks above this one, oldest first.
    undo: Vec<Arc<ChangeSet>>,
    /// Side diffs, newest first.
    overlays: Vec<StateDiff>,
}

impl<G> OwnedView<G> {
    /// The flat state under the changesets.
    pub fn flat(&self) -> &G {
        &self.flat
    }

    /// A read of the cold changeset rows failed (pruned or unwound since the view was taken, or
    /// a store error): an answer given may be a default, not the state.
    pub fn read_failed(&self) -> bool {
        self.cold.as_ref().is_some_and(ColdKeys::failed)
    }

    /// The state after `diff` on top of this one.
    #[must_use]
    pub fn child(mut self, diff: StateDiff) -> Self {
        self.overlays.insert(0, diff);
        self
    }
}

impl<G: FlatRead + Sync> StateRead for OwnedView<G> {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        Some(self)
    }
    fn account(&self, address: Address) -> Option<Account> {
        read_account(
            self.overlays.iter(),
            self.cold.as_ref(),
            self.undo.iter().map(|cs| &**cs),
            &self.flat,
            address,
        )
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        read_storage(
            self.overlays.iter(),
            self.cold.as_ref(),
            self.undo.iter().map(|cs| &**cs),
            &self.flat,
            address,
            slot,
        )
    }
    fn root_with(&self, _diff: &StateDiff) -> Result<B256, Missing> {
        Err(Missing::NoRoot)
    }
}

/// A [`StateRead`] that applies one or more uncommitted diffs on top of a published base,
/// newest last in `diffs`. Used to execute block N+1 while N commits.
pub struct OverlayRead<B> {
    pub base: B,
    pub diffs: Vec<crate::StateDiff>,
}

impl<B: StateRead> StateRead for OverlayRead<B> {
    fn account(&self, address: alloy_primitives::Address) -> Option<crate::Account> {
        for d in self.diffs.iter().rev() {
            if let Some(a) = d.accounts.get(&address) {
                return a.clone();
            }
        }
        self.base.account(address)
    }

    fn storage(
        &self,
        address: alloy_primitives::Address,
        slot: alloy_primitives::B256,
    ) -> alloy_primitives::U256 {
        use alloy_primitives::U256;
        for d in self.diffs.iter().rev() {
            if matches!(d.accounts.get(&address), Some(None)) {
                return U256::ZERO;
            }
            if let Some(v) = d.storage.get(&(address, slot)) {
                return *v;
            }
            if d.wiped.contains(&address) {
                return U256::ZERO;
            }
        }
        self.base.storage(address, slot)
    }

    fn root_with(&self, diff: &crate::StateDiff) -> Result<alloy_primitives::B256, Missing> {
        if self.diffs.is_empty() {
            return self.base.root_with(diff);
        }
        // The incremental trie is still at the published base. The caller waits for the
        // in-flight commit to publish, then asks root_with on the published parent.
        Err(Missing::NoRoot)
    }

    fn warm(&self, keys: &[(Address, Option<B256>)]) {
        self.base.warm(keys);
    }

    fn root_task(&self) -> Option<crate::RootTask> {
        if self.diffs.is_empty() {
            return self.base.root_task();
        }
        None
    }
}

impl<T: StateRead + ?Sized> StateRead for &T {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        (**self).as_sync()
    }
    fn account(&self, address: Address) -> Option<Account> {
        (**self).account(address)
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        (**self).storage(address, slot)
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        (**self).root_with(diff)
    }
    fn root_task(&self) -> Option<crate::RootTask> {
        (**self).root_task()
    }
    fn warm(&self, keys: &[(Address, Option<B256>)]) {
        (**self).warm(keys);
    }
    fn read_ahead(&self) -> bool {
        (**self).read_ahead()
    }
}

impl StateRead for Box<dyn StateRead + Send> {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        (**self).as_sync()
    }
    fn account(&self, address: alloy_primitives::Address) -> Option<crate::Account> {
        (**self).account(address)
    }
    fn storage(
        &self,
        address: alloy_primitives::Address,
        slot: alloy_primitives::B256,
    ) -> alloy_primitives::U256 {
        (**self).storage(address, slot)
    }
    fn root_with(&self, diff: &crate::StateDiff) -> Result<alloy_primitives::B256, Missing> {
        (**self).root_with(diff)
    }
    fn warm(&self, keys: &[(Address, Option<B256>)]) {
        (**self).warm(keys);
    }
    fn root_task(&self) -> Option<crate::RootTask> {
        (**self).root_task()
    }
    fn read_ahead(&self) -> bool {
        (**self).read_ahead()
    }
}

/// a state whose [`StateRead::root_with`] also roots a view with side overlays (a payload
/// whose parent is a side block that was executed). Reads are unchanged. Used only for Engine API
/// payloads under Ethereum rules; XDC import never wraps a state in it.
pub struct SideRoots<'a>(pub &'a dyn StateRead);

impl StateRead for SideRoots<'_> {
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
        self.0.root_with_side(diff)
    }
    fn root_with_side(&self, diff: &StateDiff) -> Result<B256, Missing> {
        self.0.root_with_side(diff)
    }
    fn root_task(&self) -> Option<crate::RootTask> {
        self.0.root_task()
    }
    fn warm(&self, keys: &[(Address, Option<B256>)]) {
        self.0.warm(keys)
    }
}

/// One row of [`StateProvider::walk_state_page`]: an account, then its slots.
pub enum StateRow {
    Account(B256, Account),
    Slot(B256, U256),
}

/// The union of two ascending key streams, ascending, each key once.
fn merge_sorted(
    a: impl Iterator<Item = B256>,
    b: impl Iterator<Item = B256>,
) -> impl Iterator<Item = B256> {
    let (mut a, mut b) = (a.peekable(), b.peekable());
    std::iter::from_fn(move || match (a.peek().copied(), b.peek().copied()) {
        (None, None) => None,
        (Some(x), None) => a.next().map(|_| x),
        (None, Some(y)) => b.next().map(|_| y),
        (Some(x), Some(y)) => {
            if x <= y {
                a.next();
                if x == y {
                    b.next();
                }
                Some(x)
            } else {
                b.next();
                Some(y)
            }
        }
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]
mod cold_cache_tests {
    use super::*;
    use crate::{Account, MemFlat};
    use alloy_primitives::{keccak256, Address, U256};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Rows(Mutex<BTreeMap<u64, ChangeSet>>, AtomicUsize);

    impl ChangeSetSource for Rows {
        fn changeset(&self, n: u64) -> Option<ChangeSet> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.lock().unwrap().get(&n).cloned()
        }
    }

    fn h(n: u64) -> B256 {
        keccak256(n.to_be_bytes())
    }

    /// Every merged result, from any mix of lower or higher blocks and a moving head, is the
    /// result of a fresh `cold_merge`; a moving head with the block fixed reads one row.
    #[test]
    fn cold_cache_equals_cold_merge() {
        let src = Arc::new(Rows::default());
        let mut p = StateProvider::new(MemFlat::default(), 0, h(0), 4096)
            .with_source(src.clone())
            .with_hot_blocks(4);
        let advance = |p: &mut StateProvider<MemFlat>| {
            let n = p.head().0 + 1;
            let mut d = StateDiff::default();
            for i in 0..3 {
                // a few overlapping keys, deleted now and then, so priors differ per block
                let a = Address::with_last_byte(((n * 5 + i * 3) % 7) as u8);
                let acc = (!n.is_multiple_of(4)).then(|| Account {
                    nonce: n,
                    ..Default::default()
                });
                d.accounts.insert(a, acc);
                d.storage.insert((a, h(i)), U256::from(n));
            }
            p.commit_block(h(n), h(n - 1), &d).unwrap();
            let cs = p.changesets_above(n - 1).remove(0).1;
            src.0.lock().unwrap().insert(n, (*cs).clone());
        };
        for _ in 0..30 {
            advance(&mut p);
        }
        let mut x = 12345u64;
        for step in 0..120 {
            if step % 3 == 0 {
                advance(&mut p);
            }
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let number = (x >> 33) % (p.head().0 - 4);
            let got = p.cold_above(number).unwrap();
            let want = p.cold_merge(number, |_| true).unwrap();
            assert_eq!(got.as_deref(), want.as_deref(), "block {number}");
        }
        // same block, head +1: only the block that left the hot window is read
        p.cold_above(10).unwrap();
        advance(&mut p);
        let before = src.1.load(Ordering::SeqCst);
        p.cold_above(10).unwrap();
        assert_eq!(src.1.load(Ordering::SeqCst) - before, 1);
    }

    /// An unwind below the cached cold blocks, then other rows committed over them: a cold read is
    /// the fresh merge of the new rows, not the merge cached before the unwind. Another branch
    /// changes the top hash; the second pass keeps the hashes and changes only the rows, which
    /// read the stale merge before the unwind cleared the cache.
    #[test]
    fn cold_cache_after_unwind_and_reorg() {
        let src = Arc::new(Rows::default());
        let mut p = StateProvider::new(MemFlat::default(), 0, h(0), 4096)
            .with_source(src.clone())
            .with_hot_blocks(4);
        let a = Address::with_last_byte(1);
        let hb = |n: u64, branch: u64| keccak256([n.to_be_bytes(), branch.to_be_bytes()].concat());
        let advance = |p: &mut StateProvider<MemFlat>, branch: u64, same_hash: bool| {
            let (n, parent) = p.head();
            let n = n + 1;
            let mut d = StateDiff::default();
            d.accounts.insert(
                a,
                Some(Account {
                    nonce: n * 10 + branch,
                    ..Default::default()
                }),
            );
            let hash = if same_hash { hb(n, 0) } else { hb(n, branch) };
            p.commit_block(hash, parent, &d).unwrap();
            let cs = p.changesets_above(n - 1).remove(0).1;
            src.0.lock().unwrap().insert(n, (*cs).clone());
        };
        for same_hash in [false, true] {
            for _ in 0..20 {
                advance(&mut p, 0, same_hash);
            }
            let warm = p.cold_above(10).unwrap();
            assert_eq!(
                warm.as_deref(),
                p.cold_merge(10, |_| true).unwrap().as_deref()
            );
            p.unwind_to(5).unwrap();
            for _ in 0..15 {
                advance(&mut p, 1, same_hash);
            }
            let got = p.cold_above(10).unwrap();
            let want = p.cold_merge(10, |_| true).unwrap();
            assert_eq!(got.as_deref(), want.as_deref(), "same hash: {same_hash}");
            p.unwind_to(0).unwrap();
        }
    }
}

#[cfg(test)]
mod root_with_at_tests {
    use super::*;
    use crate::{Account, MemFlat};
    use alloy_primitives::{keccak256, Address, U256};
    use proptest::prelude::*;

    #[derive(Default)]
    struct Rows(Mutex<BTreeMap<u64, ChangeSet>>);

    impl ChangeSetSource for Rows {
        fn changeset(&self, n: u64) -> Option<ChangeSet> {
            self.0.lock().unwrap().get(&n).cloned()
        }
    }

    fn h(n: u64) -> B256 {
        keccak256(n.to_be_bytes())
    }

    /// The earlier root computation: each changeset above the block applied on its own, newest first,
    /// then the diff, then every apply undone.
    fn per_block_root<F>(p: &StateProvider<F>, number: u64, diff: &StateDiff) -> B256 {
        let cold = p.cold_merge(number, |_| true).unwrap();
        let css: Vec<_> = cold
            .into_iter()
            .chain(p.hot_above(number).cloned())
            .collect();
        let mut hd = p.head_trie();
        hd.settle();
        let mut undos = Vec::new();
        for cs in css.iter().rev() {
            undos.push(hd.trie.apply(&cs.accounts, &cs.storage).1);
        }
        let hashed = diff.hashed();
        let (root, u) = hd
            .trie
            .apply_with(&hashed.accounts, &hashed.storage, &hashed.wiped);
        undos.push(u);
        for u in undos.into_iter().rev() {
            hd.trie.undo(u);
        }
        root
    }

    /// Per address: nothing, a delete, a write with a slot, or a recreation (wipe).
    fn diff(spec: &[(u8, u8)]) -> StateDiff {
        let mut d = StateDiff::default();
        for (i, (a, s)) in spec.iter().enumerate() {
            let addr = Address::with_last_byte(u8::try_from(i).unwrap() + 1);
            match a % 4 {
                0 => {}
                1 => {
                    d.accounts.insert(addr, None);
                }
                k => {
                    if k == 3 {
                        d.wiped.insert(addr);
                    }
                    d.accounts.insert(
                        addr,
                        Some(Account {
                            nonce: u64::from(*a) + 1,
                            ..Default::default()
                        }),
                    );
                    d.storage
                        .insert((addr, B256::with_last_byte(*s % 3 + 1)), U256::from(*s / 3));
                }
            }
        }
        d
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// One merged apply gives the root of the per-block applies, for every retained block,
        /// any diff (deletes and wipes included), hot and cold changesets; the head trie is the
        /// same after both.
        #[test]
        fn merged_root_equals_per_block_root(
            hot in 1u64..6,
            blocks in prop::collection::vec(prop::collection::vec((0u8..12, 0u8..12), 6), 2..24),
            probe in prop::collection::vec((0u8..12, 0u8..12), 6),
        ) {
            let src = Arc::new(Rows::default());
            let mut p = StateProvider::new(MemFlat::default(), 0, h(0), 4096)
                .with_source(src.clone())
                .with_hot_blocks(hot);
            for (i, b) in blocks.iter().enumerate() {
                let n = u64::try_from(i).unwrap() + 1;
                p.commit_block(h(n), h(n - 1), &diff(b)).unwrap();
                let cs = p.changesets_above(n - 1).remove(0).1;
                src.0.lock().unwrap().insert(n, (*cs).clone());
            }
            let probe = diff(&probe);
            let head_root = p.root();
            for n in 0..p.head().0 {
                let v = p.at(h(n)).unwrap();
                for d in [&StateDiff::default(), &probe] {
                    let want = per_block_root(&p, n, d);
                    prop_assert_eq!(v.root_with(d).unwrap(), want, "block {}", n);
                }
                prop_assert_eq!(p.root(), head_root);
            }
        }
    }
}
