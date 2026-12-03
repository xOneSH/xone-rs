//! `StateProvider`: opens the post-state of a block as a read-only [`StateView`].
//!
//! The flat tables hold the head. The post-state of an older retained block is the flat value,
//! except where a later block's changeset holds a previous value: the lowest later changeset that
//! touches a key has the value as it was right after the block being opened. No replay, no copy.
//! A block on a side branch is a parent view plus the diff of the side blocks above it
//! ([`StateView::child`]); nothing is written to the flat tables for it.
//!
//! ponytail: a read scans the changesets above the opened block (at most `retention`), and the
//! side index and the changesets are unbounded or in memory. An index per key and a persisted side
//! index come with the MDBX binding, together with the open-latency target.

use crate::{
    changeset::{ChangeSet, KeyHashes, StateDiff},
    flat::{FlatRead, FlatWrite},
    mpt::{Flush, StateTrie, Undo},
    Account,
};
use alloy_primitives::{keccak256, Address, B256, U256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, MutexGuard, PoisonError},
};
use xone_primitives::WideBalanceError;

/// A state that cannot be opened: unknown hash, or outside the retained window.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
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

pub struct StateProvider<F> {
    flat: F,
    head: Mutex<Head>,
    retention: u64,
    /// Oldest openable block.
    base: (u64, B256),
    /// Blocks above `base`, each with the changeset that undoes it.
    chain: BTreeMap<u64, (B256, ChangeSet)>,
    by_hash: HashMap<B256, u64>,
    /// Side blocks: hash to (parent hash, diff).
    side: HashMap<B256, (B256, StateDiff)>,
}

impl<F> StateProvider<F> {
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
    /// but must be in the retained window. Later changesets are applied to the head trie
    /// in reverse and undone afterwards, so the committed head is unchanged.
    fn root_with_at(&self, number: u64, diff: &StateDiff) -> Result<B256, Missing> {
        let head_n = self.head().0;
        if number == head_n {
            return Ok(self.root_with(diff));
        }
        if number < self.base.0 || number > head_n {
            return Err(Missing::Number(number));
        }
        let css: Vec<ChangeSet> = self
            .chain
            .range(number + 1..=head_n)
            .map(|(_, (_, cs))| cs.clone())
            .collect();
        let mut h = self.head_trie();
        h.settle();
        let mut undos = Vec::with_capacity(css.len() + 1);
        for cs in css.iter().rev() {
            let (_, u) = h.trie.apply(&cs.accounts, &cs.storage);
            undos.push(u);
        }
        let hashed = diff.hashed();
        let (root, u) = h
            .trie
            .apply_with(&hashed.accounts, &hashed.storage, &hashed.wiped);
        undos.push(u);
        for u in undos.into_iter().rev() {
            h.trie.undo(u);
        }
        Ok(root)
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
            by_hash: HashMap::from([(hash, number)]),
            side: HashMap::new(),
        }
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
        chain: Vec<(u64, B256, ChangeSet)>,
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
        chain: Vec<(u64, B256, ChangeSet)>,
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
            chain: chain.into_iter().map(|(n, h, cs)| (n, (h, cs))).collect(),
            by_hash,
            side: HashMap::new(),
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
        h.trie.finish();
        for (d, k) in held.into_iter().rev() {
            h.apply_keys(&d, k);
        }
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
        self.chain.insert(number + 1, (hash, cs));
        self.by_hash.insert(hash, number + 1);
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
        let h = self.head.get_mut().unwrap_or_else(PoisonError::into_inner);
        h.settle();
        while let Some((n, (hash, cs))) = self.chain.pop_last() {
            if n <= number {
                self.chain.insert(n, (hash, cs));
                break;
            }
            cs.revert(&mut self.flat);
            h.trie.apply(&cs.accounts, &cs.storage);
            self.by_hash.remove(&hash);
        }
        Ok(())
    }

    /// Records a block that is not canonical, on top of a known parent (canonical or side).
    pub fn insert_side(
        &mut self,
        hash: B256,
        parent: B256,
        diff: StateDiff,
    ) -> Result<(), CommitError> {
        if self.at(hash).is_ok() {
            return Err(CommitError::Known(hash));
        }
        self.at(parent)?;
        for a in diff.accounts.values().flatten() {
            a.balance.check_legal()?;
        }
        self.side.insert(hash, (parent, diff));
        Ok(())
    }

    /// The accounts and the non-zero slots of the post-state of canonical block `hash`, by hashed
    /// key: the head tables, and the keys that a later changeset touches (an account deleted after
    /// the block is only there). Any order. A side block is [`Missing::Block`].
    /// ponytail: whole state in memory, the MDBX binding streams cursors.
    #[allow(clippy::type_complexity)]
    pub fn rows_at(
        &self,
        hash: B256,
    ) -> Result<(Vec<(B256, Account)>, Vec<(B256, B256, U256)>), Missing> {
        let view = self.at(hash)?;
        if !view.overlays.is_empty() {
            return Err(Missing::Block(hash));
        }
        let mut addrs: std::collections::BTreeSet<B256> =
            self.flat.hashed_accounts().map(|(a, _)| a).collect();
        let mut slots: std::collections::BTreeSet<(B256, B256)> = Default::default();
        for (_, cs) in self
            .chain
            .range(view.number + 1..)
            .map(|(n, (_, c))| (n, c))
        {
            addrs.extend(cs.accounts.keys());
            slots.extend(cs.storage.keys());
        }
        let accounts: Vec<_> = addrs
            .into_iter()
            .filter_map(|a| view.hashed_account(a).map(|x| (a, x)))
            .collect();
        for (a, _) in &accounts {
            slots.extend(self.flat.hashed_slots(*a).map(|(s, _)| (*a, s)));
        }
        let live: std::collections::BTreeSet<B256> = accounts.iter().map(|(a, _)| *a).collect();
        let storage = slots
            .into_iter()
            .filter(|(a, _)| live.contains(a))
            .filter_map(|(a, s)| {
                let v = view.hashed_storage(a, s);
                (!v.is_zero()).then_some((a, s, v))
            })
            .collect();
        Ok((accounts, storage))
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
        let view = self.at(hash)?;
        if !view.overlays.is_empty() {
            return Err(Missing::Block(hash));
        }
        // keys a later block changed: held for the retained window only
        let later: std::collections::BTreeSet<B256> = self
            .chain
            .range(view.number + 1..)
            .flat_map(|(_, (_, c))| c.accounts.keys().copied())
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
        let view = self.at(hash)?;
        if !view.overlays.is_empty() {
            return Err(Missing::Block(hash));
        }
        if view.hashed_account(ha).is_none() {
            return Ok(());
        }
        let later: std::collections::BTreeSet<B256> = self
            .chain
            .range(view.number + 1..)
            .flat_map(|(_, (_, c))| {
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

    /// The post-state of `hash`, canonical (inside the retained window) or side.
    pub fn at(&self, hash: B256) -> Result<StateView<'_, F>, Missing> {
        let mut overlays = Vec::new();
        let mut cur = hash;
        loop {
            if let Some(&number) = self.by_hash.get(&cur) {
                return Ok(StateView {
                    provider: self,
                    number,
                    overlays,
                });
            }
            let (parent, diff) = self.side.get(&cur).ok_or(Missing::Block(cur))?;
            overlays.push(diff); // newest first
            cur = *parent;
        }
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
    /// Side diffs above the canonical block `number`, newest first.
    overlays: Vec<&'a StateDiff>,
}

impl<'a, F> StateView<'a, F> {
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
        self.provider.root_with_at(self.number, diff)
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
        self.provider.root_with_at(self.number, &combined)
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
        if let Some(a) = self.overlays.iter().find_map(|d| d.accounts.get(&address)) {
            return a.clone();
        }
        self.hashed_account(keccak256(address))
    }

    fn storage(&self, address: Address, slot: B256) -> U256 {
        for d in &self.overlays {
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
        self.hashed_storage(keccak256(address), keccak256(slot))
    }
}

impl<F: FlatRead> StateView<'_, F> {
    /// The canonical state at `self.number`, by hashed key (side overlays not consulted).
    fn hashed_account(&self, ha: B256) -> Option<Account> {
        for (_, (_, cs)) in self.provider.chain.range(self.number + 1..) {
            if let Some(old) = cs.accounts.get(&ha) {
                return old.clone();
            }
        }
        self.provider.flat.hashed_account(ha)
    }

    fn hashed_storage(&self, ha: B256, hs: B256) -> U256 {
        for (_, (_, cs)) in self.provider.chain.range(self.number + 1..) {
            if let Some(old) = cs.storage.get(&(ha, hs)) {
                return *old;
            }
        }
        self.provider.flat.hashed_storage(ha, hs)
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
