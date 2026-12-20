//! Snap/1 answers from paged table walks and streamed proofs: serving a small
//! range does not allocate memory proportional to the whole state.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use alloy_primitives::{Bytes, B256, U256};
use xone_db::{
    mdbx::{Env, T},
    segments::SegDir,
};
use xone_snap::{
    codec::{
        AccountData, AccountRange, GetAccountRange, GetStorageRanges, GetTrieNodes, Message,
        StorageData, StorageRanges, TrieNodes, MAX_LOOKUPS, SOFT_RESPONSE_LIMIT,
    },
    mpt::{self, from_compact, LeafProver},
    server::{bound, dedup, hard_limit},
};
use xone_state::{
    mpt::{Flush, NodeRows, Trie, ACCOUNT_PREFIX, STORAGE_PREFIX},
    pathpack, Account, Missing,
};

use super::{dec_account, history, trierows, MdbxStore};
use crate::store::Store;

/// Changeset rows a window may hold; a longer window is refused (answered empty).
const MAX_WINDOW_ROWS: usize = 4_000_000;
/// Rows an in-memory trie rebuild from the flat tables may hold (a store with no trie rows, a
/// `chain.rlp` import, or an archive walk below the window); a larger one is refused (answered
/// empty) instead of holding the one serving task and allocating the whole state.
const MAX_REBUILD_ROWS: usize = 1_000_000;

#[cfg(test)]
thread_local! {
    /// Whole-trie rebuilds started on this thread (tests count them).
    static REBUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn note_rebuild() {
    #[cfg(test)]
    REBUILDS.with(|c| c.set(c.get() + 1));
}

/// Rows read per page of a changeset or a head table.
const WINDOW_PAGE: usize = 1024;

/// The state after a block below the head of a node on disk state: the head tables with
/// the values the changesets above the block give back, and the head trie rows with the nodes of
/// the reverted paths on top. A pivot is a few dozen blocks below the serving node's head, so the
/// window is what lets an xone-rs node serve snap/1 to a syncing node at all. It is built once per
/// block and head trie root, and checked against the block's state root before it is used.
pub struct Window {
    number: u64,
    /// `TRIEROOT` of the head it was built over: the rows under `nodes`.
    base: B256,
    accounts: BTreeMap<Vec<u8>, Option<Account>>,
    /// `account || slot`; `None` is a slot that was empty after the block.
    slots: BTreeMap<Vec<u8>, Option<U256>>,
    /// Trie rows of the block that differ from the head's; `None` is a row the block does not have.
    nodes: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

/// The last window built: a syncing node asks many ranges of one pivot.
static WINDOW: Mutex<Option<Arc<Window>>> = Mutex::new(None);

fn head_root(rd: &xone_db::mdbx::Rd<'_>) -> Option<B256> {
    rd.get(T::Meta, trierows::TRIEROOT_KEY)
        .ok()
        .flatten()
        .filter(|r| r.len() == 32)
        .map(|r| B256::from_slice(&r))
}

/// The value after block `number` of every key a changeset above it names: the prior value of the
/// first change above the block.
fn changes<V>(
    rd: &xone_db::mdbx::Rd<'_>,
    sets: T,
    number: u64,
    key_len: usize,
    rows: &mut usize,
    dec: impl Fn(&[u8]) -> Option<Option<V>>,
) -> Result<BTreeMap<Vec<u8>, Option<V>>, Missing> {
    let mut out = BTreeMap::new();
    let mut at = super::be(number.saturating_add(1)).to_vec();
    loop {
        let page = rd
            .range_limit(sets, &at, None, WINDOW_PAGE)
            .map_err(|_| Missing::ReadFailed)?;
        for (k, v) in &page {
            if k.len() != 8 + key_len {
                return Err(Missing::ReadFailed);
            }
            if let std::collections::btree_map::Entry::Vacant(e) = out.entry(k[8..].to_vec()) {
                e.insert(dec(v).ok_or(Missing::ReadFailed)?);
            }
        }
        *rows += page.len();
        if *rows > MAX_WINDOW_ROWS {
            return Err(Missing::ReadFailed);
        }
        match page.last() {
            Some((k, _)) if page.len() == WINDOW_PAGE => at = [k.as_slice(), &[0]].concat(),
            _ => return Ok(out),
        }
    }
}

impl Window {
    /// The window of block `number`, whose state root is `root`, over the head `rd` reads, from the
    /// cache or built. An error: the changesets do not give `root` back (or the head moved meanwhile).
    fn of(
        env: &Arc<Env>,
        rd: &xone_db::mdbx::Rd<'_>,
        number: u64,
        root: B256,
    ) -> Result<Arc<Window>, Missing> {
        let base = head_root(rd).ok_or(Missing::NoRoot)?;
        let mut g = WINDOW.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = g.as_ref().filter(|w| w.number == number && w.base == base) {
            return Ok(w.clone());
        }
        let w = Arc::new(Self::build(env, rd, number, root, base)?);
        *g = Some(w.clone());
        Ok(w)
    }

    fn build(
        env: &Arc<Env>,
        rd: &xone_db::mdbx::Rd<'_>,
        number: u64,
        root: B256,
        base: B256,
    ) -> Result<Window, Missing> {
        let mut rows = 0;
        let mut accounts = changes(
            rd,
            T::AccountChangeSets,
            number,
            32,
            &mut rows,
            |v| match v {
                [0] => Some(None),
                [1, rlp @ ..] => dec_account(rlp).map(Some),
                _ => None,
            },
        )?;
        let slots = changes(rd, crate::mdbx::slotcs::TABLE, number, 64, &mut rows, |v| {
            (v.len() <= 32).then(|| Some(U256::from_be_slice(v)).filter(|v| !v.is_zero()))
        })?;
        let rows: Arc<dyn NodeRows> = Arc::new(trierows::MdbxRows(env.clone()));
        let mut flush = Flush::default();
        let mut at = Trie::persisted(rows.clone(), vec![ACCOUNT_PREFIX], base);
        // the head account of the trie: its storage root is true, an account row's may be older
        // (an import writes the rows of the accounts a block changed, not of the slots)
        let mut leaf = |ha: &[u8]| -> Result<Option<Account>, Missing> {
            match at.get(B256::from_slice(ha)) {
                None if at.failed() => Err(Missing::NoRoot),
                None => Ok(None),
                Some(l) => <Account as alloy_rlp::Decodable>::decode(&mut &l[..])
                    .map(Some)
                    .map_err(|_| Missing::ReadFailed),
            }
        };
        let mut by_account: BTreeMap<&[u8], Vec<_>> = BTreeMap::new();
        for (k, v) in &slots {
            by_account.entry(&k[..32]).or_default().push((&k[32..], *v));
        }
        // the storage root of every account after the block: its storage trie reverted where
        // its slots changed, else the head's
        let mut roots: BTreeMap<Vec<u8>, B256> = BTreeMap::new();
        let mut heads: BTreeMap<Vec<u8>, Account> = BTreeMap::new();
        for ha in by_account
            .keys()
            .copied()
            .chain(accounts.keys().map(Vec::as_slice))
        {
            if let Some(a) = leaf(ha)? {
                heads.insert(ha.to_vec(), a);
            }
        }
        for (ha, set) in by_account {
            let now = heads
                .get(ha)
                .map_or(alloy_trie::EMPTY_ROOT_HASH, |a| a.storage_root);
            let mut prefix = vec![STORAGE_PREFIX];
            prefix.extend_from_slice(ha);
            let mut t = Trie::persisted(rows.clone(), prefix, now);
            for (hs, v) in set {
                t.set(B256::from_slice(hs), v.map(alloy_rlp::encode));
            }
            let was = t.root();
            if t.failed() {
                return Err(Missing::NoRoot);
            }
            t.collect(&mut flush);
            roots.insert(ha.to_vec(), was);
            // a block that changed only the slots of an account has no account changeset
            if let (false, Some(a)) = (accounts.contains_key(ha), heads.get(ha)) {
                accounts.insert(ha.to_vec(), Some(a.clone()));
            }
        }
        for (ha, a) in accounts.iter_mut() {
            if let Some(a) = a {
                if let Some(r) = roots
                    .get(ha)
                    .or_else(|| heads.get(ha).map(|h| &h.storage_root))
                {
                    a.storage_root = *r;
                }
            }
        }
        for (ha, a) in &accounts {
            at.set(B256::from_slice(ha), a.as_ref().map(Account::rlp));
        }
        if at.root() != root || at.failed() {
            return Err(Missing::NoRoot);
        }
        at.collect(&mut flush);
        let mut nodes: HashMap<Vec<u8>, Option<Vec<u8>>> =
            flush.put.into_iter().map(|(k, v)| (k, Some(v))).collect();
        for k in flush.del {
            nodes.entry(k).or_insert(None);
        }
        Ok(Window {
            number,
            base,
            accounts,
            slots,
            nodes,
        })
    }

    /// The trie row at `key` (packed position) of the block.
    fn node(&self, rd: &xone_db::mdbx::Rd<'_>, key: &[u8]) -> Option<Vec<u8>> {
        match self.nodes.get(key) {
            Some(n) => n.clone(),
            None => trierows::trienode(rd, key),
        }
    }
}

/// Rows of `t` from `from` in key order with `over` on top (`Some` replaces a row, `None` removes
/// it), until `f` returns false.
fn walk_over<V: Clone>(
    rd: &xone_db::mdbx::Rd<'_>,
    t: T,
    from: &[u8],
    over: &BTreeMap<Vec<u8>, Option<V>>,
    dec: impl Fn(&[u8]) -> Option<Option<V>>,
    mut f: impl FnMut(&[u8], V) -> bool,
) -> Result<(), Missing> {
    let mut extra = over.range(from.to_vec()..).peekable();
    let mut at = from.to_vec();
    loop {
        let page = rd
            .range_limit(t, &at, None, WINDOW_PAGE)
            .map_err(|_| Missing::ReadFailed)?;
        for (k, v) in &page {
            while let Some((ok, ov)) = extra.next_if(|(ok, _)| ok.as_slice() <= k.as_slice()) {
                let here = ok == k;
                if let Some(v) = ov {
                    if !f(ok, v.clone()) {
                        return Ok(());
                    }
                }
                if here {
                    break;
                }
            }
            if over.contains_key(k) {
                continue;
            }
            if let Some(v) = dec(v).ok_or(Missing::ReadFailed)? {
                if !f(k, v) {
                    return Ok(());
                }
            }
        }
        match page.last() {
            Some((k, _)) if page.len() == WINDOW_PAGE => at = [k.as_slice(), &[0]].concat(),
            _ => break,
        }
    }
    for (ok, ov) in extra {
        if let Some(v) = ov {
            if !f(ok, v.clone()) {
                break;
            }
        }
    }
    Ok(())
}

/// What a head commit changes: the manifest's head block and the head trie root. Both are written
/// in the one write transaction that moves the head tables to the next block.
#[derive(PartialEq, Eq)]
struct Mark {
    head: Option<(u64, B256)>,
    trie_root: Option<Vec<u8>>,
}

impl Mark {
    fn of(rd: &xone_db::mdbx::Rd<'_>) -> Result<Self, Missing> {
        let head = rd
            .get(T::Meta, xone_db::MANIFEST_KEY)
            .map_err(|_| Missing::ReadFailed)?
            .and_then(|b| xone_db::Manifest::decode(&b).ok())
            .map(|m| (m.head_number, m.head_hash));
        let trie_root = rd
            .get(T::Meta, trierows::TRIEROOT_KEY)
            .map_err(|_| Missing::ReadFailed)?;
        Ok(Self { head, trie_root })
    }
}

/// A snap/1 view of one canonical state. It holds an environment clone, not the chain lock.
pub struct DiskSnap {
    env: Arc<Env>,
    number: u64,
    head: u64,
    root: B256,
    /// A block below the head of a node on disk state: served through a [`Window`].
    windowed: bool,
    /// The head `open` saw (not for a window, which reads its own block over any head): an answer
    /// whose read transaction sees another one is empty.
    mark: Option<Mark>,
}

impl DiskSnap {
    pub fn open<D: SegDir>(store: &MdbxStore<D>, hash: B256) -> Result<Self, Missing> {
        let header = store.header(hash).ok_or(Missing::Block(hash))?;
        if store.canonical_hash(header.number) != Some(hash) {
            return Err(Missing::Block(hash));
        }
        let (head, _) = store.head();
        let mut windowed = false;
        if header.number != head {
            let rd = store.env.read().map_err(|_| Missing::ReadFailed)?;
            if !history::is_archive(&rd) {
                // A history walk of a non-archive store spills the changesets and scans the whole
                // table on every request: only a window over the trie rows of a node on disk state
                // serves a block below the head, and only one whose changesets are kept.
                if !store.cfg.disk_state || header.number < store.base {
                    return Err(Missing::Block(hash));
                }
                windowed = true;
            }
        }
        let mark = if windowed {
            None
        } else {
            let rd = store.env.read().map_err(|_| Missing::ReadFailed)?;
            Some(Mark::of(&rd)?)
        };
        Ok(Self {
            env: store.env.clone(),
            number: header.number,
            head,
            root: header.state_root,
            windowed,
            mark,
        })
    }

    pub fn root(&self) -> B256 {
        self.root
    }

    fn rd(&self) -> Result<xone_db::mdbx::Rd<'_>, Missing> {
        self.env.read().map_err(|_| Missing::ReadFailed)
    }

    /// The one read transaction of a whole answer. `None`: a head commit landed after `open`
    /// (the caller drops the store lock before `handle`), so the head tables hold another block
    /// than this view's root, and the answer is empty, as for a root not held.
    fn answer_rd(&self) -> Result<Option<xone_db::mdbx::Rd<'_>>, Missing> {
        let rd = self.rd()?;
        match &self.mark {
            Some(m) if Mark::of(&rd)? != *m => Ok(None),
            _ => Ok(Some(rd)),
        }
    }

    /// The window of this block over the head `rd` reads; `None` at the head and on an archive.
    fn window(&self, rd: &xone_db::mdbx::Rd<'_>) -> Result<Option<Arc<Window>>, Missing> {
        if !self.windowed {
            return Ok(None);
        }
        Window::of(&self.env, rd, self.number, self.root).map(Some)
    }

    /// Hashed accounts of this block from `from`, in key order, until `f` returns false.
    fn walk_accounts(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        from: &[u8],
        mut f: impl FnMut(B256, Account) -> bool,
    ) -> Result<(), Missing> {
        match self.window(rd)? {
            None => history::walk_accounts_from(rd, self.number, self.head, from, f)
                .map_err(|_| Missing::ReadFailed),
            Some(w) => {
                let mut bad = false;
                walk_over(
                    rd,
                    T::HashedAccounts,
                    from,
                    &w.accounts,
                    |v| dec_account(v).map(Some),
                    |k, a| match B256::try_from(k) {
                        Ok(h) => f(h, a),
                        Err(_) => {
                            bad = true;
                            false
                        }
                    },
                )?;
                if bad {
                    return Err(Missing::ReadFailed);
                }
                Ok(())
            }
        }
    }

    /// Hashed slots of this block from `account || slot` `from`, in key order, until `f` returns false.
    fn walk_slots(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        from: &[u8],
        mut f: impl FnMut(B256, B256, U256) -> bool,
    ) -> Result<(), Missing> {
        match self.window(rd)? {
            None => history::walk_slots_from(rd, self.number, self.head, from, f)
                .map_err(|_| Missing::ReadFailed),
            Some(w) => {
                let mut bad = false;
                walk_over(
                    rd,
                    T::HashedStorages,
                    from,
                    &w.slots,
                    |v| {
                        (v.len() <= 32)
                            .then(|| Some(U256::from_be_slice(v)).filter(|v| !v.is_zero()))
                    },
                    |k, v| match (k.get(..32), k.get(32..)) {
                        (Some(a), Some(s)) if k.len() == 64 => {
                            f(B256::from_slice(a), B256::from_slice(s), v)
                        }
                        _ => {
                            bad = true;
                            false
                        }
                    },
                )?;
                if bad {
                    return Err(Missing::ReadFailed);
                }
                Ok(())
            }
        }
    }

    /// The account `ha` after this block.
    fn account_at(&self, rd: &xone_db::mdbx::Rd<'_>, ha: B256) -> Result<Option<Account>, Missing> {
        if let Some(w) = self.window(rd)? {
            if let Some(a) = w.accounts.get(ha.as_slice()) {
                return Ok(a.clone());
            }
        }
        if self.windowed || self.number == self.head {
            return match rd.get(T::HashedAccounts, ha.as_slice()) {
                Ok(None) => Ok(None),
                Ok(Some(v)) => dec_account(&v).map(Some).ok_or(Missing::ReadFailed),
                Err(_) => Err(Missing::ReadFailed),
            };
        }
        let mut found = None;
        history::walk_accounts_from(rd, self.number, self.head, ha.as_slice(), |h, a| {
            found = (h == ha).then_some(a);
            false
        })
        .map_err(|_| Missing::ReadFailed)?;
        Ok(found)
    }

    /// Up to `max` accounts at or above `start`, each followed by its non-zero slots, in hashed-key
    /// order, under one read transaction ([`Store::walk_state_page`]). One slot walk covers the
    /// page. `Ok(Some(k))`: the page is full, the next starts at `k`.
    pub fn walk_state_page(
        &self,
        start: B256,
        max: usize,
        f: &mut dyn FnMut(xone_state::StateRow) -> bool,
    ) -> Result<Option<B256>, Missing> {
        use xone_state::StateRow;
        let rd = self.rd()?;
        let mut accounts = Vec::new();
        let mut next = None;
        self.walk_accounts(&rd, start.as_slice(), |h, a| {
            if accounts.len() == max {
                next = Some(h);
                return false;
            }
            accounts.push((h, a));
            true
        })?;
        let Some(last) = accounts.last().map(|(h, _)| *h) else {
            return Ok(None);
        };
        let mut pending = accounts.into_iter().peekable();
        let (mut at, mut go) = (None, true);
        self.walk_slots(&rd, start.as_slice(), |a, k, v| {
            if a > last {
                return false;
            }
            while let Some((h, acc)) = pending.next_if(|(h, _)| *h <= a) {
                at = Some(h);
                if !f(StateRow::Account(h, acc)) {
                    go = false;
                    return false;
                }
            }
            if at == Some(a) && !f(StateRow::Slot(k, v)) {
                go = false;
                return false;
            }
            true
        })?;
        if !go {
            return Ok(None);
        }
        for (h, acc) in pending {
            if !f(StateRow::Account(h, acc)) {
                return Ok(None);
            }
        }
        Ok(next)
    }

    /// The trie row at packed `key` of this block: the window's, else the head's.
    fn row(win: Option<&Window>, rd: &xone_db::mdbx::Rd<'_>, key: &[u8]) -> Option<Vec<u8>> {
        match win {
            Some(w) => w.node(rd, key),
            None => trierows::trienode(rd, key),
        }
    }

    /// Account trie of this snapshot, built from the flat state when the
    /// `TrieNodes` table is empty (a `chain.rlp` import does not fill it).
    fn account_trie(&self, rd: &xone_db::mdbx::Rd<'_>) -> Result<mpt::Trie, Missing> {
        note_rebuild();
        let mut leaves = BTreeMap::new();
        let mut failed: Option<Missing> = None;
        self.walk_accounts(rd, &[], |h, acc| {
            if leaves.len() >= MAX_REBUILD_ROWS {
                failed = Some(Missing::ReadFailed);
                return false;
            }
            let rlp = match self.with_storage_root(rd, h, acc) {
                Ok(a) => a.rlp(),
                Err(e) => {
                    // a failed read fails the answer; no trie without the account
                    failed = Some(e);
                    return false;
                }
            };
            leaves.insert(h, rlp);
            true
        })?;
        if let Some(e) = failed {
            return Err(e);
        }
        Ok(mpt::Trie::build(&leaves))
    }

    fn storage_trie(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        account: B256,
    ) -> Result<mpt::Trie, Missing> {
        note_rebuild();
        let mut leaves = BTreeMap::new();
        let mut from = Vec::with_capacity(64);
        from.extend_from_slice(account.as_slice());
        from.extend_from_slice(&[0u8; 32]);
        let mut over = false;
        self.walk_slots(rd, &from, |ha, hs, v| {
            if ha != account {
                return false;
            }
            if leaves.len() >= MAX_REBUILD_ROWS {
                over = true;
                return false;
            }
            if !v.is_zero() {
                leaves.insert(hs, alloy_rlp::encode(v));
            }
            true
        })?;
        if over {
            return Err(Missing::ReadFailed);
        }
        Ok(mpt::Trie::build(&leaves))
    }

    fn has_slots(&self, rd: &xone_db::mdbx::Rd<'_>, account: B256) -> Result<bool, Missing> {
        let mut from = Vec::with_capacity(64);
        from.extend_from_slice(account.as_slice());
        from.extend_from_slice(&[0u8; 32]);
        let mut any = false;
        self.walk_slots(rd, &from, |ha, _, v| {
            if ha != account {
                return false;
            }
            if !v.is_zero() {
                any = true;
                return false;
            }
            true
        })?;
        Ok(any)
    }

    /// The true `storage_root` of a contract. EOAs never have storage. With the trie rows it is
    /// the one in the account trie: an account row keeps the storage root of the account's last
    /// account change, not of its last slot change (an import writes the rows of the accounts a
    /// block changed). Without them, only a synthetic `chain.rlp` contract with
    /// `EMPTY_ROOT_HASH` and non-empty slots needs a rebuild.
    fn with_storage_root(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        account: B256,
        mut acc: xone_state::Account,
    ) -> Result<xone_state::Account, Missing> {
        if acc.code_hash == alloy_primitives::KECCAK256_EMPTY {
            return Ok(acc);
        }
        let win = self.window(rd)?;
        if win.is_some() || self.trie_root_matches(rd) {
            let row = |nibs: &[u8]| {
                Self::row(
                    win.as_deref(),
                    rd,
                    &pathpack::pack_key_nibs(&[ACCOUNT_PREFIX], nibs),
                )
            };
            let leaf = xone_state::rowproof::prove_from_rows(self.root, account, &row)
                .ok()
                .and_then(|(_, leaf)| leaf)
                .ok_or(Missing::ReadFailed)?;
            acc.storage_root = <Account as alloy_rlp::Decodable>::decode(&mut &leaf[..])
                .map_err(|_| Missing::ReadFailed)?
                .storage_root;
            return Ok(acc);
        }
        if acc.storage_root != alloy_trie::EMPTY_ROOT_HASH {
            return Ok(acc);
        }
        if !self.has_slots(rd, account)? {
            return Ok(acc);
        }
        acc.storage_root = self.storage_trie(rd, account)?.root;
        Ok(acc)
    }

    fn trie_root_matches(&self, rd: &xone_db::mdbx::Rd<'_>) -> bool {
        self.number == self.head
            && rd
                .get(T::Meta, super::trierows::TRIEROOT_KEY)
                .ok()
                .flatten()
                .as_deref()
                == Some(self.root.as_slice())
    }

    /// The store holds trie rows for this snapshot (the head's, or a window's): a path they lack
    /// is no node, and the whole trie is never rebuilt from the flat tables to look for it.
    fn trie_rows_held(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        win: Option<&Window>,
    ) -> Result<bool, Missing> {
        if win.is_some() || self.trie_root_matches(rd) {
            return Ok(true);
        }
        Ok(!rd.is_empty(T::TrieNodes).map_err(|_| Missing::ReadFailed)?)
    }

    fn node_from_trie(trie: &mpt::Trie, compact: &Bytes) -> Bytes {
        // a path that does not decode or is not in the trie is served as an empty node
        match from_compact(compact).and_then(|p| trie.node(&p).cloned()) {
            Some(n) => n,
            None => Bytes::new(),
        }
    }

    fn account_with_storage_root(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        root: B256,
    ) -> Result<Option<B256>, Missing> {
        let mut found = None;
        history::walk_accounts_at(rd, self.number, self.head, |h, acc| {
            if found.is_none() && acc.storage_root == root {
                found = Some(h);
            }
        })
        .map_err(|_| Missing::ReadFailed)?;
        if found.is_some() {
            return Ok(found);
        }
        // An imported `chain.rlp` may leave `storage_root` at its default.
        history::walk_accounts_at(rd, self.number, self.head, |h, _| {
            if found.is_none() {
                if let Ok(t) = self.storage_trie(rd, h) {
                    if t.root == root {
                        found = Some(h);
                    }
                }
            }
        })
        .map_err(|_| Missing::ReadFailed)?;
        Ok(found)
    }

    fn trie_nodes_from(&self, trie: &mpt::Trie, req: &GetTrieNodes) -> TrieNodes {
        let mut nodes = Vec::new();
        let (mut used, mut loads) = (0u64, 0usize);
        let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
        for set in &req.paths {
            let Some((first, rest)) = set.split_first() else {
                continue;
            };
            let items = if rest.is_empty() {
                std::slice::from_ref(first)
            } else {
                rest
            };
            for compact in items {
                // an empty node costs no bytes, so the lookups are bounded as well
                loads += 1;
                let n = Self::node_from_trie(trie, compact);
                used = used.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
                nodes.push(n);
                if used > budget || loads > MAX_LOOKUPS {
                    return TrieNodes { id: req.id, nodes };
                }
            }
        }
        TrieNodes { id: req.id, nodes }
    }

    pub fn account_range(&self, req: &GetAccountRange) -> Result<AccountRange, Missing> {
        let empty = AccountRange {
            id: req.id,
            accounts: vec![],
            proof: vec![],
        };
        if req.root != self.root {
            return Ok(empty);
        }
        let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
        let Some(rd) = self.answer_rd()? else {
            return Ok(empty);
        };
        let (mut accounts, mut size, mut last) = (Vec::new(), 0u64, None);
        let mut failed: Option<Missing> = None;
        self.walk_accounts(&rd, req.origin.as_slice(), |h, acc| {
            let acc = match self.with_storage_root(&rd, h, acc) {
                Ok(a) => a,
                Err(e) => {
                    // abort the walk and fail the answer, not a short range
                    failed = Some(e);
                    return false;
                }
            };
            let body = Bytes::from(acc.slim_rlp());
            // geth includes the first account after `limit` (the next
            // available key) so the tester can prove the range end.
            size = size.saturating_add(32 + u64::try_from(body.len()).unwrap_or(u64::MAX));
            last = Some(h);
            accounts.push(AccountData { hash: h, body });
            !(h >= req.limit || size > budget)
        })?;
        if let Some(e) = failed {
            return Err(e);
        }
        let mut keys = vec![req.origin];
        if let Some(l) = last {
            if l != req.origin {
                keys.push(l);
            }
        }
        let proof = self.account_proof(&rd, &keys)?;
        Ok(AccountRange {
            id: req.id,
            accounts,
            proof,
        })
    }

    fn account_proof(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        keys: &[B256],
    ) -> Result<Vec<Bytes>, Missing> {
        let win = self.window(rd)?;
        if win.is_some() || self.trie_root_matches(rd) {
            let row = |nibs: &[u8]| {
                Self::row(
                    win.as_deref(),
                    rd,
                    &pathpack::pack_key_nibs(&[ACCOUNT_PREFIX], nibs),
                )
            };
            let mut nodes = Vec::new();
            let mut ok = true;
            for key in keys {
                match xone_state::rowproof::prove_from_rows(self.root, *key, &row) {
                    Ok((p, _)) => {
                        for (i, n) in p.into_iter().enumerate() {
                            if i == 0 || n.len() >= 32 {
                                nodes.push(n);
                            }
                        }
                    }
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return Ok(dedup(nodes));
            }
            if win.is_some() {
                // the window's rows are the block's trie: a key they do not prove is a fault
                return Err(Missing::ReadFailed);
            }
        }
        let mut prover = LeafProver::new(keys);
        let mut failed: Option<Missing> = None;
        history::walk_accounts_at(rd, self.number, self.head, |h, acc| {
            if failed.is_some() {
                return;
            }
            let rlp = match self.with_storage_root(rd, h, acc) {
                Ok(a) => a.rlp(),
                Err(e) => {
                    // a failed read fails the answer; no trie without the account
                    failed = Some(e);
                    return;
                }
            };
            prover.add(h, &rlp);
        })
        .map_err(|_| Missing::ReadFailed)?;
        if let Some(e) = failed {
            return Err(e);
        }
        Ok(prover.finish(keys))
    }

    pub fn storage_ranges(&self, req: &GetStorageRanges) -> Result<StorageRanges, Missing> {
        let empty = StorageRanges {
            id: req.id,
            slots: vec![],
            proof: vec![],
        };
        let (Some(mut origin), Some(mut limit)) = (
            bound(&req.origin, B256::ZERO),
            bound(&req.limit, B256::repeat_byte(0xff)),
        ) else {
            return Ok(empty);
        };
        if req.root != self.root {
            return Ok(empty);
        }
        let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
        let hard = hard_limit(budget);
        let Some(rd) = self.answer_rd()? else {
            return Ok(empty);
        };
        let (mut sets, mut proof, mut size) = (Vec::new(), Vec::new(), 0u64);
        for account in req.accounts.iter().take(MAX_LOOKUPS) {
            if size >= budget {
                break;
            }
            let (o, l) = (
                std::mem::take(&mut origin),
                std::mem::replace(&mut limit, B256::repeat_byte(0xff)),
            );
            if self.account_at(&rd, *account)?.is_none() {
                return Ok(empty);
            }
            let from = [account.as_slice(), o.as_slice()].concat();
            let (mut set, mut last, mut abort) = (Vec::new(), None, false);
            self.walk_slots(&rd, &from, |ha, hs, v| {
                // the next account's slots: this one is whole, which needs no proof; a stop here
                // marked as a cut gave every answer one account and its proof
                if ha != *account {
                    return false;
                }
                if size >= hard {
                    abort = true;
                    return false;
                }
                let body = Bytes::from(alloy_rlp::encode(v));
                last = Some(hs);
                size = size.saturating_add(32 + u64::try_from(body.len()).unwrap_or(u64::MAX));
                set.push(StorageData { hash: hs, body });
                if hs >= l {
                    abort = true;
                    return false;
                }
                true
            })?;
            let served = !set.is_empty();
            if served {
                sets.push(set);
            }
            if o != B256::ZERO || (abort && served) {
                let mut keys = vec![o];
                if let Some(x) = last {
                    if x != o {
                        keys.push(x);
                    }
                }
                proof.extend(self.storage_proof(&rd, *account, &keys)?);
                break;
            }
        }
        Ok(StorageRanges {
            id: req.id,
            slots: sets,
            proof: dedup(proof),
        })
    }

    fn storage_proof(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        account: B256,
        keys: &[B256],
    ) -> Result<Vec<Bytes>, Missing> {
        let win = self.window(rd)?;
        if win.is_some() || self.trie_root_matches(rd) {
            if let Some(acc) = self
                .account_at(rd, account)?
                .map(|a| self.with_storage_root(rd, account, a))
                .transpose()?
            {
                if acc.storage_root != alloy_trie::EMPTY_ROOT_HASH {
                    let mut prefix = Vec::with_capacity(33);
                    prefix.push(STORAGE_PREFIX);
                    prefix.extend_from_slice(account.as_slice());
                    let row = |nibs: &[u8]| {
                        Self::row(win.as_deref(), rd, &pathpack::pack_key_nibs(&prefix, nibs))
                    };
                    let mut nodes = Vec::new();
                    let mut ok = true;
                    for key in keys {
                        match xone_state::rowproof::prove_from_rows(acc.storage_root, *key, &row) {
                            Ok((p, _)) => {
                                for (i, n) in p.into_iter().enumerate() {
                                    if i == 0 || n.len() >= 32 {
                                        nodes.push(n);
                                    }
                                }
                            }
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        return Ok(dedup(nodes));
                    }
                    if win.is_some() {
                        // the window's rows are the block's trie: a key they do not prove is a fault
                        return Err(Missing::ReadFailed);
                    }
                }
            }
        }
        let mut prover = LeafProver::new(keys);
        let from = [account.as_slice(), &[0u8; 32][..]].concat();
        self.walk_slots(rd, &from, |ha, hs, v| {
            if ha != account {
                return false;
            }
            if !v.is_zero() {
                prover.add(hs, &alloy_rlp::encode(v));
            }
            true
        })?;
        Ok(prover.finish(keys))
    }

    pub fn trie_nodes(&self, req: &GetTrieNodes) -> Result<TrieNodes, Missing> {
        let out = TrieNodes {
            id: req.id,
            nodes: vec![],
        };
        let Some(rd) = self.answer_rd()? else {
            return Ok(out);
        };
        // A request whose root is a storage trie of an account in this
        // snapshot is answered from that trie (Hive GetTrieNodes test 2).
        if req.root != self.root {
            // a node with trie rows holds a full state: the search below walks every account (and
            // builds storage tries) for one request, which on mainnet held the one serving task for
            // hours while every other peer timed out; a root it does not hold is answered
            // empty, as geth does
            if self.trie_root_matches(&rd) {
                return Ok(out);
            }
            return match self.account_with_storage_root(&rd, req.root)? {
                Some(account) => Ok(self.trie_nodes_from(&self.storage_trie(&rd, account)?, req)),
                None => Ok(out),
            };
        }
        if self.number == self.head || self.windowed {
            return self.trie_nodes_head(&rd, req);
        }
        self.trie_nodes_historical(&rd, req)
    }

    fn trie_nodes_head(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        req: &GetTrieNodes,
    ) -> Result<TrieNodes, Missing> {
        let mut out = TrieNodes {
            id: req.id,
            nodes: vec![],
        };
        let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
        let (mut size, mut loads) = (0u64, 0usize);
        let win = self.window(rd)?;
        // with trie rows a miss is no node (an absent 64-nibble path at the head root rebuilt the
        // whole account or storage trie in memory for one empty answer); only a store without
        // them (a `chain.rlp` import) rebuilds, bounded by MAX_REBUILD_ROWS
        let rebuild = !self.trie_rows_held(rd, win.as_deref())?;
        let mut acc_trie: Option<mpt::Trie> = None;
        let mut storage: BTreeMap<B256, mpt::Trie> = BTreeMap::new();
        for set in &req.paths {
            let Some((first, rest)) = set.split_first() else {
                return Ok(out);
            };
            if rest.is_empty() {
                loads += 1;
                let mut n = node_at(win.as_deref(), rd, &[ACCOUNT_PREFIX], first);
                // a window's rows are the whole trie of the block: a miss is no node
                if n.is_empty() && rebuild {
                    let trie = match acc_trie.as_ref() {
                        Some(t) => t,
                        None => acc_trie.insert(self.account_trie(rd)?),
                    };
                    n = Self::node_from_trie(trie, first);
                }
                size = size.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
                out.nodes.push(n);
            } else if first.len() == 32 {
                loads += 2;
                let account = B256::from_slice(first);
                let mut prefix = vec![STORAGE_PREFIX];
                prefix.extend_from_slice(first);
                for path in rest {
                    loads += 1;
                    let mut n = node_at(win.as_deref(), rd, &prefix, path);
                    if n.is_empty() && rebuild {
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            storage.entry(account)
                        {
                            e.insert(self.storage_trie(rd, account)?);
                        }
                        n = Self::node_from_trie(&storage[&account], path);
                    }
                    size = size.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
                    out.nodes.push(n);
                    if size > budget || loads > MAX_LOOKUPS {
                        break;
                    }
                }
            }
            if size > budget || loads > MAX_LOOKUPS {
                break;
            }
        }
        Ok(out)
    }

    fn trie_nodes_historical(
        &self,
        rd: &xone_db::mdbx::Rd<'_>,
        req: &GetTrieNodes,
    ) -> Result<TrieNodes, Missing> {
        let mut out = TrieNodes {
            id: req.id,
            nodes: vec![],
        };
        let paths: Vec<_> = req
            .paths
            .iter()
            .take(MAX_LOOKUPS)
            .filter(|s| s.len() == 1)
            .filter_map(|s| from_compact(&s[0]))
            .collect();
        let acc_nodes = if paths.is_empty() {
            BTreeMap::new()
        } else {
            let mut prover = LeafProver::from_paths(paths);
            let mut failed: Option<Missing> = None;
            let mut rows = 0usize;
            note_rebuild();
            // a walk of the whole account history for one path set: bounded like a rebuild
            history::walk_accounts_from(rd, self.number, self.head, &[], |h, acc| {
                rows += 1;
                if rows > MAX_REBUILD_ROWS {
                    failed = Some(Missing::ReadFailed);
                    return false;
                }
                let rlp = match self.with_storage_root(rd, h, acc) {
                    Ok(a) => a.rlp(),
                    Err(e) => {
                        // a failed read fails the answer; no trie without the account
                        failed = Some(e);
                        return false;
                    }
                };
                prover.add(h, &rlp);
                true
            })
            .map_err(|_| Missing::ReadFailed)?;
            if let Some(e) = failed {
                return Err(e);
            }
            prover.finish_paths(&[])
        };
        let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
        let (mut size, mut loads) = (0u64, 0usize);
        let mut storage: BTreeMap<B256, mpt::Trie> = BTreeMap::new();
        for set in &req.paths {
            let Some((first, rest)) = set.split_first() else {
                continue;
            };
            if rest.is_empty() {
                loads += 1;
                #[allow(
                    clippy::unwrap_or_default,
                    reason = "an absent or damaged value is an empty one here; the clippy.toml ban on unwrap_or_default asks for a typed error where a miss is a fault"
                )]
                let n: Bytes = from_compact(first)
                    .and_then(|p| acc_nodes.get(&p).cloned())
                    .unwrap_or(Bytes::new());
                size = size.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
                out.nodes.push(n);
            } else if first.len() == 32 {
                loads += 2;
                let account = B256::from_slice(first);
                if let std::collections::btree_map::Entry::Vacant(e) = storage.entry(account) {
                    e.insert(self.storage_trie(rd, account)?);
                }
                let stor = &storage[&account];
                for path in rest {
                    loads += 1;
                    let n = Self::node_from_trie(stor, path);
                    size = size.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
                    out.nodes.push(n);
                    if size > budget || loads > MAX_LOOKUPS {
                        break;
                    }
                }
            }
            if size > budget || loads > MAX_LOOKUPS {
                break;
            }
        }
        Ok(out)
    }

    pub fn handle(&self, msg: &Message) -> Result<Message, Missing> {
        Ok(match msg {
            Message::GetAccountRange(r) => Message::AccountRange(self.account_range(r)?),
            Message::GetStorageRanges(r) => Message::StorageRanges(self.storage_ranges(r)?),
            Message::GetTrieNodes(r) => Message::TrieNodes(self.trie_nodes(r)?),
            _ => return Err(Missing::Block(self.root)),
        })
    }
}

fn node_at(
    win: Option<&Window>,
    rd: &xone_db::mdbx::Rd<'_>,
    prefix: &[u8],
    compact: &Bytes,
) -> Bytes {
    let Some(pos) = from_compact(compact) else {
        return Bytes::new();
    };
    let key = pathpack::pack_key(prefix, &pos);
    if let Some(w) = win {
        return w.node(rd, &key).map_or_else(Bytes::new, Bytes::from);
    }
    if let Ok(Some(v)) = rd.get(T::TrieNodes, &key) {
        return Bytes::from(v);
    }
    let mut legacy = prefix.to_vec();
    legacy.extend(pos.to_vec());
    #[allow(
        clippy::unwrap_or_default,
        reason = "a missing legacy node is an empty node here; the clippy.toml ban on unwrap_or_default asks for a typed error where a miss is a fault"
    )]
    let node = rd
        .get(T::TrieNodes, &legacy)
        .ok()
        .flatten()
        .map(Bytes::from)
        .unwrap_or(Bytes::new());
    node
}

/// Header check plus an environment clone: the caller may drop the chain lock before `handle`.
pub fn view<D: SegDir>(store: &MdbxStore<D>, hash: B256) -> Result<DiskSnap, Missing> {
    DiskSnap::open(store, hash)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // test code
    use super::*;
    use crate::mdbx::Config;
    use alloy_primitives::B512;
    use xone_db::segments::OsDir;

    fn disk_store(tag: &str) -> (std::path::PathBuf, MdbxStore<OsDir>) {
        let dir = std::env::temp_dir().join(format!("xone-snapserve-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: None,
            disk_state: true,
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

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(12))]
        /// Generated absent 64-nibble keys, asked as account paths or as storage paths of a real
        /// contract, one to four per request: every one gets an empty node and none rebuilds a
        /// trie in memory.
        #[test]
        fn generated_absent_paths_never_rebuild_a_trie(
            keys in proptest::collection::vec(proptest::prelude::any::<[u8; 32]>(), 1..5),
            storage in proptest::prelude::any::<bool>(),
        ) {
            let (_dir, s) = disk_store("absent-prop");
            let (_, head) = s.head();
            let root = Store::header(&s, head).unwrap().state_root;
            let rd = s.env.read().unwrap();
            let (slot_key, _) = rd.first(T::HashedStorages).unwrap().expect("a contract with slots");
            drop(rd);
            let contract = Bytes::copy_from_slice(&slot_key[..32]);
            let set: Vec<Bytes> = storage
                .then(|| contract.clone())
                .into_iter()
                .chain(keys.iter().map(|k| Bytes::copy_from_slice(&[&[0u8][..], k].concat())))
                .collect();
            REBUILDS.with(|c| c.set(0));
            let Message::TrieNodes(got) = view(&s, head).unwrap().handle(&Message::GetTrieNodes(GetTrieNodes {
                id: 7,
                root,
                paths: vec![set],
                bytes: SOFT_RESPONSE_LIMIT,
            })).unwrap() else {
                panic!("not a TrieNodes answer");
            };
            proptest::prop_assert!(got.nodes.iter().all(|n| n.is_empty()), "{:?}", got.nodes);
            proptest::prop_assert_eq!(REBUILDS.with(|c| c.get()), 0);
        }
    }

    /// On a disk-state node with trie rows, GetTrieNodes at the head root that names an
    /// absent 64-nibble path (account or storage) is answered with an empty node and never
    /// rebuilds the whole account or storage trie in memory.
    #[test]
    fn absent_path_at_head_root_does_not_rebuild_the_trie() {
        let (dir, s) = disk_store("absent-path");
        let (_, head) = s.head();
        let root = Store::header(&s, head).unwrap().state_root;
        let rd = s.env.read().unwrap();
        assert!(
            !rd.is_empty(T::TrieNodes).unwrap(),
            "the store holds trie rows"
        );
        let (slot_key, _) = rd
            .first(T::HashedStorages)
            .unwrap()
            .expect("a contract with slots");
        drop(rd);
        let contract = Bytes::copy_from_slice(&slot_key[..32]);
        let mut absent = vec![0x00];
        absent.extend_from_slice(&[0xab; 32]);
        let absent = Bytes::from(absent);
        let snap = view(&s, head).unwrap();
        for paths in [
            vec![vec![absent.clone()]],
            vec![vec![contract.clone(), absent.clone()]],
        ] {
            REBUILDS.with(|c| c.set(0));
            let Message::TrieNodes(got) = snap
                .handle(&Message::GetTrieNodes(GetTrieNodes {
                    id: 7,
                    root,
                    paths: paths.clone(),
                    bytes: SOFT_RESPONSE_LIMIT,
                }))
                .unwrap()
            else {
                panic!("not a TrieNodes answer");
            };
            assert_eq!(got.nodes, vec![Bytes::new()], "{paths:?}");
            assert_eq!(
                REBUILDS.with(|c| c.get()),
                0,
                "no whole-trie rebuild for {paths:?}"
            );
        }
        // a stored node is still served from the rows
        let Message::TrieNodes(got) = snap
            .handle(&Message::GetTrieNodes(GetTrieNodes {
                id: 8,
                root,
                paths: vec![vec![Bytes::from_static(&[0x00])]],
                bytes: SOFT_RESPONSE_LIMIT,
            }))
            .unwrap()
        else {
            panic!("not a TrieNodes answer");
        };
        assert!(!got.nodes[0].is_empty(), "the root node is served");
        drop((snap, s));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// On disk state, the store's page walk (`debug_stateSize`) gives the genesis accounts,
    /// each followed by its slots, in key order, whatever the page size.
    #[test]
    fn disk_state_page_walk_gives_the_genesis_rows() {
        use xone_state::{flat::FlatRead, StateRow};
        let (dir, s) = disk_store("state-page");
        let (_, head) = s.head();
        let (_, flat, _) = crate::xdc::genesis(xone_chainspec::Network::Apothem).unwrap();
        let mut accounts: Vec<_> = flat.hashed_accounts().collect();
        accounts.sort_unstable_by_key(|(h, _)| *h);
        let mut want = Vec::new();
        for (h, a) in &accounts {
            want.push((*h, Some(a.nonce), None));
            let mut slots: Vec<_> = flat.hashed_slots(*h).collect();
            slots.sort_unstable_by_key(|(k, _)| *k);
            want.extend(slots.into_iter().map(|(k, v)| (k, None, Some(v))));
        }
        assert!(want.len() > accounts.len(), "the genesis has slots");
        for max in [1, 3, crate::store::STATE_SIZE_PAGE] {
            let (mut got, mut start, mut seen) = (Vec::new(), B256::ZERO, 0);
            loop {
                let mut page = 0;
                let next = Store::walk_state_page(&s, head, start, max, &mut |r| {
                    got.push(match r {
                        StateRow::Account(h, a) => {
                            page += 1;
                            (h, Some(a.nonce), None)
                        }
                        StateRow::Slot(k, v) => (k, None, Some(v)),
                    });
                    true
                })
                .unwrap();
                assert!(page <= max, "a page of {page} accounts, max {max}");
                seen += page;
                match next {
                    Some(k) => {
                        assert_eq!(page, max, "a page that names a next one is full");
                        assert_eq!(k, accounts[seen].0, "the next page starts after this one");
                        start = k;
                    }
                    None => break,
                }
            }
            assert_eq!(got, want, "pages of {max}");
        }
        let z = crate::store::state_size(&s, head, &|| false, &|_| Some(1))
            .unwrap()
            .unwrap();
        assert_eq!(z.accounts, u64::try_from(accounts.len()).unwrap());
        assert_eq!(
            z.storages,
            u64::try_from(want.len() - accounts.len()).unwrap()
        );
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The same bytes from the disk server, the row server and the testkit server for one state:
    /// a range whose limit falls inside a run of accounts (geth also sends the first account past
    /// it), and a storage range cut by a small byte budget.
    #[test]
    fn disk_rows_and_testkit_answer_the_same_bytes() {
        use xone_snap::server::{Handled, Limits, Server, Snapshot};
        use xone_state::flat::FlatRead;
        let (dir, s) = disk_store("same-bytes");
        let (_, head) = s.head();
        let root = Store::header(&s, head).unwrap().state_root;
        let (_, flat, _) = crate::xdc::genesis(xone_chainspec::Network::Apothem).unwrap();
        let accounts: Vec<_> = flat.hashed_accounts().collect();
        let storage: Vec<_> = accounts
            .iter()
            .flat_map(|(h, _)| flat.hashed_slots(*h).map(move |(k, v)| (*h, k, v)))
            .collect();
        let contract = storage.first().expect("a contract with slots").0;
        let mut keys: Vec<B256> = accounts.iter().map(|(h, _)| *h).collect();
        keys.sort();
        assert!(keys.len() > 4);
        let mut limit = U256::from_be_bytes(keys[2].0);
        limit += U256::from(1);
        let reqs = [
            Message::GetAccountRange(GetAccountRange {
                id: 1,
                root,
                origin: B256::ZERO,
                limit: B256::from(limit.to_be_bytes()),
                bytes: SOFT_RESPONSE_LIMIT,
            }),
            Message::GetStorageRanges(GetStorageRanges {
                id: 2,
                root,
                accounts: vec![contract],
                origin: Bytes::new(),
                limit: Bytes::new(),
                bytes: 1,
            }),
        ];
        let disk = view(&s, head).unwrap();
        let rows = super::super::rowsnap::RowSnap::new(
            root,
            crate::store::StateRows { accounts, storage },
        );
        let mut kit = Server::new(
            Snapshot::from_flat(&flat, BTreeMap::new()),
            Limits::default(),
        );
        for req in reqs {
            let want = disk.handle(&req).unwrap();
            if let Message::AccountRange(a) = &want {
                assert_eq!(
                    a.accounts.len(),
                    4,
                    "three below the limit and the first past it"
                );
            }
            assert_eq!(rows.handle(&req).unwrap(), want, "{req:?}");
            let Handled::Reply(got) = kit.handle(B512::ZERO, 0, &req) else {
                panic!("no reply to {req:?}");
            };
            assert_eq!(got, want, "{req:?}");
        }
        drop((disk, s));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn h15_a_head_commit_during_handle_does_not_leak_the_next_state() {
        let (dir, s) = disk_store("h15");
        let (n, head) = s.head();
        let root = Store::header(&s, head).unwrap().state_root;
        // the store lock is dropped before `handle` (services/snap.rs)
        let snap = view(&s, head).unwrap();
        let rd = s.env.read().unwrap();
        let mut eoa = None;
        history::walk_accounts_at(&rd, n, n, |h, a| {
            if eoa.is_none() && a.code_hash == alloy_primitives::KECCAK256_EMPTY {
                eoa = Some(h);
            }
        })
        .unwrap();
        let v = rd
            .get(T::HashedAccounts, eoa.unwrap().as_slice())
            .unwrap()
            .unwrap()
            .to_vec();
        drop(rd);
        // stand-in for the commit of block n+1: a new account row and a new trie root
        let tx = s.env.write().unwrap();
        let new = B256::repeat_byte(0xff);
        tx.put(T::HashedAccounts, new.as_slice(), &v).unwrap();
        tx.put(T::Meta, trierows::TRIEROOT_KEY, &[0x11; 32])
            .unwrap();
        tx.commit().unwrap();
        let got = snap
            .handle(&Message::GetAccountRange(GetAccountRange {
                id: 1,
                root,
                origin: B256::ZERO,
                limit: new,
                bytes: SOFT_RESPONSE_LIMIT,
            }))
            .unwrap();
        let Message::AccountRange(r) = got else {
            panic!("not an account range: {got:?}");
        };
        assert!(
            !r.accounts.iter().any(|a| a.hash == new),
            "an account of block n+1 served for root n"
        );
        drop((snap, s));
        let _ = std::fs::remove_dir_all(dir);
    }
}
