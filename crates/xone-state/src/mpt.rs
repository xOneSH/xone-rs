//! Incremental Merkle-Patricia commitment: a node-cached trie over `alloy_trie` node encoders.
//!
//! [`Trie`] keeps every node with its RLP (or hash) once computed; an insert or a delete clears the
//! cache along the one path it walks, and [`Trie::root`] re-encodes only those nodes. [`StateTrie`]
//! is the account trie plus one [`Trie`] per account with storage, updated from a diff. The
//! reference is [`crate::trie::root_of_hashed`] over the whole table: they must agree after every
//! diff and every unwind (`tests/incremental.rs`).
//!
//! All keys have 64 nibbles, so no key ends inside a branch and a branch never carries a value.
//!
//! # Persisted nodes (`--state.disk`)
//!
//! With [`NodeRows`] a trie keeps its nodes of 32 bytes or more in rows keyed by position (the
//! owner prefix, then a packed nibble path; legacy one-byte-per-nibble keys still read until migrated). A child that is on disk is a
//! `Stub`, only its reference, until a walk needs it (`load`: the row must hash to the reference,
//! else the trie is [`Trie::failed`]). [`StateTrie::collect`] gives the rows a block changed and the
//! rows of the nodes that went away; [`StateTrie::finish`], after the store committed them, turns
//! the clean nodes below [`PRUNE_DEPTH`] back into stubs and drops the storage tries, so memory does
//! not grow with the state. A node of less than 32 bytes lives inside its parent's row.
//!
//! With [`StateTrie::with_trie_cache`] the storage tries a flush wrote stay in memory (pruned the
//! same way) up to a byte bound, the least recently written going first. A kept trie is used again
//! only when its root is the storage root in the account's leaf, so after an unwind, a reorg or a
//! different parent it is read from the rows again.

use crate::Account;
use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_rlp::Decodable;
use alloy_trie::{
    nodes::{BranchNodeRef, ExtensionNodeRef, LeafNodeRef, RlpNode, TrieNode},
    Nibbles, TrieMask, EMPTY_ROOT_HASH as EMPTY,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

/// `--state.keccak-lanes`. Off: [`reference`] hashes one node at a time. On: the children of a
/// branch are hashed together with four-lane Keccak when the CPU has AVX2. Both write the same
/// reference. The default is off; no replay has been recorded for turning it on.
static KECCAK_LANES: AtomicBool = AtomicBool::new(false);

/// Turn four-lane Keccak on or off for later state-root commits in this process.
pub fn set_multilane_keccak(on: bool) {
    KECCAK_LANES.store(on, Ordering::Relaxed);
}

fn keccak_lanes_on() -> bool {
    KECCAK_LANES.load(Ordering::Relaxed)
}

/// Nodes at this depth (nibbles from the root) or below, and clean, become stubs after a flush.
pub const PRUNE_DEPTH: usize = 5;

/// Row key prefix of the account trie; a storage trie's is `[1] ++ keccak(address)`.
pub const ACCOUNT_PREFIX: u8 = 0;
pub const STORAGE_PREFIX: u8 = 1;

/// Where a persisted trie reads its nodes from.
pub trait NodeRows: Send + Sync {
    /// The row at `key`. A failed read answers `None` (the trie then reports [`Trie::failed`]).
    fn node(&self, key: &[u8]) -> Option<Vec<u8>>;

    /// Runs `f` on the row at `key` and answers whether the row exists. A store that can lend the
    /// bytes of its page overrides this, so the row is decoded in place with no owned copy; the
    /// default copies through [`NodeRows::node`].
    fn node_with(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> bool {
        self.node(key).map(|v| f(&v)).is_some()
    }

    /// The node whose keccak is `hash`, for rows keyed by hash instead of by position (a
    /// stateless witness: one node may sit at many positions). The default is none, and the
    /// trie reads by position.
    fn node_by_hash(&self, _hash: B256) -> Option<Vec<u8>> {
        None
    }

    /// The rows at `keys`, in the same order, `None` for a missing or unreadable row. The
    /// default is one [`NodeRows::node`] call each, the reference behaviour; a store may answer a
    /// batch from one read transaction. A caller that warms nodes must treat `None` as it treats
    /// `node` returning `None`: it never turns a missing row into success.
    fn nodes(&self, keys: &[Vec<u8>]) -> Vec<Option<Vec<u8>>> {
        keys.iter().map(|k| self.node(k)).collect()
    }

    /// Warm the given row keys ahead of a root update. The default does nothing; a
    /// [`Prefetched`] layer reads them in one batch. Returns how many rows were kept.
    fn warm(&self, _keys: &[Vec<u8>], _max_rows: usize, _max_bytes: usize) -> usize {
        0
    }

    /// Drop every warmed row: the rows below changed (a flush was committed). The default does
    /// nothing.
    fn clear_warm(&self) {}
}

/// The rows worth warming before a root update: the given row keys sorted, without
/// duplicates (shared prefixes are asked once), and at most `max_rows` of them. Ascending order is
/// the page order of the store, so a batch walks it once.
pub fn plan_prefetch(keys: impl IntoIterator<Item = Vec<u8>>, max_rows: usize) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = keys.into_iter().collect();
    v.sort_unstable();
    v.dedup();
    v.truncate(max_rows);
    v
}

/// Every persisted row key along the path of `hash` under `prefix` (account: `[0]`,
/// storage: `[1] ++ keccak(address)`): the prefixes a walk will load, in root-to-leaf
/// order. Missing rows stay `None` and are not treated as success.
pub fn path_keys(prefix: &[u8], hash: B256) -> Vec<Vec<u8>> {
    crate::pathpack::packed_path_keys(prefix, hash)
}

/// The account and storage trie paths a state-root update will walk, shallowest first:
/// every trie's distinct path prefixes level by level, so the bound keeps the upper
/// rows every update shares instead of the full depth of the lowest keys. The kept rows are
/// returned in ascending key order. Unbounded, the set is the one the per-key walk gives.
pub fn prefetch_keys(
    accounts: impl IntoIterator<Item = B256>,
    storage: impl IntoIterator<Item = (B256, B256)>,
    max_rows: usize,
) -> Vec<Vec<u8>> {
    prefetch_keys_from(accounts, storage, max_rows, |_| 0)
}

/// [`prefetch_keys`], where the storage trie of `ha` is warmed only from depth `from(ha)` on.
fn prefetch_keys_from(
    accounts: impl IntoIterator<Item = B256>,
    storage: impl IntoIterator<Item = (B256, B256)>,
    max_rows: usize,
    from: impl Fn(&B256) -> usize,
) -> Vec<Vec<u8>> {
    let mut acc: BTreeSet<B256> = accounts.into_iter().collect();
    let mut slots: BTreeMap<B256, BTreeSet<B256>> = BTreeMap::new();
    for (ha, hs) in storage {
        acc.insert(ha);
        slots.entry(ha).or_default().insert(hs);
    }
    let nibs = |hs: &mut dyn Iterator<Item = &B256>| -> Vec<Vec<u8>> {
        hs.map(|h| Nibbles::unpack(h).to_vec()).collect()
    };
    let mut tries: Vec<(Vec<u8>, Vec<Vec<u8>>, usize)> =
        vec![(vec![ACCOUNT_PREFIX], nibs(&mut acc.iter()), 0)];
    for (ha, hs) in &slots {
        let mut p = Vec::with_capacity(1 + 32);
        p.push(STORAGE_PREFIX);
        p.extend_from_slice(ha.as_slice());
        tries.push((p, nibs(&mut hs.iter()), from(ha)));
    }
    let mut out = Vec::new();
    'levels: for depth in 0..=64 {
        for (p, paths, _) in tries.iter().filter(|t| depth >= t.2) {
            let mut last: Option<&[u8]> = None;
            for n in paths {
                if out.len() >= max_rows {
                    break 'levels;
                }
                let pre = &n[..depth.min(n.len())];
                if last == Some(pre) {
                    continue;
                }
                last = Some(pre);
                out.push(crate::pathpack::pack_key_nibs(p, pre));
            }
        }
    }
    out.sort_unstable();
    out
}

/// Default bound on warmed trie rows for one root update.
pub const PREFETCH_MAX_ROWS: usize = 10_000;
/// Default bound on warmed row bytes for one root update.
pub const PREFETCH_MAX_BYTES: usize = 8 << 20;

impl<T: NodeRows + ?Sized> NodeRows for Arc<T> {
    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        (**self).node(key)
    }
    fn node_with(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> bool {
        (**self).node_with(key, f)
    }
    fn node_by_hash(&self, hash: B256) -> Option<Vec<u8>> {
        (**self).node_by_hash(hash)
    }
    fn nodes(&self, keys: &[Vec<u8>]) -> Vec<Option<Vec<u8>>> {
        (**self).nodes(keys)
    }
    fn warm(&self, keys: &[Vec<u8>], max_rows: usize, max_bytes: usize) -> usize {
        (**self).warm(keys, max_rows, max_bytes)
    }
    fn clear_warm(&self) {
        (**self).clear_warm()
    }
}

/// A warming layer over a [`NodeRows`]: rows asked for up front, in one batch, are served
/// from memory; every other key, and every key the batch did not find, goes to the inner store, so
/// a missing or damaged row fails exactly as without the layer. Values are the inner store's bytes,
/// untouched, so node hashes cannot change. The layer reads only: nothing is marked dirty and
/// nothing is written. `warm` is bounded by `max_rows` (see [`plan_prefetch`]) and `max_bytes` of
/// row values kept.
pub struct Prefetched<R> {
    inner: R,
    rows: std::sync::RwLock<std::collections::HashMap<Vec<u8>, Vec<u8>>>,
}

impl<R: NodeRows> Prefetched<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            rows: Default::default(),
        }
    }

    /// Reads the planned keys in one batch and keeps the rows found, adding to the rows already
    /// warmed: the cache holds at most `max_rows` rows and `max_bytes` of values in all.
    /// Returns how many rows were added. Rows of an earlier generation are dropped by
    /// [`Self::clear`], which the trie calls when its flush is committed.
    pub fn warm(
        &self,
        keys: impl IntoIterator<Item = Vec<u8>>,
        max_rows: usize,
        max_bytes: usize,
    ) -> usize {
        let mut plan = plan_prefetch(keys, max_rows);
        {
            let m = self.rows.read().unwrap_or_else(|e| e.into_inner());
            plan.retain(|k| !m.contains_key(k));
        }
        let got = self.inner.nodes(&plan);
        let mut kept = 0;
        let mut m = self.rows.write().unwrap_or_else(|e| e.into_inner());
        let mut bytes: usize = m.values().map(Vec::len).sum();
        for (k, v) in plan.into_iter().zip(got) {
            let Some(v) = v else { continue };
            if m.len() >= max_rows || bytes.saturating_add(v.len()) > max_bytes {
                break;
            }
            bytes = bytes.saturating_add(v.len());
            m.insert(k, v);
            kept += 1;
        }
        kept
    }

    /// Drops every warmed row (the parent generation changed).
    pub fn clear(&self) {
        self.rows.write().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl<R: NodeRows> NodeRows for Prefetched<R> {
    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        if let Some(v) = self.rows.read().unwrap_or_else(|e| e.into_inner()).get(key) {
            return Some(v.clone());
        }
        self.inner.node(key)
    }

    fn node_with(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> bool {
        if let Some(v) = self.rows.read().unwrap_or_else(|e| e.into_inner()).get(key) {
            f(v);
            return true;
        }
        self.inner.node_with(key, f)
    }

    fn node_by_hash(&self, hash: B256) -> Option<Vec<u8>> {
        self.inner.node_by_hash(hash)
    }

    fn nodes(&self, keys: &[Vec<u8>]) -> Vec<Option<Vec<u8>>> {
        keys.iter().map(|k| self.node(k)).collect()
    }

    fn warm(&self, keys: &[Vec<u8>], max_rows: usize, max_bytes: usize) -> usize {
        Prefetched::warm(self, keys.iter().cloned(), max_rows, max_bytes)
    }

    fn clear_warm(&self) {
        self.clear();
    }
}

#[derive(Clone)]
enum Kind {
    Leaf(Nibbles, Vec<u8>),
    Ext(Nibbles, Arc<Node>),
    Branch([Option<Arc<Node>>; 16]),
    /// A node of 32 bytes or more that is in a row and not in memory; `rlp` holds its hash.
    Stub,
}

#[derive(Clone)]
struct Node {
    kind: Kind,
    /// The node's reference (inline RLP below 32 bytes, else its hash); `None` after a change.
    rlp: Option<RlpNode>,
    /// RLP bytes behind a hash reference, kept so the row is not encoded a second time.
    row: Option<Vec<u8>>,
    /// Changed since the last flush: its row is out of date.
    dirty: bool,
}

fn node(kind: Kind) -> Arc<Node> {
    Arc::new(Node {
        kind,
        rlp: None,
        row: None,
        dirty: true,
    })
}

fn nib(n: &Nibbles, i: usize) -> usize {
    usize::from(n.get_unchecked(i))
}

/// Decoded nodes by their hash, two generations: a hit in `old` moves to `cur`, and when `cur`
/// would pass `cap` nodes it becomes `old` and the former `old` is dropped, so at most `2 * cap`
/// nodes stay. Size is counted as the rest of this file does: [`node_count`] of each entry, the
/// stubs of a branch included. A node is filed only after its row hashed to the key, and a hash
/// names its content, so a hit is what a verified row read gives, at any position and after any
/// unwind or reorg.
pub struct NodeCache {
    cap: usize,
    hits: std::sync::atomic::AtomicU64,
    gens: std::sync::Mutex<Gens>,
}

/// `(map, nodes held)` for the newer and the older generation.
#[derive(Default)]
struct Gens {
    cur: (HashMap<B256, Node>, usize),
    old: (HashMap<B256, Node>, usize),
}

impl NodeCache {
    /// A cache that keeps about `bytes` of nodes.
    pub fn new(bytes: usize) -> Self {
        Self {
            cap: (bytes / NODE_BYTES / 2).max(1),
            hits: Default::default(),
            gens: Default::default(),
        }
    }

    fn get(&self, h: &B256) -> Option<Node> {
        let mut g = self.gens.lock().ok()?;
        let n = match g.cur.0.get(h) {
            Some(n) => n.clone(),
            None => {
                let n = g.old.0.remove(h)?;
                let w = node_count(&n);
                g.old.1 -= w;
                if g.cur.1 + w > self.cap {
                    g.rotate();
                }
                g.cur.0.insert(*h, n.clone());
                g.cur.1 += w;
                n
            }
        };
        self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(n)
    }

    fn put(&self, h: B256, n: &Node) {
        let w = node_count(n);
        if w > self.cap {
            return;
        }
        let Ok(mut g) = self.gens.lock() else {
            return;
        };
        if g.cur.0.contains_key(&h) {
            return;
        }
        if g.cur.1 + w > self.cap {
            g.rotate();
        }
        g.cur.0.insert(h, n.clone());
        g.cur.1 += w;
    }

    /// Loads served from the cache, all time.
    pub fn hits(&self) -> u64 {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Entries held (tests).
    pub fn len(&self) -> usize {
        self.gens
            .lock()
            .map_or(0, |g| g.cur.0.len() + g.old.0.len())
    }

    /// Nodes held, stubs included (tests).
    pub fn weight(&self) -> usize {
        self.gens.lock().map_or(0, |g| g.cur.1 + g.old.1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Gens {
    fn rotate(&mut self) {
        self.old = std::mem::take(&mut self.cur);
    }
}

/// What a trie needs besides its nodes to be persisted.
#[derive(Default)]
struct Walk {
    rows: Option<Arc<dyn NodeRows>>,
    /// Row key prefix (owner).
    prefix: Vec<u8>,
    /// Positions of the nodes a change walked through or absorbed, before the change: their rows
    /// are deleted at the flush unless a node is at that position again.
    touched: BTreeSet<Vec<u8>>,
    failed: bool,
    /// Decoded nodes kept across flushes, shared by every trie of a [`StateTrie`].
    cache: Option<Arc<NodeCache>>,
    /// Rows loaded, and nodes those loads put in memory, since the last [`Trie::finish_with`].
    loads: usize,
    loaded_nodes: usize,
    /// [`Trie::load_all`] stops once this many nodes have been visited.
    node_budget: usize,
    /// [`Trie::load_all`] stops once this instant has passed.
    deadline: Option<std::time::Instant>,
    visited: usize,
    stopped: bool,
}

impl Walk {
    fn key(&self, pos: &Nibbles) -> Vec<u8> {
        crate::pathpack::pack_key(&self.prefix, pos)
    }

    fn legacy_key(&self, pos: &Nibbles) -> Vec<u8> {
        crate::pathpack::legacy_key(&self.prefix, &pos.to_vec())
    }

    fn touch(&mut self, pos: &Nibbles) {
        if self.rows.is_some() {
            self.touched.insert(pos.to_vec());
        }
    }
}

fn child_pos(pos: &Nibbles, i: usize) -> Nibbles {
    let mut p = *pos;
    p.push(u8::try_from(i).unwrap_or(0));
    p
}

/// The node a reference stands for when it is inline, or a stub when it is a hash.
fn child_of(r: &RlpNode) -> Option<Arc<Node>> {
    if r.is_hash() {
        Some(Arc::new(Node {
            kind: Kind::Stub,
            rlp: Some(r.clone()),
            row: None,
            dirty: false,
        }))
    } else {
        decode_node(r.as_slice(), Some(r.clone()))
    }
}

/// A node from its RLP. `None` for anything that is not a leaf, extension or branch.
fn decode_node(b: &[u8], rlp: Option<RlpNode>) -> Option<Arc<Node>> {
    let kind = match TrieNode::decode(&mut &b[..]).ok()? {
        TrieNode::Leaf(l) => Kind::Leaf(l.key, l.value),
        TrieNode::Extension(e) => Kind::Ext(e.key, child_of(&e.child)?),
        TrieNode::Branch(br) => {
            let mut c: [Option<Arc<Node>>; 16] = std::array::from_fn(|_| None);
            let mut stack = br.stack.iter();
            for (i, slot) in c.iter_mut().enumerate() {
                if br.state_mask.is_bit_set(u8::try_from(i).ok()?) {
                    *slot = Some(child_of(stack.next()?)?);
                }
            }
            if stack.next().is_some() {
                return None;
            }
            Kind::Branch(c)
        }
        TrieNode::EmptyRoot => return None,
    };
    Some(Arc::new(Node {
        kind,
        rlp,
        row: None,
        dirty: false,
    }))
}

/// Loads every stub under `n`, root first, so the trie sits in memory. Stops when a row is missing,
/// the node budget is passed, or the deadline has passed.
fn materialize(n: &mut Node, pos: &Nibbles, w: &mut Walk) {
    if w.failed || w.stopped {
        return;
    }
    if w.deadline.is_some_and(|d| std::time::Instant::now() >= d) {
        w.stopped = true;
        return;
    }
    load(n, pos, w);
    if w.failed {
        return;
    }
    w.visited += 1;
    if w.visited > w.node_budget {
        w.stopped = true;
        return;
    }
    match &mut n.kind {
        Kind::Ext(p, c) => {
            let next = pos.join(p);
            materialize(Arc::make_mut(c), &next, w);
        }
        Kind::Branch(cs) => {
            for (i, slot) in cs.iter_mut().enumerate() {
                if w.failed || w.stopped {
                    return;
                }
                if let Some(c) = slot {
                    let next = child_pos(pos, i);
                    materialize(Arc::make_mut(c), &next, w);
                }
            }
        }
        Kind::Leaf(..) | Kind::Stub => {}
    }
}

/// Replaces a stub by the node of its row. A row that is missing, or does not hash to the stub's
/// reference, sets `failed` and leaves a leaf that makes the root wrong (the header check refuses).
fn load(n: &mut Node, pos: &Nibbles, w: &mut Walk) {
    if !matches!(n.kind, Kind::Stub) {
        return;
    }
    let want = n.rlp.as_ref().and_then(RlpNode::as_hash);
    if let (Some(h), Some(c)) = (want, w.cache.as_ref()) {
        if let Some(mut l) = c.get(&h) {
            l.rlp = n.rlp.clone();
            w.loads += 1;
            w.loaded_nodes += node_count(&l);
            *n = l;
            return;
        }
    }
    let mut loaded = None;
    if let Some(r) = w.rows.as_ref() {
        // The first row found is the one that is checked: it must hash to the stub's reference.
        let mut check = |b: &[u8]| {
            if want.is_some_and(|h| keccak256(b) == h) {
                loaded = decode_node(b, n.rlp.clone());
            }
        };
        if let Some(b) = want.and_then(|h| r.node_by_hash(h)) {
            check(&b);
        } else if !r.node_with(&w.key(pos), &mut check) {
            r.node_with(&w.legacy_key(pos), &mut check);
        }
    }
    match loaded {
        Some(l) => {
            if let (Some(h), Some(c)) = (want, w.cache.as_ref()) {
                c.put(h, &l);
            }
            w.loads += 1;
            w.loaded_nodes += node_count(&l);
            *n = Arc::unwrap_or_clone(l);
        }
        None => {
            w.failed = true;
            n.kind = Kind::Leaf(Nibbles::default(), Vec::new());
        }
    }
}

/// `prefix` then `child` as one node: leaf and extension absorb the path, a branch hangs under it.
fn under(prefix: Nibbles, child: Arc<Node>) -> Arc<Node> {
    // a stub below a prefix is a branch (the child of an extension)
    if prefix.is_empty() || matches!(child.kind, Kind::Branch(_) | Kind::Stub) {
        return match prefix.is_empty() {
            true => child,
            false => node(Kind::Ext(prefix, child)),
        };
    }
    match Arc::unwrap_or_clone(child).kind {
        Kind::Leaf(p, v) => node(Kind::Leaf(prefix.join(&p), v)),
        Kind::Ext(p, c) => node(Kind::Ext(prefix.join(&p), c)),
        kind @ (Kind::Branch(_) | Kind::Stub) => node(Kind::Ext(prefix, node(kind))),
    }
}

/// Two entries that differ at their first nibble, as a branch (`a` and `b` are `(nibble, rest)`).
fn fork(a: (usize, Arc<Node>), b: (usize, Arc<Node>)) -> Arc<Node> {
    let mut c: [Option<Arc<Node>>; 16] = std::array::from_fn(|_| None);
    c[a.0] = Some(a.1);
    c[b.0] = Some(b.1);
    node(Kind::Branch(c))
}

fn insert(
    n: Option<Arc<Node>>,
    pos: &Nibbles,
    key: Nibbles,
    v: Vec<u8>,
    w: &mut Walk,
) -> Arc<Node> {
    let Some(n) = n else {
        return node(Kind::Leaf(key, v));
    };
    // copy on write: a node another trie shares (a scratch copy) is copied, not changed;
    // its reference and row go below, so the copy leaves them out
    let mut n = Arc::try_unwrap(n).unwrap_or_else(|n| Node {
        kind: n.kind.clone(),
        rlp: None,
        row: None,
        dirty: true,
    });
    load(&mut n, pos, w);
    w.touch(pos);
    n.rlp = None;
    n.row = None;
    n.dirty = true;
    match n.kind {
        Kind::Leaf(p, old) => {
            let cp = p.common_prefix_length(&key);
            if cp == p.len() {
                return node(Kind::Leaf(p, v));
            }
            let mine = node(Kind::Leaf(p.slice(cp + 1..), old));
            let new = node(Kind::Leaf(key.slice(cp + 1..), v));
            under(
                key.slice(..cp),
                fork((nib(&p, cp), mine), (nib(&key, cp), new)),
            )
        }
        Kind::Ext(p, c) => {
            let cp = p.common_prefix_length(&key);
            if cp == p.len() {
                let below = pos.join(&p);
                return node(Kind::Ext(p, insert(Some(c), &below, key.slice(cp..), v, w)));
            }
            let mine = under(p.slice(cp + 1..), c);
            let new = node(Kind::Leaf(key.slice(cp + 1..), v));
            under(
                key.slice(..cp),
                fork((nib(&p, cp), mine), (nib(&key, cp), new)),
            )
        }
        Kind::Branch(mut c) => {
            let i = nib(&key, 0);
            let below = child_pos(pos, i);
            c[i] = Some(insert(c[i].take(), &below, key.slice(1..), v, w));
            node(Kind::Branch(c))
        }
        // `load` leaves a leaf where a row was missing
        Kind::Stub => node(Kind::Leaf(key, v)),
    }
}

fn remove(n: Arc<Node>, pos: &Nibbles, key: Nibbles, w: &mut Walk) -> Option<Arc<Node>> {
    let mut n = Arc::unwrap_or_clone(n);
    load(&mut n, pos, w);
    w.touch(pos);
    // a node that stays is written again (its row is deleted unless it is written)
    n.dirty = true;
    match n.kind {
        Kind::Leaf(ref p, _) => (*p != key).then(|| Arc::new(n)),
        Kind::Ext(p, c) => {
            if !key.starts_with(&p) {
                return Some(node(Kind::Ext(p, c)));
            }
            let rest = key.slice(p.len()..);
            let below = pos.join(&p);
            remove(c, &below, rest, w).map(|c| under(p, c))
        }
        Kind::Branch(ref mut c) => {
            let i = nib(&key, 0);
            let below = child_pos(pos, i);
            if let Some(child) = c[i].take() {
                c[i] = remove(child, &below, key.slice(1..), w);
            }
            n.rlp = None;
            n.row = None;
            n.dirty = true;
            let mut live = c.iter().enumerate().filter(|(_, x)| x.is_some());
            let first = live.next().map(|(i, _)| i);
            match (first, live.next()) {
                (None, _) => None,
                (Some(i), None) => {
                    let mut only = c[i].take()?;
                    let at = child_pos(pos, i);
                    load(Arc::make_mut(&mut only), &at, w);
                    if matches!(only.kind, Kind::Leaf(..) | Kind::Ext(..)) {
                        // the node goes into its parent: its row at `at` goes with it
                        w.touch(&at);
                    }
                    let mut prefix = Nibbles::new();
                    prefix.push(u8::try_from(i).ok()?);
                    Some(under(prefix, only))
                }
                _ => Some(Arc::new(n)),
            }
        }
        Kind::Stub => None,
    }
}

/// The RLP of `n` (its children's references are cached by [`reference`]).
fn encode(n: &mut Node) -> Vec<u8> {
    let mut buf = Vec::new();
    match &mut n.kind {
        Kind::Leaf(p, v) => {
            LeafNodeRef::new(p, v).rlp(&mut buf);
        }
        Kind::Ext(p, c) => {
            let child = reference_of(c);
            ExtensionNodeRef::new(p, child.as_slice()).rlp(&mut buf);
        }
        Kind::Branch(c) => {
            let (mut stack, mut mask) = (Vec::new(), TrieMask::default());
            for (i, child) in c.iter_mut().enumerate() {
                if let Some(child) = child {
                    stack.push(reference_of(child));
                    mask.set_bit(u8::try_from(i).unwrap_or(0));
                }
            }
            BranchNodeRef::new(&stack, mask).rlp(&mut buf);
        }
        Kind::Stub => {}
    }
    buf
}

/// Leaves that must change between two roots before the subtrees are hashed on several threads: a
/// thread costs about as much as hashing a few hundred nodes. 512 gained nothing on the net2040
/// replay and tripled the system time; 2,048 is where ethrex splits a hot storage root.
pub const PARALLEL_SETS: usize = 2048;

/// Hashes the dirty children of the first branch at or under `n` (through extension nodes) on scoped
/// threads, one chunk per core up to 16 (ethrex shards by first nibble over 16 workers). Each child
/// keeps its reference ([`reference`] caches it), so the sequential pass that follows only combines.
fn hash_children_in_parallel(n: &mut Node) {
    let mut cur = n;
    let children = loop {
        if cur.rlp.is_some() {
            return;
        }
        match &mut cur.kind {
            Kind::Ext(_, c) => cur = Arc::make_mut(c),
            Kind::Branch(c) => break c,
            _ => return,
        }
    };
    let mut dirty: Vec<&mut Node> = children
        .iter_mut()
        .flatten()
        .filter(|c| c.rlp.is_none())
        .map(Arc::make_mut)
        .collect();
    let cores = xone_primitives::cpus::cpus();
    let threads = cores.min(16).min(dirty.len());
    if threads < 2 {
        return;
    }
    let per = dirty.len().div_ceil(threads);
    std::thread::scope(|s| {
        let hs: Vec<_> = dirty
            .chunks_mut(per)
            .map(|chunk| {
                s.spawn(move || {
                    for c in chunk {
                        reference(c);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
        }
    });
}

/// [`reference`] of a child: a node with its reference is not copied for the call, so a scratch
/// copy shares it on.
fn reference_of(n: &mut Arc<Node>) -> RlpNode {
    match &n.rlp {
        Some(r) => r.clone(),
        None => reference(Arc::make_mut(n)),
    }
}

fn reference(n: &mut Node) -> RlpNode {
    if let Some(r) = &n.rlp {
        return r.clone();
    }
    if keccak_lanes_on() {
        return reference_lanes(n);
    }
    let bytes = encode(n);
    let r = RlpNode::from_rlp(&bytes);
    n.rlp = Some(r.clone());
    // collect writes this buffer; hashing it again would encode the node twice
    n.row = r.is_hash().then_some(bytes);
    r
}

/// [`reference`] when [`KECCAK_LANES`] is on. Descendants are sealed first, and the children of
/// one branch are hashed as one batch. A node shorter than 32 bytes stays inline, as `from_rlp` does.
fn reference_lanes(n: &mut Node) -> RlpNode {
    seal_below(n);
    let bytes = encode(n);
    commit_rlp(n, bytes, None)
}

fn seal_below(n: &mut Node) {
    match &mut n.kind {
        Kind::Branch(c) => seal_children(c),
        Kind::Ext(_, c) => {
            let child = Arc::make_mut(c);
            if child.rlp.is_none() {
                seal_below(child);
                let bytes = encode(child);
                commit_rlp(child, bytes, None);
            }
        }
        Kind::Leaf(_, _) | Kind::Stub => {}
    }
}

/// Hash the unsealed children of one branch together. Their own descendants are sealed first,
/// so the bodies hashed here depend only on references that are already fixed.
fn seal_children(children: &mut [Option<Arc<Node>>; 16]) {
    let mut bodies: Vec<(usize, Vec<u8>)> = Vec::new();
    for (i, slot) in children.iter_mut().enumerate() {
        let Some(slot) = slot else {
            continue;
        };
        let node = Arc::make_mut(slot);
        if node.rlp.is_some() {
            continue;
        }
        seal_below(node);
        let bytes = encode(node);
        bodies.push((i, bytes));
    }
    let long: Vec<&[u8]> = bodies
        .iter()
        .filter(|(_, b)| b.len() >= 32)
        .map(|(_, b)| b.as_slice())
        .collect();
    let hashes = if long.is_empty() {
        Vec::new()
    } else {
        xone_keccak::keccak256_many(&long)
    };
    let mut at = 0;
    for (i, bytes) in bodies {
        let hash = if bytes.len() >= 32 {
            let h = hashes[at];
            at += 1;
            Some(h)
        } else {
            None
        };
        let Some(slot) = children[i].as_mut() else {
            continue;
        };
        commit_rlp(Arc::make_mut(slot), bytes, hash);
    }
}

fn commit_rlp(n: &mut Node, bytes: Vec<u8>, hash: Option<B256>) -> RlpNode {
    let r = if bytes.len() < 32 {
        RlpNode::from_rlp(&bytes)
    } else {
        let h = hash.unwrap_or_else(|| keccak256(&bytes));
        debug_assert_eq!(h, keccak256(&bytes));
        RlpNode::word_rlp(&h)
    };
    n.row = r.is_hash().then_some(bytes);
    n.rlp = Some(r.clone());
    r
}

/// A Merkle-Patricia trie over 32-byte (already hashed) keys with cached node references.
#[derive(Default)]
pub struct Trie {
    root: Option<Arc<Node>>,
    w: Walk,
    /// Leaves set or removed since the last [`Trie::root`]: the work a parallel hash may share.
    sets: usize,
}

/// The rows a flush changes, by full key (owner prefix and position).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Flush {
    pub put: Vec<(Vec<u8>, Vec<u8>)>,
    pub del: Vec<Vec<u8>>,
    /// Every row whose key starts with one of these (the storage trie of a deleted account).
    pub del_prefix: Vec<Vec<u8>>,
}

impl Trie {
    /// A persisted trie whose root is `root` (a stub until a walk loads it) over `rows`; its row
    /// keys start with `prefix`.
    pub fn persisted(rows: Arc<dyn NodeRows>, prefix: Vec<u8>, root: B256) -> Self {
        Self {
            root: (root != EMPTY).then(|| {
                Arc::new(Node {
                    kind: Kind::Stub,
                    rlp: Some(RlpNode::word_rlp(&root)),
                    row: None,
                    dirty: false,
                })
            }),
            w: Walk {
                rows: Some(rows),
                prefix,
                ..Walk::default()
            },
            sets: 0,
        }
    }

    /// A copy that shares every node with this trie. A change to either copies the nodes on its
    /// path (copy on write), so changes to the copy go when it is dropped and never reach this
    /// trie. It flushes nothing: it starts with no touched positions.
    fn scratch(&self) -> Self {
        Self {
            root: self.root.clone(),
            w: Walk {
                rows: self.w.rows.clone(),
                prefix: self.w.prefix.clone(),
                touched: BTreeSet::new(),
                failed: self.w.failed,
                cache: self.w.cache.clone(),
                loads: 0,
                loaded_nodes: 0,
                node_budget: usize::MAX,
                deadline: None,
                visited: 0,
                stopped: false,
            },
            sets: self.sets,
        }
    }

    fn with_node_cache(mut self, c: Option<Arc<NodeCache>>) -> Self {
        self.w.cache = c;
        self
    }

    pub fn is_persisted(&self) -> bool {
        self.w.rows.is_some()
    }

    /// A row was missing or did not match its hash while a walk loaded a node: the root is wrong.
    pub fn failed(&self) -> bool {
        self.w.failed
    }

    pub fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Approximate bytes of the nodes held in memory (stubs included): a full walk.
    fn mem_bytes(&self) -> usize {
        // ponytail: a fixed estimate per node (struct plus a leaf value or an RLP); walk the
        // encodings if the bound must be exact
        self.root.as_deref().map_or(0, node_count) * NODE_BYTES
    }

    /// Sets `key` to `value`, or removes it for `None`.
    pub fn set(&mut self, key: B256, value: Option<Vec<u8>>) {
        self.sets += 1;
        let k = Nibbles::unpack(key);
        let at = Nibbles::default();
        self.root = match value {
            Some(v) => Some(insert(self.root.take(), &at, k, v, &mut self.w)),
            None => self
                .root
                .take()
                .and_then(|r| remove(r, &at, k, &mut self.w)),
        };
    }

    /// The leaf at `key`. Loads the nodes on its path (they stay until the next flush).
    pub fn get(&mut self, key: B256) -> Option<Vec<u8>> {
        let mut k = Nibbles::unpack(key);
        let mut pos = Nibbles::default();
        let mut cur = Arc::make_mut(self.root.as_mut()?);
        loop {
            load(cur, &pos, &mut self.w);
            match &mut cur.kind {
                Kind::Leaf(p, v) => return (*p == k).then(|| v.clone()),
                Kind::Ext(p, c) => {
                    if !k.starts_with(p) {
                        return None;
                    }
                    k = k.slice(p.len()..);
                    pos = pos.join(p);
                    cur = Arc::make_mut(c);
                }
                Kind::Branch(c) => {
                    let i = nib(&k, 0);
                    pos = child_pos(&pos, i);
                    k = k.slice(1..);
                    cur = Arc::make_mut(c.get_mut(i)?.as_mut()?);
                }
                Kind::Stub => return None,
            }
        }
    }

    /// The RLP of the node that starts at nibble path `nibs` (the row a persisted trie keeps
    /// there), loading the nodes on the way. `None` when no node starts there.
    pub fn node_at(&mut self, nibs: &[u8]) -> Option<Vec<u8>> {
        self.root();
        let mut rest = nibs;
        let mut pos = Nibbles::default();
        let mut cur = Arc::make_mut(self.root.as_mut()?);
        loop {
            load(cur, &pos, &mut self.w);
            if rest.is_empty() {
                return (!matches!(cur.kind, Kind::Stub)).then(|| encode(cur));
            }
            match &mut cur.kind {
                Kind::Ext(p, c) => {
                    if !rest.starts_with(&p.to_vec()) {
                        return None;
                    }
                    rest = &rest[p.len()..];
                    pos = pos.join(p);
                    cur = Arc::make_mut(c);
                }
                Kind::Branch(c) => {
                    let i = usize::from(rest[0]);
                    rest = &rest[1..];
                    pos = child_pos(&pos, i);
                    cur = Arc::make_mut(c.get_mut(i)?.as_mut()?);
                }
                _ => return None,
            }
        }
    }

    /// Loads every node into memory, up to `node_budget` nodes and until `deadline`.
    /// False when a row is missing, a row does not match its hash, the budget or the deadline stops the walk.
    fn load_all(&mut self, node_budget: usize, deadline: std::time::Instant) -> bool {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        let Some(root) = self.root.as_mut() else {
            return true;
        };
        self.w.node_budget = node_budget;
        self.w.deadline = Some(deadline);
        self.w.visited = 0;
        self.w.stopped = false;
        let pos = Nibbles::default();
        materialize(Arc::make_mut(root), &pos, &mut self.w);
        !self.w.failed && !self.w.stopped
    }

    /// The root hash; only the nodes changed since the last call are encoded again.
    pub fn root(&mut self) -> B256 {
        self.root_with(PARALLEL_SETS)
    }

    /// [`Trie::root`], hashing the subtrees under the first branch on scoped threads when at least
    /// `min_sets` leaves changed since the last call (the root is the same either way: a node's
    /// reference depends on its subtree only). `usize::MAX` never splits, `0` always does.
    pub fn root_with(&mut self, min_sets: usize) -> B256 {
        let sets = std::mem::take(&mut self.sets);
        match self.root.as_mut() {
            None => EMPTY,
            Some(n) => {
                if let Some(r) = &n.rlp {
                    return r.as_hash().unwrap_or_else(|| keccak256(r.as_slice()));
                }
                let n = Arc::make_mut(n);
                if sets >= min_sets {
                    hash_children_in_parallel(n);
                }
                let r = reference(n);
                r.as_hash().unwrap_or_else(|| keccak256(r.as_slice()))
            }
        }
    }

    /// The rows this trie must write so that its rows are the trie again, and the rows to delete.
    /// Changes nothing: [`Self::finish`] does, after the rows are committed.
    pub fn collect(&mut self, out: &mut Flush) {
        self.root();
        let mut written = BTreeSet::new();
        if let Some(r) = self.root.as_mut().filter(|r| r.dirty) {
            collect_node(
                Arc::make_mut(r),
                &mut Nibbles::default(),
                &self.w,
                &mut written,
                out,
            );
        }
        for p in &self.w.touched {
            if !written.contains(p) {
                // delete both layouts: writes use packed keys, a leftover
                // legacy row at the same position must not survive
                out.del
                    .push(crate::pathpack::pack_key_nibs(&self.w.prefix, p));
                out.del.push(crate::pathpack::legacy_key(&self.w.prefix, p));
            }
        }
    }

    /// The rows are committed: nothing is dirty, and clean nodes at [`PRUNE_DEPTH`] or below are
    /// stubs again.
    pub fn finish(&mut self, prune_depth: usize) {
        self.finish_with(prune_depth, true);
    }

    /// [`Self::finish`], and `full: false` settles only the nodes that changed: a clean node was
    /// settled by an earlier call, so nothing in its subtree is dirty. Clean nodes a read expanded
    /// stay until the next full call; they are memory, never a root.
    /// Returns the nodes it visited.
    pub fn finish_with(&mut self, prune_depth: usize, full: bool) -> usize {
        self.w.touched.clear();
        self.w.loads = 0;
        self.w.loaded_nodes = 0;
        self.root.as_mut().map(Arc::make_mut).map_or(0, |r| {
            settle(r, 0, prune_depth, full, self.w.cache.as_deref())
        })
    }
}

impl Trie {
    /// [`Self::finish_with`], keeping in memory the nodes on the paths to `keep` (sorted hashed
    /// keys) and the children of those nodes: a diff on those keys applied again after the finish
    /// (a held `--sync.overlap` root) walks them without reading a row back. Every node is
    /// still clean afterwards; the others are pruned as usual.
    pub fn finish_keeping(&mut self, prune_depth: usize, full: bool, keep: &[B256]) -> usize {
        self.w.touched.clear();
        self.w.loads = 0;
        self.w.loaded_nodes = 0;
        self.root.as_mut().map(Arc::make_mut).map_or(0, |r| {
            settle_keep(r, 0, prune_depth, full, keep, self.w.cache.as_deref())
        })
    }
}

/// The nibble of `k` at `depth` (0 is the high nibble of the first byte).
fn key_nib(k: &B256, depth: usize) -> u8 {
    let b = k[depth / 2];
    if depth.is_multiple_of(2) {
        b >> 4
    } else {
        b & 0x0f
    }
}

/// The keys of the sorted `keep` (all sharing the first `depth` nibbles) that go on with `p`.
fn keys_on<'a>(keep: &'a [B256], depth: usize, p: &[u8]) -> &'a [B256] {
    let cmp = |k: &B256| {
        (0..p.len())
            .map(|j| key_nib(k, depth + j).cmp(&p[j]))
            .find(|o| o.is_ne())
            .unwrap_or(std::cmp::Ordering::Equal)
    };
    let lo = keep.partition_point(|k| cmp(k).is_lt());
    let hi = keep.partition_point(|k| cmp(k).is_le());
    &keep[lo..hi]
}

/// [`settle`] that leaves expanded the nodes on the paths to `keep` (whose keys all start with
/// the node's `depth` nibbles) and their children.
fn settle_keep(
    n: &mut Node,
    depth: usize,
    prune: usize,
    full: bool,
    keep: &[B256],
    nc: Option<&NodeCache>,
) -> usize {
    if keep.is_empty() {
        return settle(n, depth, prune, full, nc);
    }
    n.dirty = false;
    1 + match &mut n.kind {
        Kind::Ext(p, c) => {
            let k = keys_on(keep, depth, &p.to_vec());
            keep_child(c, depth + p.len(), prune, full, k, nc)
        }
        Kind::Branch(c) => c
            .iter_mut()
            .enumerate()
            .filter_map(|(i, ch)| ch.as_mut().map(|ch| (i, ch)))
            .map(|(i, ch)| {
                let k = keys_on(keep, depth, &[u8::try_from(i).unwrap_or(0)]);
                keep_child(ch, depth + 1, prune, full, k, nc)
            })
            .sum(),
        Kind::Leaf(..) | Kind::Stub => 0,
    }
}

/// A child of a node on a kept path: never a stub again here (removing a kept key may merge it
/// into its parent), its own children pruned unless they are on a kept path.
fn keep_child(
    c: &mut Arc<Node>,
    depth: usize,
    prune: usize,
    full: bool,
    keep: &[B256],
    nc: Option<&NodeCache>,
) -> usize {
    if matches!(c.kind, Kind::Stub) || (!full && !c.dirty) {
        return 0;
    }
    settle_keep(Arc::make_mut(c), depth, prune, full, keep, nc)
}

/// Nodes in memory under and including `n` (stubs included).
fn node_count(n: &Node) -> usize {
    1 + match &n.kind {
        Kind::Ext(_, c) => node_count(c),
        Kind::Branch(c) => c.iter().flatten().map(|c| node_count(c)).sum(),
        Kind::Leaf(..) | Kind::Stub => 0,
    }
}

fn collect_node(
    n: &mut Node,
    pos: &mut Nibbles,
    w: &Walk,
    written: &mut BTreeSet<Vec<u8>>,
    out: &mut Flush,
) {
    if !n.dirty {
        return;
    }
    match &mut n.kind {
        Kind::Ext(p, c) => {
            let at = pos.len();
            pos.extend(p);
            if c.dirty {
                collect_node(Arc::make_mut(c), pos, w, written, out);
            }
            pos.truncate(at);
        }
        Kind::Branch(c) => {
            for (i, ch) in c.iter_mut().enumerate() {
                if let Some(ch) = ch {
                    let at = pos.len();
                    pos.push(u8::try_from(i).unwrap_or(0));
                    if ch.dirty {
                        collect_node(Arc::make_mut(ch), pos, w, written, out);
                    }
                    pos.truncate(at);
                }
            }
        }
        Kind::Leaf(..) | Kind::Stub => {}
    }
    if n.rlp.as_ref().is_some_and(RlpNode::is_hash) {
        let bytes = n.row.take().unwrap_or_else(|| encode(n));
        out.put.push((w.key(pos), bytes));
        out.del.push(w.legacy_key(pos));
        written.insert(pos.to_vec());
    }
}

/// Returns the nodes visited.
fn settle(n: &mut Node, depth: usize, prune: usize, full: bool, nc: Option<&NodeCache>) -> usize {
    n.dirty = false;
    1 + match &mut n.kind {
        Kind::Ext(p, c) => settle_child(c, depth + p.len(), prune, full, nc),
        Kind::Branch(c) => c
            .iter_mut()
            .flatten()
            .map(|ch| settle_child(ch, depth + 1, prune, full, nc))
            .sum(),
        Kind::Leaf(..) | Kind::Stub => 0,
    }
}

fn settle_child(
    c: &mut Arc<Node>,
    depth: usize,
    prune: usize,
    full: bool,
    nc: Option<&NodeCache>,
) -> usize {
    if matches!(c.kind, Kind::Stub) || (!full && !c.dirty) {
        return 0;
    }
    let changed = c.dirty;
    let c = Arc::make_mut(c);
    let v = settle(c, depth, prune, full, nc);
    if depth >= prune {
        if let Some(h) = c.rlp.as_ref().and_then(RlpNode::as_hash) {
            // its row is committed and its children are stubs or inline: keep the decoded form
            // for the next block that reads it, as a load would have filed it
            if let Some(nc) = nc.filter(|_| changed) {
                nc.put(h, c);
            }
            c.kind = Kind::Stub;
        }
    }
    v
}

/// What [`StateTrie::apply`] overwrote: put it back with [`StateTrie::undo`].
#[derive(Default)]
pub struct Undo {
    leaves: Vec<(B256, Option<Vec<u8>>)>,
    slots: Vec<(B256, B256, Option<Vec<u8>>)>,
    tries: Vec<(B256, Option<Trie>)>,
    opaque: Vec<(B256, B256)>,
    wiped: Vec<B256>,
}

/// The account trie and the storage trie of each account with storage (keyed by `keccak(address)`).
#[derive(Default)]
pub struct StateTrie {
    accounts: Trie,
    storage: HashMap<B256, Trie>,
    /// Accounts whose storage is not held, only its root (keyed by `keccak(address)`): a pruned
    /// state, for tests. Their storage root is that root until a diff writes one of their slots,
    /// which this trie cannot do (the root is then wrong and the header check says so).
    opaque: HashMap<B256, B256>,
    /// Persisted: the rows. The storage tries in `storage` are those a diff touched since the last
    /// flush; the others are not in memory and their root is the one in the account's leaf.
    rows: Option<Arc<dyn NodeRows>>,
    /// Persisted: accounts deleted since the last flush, whose storage rows go.
    wiped: BTreeSet<B256>,
    /// Persisted: nodes at this depth or below go back to stubs at a flush.
    prune_depth: usize,
    /// Flushes finished: every [`FULL_SETTLE_EVERY`]th walks the whole account trie, the others
    /// only what changed.
    finishes: u64,
    /// Persisted: storage tries kept after a flush, with their bytes (an upper bound), the flush
    /// that wrote them last and the bytes of their last full walk; a diff takes one back only when
    /// its root is the account's storage root.
    hot: HashMap<B256, (Trie, usize, u64, usize)>,
    /// The sum of the bytes in `hot`, kept as entries go in and out.
    hot_bytes: usize,
    /// Bytes `hot` may hold; 0 keeps no storage trie across a flush.
    hot_cap: usize,
    /// Decoded nodes kept across flushes; `None` reads every node from its row.
    nodes: Option<Arc<NodeCache>>,
    /// Bytes and walked bytes of the kept tries a diff took back since the last flush.
    taken: HashMap<B256, (usize, usize)>,
    /// Storage-trie nodes the last [`Self::finish`] visited.
    settled: usize,
    /// Storage-trie rows loaded by the diffs of the last [`Self::finish`].
    loads: usize,
    /// Kept tries a diff took back (all time).
    hot_hits: u64,
    /// Kept tries dropped to get back under the bound (all time).
    hot_evictions: u64,
}

/// [`StateTrie::trie_cache_stats`]: the kept storage tries and their bytes now, the tries a diff
/// took back and the tries dropped for the bound (all time), and the rows the last flush loaded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrieCacheStats {
    pub tries: usize,
    pub bytes: usize,
    pub hits: u64,
    pub evictions: u64,
    pub loads: usize,
}

/// Estimated bytes of one node in memory (the struct plus a leaf value or an RLP).
const NODE_BYTES: usize = std::mem::size_of::<Node>() + 64;

/// A full prune walk of the account trie every this many flushes.
const FULL_SETTLE_EVERY: u64 = 256;

fn slot_value(v: U256) -> Option<Vec<u8>> {
    (!v.is_zero()).then(|| alloy_rlp::encode(v))
}

impl StateTrie {
    /// The trie of a flat state: every account, with its storage root taken from its slots.
    pub fn from_flat(flat: &impl crate::FlatRead) -> Self {
        Self::from_flat_pruned(flat, &BTreeMap::new())
    }

    /// [`Self::from_flat`] with the storage root of the `opaque` accounts given instead of their slots.
    pub fn from_flat_pruned(flat: &impl crate::FlatRead, opaque: &BTreeMap<Address, B256>) -> Self {
        let mut t = Self {
            opaque: opaque.iter().map(|(a, r)| (keccak256(a), *r)).collect(),
            ..Self::default()
        };
        for (ha, acc) in flat.hashed_accounts() {
            let slots: BTreeMap<_, _> = flat.hashed_slots(ha).collect();
            let mut acc = acc;
            for (hs, v) in slots {
                t.set_slot(ha, hs, v, EMPTY, false);
            }
            acc.storage_root = t.storage_root(ha, EMPTY);
            t.accounts.set(ha, Some(acc.rlp()));
        }
        t
    }

    /// The persisted trie whose state root is `root`, over `rows`: nothing is loaded yet.
    pub fn persisted(rows: Arc<dyn NodeRows>, root: B256) -> Self {
        let rows: Arc<dyn NodeRows> = Arc::new(Prefetched::new(rows));
        Self {
            accounts: Trie::persisted(rows.clone(), vec![ACCOUNT_PREFIX], root),
            rows: Some(rows),
            prune_depth: PRUNE_DEPTH,
            ..Self::default()
        }
    }

    /// Prunes at `depth` instead of [`PRUNE_DEPTH`] (a test makes every node but the root a stub).
    pub fn with_prune_depth(mut self, depth: usize) -> Self {
        self.prune_depth = depth;
        self
    }

    /// Keeps the storage tries a flush wrote in memory, up to about `bytes` (0: none).
    pub fn with_trie_cache(mut self, bytes: usize) -> Self {
        self.hot_cap = bytes;
        // decoded nodes of every trie: an eighth of the bound, on top of it
        self.nodes = (bytes >= 8 * NODE_BYTES).then(|| Arc::new(NodeCache::new(bytes / 8)));
        self.accounts.w.cache.clone_from(&self.nodes);
        self
    }

    /// The kept-trie byte cap, leaving the decoded-node cache from [`Self::with_trie_cache`] as it is.
    pub fn with_kept_cap(mut self, bytes: usize) -> Self {
        self.hot_cap = bytes;
        self
    }

    /// The decoded-node cache, when [`Self::with_trie_cache`] gave one.
    pub fn node_cache(&self) -> Option<&Arc<NodeCache>> {
        self.nodes.as_ref()
    }

    /// Storage tries kept across flushes, and their bytes: an upper bound of what they hold.
    pub fn trie_cache(&self) -> (usize, usize) {
        (self.hot.len(), self.hot_bytes)
    }

    /// Hashed accounts of the kept storage tries, most recently written first, at most `max`.
    pub fn kept_tries(&self, max: usize) -> Vec<B256> {
        let mut v: Vec<_> = self
            .hot
            .iter()
            .map(|(ha, e)| (e.2, std::cmp::Reverse(e.1), *ha))
            .collect();
        v.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        v.truncate(max);
        v.into_iter().map(|(_, _, ha)| ha).collect()
    }

    /// Loads the storage trie of `ha` into the kept-trie cache when the account leaf names one
    /// and the bytes already held plus this trie fit the bound. The account trie and its root are
    /// not rewritten. A missing row, an empty storage root, a trie that does not fit with what is
    /// already held, or a walk that passes `deadline` is skipped.
    pub fn preload_kept(&mut self, ha: B256, deadline: std::time::Instant) -> bool {
        if self.hot_cap == 0
            || self.rows.is_none()
            || self.hot.contains_key(&ha)
            || self.storage.contains_key(&ha)
        {
            return false;
        }
        let Some(storage_root) = self.leaf_storage_root(ha) else {
            return false;
        };
        if storage_root == EMPTY {
            return false;
        }
        let Some(rows) = self.rows.clone() else {
            return false;
        };
        let mut t = Trie::persisted(
            rows,
            [&[STORAGE_PREFIX][..], ha.as_slice()].concat(),
            storage_root,
        )
        .with_node_cache(self.nodes.clone());
        // Room left, not the whole cap: a trie that fits the cap alone can still overflow what
        // is already held, and the walk stops before that trie is fully loaded.
        let budget = self.hot_cap.saturating_sub(self.hot_bytes) / NODE_BYTES;
        if !t.load_all(budget, deadline) || t.failed() {
            return false;
        }
        let bytes = t.mem_bytes();
        if bytes == 0 || self.hot_bytes.saturating_add(bytes) > self.hot_cap {
            return false;
        }
        self.hot_bytes += bytes;
        self.hot.insert(ha, (t, bytes, self.finishes, bytes));
        self.hot.contains_key(&ha)
    }

    /// The kept-trie cache at a glance, for the metrics and the slow-block line.
    pub fn trie_cache_stats(&self) -> TrieCacheStats {
        TrieCacheStats {
            tries: self.hot.len(),
            bytes: self.hot_bytes,
            hits: self.hot_hits,
            evictions: self.hot_evictions,
            loads: self.loads,
        }
    }

    /// Takes a kept trie out of `hot`, and its bytes off the running total.
    fn hot_take(&mut self, ha: &B256) -> Option<(Trie, usize, u64, usize)> {
        let h = self.hot.remove(ha)?;
        self.hot_bytes -= h.1;
        Some(h)
    }

    /// The bytes of the kept storage tries summed entry by entry: what [`Self::trie_cache`]
    /// keeps as a running total (for tests and checks).
    pub fn trie_cache_summed(&self) -> usize {
        self.hot.values().map(|h| h.1).sum()
    }

    /// The bytes the kept storage tries hold, by a full walk of each (for tests and checks).
    pub fn trie_cache_walked(&self) -> usize {
        self.hot.values().map(|h| h.0.mem_bytes()).sum()
    }

    /// Storage-trie rows the diffs before the last [`Self::finish`] loaded.
    pub fn last_loads(&self) -> usize {
        self.loads
    }

    /// Storage-trie nodes the last flush visited: the work of [`Self::finish`] beyond the account
    /// trie.
    pub fn last_settled(&self) -> usize {
        self.settled
    }

    /// Persisted trie rows are used.
    pub fn is_persisted(&self) -> bool {
        self.rows.is_some()
    }

    /// The persisted rows of this trie, if any.
    pub fn rows(&self) -> Option<Arc<dyn NodeRows>> {
        self.rows.clone()
    }

    /// A node row was missing or wrong while a walk loaded it: roots are not to be trusted.
    pub fn failed(&self) -> bool {
        self.accounts.failed() || self.storage.values().any(Trie::failed)
    }

    /// Sets a slot; returns its hashed key and the leaf it replaced. `base` is the storage root of
    /// the account before this change (a persisted trie starts from it).
    /// A copy of this trie for roots that are not kept: it shares the nodes of the account trie
    /// and of every storage trie held, and a change copies only the nodes on its path. Applying a
    /// diff to it and dropping it leaves this trie as it was, with its hashes, and costs no undo
    /// Its flush state is empty: never commit from it.
    pub fn scratch(&self) -> Self {
        Self {
            accounts: self.accounts.scratch(),
            storage: self
                .storage
                .iter()
                .map(|(ha, t)| (*ha, t.scratch()))
                .collect(),
            opaque: self.opaque.clone(),
            rows: self.rows.clone(),
            wiped: self.wiped.clone(),
            prune_depth: self.prune_depth,
            finishes: self.finishes,
            hot: self
                .hot
                .iter()
                .map(|(ha, (t, b, f, w))| (*ha, (t.scratch(), *b, *f, *w)))
                .collect(),
            hot_bytes: self.hot_bytes,
            hot_cap: self.hot_cap,
            nodes: self.nodes.clone(),
            taken: HashMap::new(),
            settled: 0,
            loads: 0,
            hot_hits: 0,
            hot_evictions: 0,
        }
    }

    fn set_slot(
        &mut self,
        ha: B256,
        hs: B256,
        v: U256,
        base: B256,
        record: bool,
    ) -> (B256, Option<Vec<u8>>) {
        let rows = self.rows.clone();
        let nodes = self.nodes.clone();
        let kept = match self.storage.contains_key(&ha) {
            true => None,
            // a kept trie is the account's storage only if their roots agree
            false => self.hot_take(&ha).filter(|h| !h.0.is_empty()).and_then(
                |(mut t, bytes, _, walked)| {
                    (t.root() == base).then(|| {
                        self.hot_hits += 1;
                        self.taken.insert(ha, (bytes, walked));
                        t
                    })
                },
            ),
        };
        let tr = self.storage.entry(ha).or_insert_with(|| {
            kept.unwrap_or_else(|| match rows {
                Some(r) => {
                    Trie::persisted(r, [&[STORAGE_PREFIX][..], ha.as_slice()].concat(), base)
                        .with_node_cache(nodes)
                }
                None => Trie::default(),
            })
        });
        // the prior value is for the undo only: a walk less a slot when none is kept
        let old = if record { tr.get(hs) } else { None };
        tr.set(hs, slot_value(v));
        (hs, old)
    }

    /// The roots of the storage tries of `accounts` that [`Self::storage_root`] would hash, computed on
    /// one scoped thread per chunk when at least two tries hold [`PARALLEL_SETS`] changed leaves
    /// together; empty when it is not worth it (the caller then hashes them one by one). Tries that are
    /// empty and not persisted are left to `storage_root`, which drops them.
    fn storage_roots_in_parallel(
        &mut self,
        accounts: impl Iterator<Item = B256>,
    ) -> HashMap<B256, B256> {
        let persisted = self.rows.is_some();
        let hot: Vec<B256> = accounts
            .filter(|ha| {
                self.storage
                    .get(ha)
                    .is_some_and(|t| persisted || !t.is_empty())
            })
            .collect();
        let sets: usize = hot
            .iter()
            .filter_map(|h| self.storage.get(h))
            .map(|t| t.sets)
            .sum();
        let cores = xone_primitives::cpus::cpus();
        let threads = cores.min(16).min(hot.len());
        if hot.len() < 2 || sets < PARALLEL_SETS || threads < 2 {
            return HashMap::new();
        }
        let mut tries: Vec<(B256, Trie)> = hot
            .iter()
            .filter_map(|h| self.storage.remove(h).map(|t| (*h, t)))
            .collect();
        let per = tries.len().div_ceil(threads);
        let out: Vec<(B256, B256)> = std::thread::scope(|s| {
            let hs: Vec<_> = tries
                .chunks_mut(per)
                .map(|chunk| {
                    s.spawn(move || {
                        chunk
                            .iter_mut()
                            .map(|(h, t)| (*h, t.root_with(usize::MAX)))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            hs.into_iter()
                .flat_map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect()
        });
        self.storage.extend(tries);
        out.into_iter().collect()
    }

    fn storage_root(&mut self, ha: B256, base: B256) -> B256 {
        let persisted = self.rows.is_some();
        match self.storage.get_mut(&ha) {
            None if persisted => base,
            None => self.opaque.get(&ha).copied().unwrap_or(EMPTY),
            // a persisted trie stays until the flush: its rows are deleted from it
            Some(t) if t.is_empty() && !persisted => {
                self.storage.remove(&ha);
                EMPTY
            }
            Some(t) => t.root(),
        }
    }

    /// Applies a diff (`accounts`: `None` deletes the account with its storage; `storage`: zero
    /// removes a slot) or a changeset, which has the same shape, and returns the new root. A slot of
    /// an account the diff deletes is skipped, a slot of an account that is not in the trie is not
    /// part of any root (as in [`crate::trie::flat_root`]).
    pub fn apply(
        &mut self,
        accounts: &BTreeMap<B256, Option<Account>>,
        storage: &BTreeMap<(B256, B256), U256>,
    ) -> (B256, Undo) {
        self.apply_with(accounts, storage, &std::collections::BTreeSet::new())
    }

    /// Like [`Self::apply`], with a set of accounts whose storage is wiped before the new
    /// slots are written (ADR-011, a recreation in the same block).
    pub fn apply_with(
        &mut self,
        accounts: &BTreeMap<B256, Option<Account>>,
        storage: &BTreeMap<(B256, B256), U256>,
        wiped: &std::collections::BTreeSet<B256>,
    ) -> (B256, Undo) {
        self.apply_inner(accounts, storage, wiped, true)
    }

    /// The root after [`Self::apply_with`], keeping no undo of the slots: for a [`Self::scratch`]
    /// copy that is dropped after, never for a trie that is undone or committed.
    pub fn root_after(
        &mut self,
        accounts: &BTreeMap<B256, Option<Account>>,
        storage: &BTreeMap<(B256, B256), U256>,
        wiped: &std::collections::BTreeSet<B256>,
    ) -> B256 {
        self.apply_inner(accounts, storage, wiped, false).0
    }

    /// [`Self::apply_with`] for a diff applied again whose paths [`Self::finish_keeping`] kept
    /// in memory. Same read path as [`Self::apply_with`]: a stub is loaded when the
    /// walk reaches it, not by probing every nibble prefix first.
    pub fn reapply_with(
        &mut self,
        accounts: &BTreeMap<B256, Option<Account>>,
        storage: &BTreeMap<(B256, B256), U256>,
        wiped: &std::collections::BTreeSet<B256>,
    ) -> (B256, Undo) {
        self.apply_inner(accounts, storage, wiped, true)
    }

    fn apply_inner(
        &mut self,
        accounts: &BTreeMap<B256, Option<Account>>,
        storage: &BTreeMap<(B256, B256), U256>,
        wiped: &std::collections::BTreeSet<B256>,
        record: bool,
    ) -> (B256, Undo) {
        // A node row exists only at a branch, an extension or a leaf. Warming every
        // nibble prefix reads rows that are not there (one seek each); on the disk
        // replay those misses were the apply. The walk loads a stub when it needs it.
        let mut undo = Undo::default();
        let mut touched: BTreeMap<B256, Option<Account>> = BTreeMap::new();
        for (a, _) in storage.keys() {
            touched.entry(*a).or_insert(None);
        }
        for (a, x) in accounts {
            touched.insert(*a, x.clone());
        }
        let mut pending: Vec<(B256, Account, Option<Vec<u8>>, B256)> = Vec::new();
        for (ha, new) in touched {
            let old = self.accounts.get(ha);
            let listed = accounts.contains_key(&ha);
            let old_acc: Option<Account> =
                old.as_deref().and_then(|o| alloy_rlp::decode_exact(o).ok());
            let base = old_acc.as_ref().map_or(EMPTY, |a| a.storage_root);
            let recreate = listed && new.is_some() && wiped.contains(&ha);
            if (listed && new.is_none()) || recreate {
                undo.tries.push((ha, self.storage.remove(&ha)));
                self.hot_take(&ha);
                if self.rows.is_some() && base != EMPTY && self.wiped.insert(ha) {
                    undo.wiped.push(ha);
                }
                if let Some(r) = self.opaque.remove(&ha) {
                    undo.opaque.push((ha, r));
                }
                if new.is_none() {
                    undo.leaves.push((ha, old));
                    self.accounts.set(ha, None);
                    continue;
                }
            }
            let base = if recreate { EMPTY } else { base };
            let acc = match (new, old_acc) {
                (Some(x), _) => x,
                (None, Some(o)) => o,
                (None, None) => continue,
            };
            for (&(_, hs), &v) in storage.range((ha, B256::ZERO)..=(ha, B256::repeat_byte(0xff))) {
                let (hs, was) = self.set_slot(ha, hs, v, base, record);
                if record {
                    undo.slots.push((ha, hs, was));
                }
            }
            pending.push((ha, acc, old, base));
        }
        // the storage roots of the touched accounts, on scoped threads when many leaves changed
        let roots = self.storage_roots_in_parallel(pending.iter().map(|p| p.0));
        for (ha, mut acc, old, base) in pending {
            acc.storage_root = match roots.get(&ha) {
                Some(r) => *r,
                None => self.storage_root(ha, base),
            };
            undo.leaves.push((ha, old));
            self.accounts.set(ha, Some(acc.rlp()));
        }
        (self.accounts.root(), undo)
    }

    pub fn root(&mut self) -> B256 {
        self.accounts.root()
    }

    /// The `eth_getProof` of `address` and its `slots` in this trie, whose root must be `root`:
    /// the nodes on each key's path, read from the trie itself (no state copy).
    pub fn proof(
        &mut self,
        root: B256,
        address: Address,
        slots: &[B256],
    ) -> Result<crate::trie::AccountProof, crate::rowproof::RowProofError> {
        use crate::rowproof::prove_from_rows;
        let ha = keccak256(address);
        let accounts = std::cell::RefCell::new(&mut self.accounts);
        let (account_proof, leaf) =
            prove_from_rows(root, ha, &|n| accounts.borrow_mut().node_at(n))?;
        let bad = |_| crate::rowproof::RowProofError::Decode(64);
        let account = leaf
            .map(|v| alloy_rlp::decode_exact::<Account>(&v).map_err(bad))
            .transpose()?;
        let storage_root = account.as_ref().map_or(EMPTY, |a| a.storage_root);
        // a persisted trie holds in memory only the storage tries a diff touched
        let mut cold = match &self.rows {
            Some(r) => Trie::persisted(
                r.clone(),
                [&[STORAGE_PREFIX][..], ha.as_slice()].concat(),
                storage_root,
            )
            .with_node_cache(self.nodes.clone()),
            None => Trie::default(),
        };
        let tr = std::cell::RefCell::new(self.storage.get_mut(&ha).unwrap_or(&mut cold));
        let mut storage = Vec::with_capacity(slots.len());
        for slot in slots {
            let (proof, leaf) = prove_from_rows(storage_root, keccak256(slot), &|n| {
                tr.borrow_mut().node_at(n)
            })?;
            // no leaf: an exclusion proof, the slot is zero
            let value = match leaf {
                Some(v) => alloy_rlp::decode_exact::<U256>(&v).map_err(bad)?,
                None => U256::ZERO,
            };
            storage.push((*slot, value, proof));
        }
        Ok(crate::trie::AccountProof {
            account,
            account_proof,
            storage_root,
            storage,
        })
    }

    /// The storage root in the account leaf of `ha`, which [`Self::apply`] computed.
    pub fn leaf_storage_root(&mut self, ha: B256) -> Option<B256> {
        let leaf = self.accounts.get(ha)?;
        alloy_rlp::decode_exact::<Account>(&leaf)
            .ok()
            .map(|a| a.storage_root)
    }

    /// Puts back what `apply` overwrote.
    pub fn undo(&mut self, u: Undo) -> B256 {
        self.opaque.extend(u.opaque);
        for ha in u.wiped {
            self.wiped.remove(&ha);
        }
        // the slots first: a recreation wrote them into a fresh trie, which the trie put back
        // below replaces; undone after it, they would clear slots of the restored trie
        let persisted = self.rows.is_some();
        for (ha, s, was) in u.slots.into_iter().rev() {
            if persisted && !self.storage.contains_key(&ha) {
                continue; // a persisted trie stays in the map until the flush
            }
            let tr = self.storage.entry(ha).or_default();
            tr.set(s, was);
            if tr.is_empty() && !persisted {
                self.storage.remove(&ha);
            }
        }
        for (ha, t) in u.tries {
            match t {
                Some(t) => self.storage.insert(ha, t),
                None => self.storage.remove(&ha),
            };
        }
        for (ha, was) in u.leaves.into_iter().rev() {
            self.accounts.set(ha, was);
        }
        self.accounts.root()
    }

    /// The rows that make the persisted trie's rows equal this trie (after a [`Self::apply`] or an
    /// [`Self::undo`] whose result is to be committed): the changed nodes, the nodes that went away,
    /// and the storage tries of deleted accounts. Changes nothing; see [`Self::finish`].
    pub fn collect(&mut self) -> Flush {
        let mut f = Flush::default();
        if self.rows.is_none() {
            return f;
        }
        self.accounts.collect(&mut f);
        for t in self.storage.values_mut() {
            t.collect(&mut f);
        }
        for ha in &self.wiped {
            f.del_prefix
                .push([&[STORAGE_PREFIX][..], ha.as_slice()].concat());
        }
        f
    }

    /// The rows of [`Self::collect`] are committed: the account trie below [`PRUNE_DEPTH`] goes back
    /// to stubs, and the storage tries are dropped or, with [`Self::with_trie_cache`], pruned the
    /// same way and kept within the bound.
    pub fn finish(&mut self) {
        self.finish_keeping(&[], &BTreeMap::new());
    }

    /// [`Self::finish`], keeping in memory the account-trie paths to `accounts` and, for each
    /// account in `slots`, its storage trie with the paths to those slots (all keys hashed and
    /// sorted): what a held diff on those keys walks when it is applied again. Kept
    /// storage tries stay in the working set, not in the bounded cache.
    pub fn finish_keeping(&mut self, accounts: &[B256], slots: &BTreeMap<B256, Vec<B256>>) {
        let Some(rows) = &self.rows else {
            return;
        };
        // the committed flush replaced or deleted rows: none warmed before it may be served
        rows.clear_warm();
        let full = self.finishes.is_multiple_of(FULL_SETTLE_EVERY);
        self.finishes += 1;
        self.accounts
            .finish_keeping(self.prune_depth, full, accounts);
        self.wiped.clear();
        self.settled = 0;
        self.loads = self.storage.values().map(|t| t.w.loads).sum();
        let taken = std::mem::take(&mut self.taken);
        let mut kept = Vec::new();
        for (ha, keys) in slots {
            if let Some(mut t) = self.storage.remove(ha) {
                if !t.failed() {
                    self.settled += t.finish_keeping(self.prune_depth, full, keys);
                    kept.push((*ha, t));
                }
            }
        }
        self.finish_storage(taken);
        self.storage.extend(kept);
    }

    /// The storage tries of [`Self::finish`] that no held diff keeps: dropped, or pruned and
    /// kept in the bounded cache.
    fn finish_storage(&mut self, taken: HashMap<B256, (usize, usize)>) {
        if self.hot_cap == 0 {
            self.storage.clear();
            return;
        }
        for (ha, mut t) in self.storage.drain() {
            if t.failed() || t.is_empty() {
                continue;
            }
            // Bytes, an upper bound: the earlier figure plus every node the diffs loaded and every
            // node the settle visits (a node a set created is dirty, so it is visited); freed nodes
            // are not taken off. Once that is twice the last full walk the trie is walked whole:
            // clean nodes below the prune depth go back to stubs and the bytes are counted again,
            // so the figure stays within twice the real size and a full walk costs no more than
            // the nodes added since the last one. A figure over the bound drops the trie without
            // a walk, so a trie near the bound is not walked whole at every flush.
            let (before, walked) = taken.get(&ha).copied().unwrap_or((0, 0));
            let loaded = t.w.loaded_nodes;
            let visited = t.finish_with(self.prune_depth, false);
            let mut bytes = before + (loaded + visited) * NODE_BYTES;
            let mut walked = walked;
            self.settled += visited;
            if bytes > walked.saturating_mul(2) {
                self.settled += t.finish_with(self.prune_depth, true);
                bytes = t.mem_bytes();
                walked = bytes;
            }
            // a trie larger than the whole bound would only push the others out and go itself
            if bytes <= self.hot_cap {
                self.hot_bytes += bytes;
                if let Some(old) = self.hot.insert(ha, (t, bytes, self.finishes, walked)) {
                    self.hot_bytes -= old.1;
                }
            }
        }
        if self.hot_bytes > self.hot_cap {
            // Down to 7/8 of the bound, so the sort below runs once per eighth of the bound
            // written, not at every flush once the cache is full.
            let low = self.hot_cap - self.hot_cap / 8;
            // least recently written first, the largest first among those
            let mut order: Vec<_> = self
                .hot
                .iter()
                .map(|(ha, h)| (h.2, std::cmp::Reverse(h.1), *ha))
                .collect();
            order.sort_unstable();
            for (_, _, ha) in order {
                if self.hot_bytes <= low {
                    break;
                }
                self.hot_take(&ha);
                self.hot_evictions += 1;
            }
        }
    }
}

#[cfg(test)]
mod lane_tests {
    use super::{set_multilane_keccak, Trie};
    use alloy_primitives::B256;

    struct LanesOff;
    impl Drop for LanesOff {
        fn drop(&mut self) {
            set_multilane_keccak(false);
        }
    }

    fn key_at(i: u8) -> B256 {
        let mut b = [0u8; 32];
        // the first nibble is the top four bits, so 0..15 land in different children of the root
        b[0] = i.wrapping_shl(4);
        b[31] = i;
        B256::from(b)
    }

    fn rooted(n: u8, value_len: usize, lanes: bool, parallel: bool) -> B256 {
        set_multilane_keccak(lanes);
        let mut t = Trie::default();
        for i in 0..n {
            t.set(key_at(i), Some(vec![i; value_len]));
        }
        if parallel {
            t.root_with(0)
        } else {
            t.root_with(usize::MAX)
        }
    }

    #[test]
    fn multilane_roots_match_the_scalar_path() {
        let _off = LanesOff;
        let before = xone_keccak::lane_batches();
        for n in [1u8, 2, 8, 16] {
            for len in [0usize, 8, 40, 200] {
                let scalar = rooted(n, len, false, false);
                let lanes = rooted(n, len, true, false);
                assert_eq!(scalar, lanes, "n {n} len {len}");
                let parallel = rooted(n, len, true, true);
                assert_eq!(scalar, parallel, "parallel n {n} len {len}");
            }
        }
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx2") {
            assert!(
                xone_keccak::lane_batches() > before,
                "a branch of 16 leaves did not take the four-lane path"
            );
        }
    }
}

#[cfg(test)]
mod branch_value_tests {
    use super::decode_node;

    /// Invariant 24: a branch node never carries a value (keys are 64 nibbles). `Kind::Branch` has no
    /// value slot, and a 17-item list whose last item is not empty does not decode.
    #[test]
    fn branch_with_a_value_is_refused() {
        let mut rlp = vec![0xc0 + 17]; // list of 17 one-byte items: 16 empty children, then the value
        rlp.extend([0x80; 16]);
        rlp.push(0x01);
        assert!(decode_node(&rlp, None).is_none());
    }
}

#[cfg(test)]
mod node_cache_tests {
    use super::*;

    /// At most two generations of `cap` nodes stay, the recently used ones last longest.
    #[test]
    fn node_cache_stays_within_its_bound_and_keeps_recent() {
        let c = NodeCache::new(4 * NODE_BYTES); // cap 2
        let n = node(Kind::Leaf(Nibbles::default(), vec![1]));
        let h = |i: u8| B256::from([i; 32]);
        for i in 0..50 {
            c.put(h(i), &n);
            assert!(c.len() <= 4, "{}", c.len());
        }
        assert!(c.get(&h(49)).is_some() && c.get(&h(0)).is_none());
        assert_eq!(c.hits(), 1);
    }

    /// A branch counts with its stubs: a cache of branches holds at most `2 * cap` nodes, not
    /// `2 * cap` entries of 17 nodes each.
    #[test]
    fn node_cache_counts_branch_stubs() {
        let c = NodeCache::new(40 * NODE_BYTES); // cap 20 nodes
        let stub = || node(Kind::Stub);
        let mut kids: [Option<Arc<Node>>; 16] = Default::default();
        kids[0] = Some(stub());
        kids[1] = Some(stub());
        let b = node(Kind::Branch(kids)); // 3 nodes
        assert_eq!(node_count(&b), 3);
        for i in 0..100u8 {
            c.put(B256::from([i; 32]), &b);
            assert!(c.weight() <= 40, "{}", c.weight());
        }
        assert!(c.len() <= 12 && c.get(&B256::from([99; 32])).is_some());
        // an entry larger than one generation is not kept
        let big = NodeCache::new(4 * NODE_BYTES); // cap 2
        big.put(B256::ZERO, &b);
        assert_eq!(big.len(), 0);
    }
}
