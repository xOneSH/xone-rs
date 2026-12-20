//! The trie node rows of `--state.disk`: `TrieNodes` as a [`NodeRows`], the writes of a [`Flush`],
//! and the rebuild of the rows from the flat tables in one streamed pass.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

use alloy_primitives::{b256, B256, U256};
use alloy_rlp::Decodable;
use alloy_trie::{nodes::RlpNode, Nibbles};
use xone_db::mdbx::{prefix_end, Env, MdbxError, Rd, Wr, T};
use xone_state::{
    mpt::{ACCOUNT_PREFIX, PRUNE_DEPTH, STORAGE_PREFIX},
    pathpack,
    rowbuild::{self, Row},
    Account, Flush, NodeRows, Trie,
};

use super::diskflat::DiskFlat;
use xone_state::FlatRead;

/// The root of an empty trie.
const EMPTY_ROOT_HASH: B256 =
    b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

type R<V> = Result<V, MdbxError>;

/// `Meta` row: the state root that the rows of `TrieNodes` are. Written in the transaction that
/// writes the rows; absent while a rebuild runs.
pub const TRIEROOT_KEY: &[u8] = b"trieroot";

/// Rows of a rebuild that are written in one transaction.
const CHUNK_ROWS: usize = 200_000;
const CHUNK_ACCOUNTS: usize = 100_000;
/// Slots of one account that a rebuild holds before it writes the rows and prunes.
const CHUNK_SLOTS: usize = 200_000;
static CHUNK_SLOTS_SET: AtomicUsize = AtomicUsize::new(0);

pub(super) fn chunk_slots() -> usize {
    match CHUNK_SLOTS_SET.load(Ordering::Relaxed) {
        0 => CHUNK_SLOTS,
        n => n,
    }
}

/// Sets the slots of one account a rebuild holds before it writes and prunes (tests; 0 restores).
#[doc(hidden)]
pub fn set_chunk_slots(n: usize) {
    CHUNK_SLOTS_SET.store(n, Ordering::Relaxed);
}

pub struct MdbxRows(pub Arc<Env>);

pub(crate) fn trienode(rd: &Rd<'_>, key: &[u8]) -> Option<Vec<u8>> {
    if let Some(v) = rd.get(T::TrieNodes, key).ok()? {
        return Some(v);
    }
    // packed lookup misses: try the legacy key of the same position (packed-path migration)
    let (prefix, nibs) = pathpack::unpack_packed(key)?;
    rd.get(T::TrieNodes, &pathpack::legacy_key(&prefix, &nibs))
        .ok()?
}

/// [`trienode`] with the row lent to `f` from its page, not copied: answers whether a row was found.
pub(crate) fn trienode_with(rd: &Rd<'_>, key: &[u8], f: &mut dyn FnMut(&[u8])) -> bool {
    if let Ok(Some(())) = rd.get_with(T::TrieNodes, key, &mut *f) {
        return true;
    }
    let Some((prefix, nibs)) = pathpack::unpack_packed(key) else {
        return false;
    };
    matches!(
        rd.get_with(T::TrieNodes, &pathpack::legacy_key(&prefix, &nibs), &mut *f),
        Ok(Some(()))
    )
}

impl NodeRows for MdbxRows {
    fn node_with(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> bool {
        self.0.read().is_ok_and(|rd| trienode_with(&rd, key, f))
    }

    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        trienode(&self.0.read().ok()?, key)
    }

    /// One read transaction for the batch: the rows are those of one committed state, and the
    /// cost of opening a transaction is paid once. A transaction that cannot open answers every
    /// key `None`, as `node` does.
    fn nodes(&self, keys: &[Vec<u8>]) -> Vec<Option<Vec<u8>>> {
        let Ok(rd) = self.0.read() else {
            return vec![None; keys.len()];
        };
        keys.iter().map(|k| trienode(&rd, k)).collect()
    }
}

/// Writes `f` into `tx`: the storage tries of deleted accounts, the rows of nodes that went away,
/// then the new rows.
pub fn write_flush(tx: &Wr, f: &Flush) -> R<()> {
    for p in &f.del_prefix {
        let end = prefix_end(p);
        loop {
            let rows = tx.range_limit(T::TrieNodes, p, end.as_deref(), 10_000)?;
            if rows.is_empty() {
                break;
            }
            for (k, _) in rows {
                tx.del(T::TrieNodes, &k)?;
            }
        }
    }
    for k in &f.del {
        tx.del(T::TrieNodes, k)?;
    }
    for (k, v) in &f.put {
        tx.put(T::TrieNodes, k, v)?;
    }
    Ok(())
}

/// Writes the rows of a rebuild: the deletions as [`write_flush`], then the new rows in key order,
/// the account trie and the storage tries apart. A rebuild goes through the accounts in key order,
/// so the storage rows of one commit lie above those of the one before and are appended (no page
/// search); rows that overlap are upserted, with the same result.
pub(super) fn write_sorted(tx: &Wr, f: &mut Flush) -> R<()> {
    for p in &f.del_prefix {
        let end = prefix_end(p);
        loop {
            let rows = tx.range_limit(T::TrieNodes, p, end.as_deref(), 10_000)?;
            if rows.is_empty() {
                break;
            }
            for (k, _) in rows {
                tx.del(T::TrieNodes, &k)?;
            }
        }
    }
    for k in &f.del {
        tx.del(T::TrieNodes, k)?;
    }
    // stable: of a key written twice the later row stays
    f.put.sort_by(|a, b| a.0.cmp(&b.0));
    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(f.put.len());
    for kv in std::mem::take(&mut f.put) {
        match rows.last_mut() {
            Some(last) if last.0 == kv.0 => *last = kv,
            _ => rows.push(kv),
        }
    }
    let split = rows.partition_point(|(k, _)| k.first() == Some(&ACCOUNT_PREFIX));
    let (accounts, storage) = rows.split_at(split);
    for part in [accounts, storage] {
        if !part.is_empty() {
            tx.put_ordered(T::TrieNodes, part.iter().map(|(k, v)| (k, v)))?;
        }
    }
    Ok(())
}

fn commit(env: &Env, f: &mut Flush) -> R<()> {
    let tx = env.write()?;
    write_sorted(&tx, f)?;
    tx.commit()?;
    *f = Flush::default();
    Ok(())
}

/// Meta row of a trie rebuild in progress: `source_root || cursor || accounts_root`.
const REBUILD_KEY: &[u8] = b"trierebuild";

fn rebuild_progress(env: &Env) -> R<Option<(B256, B256, B256)>> {
    let rd = env.read()?;
    let Some(v) = rd.get(T::Meta, REBUILD_KEY)? else {
        return Ok(None);
    };
    if v.len() != 96 {
        return Ok(None);
    }
    Ok(Some((
        B256::from_slice(&v[..32]),
        B256::from_slice(&v[32..64]),
        B256::from_slice(&v[64..96]),
    )))
}

fn put_rebuild_progress(tx: &Wr, source: B256, cursor: B256, accounts_root: B256) -> R<()> {
    let mut v = Vec::with_capacity(96);
    v.extend_from_slice(source.as_slice());
    v.extend_from_slice(cursor.as_slice());
    v.extend_from_slice(accounts_root.as_slice());
    tx.put(T::Meta, REBUILD_KEY, &v)
}

fn cancelled(flag: Option<&AtomicBool>) -> bool {
    flag.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// Meta: TrieNodes keys are packed nibble paths. Absent: legacy one-byte-per-nibble keys.
const TRIEPATHS_KEY: &[u8] = b"triepaths";
const TRIEPATHS_PACKED: u8 = 2;

/// Marks every `TrieNodes` row as packed, in `tx`: for a datadir whose rows this node wrote itself in
/// the packed layout (the snap download), so that [`migrate_packed_paths`] does not walk them.
pub fn mark_packed(tx: &Wr) -> R<()> {
    tx.put(T::Meta, TRIEPATHS_KEY, &[TRIEPATHS_PACKED])
}

/// Rewrites legacy one-byte-per-nibble `TrieNodes` keys to packed keys, once. The trie root is
/// unchanged. A datadir that already has the marker is left alone.
pub fn migrate_packed_paths(env: &Env) -> R<()> {
    let rd = env.read()?;
    if rd.get(T::Meta, TRIEPATHS_KEY)?.as_deref() == Some(&[TRIEPATHS_PACKED]) {
        return Ok(());
    }
    drop(rd);
    let mut from = Vec::new();
    loop {
        let tx = env.write()?;
        let rows = tx.range_limit(T::TrieNodes, &from, None, 4_096)?;
        if rows.is_empty() {
            tx.put(T::Meta, TRIEPATHS_KEY, &[TRIEPATHS_PACKED])?;
            tx.commit()?;
            break;
        }
        let last = rows.last().map(|(k, _)| k.clone()).unwrap_or(Vec::new());
        for (k, v) in rows {
            if pathpack::is_packed(&k) {
                continue;
            }
            let Some((prefix, nibs)) = pathpack::unpack_legacy(&k) else {
                continue;
            };
            let nk = pathpack::pack_key_nibs(&prefix, &nibs);
            if nk != k {
                tx.del(T::TrieNodes, &k)?;
                if tx.get(T::TrieNodes, &nk)?.is_none() {
                    tx.put(T::TrieNodes, &nk, &v)?;
                }
            }
        }
        tx.commit()?;
        from = [last.as_slice(), &[0]].concat();
        if from.is_empty() {
            break;
        }
    }
    Ok(())
}

/// Rebuilds `TrieNodes` from the flat tables behind `flat` and returns the state root. The marker is
/// not written here: the caller checks the root against the header, then writes it.
///
/// Progress is checkpointed with the source root and the last finished account. A kill or
/// cancel leaves that checkpoint; a later call with the same `source_root` continues after it, and
/// a different source root discards the stale rows. Memory is bounded: the trie is written and
/// pruned every [`CHUNK_ACCOUNTS`] accounts, and a storage trie every [`CHUNK_SLOTS`] slots.
pub fn rebuild(env: &Arc<Env>, flat: &DiskFlat, source_root: B256) -> R<B256> {
    // an interrupted serial rebuild left a checkpoint for this root: go on from it
    match rebuild_progress(env)? {
        Some((src, cur, _)) if src == source_root && cur != B256::ZERO => {
            rebuild_cancellable(env, flat, source_root, None)
        }
        _ => rebuild_parallel(env, workers()),
    }
}

/// Threads of [`rebuild_parallel`]: the cores less one for the writer, at most 10 (the writer is one
/// MDBX transaction at a time, more hashers than it can drain only hold memory).
pub fn workers() -> usize {
    xone_primitives::cpus::cpus().saturating_sub(1).clamp(1, 10)
}

/// Key prefix bits that split the hashed key space into the tasks of [`rebuild_parallel`]: 4,096
/// ranges of about 600 accounts each on a mainnet-sized state.
const TASK_BITS: u32 = 12;
/// Finished tasks a worker may run ahead of the one the writer is at (memory: each holds its rows,
/// a few MB): enough that a slow task or a slow commit does not idle the others.
const WINDOW: usize = 128;

/// One task of [`rebuild_parallel_with`]: the accounts of a key range, or one part of the storage
/// trie of a large account (the node at the `depth`-nibble position `part`).
enum Task {
    Range(Vec<u8>, Option<Vec<u8>>),
    Part { ha: B256, part: usize, depth: usize },
}

/// What one task gives the writer.
enum Built {
    /// The accounts of the key range, ascending, with the storage root recomputed from their slots,
    /// and the storage trie rows of those accounts.
    Range {
        accounts: Vec<(B256, Account)>,
        rows: Flush,
    },
    /// The node of a part and the rows under it; the last part also carries the account.
    Part {
        node: Option<RlpNode>,
        rows: Vec<Row>,
        account: Option<Account>,
    },
}

/// The first key of task `i` and the end of its range (`None` for the last).
fn task_range(i: usize) -> (Vec<u8>, Option<Vec<u8>>) {
    let shift = 16 - TASK_BITS;
    let at = |i: usize| {
        let v = u16::try_from(i << shift).unwrap_or(u16::MAX);
        v.to_be_bytes().to_vec()
    };
    let lo = if i == 0 { Vec::new() } else { at(i) };
    let hi = (i + 1 < (1usize << TASK_BITS)).then(|| at(i + 1));
    (lo, hi)
}

/// The tasks of a rebuild: the key ranges, with each large account (and its number of part nibbles)
/// cut out of its range and given as its parts, in key order.
fn tasks(large: &BTreeMap<B256, usize>) -> Vec<Task> {
    let mut out = Vec::new();
    let mut large = large.iter().peekable();
    for i in 0..(1usize << TASK_BITS) {
        let (mut lo, hi) = task_range(i);
        while let Some((ha, depth)) =
            large.next_if(|(ha, _)| hi.as_deref().is_none_or(|h| ha.as_slice() < h))
        {
            out.push(Task::Range(lo, Some(ha.to_vec())));
            for part in 0..(1usize << (4 * depth)) {
                out.push(Task::Part {
                    ha: *ha,
                    part,
                    depth: *depth,
                });
            }
            // the first key above `ha`
            lo = [ha.as_slice(), &[0]].concat();
        }
        out.push(Task::Range(lo, hi));
    }
    out
}

/// The `depth` nibbles of `part`, most significant first.
pub(crate) fn part_nibbles(part: usize, depth: usize) -> Nibbles {
    Nibbles::from_nibbles(
        (0..depth)
            .rev()
            .map(|i| u8::try_from((part >> (4 * i)) & 0xf).unwrap_or(0))
            .collect::<Vec<u8>>(),
    )
}

fn storage_prefix(ha: &B256) -> Vec<u8> {
    [&[STORAGE_PREFIX][..], ha.as_slice()].concat()
}

/// The leaf of a stored slot, `None` for a zero (absent) slot.
fn slot_leaf(k: &[u8], v: &[u8]) -> R<Option<(Nibbles, Vec<u8>)>> {
    if v.len() > 32 {
        return Err(MdbxError::corrupted());
    }
    let value = U256::from_be_slice(v);
    if value.is_zero() {
        return Ok(None);
    }
    let hs = B256::try_from(k.get(32..).ok_or(MdbxError::corrupted())?)
        .map_err(|_| MdbxError::corrupted())?;
    Ok(Some((Nibbles::unpack(hs), alloy_rlp::encode(value))))
}

/// Builds the node of one part of the storage trie of `ha`: the slots whose first `depth` nibbles
/// are `part`, read in one read transaction.
fn build_part(env: &Arc<Env>, ha: &B256, part: usize, depth: usize) -> R<Built> {
    let at = part_nibbles(part, depth);
    let bound = |p: usize| [ha.as_slice(), &part_nibbles(p, depth).pack()].concat();
    let mut from = bound(part);
    let end = if part + 1 < (1usize << (4 * depth)) {
        Some(bound(part + 1))
    } else {
        prefix_end(ha.as_slice())
    };
    let rd = env.read()?;
    let mut leaves = Vec::new();
    loop {
        let page = rd.range_limit(T::HashedStorages, &from, end.as_deref(), SLOT_PAGE)?;
        let last = page.len() == SLOT_PAGE;
        if let Some((k, _)) = page.last() {
            from = [k.as_slice(), &[0]].concat();
        }
        for (k, v) in &page {
            leaves.extend(slot_leaf(k, v)?);
        }
        if !last {
            break;
        }
    }
    let mut rows = Vec::new();
    let node = rowbuild::subtrie_rows(&storage_prefix(ha), &at, &leaves, &mut rows);
    let account = if part + 1 == 1usize << (4 * depth) {
        let v = rd
            .get(T::HashedAccounts, ha.as_slice())?
            .ok_or_else(MdbxError::corrupted)?;
        Some(Account::decode(&mut v.as_slice()).map_err(|_| MdbxError::corrupted())?)
    } else {
        None
    };
    Ok(Built::Part {
        node,
        rows,
        account,
    })
}

/// Joins the nodes of the parts of a large account (`depth` nibbles, in order) into its storage
/// trie: the branches above the parts, their rows pushed to `out`, and the root. `None` when a
/// position above the parts is not a branch (fewer than two of its children hold slots): the parts
/// are then not nodes of the trie, and the account is built whole.
pub(crate) fn join_parts(
    ha: &B256,
    mut level: Vec<Option<RlpNode>>,
    depth: usize,
    out: &mut Vec<Row>,
) -> Option<B256> {
    let prefix = storage_prefix(ha);
    for d in (0..depth).rev() {
        let mut up = Vec::with_capacity(level.len() / 16);
        for (q, c) in level.chunks(16).enumerate() {
            if c.iter().all(Option::is_none) {
                up.push(None);
                continue;
            }
            let refs: [Option<RlpNode>; 16] = std::array::from_fn(|i| c.get(i).cloned().flatten());
            up.push(Some(rowbuild::branch_rows(
                &prefix,
                &part_nibbles(q, d),
                &refs,
                out,
            )?));
        }
        level = up;
    }
    out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Some(rowbuild::root_of(level.first().cloned().flatten().as_ref()))
}

/// Builds the storage tries of the accounts in `[lo, hi)`: one read transaction, the accounts and
/// their slots scanned together in key order. An account of at most [`CHUNK_SLOTS`] slots is built
/// in one pass ([`rowbuild`]); a larger one that is not built in parts by inserts, writing
/// its rows as it goes and pruning, so that one huge contract does not sit in memory whole.
fn build_task(
    env: &Arc<Env>,
    rows: &Arc<dyn NodeRows>,
    lo: &[u8],
    hi: Option<&[u8]>,
    pre: Option<&Prebuilt>,
) -> R<Built> {
    let rd = env.read()?;
    let accounts = rd.range(T::HashedAccounts, lo, hi)?;
    let mut out_accounts = Vec::with_capacity(accounts.len());
    let mut out_rows = Flush::default();
    for (k, v) in accounts {
        let ha = B256::try_from(k.as_slice()).map_err(|_| MdbxError::corrupted())?;
        let mut acc = Account::decode(&mut v.as_slice()).map_err(|_| MdbxError::corrupted())?;
        acc.storage_root = match (pre, pre.and_then(|p| p.roots.get(&ha))) {
            // built while the slots downloaded: its rows are in the table
            (_, Some(root)) => *root,
            // the table keeps prebuilt rows: whatever else this account has there goes first
            (Some(_), None) => {
                out_rows.del_prefix.push(storage_prefix(&ha));
                build_storage(env, &rd, rows, &ha, &mut out_rows)?
            }
            (None, None) => build_storage(env, &rd, rows, &ha, &mut out_rows)?,
        };
        out_accounts.push((ha, acc));
    }
    Ok(Built::Range {
        accounts: out_accounts,
        rows: out_rows,
    })
}

/// The storage trie of `ha` from its slots: its rows into `out` and its root. Up to [`CHUNK_SLOTS`]
/// slots in one pass; past that by inserts into a [`Trie`] that writes and prunes every
/// [`CHUNK_SLOTS`].
fn build_storage(
    env: &Arc<Env>,
    rd: &Rd<'_>,
    rows: &Arc<dyn NodeRows>,
    ha: &B256,
    out: &mut Flush,
) -> R<B256> {
    let mut from = ha.to_vec();
    let end = prefix_end(ha.as_slice());
    let mut leaves: Vec<(Nibbles, Vec<u8>)> = Vec::new();
    let mut trie: Option<Trie> = None;
    let mut n = 0usize;
    loop {
        let page = rd.range_limit(T::HashedStorages, &from, end.as_deref(), SLOT_PAGE)?;
        let last = page.len() == SLOT_PAGE;
        if let Some((k, _)) = page.last() {
            from = [k.as_slice(), &[0]].concat();
        }
        for (k, v) in &page {
            let Some(leaf) = slot_leaf(k, v)? else {
                continue;
            };
            if trie.is_none() && leaves.len() < chunk_slots() {
                leaves.push(leaf);
                continue;
            }
            let st = trie.get_or_insert_with(|| {
                Trie::persisted(rows.clone(), storage_prefix(ha), EMPTY_ROOT_HASH)
            });
            for (key, value) in leaves.drain(..).chain(std::iter::once(leaf)) {
                st.set(B256::from_slice(&key.pack()), Some(value));
                n += 1;
                if n.is_multiple_of(chunk_slots()) {
                    st.collect(out);
                    commit(env, out)?;
                    st.finish(PRUNE_DEPTH);
                }
            }
        }
        if !last {
            break;
        }
    }
    Ok(match trie {
        Some(mut st) => {
            let root = st.root();
            st.collect(out);
            root
        }
        None => {
            let mut built = Vec::new();
            let r = rowbuild::subtrie_rows(
                &storage_prefix(ha),
                &Nibbles::default(),
                &leaves,
                &mut built,
            );
            out.put.extend(built);
            rowbuild::root_of(r.as_ref())
        }
    })
}

/// Every account as stored, in key order.
fn stored_accounts(env: &Env) -> R<Vec<(B256, Account)>> {
    let rd = env.read()?;
    let mut out = Vec::new();
    let mut from = Vec::new();
    loop {
        let page = rd.range_limit(T::HashedAccounts, &from, None, 65_536)?;
        let last = page.len() == 65_536;
        if let Some((k, _)) = page.last() {
            from = [k.as_slice(), &[0]].concat();
        }
        for (k, v) in page {
            let ha = B256::try_from(k.as_slice()).map_err(|_| MdbxError::corrupted())?;
            let a = Account::decode(&mut v.as_slice()).map_err(|_| MdbxError::corrupted())?;
            out.push((ha, a));
        }
        if !last {
            return Ok(out);
        }
    }
}

/// The leaves of the account trie.
fn account_leaves(accounts: &[(B256, Account)]) -> Vec<(Nibbles, Vec<u8>)> {
    accounts
        .iter()
        .map(|(h, a)| (Nibbles::unpack(h), a.rlp()))
        .collect()
}

/// Slot rows read per page of an account's storage.
const SLOT_PAGE: usize = 8_192;

/// [`rebuild`] on `workers` threads: the key space is cut into [`TASK_BITS`]-bit ranges, each worker
/// builds the storage tries of the accounts in a range, and the writer takes the finished ranges in
/// key order, writes their rows and builds the account trie over the accounts as they come. Every
/// row and the root are those of the serial rebuild: a node's reference depends on its subtree only.
/// No checkpoint: a stop leaves no marker, and the next start builds again from the beginning.
pub fn rebuild_parallel(env: &Arc<Env>, workers: usize) -> R<B256> {
    rebuild_parallel_with(env, workers, &BTreeMap::new(), None)
}

/// Storage tries built before the verify step ([`super::prebuild`]): each account's
/// storage root; their rows are in `TrieNodes` already.
pub struct Prebuilt {
    pub roots: std::collections::HashMap<B256, B256>,
}

/// [`rebuild_parallel`], with the storage tries of the `large` accounts built in parts on several
/// threads: an account and the number of leading nibbles of its parts (16^n parts), each
/// the node at that position, joined by the writer. The rows are those of the whole build; parts
/// that do not join (a position above them is not a branch) give way to the whole build. A storage
/// trie in `pre` is not built again: its rows are read from there.
pub fn rebuild_parallel_with(
    env: &Arc<Env>,
    workers: usize,
    large: &BTreeMap<B256, usize>,
    pre: Option<&Prebuilt>,
) -> R<B256> {
    {
        let tx = env.write()?;
        tx.del(T::Meta, TRIEROOT_KEY)?;
        tx.del(T::Meta, REBUILD_KEY)?;
        if pre.is_some() {
            // the prebuilt storage tries stay; the account trie is built again
            tx.del_range(T::TrieNodes, &[ACCOUNT_PREFIX], Some(&[STORAGE_PREFIX]))?;
        } else {
            tx.clear(T::TrieNodes)?;
        }
        tx.commit()?;
    }
    // a large account already built is read like any other, not cut into parts
    let large: BTreeMap<B256, usize> = large
        .iter()
        .filter(|(ha, _)| pre.is_none_or(|p| !p.roots.contains_key(*ha)))
        .map(|(h, d)| (*h, *d))
        .collect();
    let tasks = tasks(&large);
    let rows: Arc<dyn NodeRows> = Arc::new(MdbxRows(env.clone()));
    let shared = Mutex::new(Shared {
        done: BTreeMap::new(),
        next_write: 0,
        failed: None,
    });
    let (ready, room) = (Condvar::new(), Condvar::new());
    let next_task = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers.max(1) {
            scope.spawn(|| loop {
                let i = next_task.fetch_add(1, Ordering::Relaxed);
                let Some(task) = tasks.get(i) else {
                    return;
                };
                // not too far ahead of the writer
                let mut g = lock(&shared);
                while i >= g.next_write + WINDOW && g.failed.is_none() {
                    g = room.wait(g).unwrap_or_else(|e| e.into_inner());
                }
                if g.failed.is_some() {
                    return;
                }
                drop(g);
                let r = match task {
                    Task::Range(lo, hi) => build_task(env, &rows, lo, hi.as_deref(), pre),
                    Task::Part { ha, part, depth } => build_part(env, ha, *part, *depth),
                };
                let mut g = lock(&shared);
                match r {
                    Ok(b) => {
                        g.done.insert(i, b);
                    }
                    Err(e) => g.failed = Some(e),
                }
                drop(g);
                ready.notify_all();
            });
        }
        // The commits run on a thread of their own, so that the account trie and the hand-over of
        // the finished tasks go on while a transaction is written; `Barrier` is the commit the
        // account trie needs before it drops nodes it will read back.
        let (tx_rows, rx_rows) = std::sync::mpsc::sync_channel::<Commit>(COMMITS_QUEUED);
        let committer = scope.spawn(|| -> R<()> {
            for Commit { mut rows, ack } in rx_rows {
                let r = commit(env, &mut rows);
                if r.is_err() {
                    let mut g = lock(&shared);
                    g.failed.get_or_insert_with(MdbxError::busy);
                    drop(g);
                    ready.notify_all();
                    room.notify_all();
                }
                r?;
                if let Some(ack) = ack {
                    let _ = ack.send(());
                }
            }
            Ok(())
        });
        // the writer: tasks in key order
        let write = || -> R<B256> {
            let mut batch = Flush::default();
            let gone = || MdbxError::busy();
            let send = |rows: Flush, wait: bool| -> R<()> {
                let (ack, acked) = std::sync::mpsc::sync_channel(1);
                tx_rows
                    .send(Commit {
                        rows,
                        ack: wait.then_some(ack),
                    })
                    .map_err(|_| gone())?;
                if wait {
                    acked.recv().map_err(|_| gone())?;
                }
                Ok(())
            };
            // The account trie first, from the accounts as stored: its rows are the first
            // of the table and go in as appends, built on 16 threads. Each storage root computed
            // below is checked against the stored one; where any differs, the account trie is
            // built again from the computed roots at the end, so the rows and the root are those of
            // the accounts with their computed storage roots either way.
            let t = Instant::now();
            let mut stored = stored_accounts(env)?;
            let (mut root, account_rows) =
                rowbuild::trie_rows_parallel(&[ACCOUNT_PREFIX], &account_leaves(&stored));
            send(
                Flush {
                    put: account_rows,
                    ..Flush::default()
                },
                false,
            )?;
            let mut hashed = t.elapsed();
            let mut at = 0usize;
            let mut moved = 0usize;
            // the nodes of the parts of the large account being joined
            let mut parts: Vec<Option<RlpNode>> = Vec::new();
            // where the writer's time goes: waiting for the workers, the account trie, the commits
            let (mut waited, mut barred) = (Duration::ZERO, Duration::ZERO);
            for (i, task) in tasks.iter().enumerate() {
                let t = Instant::now();
                let b = {
                    let mut g = lock(&shared);
                    loop {
                        if let Some(e) = g.failed.take() {
                            return Err(e);
                        }
                        if let Some(b) = g.done.remove(&i) {
                            g.next_write = i + 1;
                            break b;
                        }
                        g = ready.wait(g).unwrap_or_else(|e| e.into_inner());
                    }
                };
                waited += t.elapsed();
                room.notify_all();
                let t = Instant::now();
                let mut stalled = Duration::ZERO;
                let accounts_of = match (task, b) {
                    (_, Built::Range { accounts, rows: r }) => {
                        batch.put.extend(r.put);
                        batch.del.extend(r.del);
                        batch.del_prefix.extend(r.del_prefix);
                        accounts
                    }
                    (
                        Task::Part { ha, depth, part },
                        Built::Part {
                            node,
                            rows: part_rows,
                            account,
                        },
                    ) => {
                        if *part == 0 && pre.is_some() {
                            // what the table holds of this account goes before its first part
                            batch.del_prefix.push(storage_prefix(ha));
                        }
                        parts.push(node);
                        batch.put.extend(part_rows);
                        let Some(mut acc) = account else {
                            continue;
                        };
                        let mut top = Vec::new();
                        let c = Instant::now();
                        // the parts' rows lie above every row before them: they go first, as
                        // appends; the branches above them lie below and go on their own
                        send(std::mem::take(&mut batch), false)?;
                        acc.storage_root =
                            match join_parts(ha, std::mem::take(&mut parts), *depth, &mut top) {
                                Some(root) => {
                                    send(
                                        Flush {
                                            put: top,
                                            ..Flush::default()
                                        },
                                        false,
                                    )?;
                                    root
                                }
                                None => {
                                    // not a branch above the parts: the account is built whole
                                    send(
                                        Flush {
                                            del_prefix: vec![storage_prefix(ha)],
                                            ..Flush::default()
                                        },
                                        true,
                                    )?;
                                    let rd = env.read()?;
                                    let mut whole = Flush::default();
                                    let root = build_storage(env, &rd, &rows, ha, &mut whole)?;
                                    drop(rd);
                                    send(whole, true)?;
                                    root
                                }
                            };
                        stalled += c.elapsed();
                        vec![(*ha, acc)]
                    }
                    (Task::Range(..), Built::Part { .. }) => return Err(MdbxError::corrupted()),
                };
                for (ha, acc) in accounts_of {
                    // the tasks give the accounts in key order, as stored
                    let s = stored
                        .get_mut(at)
                        .filter(|(h, _)| *h == ha)
                        .ok_or_else(MdbxError::corrupted)?;
                    if s.1.storage_root != acc.storage_root {
                        s.1.storage_root = acc.storage_root;
                        moved += 1;
                    }
                    at += 1;
                }
                if batch.put.len() >= CHUNK_ROWS {
                    let c = Instant::now();
                    send(std::mem::take(&mut batch), false)?;
                    stalled += c.elapsed();
                }
                hashed += t.elapsed().saturating_sub(stalled);
                barred += stalled;
            }
            if at != stored.len() {
                return Err(MdbxError::corrupted());
            }
            send(batch, false)?;
            if moved > 0 {
                let t = Instant::now();
                let (r, account_rows) =
                    rowbuild::trie_rows_parallel(&[ACCOUNT_PREFIX], &account_leaves(&stored));
                send(
                    Flush {
                        del_prefix: vec![vec![ACCOUNT_PREFIX]],
                        put: account_rows,
                        ..Flush::default()
                    },
                    false,
                )?;
                root = r;
                hashed += t.elapsed();
            }
            tracing::info!(
                // info-ok: once per rebuild
                "state: trie rebuild writer: {waited:?} waiting for the workers, {hashed:?} on the account trie ({moved} stored storage roots differed), {barred:?} waiting for commits"
            );
            Ok(root)
        };
        let r = write();
        drop(tx_rows);
        let committed = committer.join().unwrap_or_else(|_| Err(MdbxError::busy()));
        if r.is_err() || committed.is_err() {
            // let the workers go
            lock(&shared).failed.get_or_insert_with(MdbxError::busy);
            room.notify_all();
        }
        // the committer's error is the cause when the writer only found its channel closed
        committed?;
        r
    })
}

/// Rows for the committer thread of [`rebuild_parallel`]; `ack` answers once they are committed.
struct Commit {
    rows: Flush,
    ack: Option<std::sync::mpsc::SyncSender<()>>,
}

/// Commits that wait for the committer before the writer stops (each holds up to [`CHUNK_ROWS`]).
const COMMITS_QUEUED: usize = 8;

fn lock(m: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Shared {
    done: BTreeMap<usize, Built>,
    /// The task the writer is waiting for or has just taken.
    next_write: usize,
    failed: Option<MdbxError>,
}

/// [`rebuild`], stopping at the next account checkpoint when `cancel` is set. The checkpoint is
/// already committed, so the next start with the same source root resumes.
pub fn rebuild_cancellable(
    env: &Arc<Env>,
    flat: &DiskFlat,
    source_root: B256,
    cancel: Option<&AtomicBool>,
) -> R<B256> {
    let progress = rebuild_progress(env)?;
    let (cursor, accounts_root) = match progress {
        Some((src, cur, acc_root)) if src == source_root && cur != B256::ZERO => {
            (Some(cur), acc_root)
        }
        _ => {
            let tx = env.write()?;
            tx.del(T::Meta, TRIEROOT_KEY)?;
            tx.clear(T::TrieNodes)?;
            put_rebuild_progress(&tx, source_root, B256::ZERO, EMPTY_ROOT_HASH)?;
            tx.commit()?;
            (None, EMPTY_ROOT_HASH)
        }
    };
    let rows: Arc<dyn NodeRows> = Arc::new(MdbxRows(env.clone()));
    let mut accounts = Trie::persisted(rows.clone(), vec![ACCOUNT_PREFIX], accounts_root);
    let mut batch = Flush::default();
    let mut n = 0usize;
    let from = match cursor {
        Some(c) => {
            let mut k = c.to_vec();
            k.push(0);
            k
        }
        None => Vec::new(),
    };
    let mut first = cursor.is_some();
    for (ha, mut acc) in flat.hashed_accounts_from(from) {
        if cancelled(cancel) {
            // the last committed checkpoint is already restartable
            return Err(xone_db::mdbx::MdbxError::busy());
        }
        if first {
            // leftover storage rows of an account interrupted mid-slots
            batch
                .del_prefix
                .push([&[STORAGE_PREFIX][..], ha.as_slice()].concat());
            first = false;
        }
        let mut slots = flat.hashed_slots(ha).peekable();
        if slots.peek().is_some() {
            let prefix = [&[STORAGE_PREFIX][..], ha.as_slice()].concat();
            let mut st = Trie::persisted(rows.clone(), prefix, EMPTY_ROOT_HASH);
            let mut k = 0usize;
            for (hs, v) in slots {
                st.set(hs, Some(alloy_rlp::encode(v)));
                k += 1;
                if k.is_multiple_of(chunk_slots()) {
                    st.collect(&mut batch);
                    commit(env, &mut batch)?;
                    st.finish(PRUNE_DEPTH);
                }
            }
            acc.storage_root = st.root();
            st.collect(&mut batch);
        }
        accounts.set(ha, Some(acc.rlp()));
        n += 1;
        if n.is_multiple_of(CHUNK_ACCOUNTS) || batch.put.len() >= CHUNK_ROWS {
            accounts.collect(&mut batch);
            let acc_root = accounts.root();
            let tx = env.write()?;
            write_flush(&tx, &batch)?;
            put_rebuild_progress(&tx, source_root, ha, acc_root)?;
            tx.commit()?;
            batch = Flush::default();
            accounts.finish(PRUNE_DEPTH);
        }
    }
    let root = accounts.root();
    accounts.collect(&mut batch);
    let tx = env.write()?;
    write_flush(&tx, &batch)?;
    tx.del(T::Meta, REBUILD_KEY)?;
    tx.commit()?;
    Ok(root)
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use xone_state::mpt::plan_prefetch;

    #[test]
    fn the_batch_read_equals_one_by_one_reads_including_missing_rows() {
        let dir = std::env::temp_dir().join(format!("xone-trierows-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        // raw two-byte keys: the unique-key layout of an older datadir
        let env = Arc::new(Env::open_unique_trie_nodes(&dir, &names).unwrap());
        let tx = env.write().unwrap();
        for i in 0..50u8 {
            tx.put(T::TrieNodes, &[0, i], &[i; 40]).unwrap();
        }
        tx.commit().unwrap();
        let rows = MdbxRows(env);
        let keys: Vec<Vec<u8>> = vec![vec![0, 3], vec![9, 9], vec![0, 49], vec![0, 3], vec![]];
        let one: Vec<_> = keys.iter().map(|k| rows.node(k)).collect();
        assert_eq!(rows.nodes(&keys), one);
        assert_eq!(one[1], None);
        assert_eq!(one[0], Some(vec![3; 40]));
        assert!(rows.nodes(&[]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_with_lends_the_same_bytes_as_node_and_reports_a_missing_row() {
        let dir = std::env::temp_dir().join(format!("xone-trierows-with-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open_unique_trie_nodes(&dir, &names).unwrap());
        let tx = env.write().unwrap();
        tx.put(T::TrieNodes, &[0, 7], &[7; 40]).unwrap();
        tx.commit().unwrap();
        let rows = MdbxRows(env);
        let mut seen = Vec::new();
        assert!(rows.node_with(&[0, 7], &mut |b| seen = b.to_vec()));
        assert_eq!(Some(seen), rows.node(&[0, 7]));
        let mut called = false;
        assert!(!rows.node_with(&[9, 9], &mut |_| called = true));
        assert!(!called);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_plan_is_sorted_deduplicated_and_capped() {
        let keys = vec![vec![2], vec![1, 5], vec![2], vec![1], vec![1, 5]];
        assert_eq!(
            plan_prefetch(keys.clone(), 10),
            vec![vec![1], vec![1, 5], vec![2]]
        );
        assert_eq!(plan_prefetch(keys, 2), vec![vec![1], vec![1, 5]]);
        assert!(plan_prefetch(Vec::new(), 4).is_empty());
        assert!(plan_prefetch(vec![vec![1]], 0).is_empty());
    }
}
