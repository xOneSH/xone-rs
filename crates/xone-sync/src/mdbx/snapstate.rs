//! [`SnapState`]: the snap/1 download kept in the store's own state tables (`--state.disk`).
//!
//! The rows the client proves go straight into `HashedAccounts`, `HashedStorages` and `Bytecodes` of
//! `chain.mdbx`, and the cursors into `SnapProgress`, each write in one transaction with the cursor it
//! belongs to. A run that dies resumes from them: a stored range is not asked for again, and the
//! pivot of the next run goes through `set_root`, as a pivot that moved does. Nothing holds the
//! state in memory except the accounts for one heal walk (they are hashed into a trie there) and the
//! slots of one account whose storage trie is healed.
//!
//! The install is then not a copy: [`crate::store::Install::rows_in_tables`] says the rows are
//! where they belong, and `install_snapshot` checks the root by streaming them and writes the
//! headers, the manifest and the trie rows.
//!
//! The accounts keep the storage root the proof gave them (the flat state never reads it; the trie
//! rebuild computes the real one from the slots).

use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap, HashSet},
    rc::Rc,
    sync::{mpsc, Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use super::{codec::enc_slot_value, coderec, prebuild::Prebuild, trierows};
use alloy_primitives::b256;
use alloy_primitives::{keccak256, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_rlp::Decodable;
use xone_db::mdbx::{prefix_end, Env, MdbxError, Rd, Wr, T};
use xone_snap::client::{
    dec_account_ranges, dec_heal_front, enc_account_ranges, enc_heal_front, Backend, HealNibbles,
    LeafSet, Progress, SlotSet, StorageBatch, StoreError,
};
use xone_state::{
    trie::{state_root_sorted, storage_root_sorted},
    Account,
};

/// The root of an empty trie.
const EMPTY_ROOT_HASH: B256 =
    b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

type R<V> = Result<V, StoreError>;

const PROGRESS_KEY: &[u8] = b"p";
const PAGE: usize = 20_000;
/// Accounts read at a time when looking for the next storage batch.
const STORAGE_SCAN_PAGE: usize = 2_048;

fn db(e: MdbxError) -> StoreError {
    StoreError(e.to_string())
}

fn skey(ha: &B256) -> Vec<u8> {
    [&[1u8][..], ha.as_slice()].concat()
}

fn hnode(h: &B256) -> Vec<u8> {
    [&[2u8][..], h.as_slice()].concat()
}

const HEAL_FRONT: &[u8] = &[3];
/// `SnapProgress` key prefix of the answer count of a large account (GAP-1220).
const LARGE: u8 = 9;

fn large_key(ha: &B256) -> Vec<u8> {
    [&[LARGE][..], ha.as_slice()].concat()
}

/// Answers of one account from which its storage trie is built in parts: fewer go in one piece.
const LARGE_ANSWERS: u32 = 4;
/// Slots in a full storage answer of 2 MiB (about 52 bytes a slot on the wire).
const ANSWER_SLOTS: u64 = 40_000;

/// The leading nibbles a storage trie of `answers` answers is built in parts by (parts of about
/// 8,000 slots); 0 for one built whole.
fn parts_depth(answers: u32) -> usize {
    if answers < LARGE_ANSWERS {
        return 0;
    }
    match u64::from(answers) * ANSWER_SLOTS / 8_000 {
        0..=16 => 1,
        17..=256 => 2,
        _ => 3,
    }
}
/// The leading nibbles a large account's storage trie is built in parts by while it downloads (256
/// parts: about 100,000 slots each for the largest mainnet contract).
const STREAM_DEPTH: usize = 2;

/// The parts of 16^`depth` that lie wholly below the slot key `next`.
fn part_of(next: &B256, depth: usize) -> usize {
    (0..depth).fold(0usize, |acc, i| {
        let b = next[i / 2];
        let nib = if i % 2 == 0 { b >> 4 } else { b & 0x0f };
        (acc << 4) | usize::from(nib)
    })
}
const ACCOUNT_RANGES: &[u8] = &[4];

/// An account whose storage root changed under the bounded heal: its storage is healed at the end.
fn dkey(ha: &B256) -> Vec<u8> {
    [&[5u8][..], ha.as_slice()].concat()
}

/// A cached root of the held leaves under a path (#1496): `6`, then `0` (accounts) or `1` and the
/// account (its storage), then one byte per nibble. A path's descendants share its key as a prefix.
fn rkey(acct: Option<B256>, under: &HealNibbles) -> Vec<u8> {
    let mut k = match acct {
        None => vec![6, 0],
        Some(a) => [&[6u8, 1][..], a.as_slice()].concat(),
    };
    k.extend(under.iter());
    k
}

/// Paths up to this many nibbles keep their root. ponytail: deeper subtrees hold a few leaves
/// (16^6 paths over 56M accounts) and re-hash cheaply; raise it for a much larger state.
const CACHED_DEPTH: usize = 6;

/// The cached roots of `under` and every path above and below it go (their leaves change).
fn forget_roots(tx: &Wr, acct: Option<B256>, under: &HealNibbles) -> Result<(), MdbxError> {
    let k = rkey(acct, under);
    for i in k.len() - under.len()..k.len() {
        tx.del(T::SnapProgress, &k[..i])?;
    }
    tx.del_range(T::SnapProgress, &k, prefix_end(&k).as_deref())
}

/// A check hashes the leaves under a path once and keeps the hashes of the branch nodes this many
/// nibbles below it (#2767), for the checks of the next rounds: a heal at a moved pivot checked
/// 1.2 M paths, the children of each fetched node, by hashing the same leaves again level by level.
const BELOW_LEVELS: usize = 4;
/// At most this many kept branch hashes (about 100 bytes each); past it a check keeps none.
const BELOW_MAX: usize = 1 << 20;

/// The kept branch hashes ([`BELOW_LEVELS`]) of `under`, and of every path above and below it, go.
fn forget_below(below: &mut BTreeMap<Vec<u8>, B256>, acct: Option<B256>, under: &HealNibbles) {
    let k = rkey(acct, under);
    for i in k.len() - under.len()..k.len() {
        below.remove(&k[..i]);
    }
    let gone: Vec<Vec<u8>> = below
        .range(k.clone()..)
        .take_while(|(x, _)| x.starts_with(&k))
        .map(|(x, _)| x.clone())
        .collect();
    for x in gone {
        below.remove(&x);
    }
}

/// The table and the key range of the leaves under the nibble path `under` (of `acct`'s storage).
fn leaf_bounds(acct: Option<B256>, under: &HealNibbles) -> (T, Vec<u8>, Option<Vec<u8>>) {
    let (lo, hi) = xone_snap::mpt::key_range(under);
    let pre: &[u8] = acct.as_ref().map_or(&[], |a| a.as_slice());
    let t = if acct.is_some() {
        T::HashedStorages
    } else {
        T::HashedAccounts
    };
    (
        t,
        [pre, lo.as_slice()].concat(),
        prefix_end(&[pre, hi.as_slice()].concat()),
    )
}

/// A row of the account or the storage table as (32-byte trie key, trie leaf value).
/// A root a heal check computed, its cache key when it is to be kept, and the branch hashes below
/// it ([`BELOW_LEVELS`]) by their cache key.
type Checked = (B256, Option<Vec<u8>>, Vec<(Vec<u8>, B256)>);

/// What one heal check cost (#2767 profile): a storage trie or the account trie, the depth of the
/// path, the rows it hashed, its time, and whether a kept root answered it.
#[derive(Clone, Copy)]
struct Probe {
    storage: bool,
    depth: usize,
    rows: u64,
    took: std::time::Duration,
    cached: bool,
    /// Read past [`SPLIT_ROWS`] and checked as its children (counted with them).
    split: bool,
}

/// The heal checks of a pass by the kind of subtree they hashed, written to the log with the
/// heal pass line (#2767: where the time of the final heal goes).
#[derive(Default)]
struct HealProf {
    calls: u64,
    parallel: u64,
    paths: u64,
    wall: std::time::Duration,
    copy: std::time::Duration,
    cached: (u64, std::time::Duration),
    /// Checks read past [`SPLIT_ROWS`] and checked as their children, and their time.
    split: (u64, std::time::Duration),
    /// (storage, depth, rows class) -> (checks, rows, summed thread time)
    kinds: BTreeMap<(bool, usize, u8), (u64, u64, std::time::Duration)>,
}

impl HealProf {
    fn add(&mut self, p: Probe) {
        if p.split {
            self.split.0 += 1;
            self.split.1 += p.took;
            return;
        }
        if p.cached {
            self.cached.0 += 1;
            self.cached.1 += p.took;
            return;
        }
        let class = match p.rows {
            0 => 0,
            1 => 1,
            2..=16 => 2,
            17..=256 => 3,
            257..=4096 => 4,
            _ => 5,
        };
        let e = self
            .kinds
            .entry((p.storage, p.depth.min(9), class))
            .or_default();
        e.0 += 1;
        e.1 += p.rows;
        e.2 += p.took;
    }

    fn note(&self) -> String {
        const CLASS: [&str; 6] = ["0", "1", "2-16", "17-256", "257-4096", ">4096"];
        let thread: std::time::Duration = self.kinds.values().map(|k| k.2).sum();
        let mut s = format!(
            "heal check profile: {} calls ({} on threads), {} paths, {} ms in the calls, {} ms copying roots, {} ms summed check time, {} kept roots ({} ms), {} split into children ({} ms)",
            self.calls,
            self.parallel,
            self.paths,
            self.wall.as_millis(),
            self.copy.as_millis(),
            thread.as_millis(),
            self.cached.0,
            self.cached.1.as_millis(),
            self.split.0,
            self.split.1.as_millis()
        );
        let mut ks: Vec<_> = self.kinds.iter().collect();
        ks.sort_by(|a, b| b.1 .2.cmp(&a.1 .2));
        for ((st, d, c), (n, rows, t)) in ks.into_iter().take(24) {
            s.push_str(&format!(
                "; {} d{}{} rows {}: {n} checks, {rows} rows, {} ms",
                if *st { "storage" } else { "account" },
                d,
                if *d == 9 { "+" } else { "" },
                CLASS[usize::from(*c)],
                t.as_millis()
            ));
        }
        s
    }
}

/// A heal check that reads more rows than this under a path above [`SPLIT_DEPTH`] hashes the path
/// as its 16 children instead (#2767): the children on several threads, each child's root kept,
/// and the path's root joined from the children's hashes. A big storage trie at depth 0 was one
/// thread's work (the final heal of mainnet: 20 checks, 8.3 M rows, 23.5 s), and the next check of
/// it, after a few of its slots changed, hashed it whole again.
const SPLIT_ROWS: usize = 4_096;
/// Paths shorter than this split ([`SPLIT_ROWS`]): 256 parts of a trie at most.
const SPLIT_DEPTH: usize = 2;
/// A thread's read transaction for its run of small checks is renewed after this long (a heal check
/// does not hold old pages from the writer for long).
const CHECK_TXN: Duration = Duration::from_millis(100);

/// One path to check: whose trie, the path, and how many nibbles below it to keep hashes for.
#[derive(Clone, Copy)]
struct Check {
    acct: Option<B256>,
    under: HealNibbles,
    levels: usize,
}

/// What a check of one [`Check`] gave.
enum Outcome {
    /// The root, its cache key, the kept hashes below; `true` when the node is inline (shorter than
    /// 32 bytes: its hash is not what a parent branch holds, so it does not join).
    Done(Checked, bool),
    /// More than [`SPLIT_ROWS`] rows: checked as its 16 children.
    Split,
}

/// [`Backend::leaf_root`] against `env` (through `rd` when given: the read transaction of a run of
/// checks, #2767) and the roots `pending` not yet written, for a thread of [`Backend::leaf_roots`].
fn leaf_root_in(
    env: &Env,
    rd: Option<&Rd<'_>>,
    pending: &HashMap<Vec<u8>, B256>,
    job: Check,
    split: bool,
) -> R<(Outcome, Probe)> {
    let Check {
        acct,
        under,
        levels,
    } = job;
    let t0 = std::time::Instant::now();
    let mut probe = Probe {
        storage: acct.is_some(),
        depth: under.len(),
        rows: 0,
        took: std::time::Duration::ZERO,
        cached: true,
        split: false,
    };
    let own;
    let rd = match rd {
        Some(r) => r,
        None => {
            own = env.read().map_err(db)?;
            &own
        }
    };
    let key = (under.len() <= CACHED_DEPTH).then(|| rkey(acct, &under));
    if let Some(k) = &key {
        if let Some(r) = pending.get(k) {
            probe.took = t0.elapsed();
            return Ok((Outcome::Done((*r, None, Vec::new()), false), probe));
        }
        if let Some(r) = rd
            .get_with(T::SnapProgress, k, |v| B256::try_from(v).ok())
            .map_err(db)?
            .flatten()
        {
            probe.took = t0.elapsed();
            return Ok((Outcome::Done((r, None, Vec::new()), false), probe));
        }
    }
    probe.cached = false;
    let (t, from, end) = leaf_bounds(acct, &under);
    let first = rd
        .range_limit(t, &from, end.as_deref(), SPLIT_ROWS + 1)
        .map_err(db)?;
    let more = first.len() > SPLIT_ROWS;
    if more && split && under.len() < SPLIT_DEPTH {
        probe.split = true;
        probe.took = t0.elapsed();
        return Ok((Outcome::Split, probe));
    }
    let failed = Rc::new(Cell::new(false));
    let rest = match (more, first.last()) {
        (true, Some((k, _))) => Some(Scan::new(
            env,
            t,
            [k.as_slice(), &[0]].concat(),
            end.clone(),
            failed.clone(),
        )),
        _ => None,
    };
    let rows = Cell::new(0u64);
    let kept = xone_snap::mpt::suffix_root_kept(
        under.len(),
        levels,
        first
            .into_iter()
            .chain(rest.into_iter().flatten())
            .filter_map(|(k, v)| {
                rows.set(rows.get() + 1);
                leaf_of(&k, &v)
            }),
    );
    if failed.get() {
        return Err(StoreError("a read of the state tables failed".into()));
    }
    let below = kept
        .below
        .into_iter()
        .map(|(p, h)| (rkey(acct, &under.join(&p)), h))
        .collect();
    let inline = kept.node.as_ref().is_some_and(|n| !n.is_hash());
    probe.rows = rows.get();
    probe.took = t0.elapsed();
    Ok((Outcome::Done((kept.root, key, below), inline), probe))
}

/// The checks of `jobs` in order, through one read transaction renewed every [`CHECK_TXN`]: a run of
/// small checks costs a seek each, not a transaction each (#2767: 48 k one-row checks of the mainnet
/// final heal took 240 µs apiece).
fn run_jobs(
    env: &Env,
    pending: &HashMap<Vec<u8>, B256>,
    jobs: &[Check],
) -> R<Vec<(Outcome, Probe)>> {
    let mut out = Vec::with_capacity(jobs.len());
    let mut rd = env.read().map_err(db)?;
    let mut since = Instant::now();
    for j in jobs {
        if since.elapsed() >= CHECK_TXN {
            rd = env.read().map_err(db)?;
            since = Instant::now();
        }
        out.push(leaf_root_in(env, Some(&rd), pending, *j, true)?);
    }
    Ok(out)
}

/// The root of `job`'s path from its 16 children's checks (#2767), the children's roots kept below
/// it when `job` keeps any. `None` when fewer than two children hold leaves (the node at the path is
/// not a branch) or a child is inline: the path is then hashed whole.
///
/// The parent holds each child by its hash: a node at most 8 nibbles deep under 64-nibble keys is
/// 32 bytes or more (a lone leaf there has a key of 56 nibbles or more), so the hash a child's check
/// gives, kept or computed, is what the branch holds. [`SPLIT_DEPTH`] keeps the children far above
/// that depth.
fn join_children(job: &Check, kids: &[(Check, Checked, bool)]) -> Option<Checked> {
    use alloy_trie::{nodes::BranchNodeRef, nodes::RlpNode, TrieMask};
    debug_assert!(job.under.len() < 8);
    let (mut stack, mut mask, mut below) = (Vec::new(), TrieMask::default(), Vec::new());
    for (i, (kid, (root, _, under), inline)) in kids.iter().enumerate() {
        if *root == EMPTY_ROOT_HASH {
            continue;
        }
        if *inline {
            return None;
        }
        stack.push(RlpNode::word_rlp(root));
        mask.set_bit(u8::try_from(i).ok()?);
        below.extend(under.iter().cloned());
        if job.levels > 0 {
            below.push((rkey(kid.acct, &kid.under), *root));
        }
    }
    if stack.len() < 2 {
        return None;
    }
    let mut buf = Vec::new();
    BranchNodeRef::new(&stack, mask).rlp(&mut buf);
    let key = (job.under.len() <= CACHED_DEPTH).then(|| rkey(job.acct, &job.under));
    Some((keccak256(&buf), key, below))
}

fn leaf_of(k: &[u8], v: &[u8]) -> Option<(B256, Vec<u8>)> {
    let key = B256::try_from(k.get(k.len().checked_sub(32)?..)?).ok()?;
    if k.len() == 32 {
        Some((key, v.to_vec()))
    } else {
        (v.len() <= 32).then(|| (key, alloy_rlp::encode(U256::from_be_slice(v))))
    }
}

fn enc_progress(p: &Progress) -> Vec<u8> {
    let mut v = p.root.to_vec();
    let flags = u8::from(p.next_account.is_some())
        | u8::from(p.verified.is_some()) << 1
        | u8::from(p.stale) << 2;
    v.push(flags);
    if let Some(n) = p.next_account {
        v.extend_from_slice(n.as_slice());
    }
    if let Some(n) = p.verified {
        v.extend_from_slice(n.as_slice());
    }
    v
}

fn dec_progress(b: &[u8]) -> Option<Progress> {
    let root = B256::try_from(b.get(..32)?).ok()?;
    let flags = *b.get(32)?;
    let mut at = 33;
    let mut take = |present: bool| -> Option<Option<B256>> {
        if !present {
            return Some(None);
        }
        let h = B256::try_from(b.get(at..at + 32)?).ok()?;
        at += 32;
        Some(Some(h))
    };
    let next_account = take(flags & 1 != 0)?;
    let verified = take(flags & 2 != 0)?;
    Some(Progress {
        root,
        next_account,
        storage_next: BTreeMap::new(),
        verified,
        stale: flags & 4 != 0,
        account_ranges: Vec::new(),
    })
}

fn dec_account(v: &[u8]) -> R<Account> {
    Account::decode(&mut &v[..]).map_err(|e| StoreError(format!("account row: {e}")))
}

/// Rows of `t` from `from` below `to`, one page per read transaction. A failed read ends the scan and
/// sets `failed`.
struct Scan<'a> {
    env: &'a Env,
    t: T,
    next: Option<Vec<u8>>,
    end: Option<Vec<u8>>,
    page: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    /// Rows per read transaction.
    size: usize,
    failed: Rc<Cell<bool>>,
}

impl<'a> Scan<'a> {
    fn new(
        env: &'a Env,
        t: T,
        from: Vec<u8>,
        end: Option<Vec<u8>>,
        failed: Rc<Cell<bool>>,
    ) -> Self {
        Self {
            env,
            t,
            next: Some(from),
            end,
            page: Default::default(),
            size: PAGE,
            failed,
        }
    }

    /// Reads `size` rows at a time: a scan that stops after a few hundred rows (the next storage
    /// batch) does not read 20,000.
    fn paged(mut self, size: usize) -> Self {
        self.size = size;
        self
    }
}

impl Iterator for Scan<'_> {
    type Item = (Vec<u8>, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.page.is_empty() {
            let from = self.next.take()?;
            let rows = match self
                .env
                .read()
                .and_then(|rd| rd.range_limit(self.t, &from, self.end.as_deref(), self.size))
            {
                Ok(r) => r,
                Err(_) => {
                    self.failed.set(true);
                    return None;
                }
            };
            if rows.len() == self.size {
                self.next = rows.last().map(|(k, _)| [k.as_slice(), &[0]].concat());
            }
            self.page = rows.into();
        }
        self.page.pop_front()
    }
}

pub struct SnapState {
    env: Arc<Env>,
    progress: Progress,
    /// Accounts whose storage is partly downloaded, with the origin to go on from.
    partial: BTreeMap<B256, B256>,
    /// Accounts below it all have their storage started or done (a scan for the next batch starts here).
    cursor: B256,
    /// Roots computed by `leaf_root` and not yet written; the next write transaction writes them
    /// first, so a change it makes forgets them like the written ones.
    pending: std::sync::Mutex<HashMap<Vec<u8>, B256>>,
    /// Branch hashes a heal check computed below the path it checked ([`BELOW_LEVELS`]), by their
    /// cache key, taken by the check of that path. A heal write forgets those of the paths it
    /// changes; any other write, and the start of a heal pass, forgets all.
    below: std::sync::Mutex<BTreeMap<Vec<u8>, B256>>,
    /// Checks of this heal pass: taken from `below`, and hashed from the leaves.
    below_hits: std::sync::atomic::AtomicU64,
    hashed: std::sync::atomic::AtomicU64,
    prof: std::sync::Mutex<HealProf>,
    /// The root of the state rows as they are now, once [`Backend::finish_root`] or
    /// [`Backend::root`] has computed it; any write to the rows forgets it (GAP-1210: the root is
    /// computed once, not once per caller).
    built: std::sync::Mutex<Option<B256>>,
    /// The thread that commits the slots of the storage phase (see [`Writer`]); started by the
    /// first slots of that phase.
    writer: Option<Writer>,
    /// In the storage phase: [`Backend::put_slots`] hands the slots to the writer and returns.
    behind: bool,
    /// Answers each part-way account took so far ([`large_key`]): the verify step builds the
    /// storage trie of a large one in parts on several threads (GAP-1220).
    answers: HashMap<B256, u32>,
    /// The builders of the storage tries while the slots download (GAP-1225), when a file for them
    /// was given ([`SnapState::open_with_prebuild`]).
    pre: Option<Arc<Prebuild>>,
    /// Accounts whose built storage-trie rows the next write transaction deletes (see [`Self::touch`]).
    forget: Mutex<Vec<B256>>,
    /// Large accounts whose storage trie is built in parts while they download, with their
    /// generation: their next answers append above the cursor and keep it (GAP-1228).
    streams: Mutex<HashMap<B256, u64>>,
    /// The phase the download is in and when it started (#2743: every phase line gives its time).
    phase_at: Option<(String, Instant)>,
}

/// Slots of one answer for the [`Writer`], with what its transaction writes besides them.
struct SlotJob {
    sets: Vec<SlotSet>,
    /// The answer counts of large accounts that changed (see [`write_slots`]).
    answers: Vec<(B256, u32)>,
    /// Accounts whose slots this job writes all of, or up to a part: (account, generation, part
    /// nibbles, parts written), handed to the prebuild after the commit (GAP-1225, GAP-1228).
    complete: Vec<(B256, u64, usize, usize)>,
    /// Accounts whose built storage-trie rows go first (their slots change, GAP-1225).
    forget: Vec<B256>,
    /// The roots `leaf_root` computed and no write took yet (they go first, as in [`SnapState::write`]).
    roots: HashMap<Vec<u8>, B256>,
}

enum Job {
    Slots(SlotJob),
    /// Codes of the codes phase, written behind as the slots are (GAP-1228).
    Codes(Vec<(B256, Bytes)>),
    /// Answered once every job sent before it is committed.
    /// Acked once everything sent before is committed; `true`: every built storage trie handed
    /// over too (only the verify step waits for those, GAP-1228).
    Settle(mpsc::SyncSender<()>, bool),
}

/// Answers the writer holds before the sync thread waits to hand over the next (about 16 MB).
const WRITER_QUEUE: usize = 32;
/// Slots the writer puts in one transaction when answers have queued.
const WRITER_GROUP: usize = 200_000;
/// How often the writer logs the storage writes.
const WRITER_LOG: Duration = Duration::from_secs(30);

/// The slot writes of the storage phase, on a thread of their own (GAP-1209). The sync thread proves
/// an answer, hands its slots over and sends the next request at once; the writer commits what has
/// queued in one transaction. The write is never on the path of the next request: one request is
/// in flight per peer, and a write that waited for the writer lock held up the request turnover
/// (round-2 storage: 75 k slots/s against 214 k).
///
/// A write that fails stops the writer: the jobs after it are not written (their cursors would pass
/// rows that are not there), and every later call returns the failure. Whatever reads or writes the
/// tables another way settles first ([`SnapState::settle`]).
struct Writer {
    tx: Option<mpsc::SyncSender<Job>>,
    thread: Option<JoinHandle<()>>,
    failed: Arc<Mutex<Option<String>>>,
}

impl Writer {
    fn start(env: Arc<Env>, pre: Option<Arc<Prebuild>>) -> Self {
        let (tx, rx) = mpsc::sync_channel(WRITER_QUEUE);
        let failed = Arc::new(Mutex::new(None));
        let mine = failed.clone();
        let thread = std::thread::Builder::new()
            .name("snap-slot-writer".into())
            .spawn(move || write_loop(&env, pre.as_ref(), &rx, &mine));
        match thread {
            Ok(t) => Self {
                tx: Some(tx),
                thread: Some(t),
                failed,
            },
            Err(e) => Self {
                tx: None,
                thread: None,
                failed: Arc::new(Mutex::new(Some(format!("no slot writer thread: {e}")))),
            },
        }
    }

    fn failure(&self) -> R<()> {
        match &*self.failed.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(e) => Err(StoreError(e.clone())),
            None => Ok(()),
        }
    }

    fn send(&self, job: Job) -> R<()> {
        self.failure()?;
        let gone = || StoreError("the slot writer stopped".into());
        self.tx
            .as_ref()
            .ok_or_else(gone)?
            .send(job)
            .map_err(|_| gone())
    }

    /// Waits until everything sent is committed; `tries`: and every storage trie built until now.
    fn settle(&self, tries: bool) -> R<()> {
        let (ack, acked) = mpsc::sync_channel(1);
        self.send(Job::Settle(ack, tries))?;
        let _ = acked.recv();
        self.failure()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // what is queued is written, then the thread ends
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Writes the slots of `sets` with their cursors in `tx`, and the answer counts of large accounts.
fn write_slots(tx: &Wr, answers: &[(B256, u32)], sets: &[SlotSet]) -> Result<(), MdbxError> {
    for (a, n) in answers {
        tx.put(T::SnapProgress, &large_key(a), &n.to_be_bytes())?;
    }
    for (acct, slots, next) in sets {
        tx.put_ordered(
            T::HashedStorages,
            slots.iter().map(|(hs, v)| {
                (
                    [acct.as_slice(), hs.as_slice()].concat(),
                    enc_slot_value(*v),
                )
            }),
        )?;
        let row = match next {
            Some(o) => [&[1u8][..], o.as_slice()].concat(),
            None => vec![0],
        };
        tx.put(T::SnapProgress, &skey(acct), &row)?;
        forget_roots(tx, Some(*acct), &HealNibbles::default())?;
    }
    Ok(())
}

/// The codes and their jump analysis.
fn write_codes(tx: &Wr, codes: &[(B256, Bytes)]) -> Result<(), MdbxError> {
    for (h, c) in codes {
        tx.put(T::Bytecodes, h.as_slice(), &coderec::encode(c))?;
        tx.put(
            T::CodeAnalysis,
            h.as_slice(),
            &xone_executor::analysis::encode(h, c),
        )?;
    }
    Ok(())
}

/// The `TrieNodes` rows of the storage tries of `owners` go (their slots change; GAP-1225).
fn forget_tries(tx: &Wr, owners: &[B256]) -> Result<(), MdbxError> {
    for ha in owners {
        let p = super::prebuild::prefix(ha);
        tx.del_range(T::TrieNodes, &p, prefix_end(&p).as_deref())?;
    }
    Ok(())
}

/// Rows of built storage tries the writer puts in a transaction that carries slots or codes (a
/// few tens of ms): the download's writes stay short (GAP-1228).
const BUSY_TRIE_ROWS: usize = 50_000;
/// Rows of built storage tries in a transaction of their own, while no slot or code waits.
const IDLE_TRIE_ROWS: usize = 500_000;

/// How long the writer waits for slots before it writes the built storage tries that came in.
const WRITER_IDLE: Duration = Duration::from_millis(50);

fn write_loop(
    env: &Env,
    pre: Option<&Arc<Prebuild>>,
    rx: &mpsc::Receiver<Job>,
    failed: &Mutex<Option<String>>,
) {
    let (mut said, mut slots, mut commits, mut busy, mut most) =
        (Instant::now(), 0u64, 0u64, Duration::ZERO, 0usize);
    let (mut tries, mut tries_time) = (0usize, Duration::ZERO);
    // the slot writer is the store's one writer: the built storage tries go in through it too
    let mut sink = pre.and_then(|p| p.sink());
    loop {
        let first = match rx.recv_timeout(WRITER_IDLE) {
            Ok(j) => Some(j),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let ok = failed.lock().unwrap_or_else(|e| e.into_inner()).is_none();
        let Some(first) = first else {
            // idle: the tries built meanwhile
            if let (Some(sk), true) = (sink.as_mut(), ok) {
                let t = Instant::now();
                let w = (|| {
                    let tx = env.write()?;
                    let n = sk.write(&tx, Some(IDLE_TRIE_ROWS))?;
                    if n > 0 {
                        tx.commit()?;
                    }
                    Ok::<_, MdbxError>(n)
                })();
                match w {
                    Ok(n) => {
                        tries += n;
                        tries_time += t.elapsed();
                    }
                    Err(e) => {
                        *failed.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(format!("slot writer: {e}"));
                    }
                }
            }
            continue;
        };
        let mut jobs = vec![first];
        let mut n = 0usize;
        while n < WRITER_GROUP {
            n += match jobs.last() {
                Some(Job::Slots(j)) => j.sets.iter().map(|(_, s, _)| s.len()).sum::<usize>(),
                Some(Job::Codes(c)) => c.len() * 64,
                _ => break,
            };
            match rx.try_recv() {
                Ok(j) => jobs.push(j),
                Err(_) => break,
            }
        }
        most = most.max(jobs.len());
        let mut acks = Vec::new();
        let mut group = Vec::new();
        let mut codes = Vec::new();
        // a settle of the verify step takes every built trie handed over until then; any other
        // waits only for the slots and the codes, so a phase change does not wait for the large
        // tries the builders finish last (GAP-1228)
        let mut all = false;
        for j in jobs {
            match j {
                Job::Slots(j) => group.push(j),
                Job::Codes(c) => codes.extend(c),
                Job::Settle(a, tries) => {
                    acks.push(a);
                    all |= tries;
                }
            }
        }
        if ok && (!group.is_empty() || !codes.is_empty() || (all && sink.is_some())) {
            let t = Instant::now();
            let mut took = 0;
            let written = (|| {
                let tx = env.write()?;
                if !group.is_empty() {
                    // slots change: the trie rows are no longer known to be those of the root
                    tx.del(T::Meta, trierows::TRIEROOT_KEY)?;
                }
                for j in &group {
                    for (k, r) in &j.roots {
                        tx.put(T::SnapProgress, k, r.as_slice())?;
                    }
                    forget_tries(&tx, &j.forget)?;
                    write_slots(&tx, &j.answers, &j.sets)?;
                }
                write_codes(&tx, &codes)?;
                if let Some(sk) = sink.as_mut() {
                    // slots and codes first: a settle takes every built trie, else a few
                    let budget = if all {
                        None
                    } else if group.is_empty() && codes.is_empty() {
                        Some(IDLE_TRIE_ROWS)
                    } else {
                        Some(BUSY_TRIE_ROWS)
                    };
                    took = sk.write(&tx, budget)?;
                }
                // a settle with nothing to write writes nothing (after the verify step the marker
                // of the trie rows must stay)
                if group.is_empty() && codes.is_empty() && took == 0 {
                    return Ok(());
                }
                tx.commit()
            })();
            match written {
                Ok(()) => {
                    for j in &group {
                        for (_, s, _) in &j.sets {
                            slots += u64::try_from(s.len()).unwrap_or(u64::MAX);
                        }
                        // committed: the builders may read these accounts now
                        for (ha, gen, depth, upto) in &j.complete {
                            if let Some(p) = pre {
                                p.complete(*ha, *gen, *depth, *upto);
                            }
                        }
                    }
                    commits += 1;
                    tries += took;
                    busy += t.elapsed();
                }
                Err(e) => {
                    *failed.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(format!("slot writer: {e}"));
                }
            }
        }
        for a in acks {
            let _ = a.send(());
        }
        if said.elapsed() >= WRITER_LOG {
            eprintln!(
                "snap: storage writes: {slots} slots in {commits} commits in the last {} s ({:.1} s writing, at most {most} answers queued); {tries} storage tries built and written ({:.1} s writing them alone)",
                said.elapsed().as_secs(),
                busy.as_secs_f64(),
                tries_time.as_secs_f64(),
            );
            (said, slots, commits, busy, most) = (Instant::now(), 0, 0, Duration::ZERO, 0);
            (tries, tries_time) = (0, Duration::ZERO);
        }
    }
}

impl SnapState {
    /// [`run_jobs`] for `jobs`, on several threads when there are many or when they are the children
    /// of split checks (#2767). The threads share one copy of the roots not yet written, taken once
    /// per [`Backend::leaf_roots`] call into `snapshot`. `true` when it ran on threads.
    fn check_jobs(
        &self,
        jobs: &[Check],
        children: bool,
        snapshot: &mut Option<HashMap<Vec<u8>, B256>>,
        copy: &mut Duration,
    ) -> R<(Vec<(Outcome, Probe)>, bool)> {
        const MIN_PARALLEL: usize = 64;
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(16));
        let wide = threads >= 2 && (jobs.len() >= MIN_PARALLEL || (children && jobs.len() >= 2));
        if !wide {
            let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            return Ok((run_jobs(&self.env, &pending, jobs)?, false));
        }
        let pending: &HashMap<Vec<u8>, B256> = match snapshot {
            Some(p) => p,
            None => {
                let tc = Instant::now();
                let p = self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                *copy += tc.elapsed();
                snapshot.insert(p)
            }
        };
        let env = &*self.env;
        let per = jobs.len().div_ceil(threads);
        let parts: Vec<R<Vec<(Outcome, Probe)>>> = std::thread::scope(|sc| {
            let hs: Vec<_> = jobs
                .chunks(per)
                .map(|chunk| sc.spawn(move || run_jobs(env, pending, chunk)))
                .collect();
            hs.into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(StoreError("a heal check thread panicked".into())))
                })
                .collect()
        });
        let mut out = Vec::with_capacity(jobs.len());
        for p in parts {
            out.extend(p?);
        }
        Ok((out, true))
    }

    /// The download at `root` in the tables of `env`: the cursors of an earlier run, with the pivot
    /// replaced when it was another one (what a pivot that moved does), else a new one.
    /// [`Self::open`], with the storage tries built while the slots download (GAP-1225).
    pub fn open_with_prebuild(env: Arc<Env>, root: B256) -> R<Self> {
        let mut s = Self::open(env.clone(), root)?;
        let workers = trierows::workers().saturating_sub(2).max(1);
        s.pre = Some(Arc::new(Prebuild::start(env, workers)));
        Ok(s)
    }

    /// Voids what was built of the storage trie of `ha` (its slots change): the next write
    /// transaction deletes its rows first ([`Self::write`]).
    fn touch(&self, ha: &B256) {
        if let Some(p) = &self.pre {
            p.touch(ha);
            self.streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(ha);
            self.forget
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(*ha);
        }
    }

    pub fn open(env: Arc<Env>, root: B256) -> R<Self> {
        let rd = env.read().map_err(db)?;
        let row = rd.get(T::SnapProgress, PROGRESS_KEY).map_err(db)?;
        let held = !rd.is_empty(T::HashedAccounts).map_err(db)?;
        let mut progress = match row.as_deref().map(dec_progress) {
            Some(Some(p)) => p,
            Some(None) => return Err(StoreError("snap progress row is damaged".into())),
            None => Progress {
                root,
                next_account: (root != EMPTY_ROOT_HASH).then_some(B256::ZERO),
                storage_next: BTreeMap::new(),
                verified: None,
                stale: false,
                account_ranges: Vec::new(),
            },
        };
        if let Some(b) = rd.get(T::SnapProgress, ACCOUNT_RANGES).map_err(db)? {
            if let Some(r) = dec_account_ranges(&b) {
                progress.account_ranges = r;
            }
        }
        let mut partial = BTreeMap::new();
        for (k, v) in rd.prefix(T::SnapProgress, &[1]).map_err(db)? {
            let ha = B256::try_from(
                k.get(1..33)
                    .ok_or_else(|| StoreError("cursor key".into()))?,
            )
            .map_err(|_| StoreError("cursor key".into()))?;
            let next = match v.split_first() {
                Some((0, _)) => None,
                Some((1, o)) => {
                    Some(B256::try_from(o).map_err(|_| StoreError("storage cursor".into()))?)
                }
                _ => return Err(StoreError("storage cursor".into())),
            };
            if let Some(o) = next {
                partial.insert(ha, o);
            }
            progress.storage_next.insert(ha, next);
        }
        let mut answers = HashMap::new();
        for (k, v) in rd.prefix(T::SnapProgress, &[LARGE]).map_err(db)? {
            if let (Some(h), Ok(n)) = (k.get(1..33), <[u8; 4]>::try_from(v.as_slice())) {
                if let Ok(h) = B256::try_from(h) {
                    answers.insert(h, u32::from_be_bytes(n));
                }
            }
        }
        drop(rd);
        let mut s = Self {
            env,
            progress,
            partial,
            cursor: B256::ZERO,
            pending: Default::default(),
            below: Default::default(),
            below_hits: Default::default(),
            hashed: Default::default(),
            prof: Default::default(),
            built: Default::default(),
            writer: None,
            behind: false,
            answers,
            pre: None,
            forget: Mutex::default(),
            streams: Mutex::default(),
            phase_at: None,
        };
        if s.progress.root != root {
            s.set_root(root)?;
        } else if row.is_none() && held {
            // rows without cursors: not a download of ours
            return Err(StoreError(
                "the state tables hold rows but no snap progress".into(),
            ));
        }
        Ok(s)
    }

    /// The rows of the download are the state: it is over (called once the install committed).
    pub fn clear_progress(env: &Env) -> Result<(), MdbxError> {
        let tx = env.write()?;
        tx.clear(T::SnapProgress)?;
        tx.commit()
    }

    /// A write transaction with the pending roots written.
    fn write(&self) -> R<Wr<'_>> {
        self.settle()?;
        self.forget_root();
        self.below.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let tx = self.env.write().map_err(db)?;
        // a row of the state may change in this transaction: the trie rows are no longer known to be
        // those of the root (set again by `finish_root`; a cursor write that is no state row, as
        // `set_verified`, goes through `txn_keep`)
        tx.del(T::Meta, trierows::TRIEROOT_KEY).map_err(db)?;
        let pending = std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
        for (k, r) in &pending {
            tx.put(T::SnapProgress, k, r.as_slice()).map_err(db)?;
        }
        let forget = std::mem::take(&mut *self.forget.lock().unwrap_or_else(|e| e.into_inner()));
        forget_tries(&tx, &forget).map_err(db)?;
        Ok(tx)
    }

    fn forget_root(&self) {
        *self.built.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Waits until the slots handed to the writer are committed: every other write, and every read
    /// that needs the slots, comes after them.
    fn settle(&self) -> R<()> {
        match &self.writer {
            Some(w) => w.settle(false),
            None => Ok(()),
        }
    }

    /// The large accounts of the download (at least [`LARGE_ANSWERS`] answers), each with the number
    /// of leading nibbles its storage trie is built in parts by: parts of about 8,000 slots, 16 to
    /// 4,096 of them (GAP-1220).
    fn large(&self) -> BTreeMap<B256, usize> {
        self.answers
            .iter()
            .map(|(a, n)| (*a, parts_depth(*n)))
            .filter(|(_, d)| *d > 0)
            .collect()
    }

    /// The storage cursor of `acct` in memory: `next` to go on from, `None` when done.
    fn cursor_to(&mut self, acct: B256, next: Option<B256>) {
        self.progress.storage_next.insert(acct, next);
        match next {
            Some(o) => {
                self.partial.insert(acct, o);
            }
            None => {
                self.partial.remove(&acct);
            }
        }
    }

    fn txn(&self, f: impl FnOnce(&Wr) -> Result<(), MdbxError>) -> R<()> {
        let tx = self.write()?;
        f(&tx).map_err(db)?;
        tx.commit().map_err(db)
    }

    /// [`Self::txn`] for a write that changes no row of the state: the root that was computed and the
    /// mark on the trie rows stay good.
    fn txn_keep(&self, f: impl FnOnce(&Wr) -> Result<(), MdbxError>) -> R<()> {
        let built = *self.built.lock().unwrap_or_else(|e| e.into_inner());
        let marked = self
            .env
            .read()
            .map_err(db)?
            .get(T::Meta, trierows::TRIEROOT_KEY)
            .map_err(db)?;
        let tx = self.write()?;
        f(&tx).map_err(db)?;
        if let Some(m) = marked {
            tx.put(T::Meta, trierows::TRIEROOT_KEY, &m).map_err(db)?;
        }
        tx.commit().map_err(db)?;
        *self.built.lock().unwrap_or_else(|e| e.into_inner()) = built;
        Ok(())
    }

    fn clear_heal_tx(tx: &Wr) -> Result<(), MdbxError> {
        let end = prefix_end(&[2u8]);
        tx.del_range(T::SnapProgress, &[2u8], end.as_deref())?;
        tx.del(T::SnapProgress, HEAL_FRONT)
    }

    fn write_progress(&self, tx: &Wr, p: &Progress) -> Result<(), MdbxError> {
        tx.put(T::SnapProgress, PROGRESS_KEY, &enc_progress(p))?;
        tx.put(
            T::SnapProgress,
            ACCOUNT_RANGES,
            &enc_account_ranges(&p.account_ranges),
        )
    }

    fn scan(&self, t: T, from: Vec<u8>, end: Option<Vec<u8>>, failed: &Rc<Cell<bool>>) -> Scan<'_> {
        Scan::new(&self.env, t, from, end, failed.clone())
    }

    fn account_rows(&self, failed: &Rc<Cell<bool>>) -> impl Iterator<Item = (B256, Account)> + '_ {
        let f = failed.clone();
        self.scan(T::HashedAccounts, Vec::new(), None, failed)
            .filter_map(move |(k, v)| {
                let ha = B256::try_from(k.as_slice()).ok()?;
                match Account::decode(&mut &v[..]) {
                    Ok(a) => Some((ha, a)),
                    Err(_) => {
                        f.set(true);
                        None
                    }
                }
            })
    }

    fn account(&self, ha: &B256) -> R<Option<Account>> {
        let rd = self.env.read().map_err(db)?;
        match rd
            .get_with(T::HashedAccounts, ha.as_slice(), dec_account)
            .map_err(db)?
        {
            Some(Ok(a)) => Ok(Some(a)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    /// Deletes the slots of `ha`, in transactions of at most 100,000 rows.
    fn delete_slots(&self, ha: &B256) -> R<()> {
        self.touch(ha);
        let end = prefix_end(ha.as_slice());
        self.settle()?;
        self.txn(|tx| forget_roots(tx, Some(*ha), &HealNibbles::default()))?;
        loop {
            self.forget_root();
            let tx = self.env.write().map_err(db)?;
            tx.del(T::Meta, trierows::TRIEROOT_KEY).map_err(db)?;
            let rows = tx
                .range_limit(T::HashedStorages, ha.as_slice(), end.as_deref(), 100_000)
                .map_err(db)?;
            if rows.is_empty() {
                return Ok(());
            }
            for (k, _) in rows {
                tx.del(T::HashedStorages, &k).map_err(db)?;
            }
            tx.commit().map_err(db)?;
        }
    }

    fn drop_account(&mut self, ha: &B256) -> R<()> {
        self.delete_slots(ha)?;
        self.partial.remove(ha);
        self.progress.storage_next.remove(ha);
        self.txn(|tx| {
            forget_roots(tx, None, &HealNibbles::unpack(ha))?;
            tx.del(T::HashedAccounts, ha.as_slice())?;
            tx.del(T::SnapProgress, &dkey(ha))?;
            tx.del(T::SnapProgress, &skey(ha))
        })
    }

    fn forget_storage(&mut self, ha: &B256) -> R<()> {
        self.delete_slots(ha)?;
        self.partial.remove(ha);
        self.progress.storage_next.remove(ha);
        self.txn(|tx| tx.del(T::SnapProgress, &skey(ha)))
    }

    /// Rows of the whole state: accounts and slots, for [`Backend::root`] and the install check.
    pub fn state_root_of(env: &Env) -> R<B256> {
        let failed = Rc::new(Cell::new(false));
        let accounts = Scan::new(env, T::HashedAccounts, Vec::new(), None, failed.clone())
            .filter_map(|(k, v)| {
                Some((
                    B256::try_from(k.as_slice()).ok()?,
                    Account::decode(&mut &v[..]).ok()?,
                ))
            });
        let storage = Scan::new(env, T::HashedStorages, Vec::new(), None, failed.clone())
            .filter_map(|(k, v)| {
                (v.len() <= 32).then(|| {
                    Some((
                        B256::try_from(k.get(..32)?).ok()?,
                        B256::try_from(k.get(32..64)?).ok()?,
                        U256::from_be_slice(&v),
                    ))
                })?
            });
        let root = state_root_sorted(accounts, storage);
        if failed.get() {
            return Err(StoreError("a read of the state tables failed".into()));
        }
        Ok(root)
    }

    /// The accounts whose balance is above 2^256 (their addresses are asked for at the install).
    pub fn wide_accounts(&self) -> R<Vec<B256>> {
        let failed = Rc::new(Cell::new(false));
        let out = self
            .account_rows(&failed)
            .filter(|(_, a)| a.balance.is_wide())
            .map(|(h, _)| h)
            .collect();
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        Ok(out)
    }

    /// Every code held.
    pub fn codes(&self) -> R<BTreeMap<B256, Bytes>> {
        let failed = Rc::new(Cell::new(false));
        let out = self
            .scan(T::Bytecodes, Vec::new(), None, &failed)
            .filter_map(|(k, v)| {
                let h = B256::try_from(k.as_slice()).ok()?;
                Some((h, Bytes::from(coderec::decode(&h, &v).ok()?)))
            })
            .collect();
        if failed.get() {
            return Err(StoreError("a read of the codes failed".into()));
        }
        Ok(out)
    }

    /// Rows held: accounts, slots, codes.
    pub fn counts(&self) -> R<(usize, usize, usize)> {
        self.settle()?;
        let rd = self.env.read().map_err(db)?;
        Ok((
            rd.entries(T::HashedAccounts).map_err(db)?,
            rd.entries(T::HashedStorages).map_err(db)?,
            rd.entries(T::Bytecodes).map_err(db)?,
        ))
    }
}

/// The log line of phase `name` (#2743): the unix time in ms, and how long the phase before it took
/// (`at` holds that phase and its start; a progress line is reported against the phase it is in
/// and does not end it).
fn phase_line(name: &str, at: &mut Option<(String, Instant)>) -> String {
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut line = format!("snap: phase {name} (at {unix_ms} ms");
    match at.as_ref() {
        Some((prev, t)) if name.contains("progress") => {
            line.push_str(&format!(", {prev} for {} ms", t.elapsed().as_millis()));
        }
        Some((prev, t)) => {
            line.push_str(&format!(", {prev} took {} ms", t.elapsed().as_millis()));
        }
        None => {}
    }
    line.push(')');
    if !name.contains("progress") {
        // a long line (a heal pass) names the phase by its first words
        let short: String = name
            .split(':')
            .next()
            .unwrap_or(name)
            .chars()
            .take(40)
            .collect();
        *at = Some((short, Instant::now()));
    }
    line
}

impl Backend for SnapState {
    fn progress(&self) -> &Progress {
        &self.progress
    }

    fn phase(&mut self, name: &str) {
        // a progress line is no phase change
        if !name.contains("progress") {
            if let Err(e) = self.settle() {
                eprintln!("snap: {}", e.0);
            }
            // the slots and the codes are written behind; every other phase reads what it writes
            self.behind = matches!(name, "storage" | "codes" | "codes after heal");
        }
        eprintln!("{}", phase_line(name, &mut self.phase_at));
    }

    fn summary(&self) -> String {
        match self.counts() {
            Ok((a, s, c)) => format!("{a} accounts, {s} slots, {c} codes"),
            Err(e) => format!("(unreadable: {e})"),
        }
    }

    fn set_root(&mut self, root: B256) -> R<()> {
        self.settle()?;
        let held = {
            let rd = self.env.read().map_err(db)?;
            !rd.is_empty(T::HashedAccounts).map_err(db)?
        };
        let mut p = self.progress.clone();
        p.root = root;
        p.verified = None;
        p.stale = held;
        if root == EMPTY_ROOT_HASH {
            if let Some(p) = &self.pre {
                p.touch_all();
                self.streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
            }
            self.txn(|tx| {
                tx.clear(T::HashedAccounts)?;
                tx.clear(T::HashedStorages)?;
                tx.clear(T::TrieNodes)?;
                tx.clear(T::SnapProgress)
            })?;
            p = Progress {
                root,
                next_account: None,
                storage_next: BTreeMap::new(),
                verified: None,
                stale: false,
                account_ranges: Vec::new(),
            };
            self.partial.clear();
        }
        self.txn(|tx| {
            self.write_progress(tx, &p)?;
            Self::clear_heal_tx(tx)
        })?;
        self.progress = p;
        self.cursor = B256::ZERO;
        Ok(())
    }

    fn put_accounts(&mut self, accounts: Vec<(B256, Account)>, next: Option<B256>) -> R<()> {
        let mut p = self.progress.clone();
        p.next_account = next;
        if next.is_none() {
            p.account_ranges.clear();
        }
        self.txn(|tx| {
            // a proven range: ascending by hash, appended in one pass (issue #504)
            tx.put_ordered(
                T::HashedAccounts,
                accounts.iter().map(|(h, a)| (h.as_slice(), a.rlp())),
            )?;
            forget_roots(tx, None, &HealNibbles::default())?;
            self.write_progress(tx, &p)
        })?;
        self.progress = p;
        Ok(())
    }

    fn ensure_account_tasks(&mut self, n: usize) -> R<()> {
        if self.progress.account_ranges.is_empty() {
            if let Some(next) = self.progress.next_account {
                let mut p = self.progress.clone();
                p.account_ranges = if next == B256::ZERO {
                    xone_snap::client::split_account_space(n)
                } else {
                    vec![(next, B256::repeat_byte(0xff))]
                };
                self.txn(|tx| self.write_progress(tx, &p))?;
                self.progress = p;
            }
        }
        Ok(())
    }

    fn put_account_range(
        &mut self,
        accounts: Vec<(B256, Account)>,
        origin: B256,
        limit: B256,
        next: Option<B256>,
        others_done: bool,
    ) -> R<()> {
        let mut p = self.progress.clone();
        xone_snap::client::advance_account_range(&mut p, origin, limit, next, others_done)
            .map_err(|e| StoreError(e.0))?;
        self.txn(|tx| {
            if !accounts.is_empty() {
                tx.put_ordered(
                    T::HashedAccounts,
                    accounts.iter().map(|(h, a)| (h.as_slice(), a.rlp())),
                )?;
                forget_roots(tx, None, &HealNibbles::default())?;
            }
            self.write_progress(tx, &p)
        })?;
        self.progress = p;
        Ok(())
    }

    fn put_slots(&mut self, sets: Vec<SlotSet>) -> R<()> {
        // an account that is part way, or now goes on, counts its answers (GAP-1220)
        let mut answers = Vec::new();
        for (a, _, next) in &sets {
            if next.is_some() || self.partial.contains_key(a) {
                let n = self.answers.entry(*a).or_default();
                *n = n.saturating_add(1);
                answers.push((*a, *n));
            }
        }
        // every account written to has a new generation; a finished one is built (GAP-1225). A
        // large one downloads in key order: it keeps its generation, and each part below its
        // cursor is built while the rest downloads (GAP-1228)
        let (mut complete, mut forget) = (Vec::new(), Vec::new());
        if let Some(p) = &self.pre {
            let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            for (a, _, next) in &sets {
                let n = self.answers.get(a).copied().unwrap_or(0);
                let streaming = n >= LARGE_ANSWERS;
                let gen = match streams.get(a) {
                    Some(g) if streaming => *g,
                    _ => {
                        let g = p.touch(a);
                        forget.push(*a);
                        if streaming {
                            streams.insert(*a, g);
                        }
                        g
                    }
                };
                match (streaming, next) {
                    (true, Some(nx)) => {
                        complete.push((*a, gen, STREAM_DEPTH, part_of(nx, STREAM_DEPTH)));
                    }
                    (true, None) => {
                        complete.push((*a, gen, STREAM_DEPTH, usize::MAX));
                        streams.remove(a);
                    }
                    (false, None) => complete.push((*a, gen, parts_depth(n), usize::MAX)),
                    (false, Some(_)) => {}
                }
            }
        }
        if self.behind {
            if self.writer.is_none() {
                self.writer = Some(Writer::start(self.env.clone(), self.pre.clone()));
            }
            self.forget_root();
            let roots =
                std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
            // the cursors move now: the next request goes out before this answer is written
            let cursors: Vec<(B256, Option<B256>)> =
                sets.iter().map(|(a, _, next)| (*a, *next)).collect();
            let job = Job::Slots(SlotJob {
                sets,
                answers,
                complete,
                forget,
                roots,
            });
            match &self.writer {
                Some(w) => w.send(job)?,
                None => return Err(StoreError("no slot writer".into())),
            }
            for (acct, next) in cursors {
                self.cursor_to(acct, next);
            }
            return Ok(());
        }
        self.txn(|tx| {
            forget_tries(tx, &forget)?;
            write_slots(tx, &answers, &sets)
        })?;
        for (acct, _, next) in sets {
            self.cursor_to(acct, next);
        }
        if let Some(p) = &self.pre {
            for (ha, gen, depth, upto) in complete {
                p.complete(ha, gen, depth, upto);
            }
        }
        Ok(())
    }

    fn put_codes(&mut self, codes: Vec<(B256, Bytes)>) -> R<()> {
        if self.behind {
            if self.writer.is_none() {
                self.writer = Some(Writer::start(self.env.clone(), self.pre.clone()));
            }
            return match &self.writer {
                Some(w) => w.send(Job::Codes(codes)),
                None => Err(StoreError("no slot writer".into())),
            };
        }
        self.txn(|tx| write_codes(tx, &codes))
    }

    fn storage_batch(&mut self, max: usize) -> R<(B256, Vec<(B256, B256)>)> {
        if let Some((a, o)) = self.partial.iter().next() {
            let acc = self
                .account(a)?
                .ok_or_else(|| StoreError("a storage cursor of an account that is gone".into()))?;
            return Ok((*o, vec![(*a, acc.storage_root)]));
        }
        let failed = Rc::new(Cell::new(false));
        let mut batch = Vec::new();
        let mut last = None;
        for (ha, acc) in self
            .scan(T::HashedAccounts, self.cursor.to_vec(), None, &failed)
            .paged(STORAGE_SCAN_PAGE)
            .filter_map(|(k, v)| {
                Some((
                    B256::try_from(k.as_slice()).ok()?,
                    Account::decode(&mut &v[..]).ok()?,
                ))
            })
        {
            last = Some(ha);
            if acc.storage_root == EMPTY_ROOT_HASH || self.progress.storage_next.contains_key(&ha) {
                continue;
            }
            batch.push((ha, acc.storage_root));
            if batch.len() >= max {
                break;
            }
        }
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        // The next scan starts at the first account of this batch: a response that answers fewer
        // accounts than were asked leaves the rest unstarted, and they are at or after it.
        if let Some((first, _)) = batch.first() {
            self.cursor = *first;
        } else if let Some(l) = last {
            self.cursor = l;
        }
        Ok((B256::ZERO, batch))
    }

    fn storage_batches(
        &mut self,
        max: usize,
        n: usize,
        held: &HashSet<B256>,
    ) -> R<Vec<StorageBatch>> {
        let mut out = Vec::new();
        // an account that is part way through goes alone, from where it stopped
        let partial: Vec<(B256, B256)> = self
            .partial
            .iter()
            .filter(|(a, _)| !held.contains(*a))
            .take(n)
            .map(|(a, o)| (*a, *o))
            .collect();
        for (a, o) in partial {
            let acc = self
                .account(&a)?
                .ok_or_else(|| StoreError("a storage cursor of an account that is gone".into()))?;
            out.push((o, vec![(a, acc.storage_root)]));
        }
        if out.len() >= n {
            return Ok(out);
        }
        let failed = Rc::new(Cell::new(false));
        let (mut batch, mut first, mut last) = (Vec::new(), None, None);
        for (ha, acc) in self
            .scan(T::HashedAccounts, self.cursor.to_vec(), None, &failed)
            .filter_map(|(k, v)| {
                Some((
                    B256::try_from(k.as_slice()).ok()?,
                    Account::decode(&mut &v[..]).ok()?,
                ))
            })
        {
            last = Some(ha);
            if acc.storage_root == EMPTY_ROOT_HASH || self.progress.storage_next.contains_key(&ha) {
                continue;
            }
            // not started, whether or not a request holds it: a request that fails leaves it here
            first.get_or_insert(ha);
            if held.contains(&ha) {
                continue;
            }
            batch.push((ha, acc.storage_root));
            if batch.len() >= max {
                out.push((B256::ZERO, std::mem::take(&mut batch)));
                if out.len() >= n {
                    break;
                }
            }
        }
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        if !batch.is_empty() && out.len() < n {
            out.push((B256::ZERO, batch));
        }
        // The next scan starts at the first account that is not started: a response that answers
        // fewer accounts than were asked leaves the rest unstarted, and they are at or after it.
        if let Some(c) = first.or(last) {
            self.cursor = c;
        }
        Ok(out)
    }

    fn missing_codes(&self) -> R<Vec<B256>> {
        let failed = Rc::new(Cell::new(false));
        let mut seen = HashSet::new();
        let want: Vec<B256> = self
            .account_rows(&failed)
            .map(|(_, a)| a.code_hash)
            .filter(|h| *h != KECCAK256_EMPTY && seen.insert(*h))
            .collect();
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        let have = self.has_codes(&want)?;
        Ok(want
            .into_iter()
            .zip(have)
            .filter(|(_, h)| !h)
            .map(|(c, _)| c)
            .collect())
    }

    fn has_codes(&self, hashes: &[B256]) -> R<Vec<bool>> {
        let rd = self.env.read().map_err(db)?;
        hashes
            .iter()
            .map(|h| {
                rd.get(T::Bytecodes, h.as_slice())
                    .map(|v| v.is_some())
                    .map_err(db)
            })
            .collect()
    }

    fn accounts(&self) -> R<BTreeMap<B256, Account>> {
        let failed = Rc::new(Cell::new(false));
        let out = self.account_rows(&failed).collect();
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        Ok(out)
    }

    fn slots_root(&self, account: &B256) -> R<Option<B256>> {
        let failed = Rc::new(Cell::new(false));
        let mut any = false;
        let root = storage_root_sorted(
            self.scan(
                T::HashedStorages,
                account.to_vec(),
                prefix_end(account.as_slice()),
                &failed,
            )
            .filter_map(|(k, v)| {
                (v.len() <= 32).then(|| {
                    Some((
                        B256::try_from(k.get(32..64)?).ok()?,
                        U256::from_be_slice(&v),
                    ))
                })?
            })
            .inspect(|_| any = true),
        );
        if failed.get() {
            return Err(StoreError("a read of the slots failed".into()));
        }
        Ok(any.then_some(root))
    }

    fn slots(&self, account: &B256) -> R<BTreeMap<B256, U256>> {
        let failed = Rc::new(Cell::new(false));
        let out = self
            .scan(
                T::HashedStorages,
                account.to_vec(),
                prefix_end(account.as_slice()),
                &failed,
            )
            .filter_map(|(k, v)| {
                (v.len() <= 32).then(|| {
                    Some((
                        B256::try_from(k.get(32..64)?).ok()?,
                        U256::from_be_slice(&v),
                    ))
                })?
            })
            .collect();
        if failed.get() {
            return Err(StoreError("a read of the slots failed".into()));
        }
        Ok(out)
    }

    fn reconcile(&mut self, new: BTreeMap<B256, Account>) -> R<()> {
        let old = self.accounts()?;
        for (h, o) in &old {
            match new.get(h) {
                None => self.drop_account(h)?,
                Some(a) if a.storage_root != o.storage_root => self.forget_storage(h)?,
                Some(_) => {}
            }
        }
        let mut p = self.progress.clone();
        p.stale = false;
        self.txn(|tx| {
            for (h, a) in &new {
                tx.put(T::HashedAccounts, h.as_slice(), &a.rlp())?;
            }
            forget_roots(tx, None, &HealNibbles::default())?;
            self.write_progress(tx, &p)
        })?;
        self.progress.stale = false;
        self.cursor = B256::ZERO;
        Ok(())
    }

    fn heal(
        &mut self,
        accounts: BTreeMap<B256, Account>,
        storage: BTreeMap<B256, BTreeMap<B256, U256>>,
    ) -> R<()> {
        let old = self.accounts()?;
        for h in old.keys().filter(|h| !accounts.contains_key(*h)) {
            self.drop_account(h)?;
        }
        self.txn(|tx| {
            for (h, a) in &accounts {
                tx.put(T::HashedAccounts, h.as_slice(), &a.rlp())?;
            }
            forget_roots(tx, None, &HealNibbles::default())
        })?;
        for (h, slots) in &storage {
            self.delete_slots(h)?;
            for chunk in slots.iter().collect::<Vec<_>>().chunks(100_000) {
                self.txn(|tx| {
                    forget_roots(tx, Some(*h), &HealNibbles::default())?;
                    for (hs, v) in chunk {
                        tx.put(
                            T::HashedStorages,
                            &[h.as_slice(), hs.as_slice()].concat(),
                            &enc_slot_value(**v),
                        )?;
                    }
                    Ok(())
                })?;
            }
        }
        // an account without storage at the root keeps none
        for (h, a) in &accounts {
            if a.storage_root == EMPTY_ROOT_HASH {
                self.delete_slots(h)?;
            }
        }
        self.finish_accounts()
    }

    /// snap/2 catch-up (#2081) on the tables: the final values of the lists are written (slots, then the
    /// account rows with the storage roots the tables give), the state root is checked against the
    /// pivot's, and on a mismatch the touched rows are written back as they were.
    fn catch_up(&mut self, lists: &[Bytes]) -> R<Option<usize>> {
        let Ok(all) = xone_snap::access::merged(lists) else {
            return Ok(None);
        };
        self.settle()?;
        for (addr, d) in &all {
            if !d.storage.is_empty() {
                self.touch(&keccak256(addr));
            }
        }
        let slot_key = |ha: &B256, k: &B256| [ha.as_slice(), keccak256(k).as_slice()].concat();
        // the rows to put back: each touched account row and slot, as the tables hold it
        type Slot = (Vec<u8>, Option<Vec<u8>>);
        let mut before: Vec<(B256, Option<Account>, Vec<Slot>)> = Vec::new();
        {
            let rd = self.env.read().map_err(db)?;
            for (addr, d) in &all {
                let ha = keccak256(addr);
                let account = self.account(&ha)?;
                let mut slots = Vec::new();
                for k in d.storage.keys() {
                    let key = slot_key(&ha, k);
                    let old = rd.get(T::HashedStorages, &key).map_err(db)?;
                    slots.push((key, old));
                }
                before.push((ha, account, slots));
            }
        }
        let codes: Vec<(B256, Bytes)> = all
            .values()
            .filter_map(|d| d.code.as_ref().filter(|c| !c.is_empty()))
            .map(|c| (keccak256(c), c.clone()))
            .collect();
        self.put_codes(codes)?;
        self.txn(|tx| {
            let end = prefix_end(&[6u8]);
            tx.del_range(T::SnapProgress, &[6u8], end.as_deref())?;
            for (addr, d) in &all {
                let ha = keccak256(addr);
                for (k, v) in &d.storage {
                    let key = slot_key(&ha, k);
                    if v.is_zero() {
                        tx.del(T::HashedStorages, &key)?;
                    } else {
                        tx.put(T::HashedStorages, &key, &enc_slot_value(*v))?;
                    }
                }
            }
            Ok(())
        })?;
        let mut rows = Vec::with_capacity(all.len());
        for ((addr, d), (ha, old, _)) in all.iter().zip(&before) {
            debug_assert_eq!(*ha, keccak256(addr));
            let root = self.slots_root(ha)?.unwrap_or(EMPTY_ROOT_HASH);
            rows.push((*ha, xone_snap::access::account_after(old.clone(), d, root)));
        }
        self.txn(|tx| {
            for (ha, a) in &rows {
                match a {
                    Some(a) => tx.put(T::HashedAccounts, ha.as_slice(), &a.rlp())?,
                    None => tx.del(T::HashedAccounts, ha.as_slice())?,
                }
            }
            Ok(())
        })?;
        if Self::state_root_of(&self.env)? == self.progress.root {
            let mut p = self.progress.clone();
            p.stale = false;
            self.txn(|tx| {
                Self::clear_heal_tx(tx)?;
                self.write_progress(tx, &p)
            })?;
            self.progress = p;
            return Ok(Some(all.len()));
        }
        self.txn(|tx| {
            for (ha, account, slots) in &before {
                match account {
                    Some(a) => tx.put(T::HashedAccounts, ha.as_slice(), &a.rlp())?,
                    None => tx.del(T::HashedAccounts, ha.as_slice())?,
                }
                for (key, old) in slots {
                    match old {
                        Some(v) => tx.put(T::HashedStorages, key, v)?,
                        None => tx.del(T::HashedStorages, key)?,
                    }
                }
            }
            Ok(())
        })?;
        Ok(None)
    }

    fn finish_accounts(&mut self) -> R<()> {
        let failed = Rc::new(Cell::new(false));
        let with_storage: Vec<B256> = self
            .account_rows(&failed)
            .filter(|(_, a)| a.storage_root != EMPTY_ROOT_HASH)
            .map(|(h, _)| h)
            .collect();
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        let mut p = self.progress.clone();
        p.next_account = None;
        self.txn(|tx| {
            // everything but the kept subtree roots (the leaves did not change)
            tx.del_range(T::SnapProgress, &[], Some(&[6u8]))?;
            // and what follows, but the answer counts of the large accounts (GAP-1220)
            tx.del_range(T::SnapProgress, &[7u8], Some(&[LARGE]))?;
            for h in &with_storage {
                tx.put(T::SnapProgress, &skey(h), &[0])?;
            }
            self.write_progress(tx, &p)
        })?;
        p.storage_next = with_storage.into_iter().map(|h| (h, None)).collect();
        self.progress = p;
        self.partial.clear();
        self.cursor = B256::ZERO;
        Ok(())
    }

    fn root(&self) -> R<B256> {
        if let Some(r) = *self.built.lock().unwrap_or_else(|e| e.into_inner()) {
            return Ok(r);
        }
        let r = Self::state_root_of(&self.env)?;
        *self.built.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
        Ok(r)
    }

    /// One pass over the rows on several threads builds the trie rows and gives the state root; a
    /// large storage trie is built in parts (GAP-1220). When the root is the pivot's, the rows are
    /// marked as the rows of that root: the install does not hash the state again, and the node does
    /// not rebuild the rows when it starts (GAP-1210). Any other root leaves no marker (and the
    /// caller refuses the state).
    fn finish_root(&mut self) -> R<B256> {
        let want = self.progress.root;
        let t = std::time::Instant::now();
        let workers = trierows::workers();
        self.settle()?;
        let large = self.large();
        eprintln!(
            "snap: building the trie rows and the state root on {workers} threads ({} large storage tries in parts)",
            large.len()
        );
        // the storage tries built while the slots downloaded (GAP-1225): their rows are in the
        // table already; the builders finish what is queued and the writer takes it
        let pre = self.pre.take();
        let prebuilt = match &pre {
            Some(p) => {
                p.drain();
                if let Some(w) = &self.writer {
                    w.settle(true)?;
                }
                let roots = p.finish();
                eprintln!(
                    "snap: {} storage tries were built while the slots downloaded",
                    roots.len()
                );
                Some(trierows::Prebuilt { roots })
            }
            None => None,
        };
        let got = trierows::rebuild_parallel_with(&self.env, workers, &large, prebuilt.as_ref())
            .map_err(db)?;
        if got == want {
            let tx = self.env.write().map_err(db)?;
            tx.put(T::Meta, trierows::TRIEROOT_KEY, want.as_slice())
                .map_err(db)?;
            // every row was written by this node, packed: the start has nothing to migrate (GAP-1217)
            trierows::mark_packed(&tx).map_err(db)?;
            tx.commit().map_err(db)?;
        }
        eprintln!(
            "snap: trie rows built and state root {got} computed in {} s",
            t.elapsed().as_secs()
        );
        *self.built.lock().unwrap_or_else(|e| e.into_inner()) = Some(got);
        Ok(got)
    }

    fn settled(&self) -> R<bool> {
        let t0 = std::time::Instant::now();
        let accounts = self.accounts()?;
        let pending = accounts
            .iter()
            .filter(|(h, a)| {
                a.storage_root != EMPTY_ROOT_HASH
                    && self.progress.storage_next.get(*h) != Some(&None)
            })
            .count();
        let root = xone_state::trie::state_root_hashed(accounts);
        eprintln!(
            "snap: settled? {pending} accounts with storage not done, accounts hash to the pivot root: {} ({} ms)",
            root == self.progress.root,
            t0.elapsed().as_millis()
        );
        Ok(pending == 0 && root == self.progress.root)
    }

    fn set_verified(&mut self, root: B256) -> R<()> {
        let mut p = self.progress.clone();
        p.verified = Some(root);
        // the cursor is not a state row: the root that was computed stays good
        self.txn_keep(|tx| self.write_progress(tx, &p))?;
        self.progress = p;
        Ok(())
    }

    fn put_heal(
        &mut self,
        root: B256,
        nodes: &HashMap<B256, Bytes>,
        front: &[(Option<B256>, HealNibbles, B256)],
    ) -> R<()> {
        self.txn(|tx| {
            Self::clear_heal_tx(tx)?;
            for (h, n) in nodes {
                tx.put(T::SnapProgress, &hnode(h), n)?;
            }
            tx.put(T::SnapProgress, HEAL_FRONT, &enc_heal_front(root, front))
        })
    }

    fn load_heal(
        &self,
        root: B256,
    ) -> R<(HashMap<B256, Bytes>, Vec<(Option<B256>, HealNibbles, B256)>)> {
        let rd = self.env.read().map_err(db)?;
        let end = prefix_end(&[2u8]);
        let mut nodes = HashMap::new();
        for (k, v) in rd
            .range(T::SnapProgress, &[2u8], end.as_deref())
            .map_err(db)?
        {
            if k.len() == 33 {
                if let Ok(h) = B256::try_from(&k[1..]) {
                    nodes.insert(h, Bytes::from(v));
                }
            }
        }
        let front = match rd.get(T::SnapProgress, HEAL_FRONT).map_err(db)? {
            Some(b) => match dec_heal_front(&b) {
                Some((r, f)) if r == root => f,
                _ => Vec::new(),
            },
            None => Vec::new(),
        };
        Ok((nodes, front))
    }

    fn clear_heal(&mut self) -> R<()> {
        self.txn(Self::clear_heal_tx)
    }

    fn bounded(&self) -> bool {
        true
    }

    fn leaf_root(&self, acct: Option<B256>, under: &HealNibbles) -> R<B256> {
        self.leaf_roots(&[(acct, *under)])?
            .pop()
            .ok_or_else(|| StoreError("a heal check gave no root".into()))
    }

    fn heal_pass_start(&self) {
        self.below.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.below_hits
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.hashed.store(0, std::sync::atomic::Ordering::Relaxed);
        *self.prof.lock().unwrap_or_else(|e| e.into_inner()) = HealProf::default();
    }

    fn heal_check_note(&self) -> String {
        use std::sync::atomic::Ordering::Relaxed;
        let mut s = format!(
            " ({} checks from kept branch hashes, {} hashed)",
            self.below_hits.load(Relaxed),
            self.hashed.load(Relaxed)
        );
        s.push_str(" | ");
        s.push_str(&self.prof.lock().unwrap_or_else(|e| e.into_inner()).note());
        s
    }

    /// A path whose hash an earlier check kept (a branch below the path it hashed, #2767) is not
    /// hashed again; the others are hashed, on several threads when there are many.
    fn leaf_roots(&self, paths: &[(Option<B256>, HealNibbles)]) -> R<Vec<B256>> {
        let call = std::time::Instant::now();
        let kept: Vec<Option<B256>> = {
            let mut b = self.below.lock().unwrap_or_else(|e| e.into_inner());
            paths.iter().map(|(a, p)| b.remove(&rkey(*a, p))).collect()
        };
        // the paths to hash, in key order by trie: a thread's run of them reads forward (#2767)
        let mut miss: Vec<(usize, Check)> = paths
            .iter()
            .zip(&kept)
            .enumerate()
            .filter(|(_, (_, k))| k.is_none())
            .map(|(i, ((a, p), _))| {
                (
                    i,
                    Check {
                        acct: *a,
                        under: *p,
                        levels: BELOW_LEVELS,
                    },
                )
            })
            .collect();
        miss.sort_by(|(_, x), (_, y)| {
            x.acct
                .cmp(&y.acct)
                .then_with(|| xone_snap::mpt::cmp(&x.under, &y.under))
        });
        {
            use std::sync::atomic::Ordering::Relaxed;
            let n = |x: usize| u64::try_from(x).unwrap_or(u64::MAX);
            self.below_hits
                .fetch_add(n(paths.len() - miss.len()), Relaxed);
            self.hashed.fetch_add(n(miss.len()), Relaxed);
        }
        let mut copy = std::time::Duration::ZERO;
        let mut parallel = 0u64;
        let mut probes = Vec::new();
        // level by level: the checks of a level, then the children of those that split
        let mut levels: Vec<Vec<Check>> = vec![miss.iter().map(|(_, j)| *j).collect()];
        let mut outs: Vec<Vec<Outcome>> = Vec::new();
        let mut snapshot: Option<HashMap<Vec<u8>, B256>> = None;
        loop {
            let jobs = levels.last().map_or(&[][..], Vec::as_slice);
            let children = !outs.is_empty();
            let (got, par) = self.check_jobs(jobs, children, &mut snapshot, &mut copy)?;
            parallel += u64::from(par);
            let mut next = Vec::new();
            let mut out = Vec::with_capacity(got.len());
            for (job, (o, probe)) in jobs.iter().zip(got) {
                probes.push(probe);
                if matches!(o, Outcome::Split) {
                    for i in 0..16u8 {
                        let mut under = job.under;
                        under.push(i);
                        next.push(Check {
                            acct: job.acct,
                            under,
                            levels: job.levels.saturating_sub(1),
                        });
                    }
                }
                out.push(o);
            }
            outs.push(out);
            if next.is_empty() {
                break;
            }
            levels.push(next);
        }
        // the roots of the paths that split, from their children's, deepest level first
        let mut new = Vec::new();
        for lvl in (0..outs.len()).rev() {
            let deeper: Vec<(Check, Checked, bool)> = match outs.get_mut(lvl + 1) {
                Some(o) => levels[lvl + 1]
                    .iter()
                    .zip(std::mem::take(o))
                    .map(|(j, o)| match o {
                        Outcome::Done(c, inline) => Ok((*j, c, inline)),
                        Outcome::Split => {
                            Err(StoreError("a split heal check was not joined".into()))
                        }
                    })
                    .collect::<R<_>>()?,
                None => Vec::new(),
            };
            let mut kids = deeper.chunks(16);
            for (job, o) in levels[lvl].iter().zip(outs[lvl].iter_mut()) {
                if !matches!(o, Outcome::Split) {
                    continue;
                }
                let k = kids
                    .next()
                    .ok_or_else(|| StoreError("a split heal check lost its children".into()))?;
                for (_, (root, key, _), _) in k {
                    if let Some(key) = key {
                        new.push((key.clone(), *root));
                    }
                }
                *o = match join_children(job, k) {
                    Some(c) => Outcome::Done(c, false),
                    None => {
                        // not a branch at the path: hashed whole
                        let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                        let (o, probe) = leaf_root_in(&self.env, None, &pending, *job, false)?;
                        probes.push(probe);
                        o
                    }
                };
            }
        }
        let mut computed: Vec<Option<B256>> = vec![None; paths.len()];
        let mut below = Vec::new();
        let top = outs
            .into_iter()
            .next()
            .ok_or_else(|| StoreError("no heal check level".into()))?;
        for ((i, _), o) in miss.iter().zip(top) {
            let Outcome::Done((root, key, under), _) = o else {
                return Err(StoreError("a split heal check was not joined".into()));
            };
            computed[*i] = Some(root);
            if let Some(k) = key {
                new.push((k, root));
            }
            below.extend(under);
        }
        {
            let mut pf = self.prof.lock().unwrap_or_else(|e| e.into_inner());
            pf.calls += 1;
            pf.parallel += parallel;
            pf.paths += u64::try_from(paths.len()).unwrap_or(u64::MAX);
            pf.copy += copy;
            for p in probes {
                pf.add(p);
            }
            pf.wall += call.elapsed();
        }
        if !below.is_empty() {
            let mut b = self.below.lock().unwrap_or_else(|e| e.into_inner());
            for (k, h) in below {
                if b.len() >= BELOW_MAX {
                    break;
                }
                b.insert(k, h);
            }
        }
        if !new.is_empty() {
            let full = {
                let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                p.extend(new);
                p.len() >= 4096
            };
            if full {
                // the roots are written; no state row changes, so the kept branch hashes stay
                let below =
                    std::mem::take(&mut *self.below.lock().unwrap_or_else(|e| e.into_inner()));
                self.txn(|_| Ok(()))?;
                *self.below.lock().unwrap_or_else(|e| e.into_inner()) = below;
            }
        }
        kept.into_iter()
            .zip(computed)
            .map(|(k, c)| {
                k.or(c)
                    .ok_or_else(|| StoreError("a heal check gave no root".into()))
            })
            .collect()
    }

    fn set_leaves(
        &mut self,
        acct: Option<B256>,
        under: &HealNibbles,
        keep: Option<&HealNibbles>,
        leaves: Vec<(B256, Vec<u8>)>,
    ) -> R<()> {
        self.set_leaves_many(vec![(acct, *under, keep.copied(), leaves)])
    }

    /// The leaves of a whole heal round in one write transaction (GAP-1215: one durable commit per
    /// node was 90 s for 129 k nodes). The held leaves under every path are read in one read
    /// transaction first; the paths of a round do not overlap, so the result is the one the calls one by
    /// one give.
    fn set_leaves_many(&mut self, sets: Vec<LeafSet>) -> R<()> {
        /// One path that changes: the held keys that go and the leaves that come.
        struct Op {
            acct: Option<B256>,
            under: HealNibbles,
            gone: Vec<B256>,
            new: BTreeMap<B256, Vec<u8>>,
        }
        self.settle()?;
        let mut ops = Vec::new();
        {
            let rd = self.env.read().map_err(db)?;
            for (acct, under, keep, leaves) in sets {
                if let Some(a) = &acct {
                    self.touch(a);
                }
                let (t, from, end) = leaf_bounds(acct, &under);
                let kept = keep.as_ref().map(xone_snap::mpt::key_range);
                let new: BTreeMap<B256, Vec<u8>> = leaves.into_iter().collect();
                // ponytail: the keys that go are collected; a trie heal removes few at a time.
                // The subtree an extension keeps is not read (#2767): it was read whole and
                // dropped, every held slot under an extension near a large storage root.
                let pre: &[u8] = acct.as_ref().map_or(&[], |a| a.as_slice());
                let spans: Vec<(Vec<u8>, Option<Vec<u8>>)> = match kept {
                    None => vec![(from, end)],
                    Some((lo, hi)) => {
                        let mut v = vec![(from, Some([pre, lo.as_slice()].concat()))];
                        if let Some(after) = prefix_end(&[pre, hi.as_slice()].concat()) {
                            if end.as_ref().is_none_or(|e| after < *e) {
                                v.push((after, end));
                            }
                        }
                        v
                    }
                };
                let mut gone: Vec<B256> = Vec::new();
                for (a, b) in &spans {
                    gone.extend(
                        rd.range(t, a, b.as_deref())
                            .map_err(db)?
                            .iter()
                            .filter_map(|(k, v)| leaf_of(k, v))
                            .map(|(k, _)| k)
                            .filter(|k| {
                                !kept.is_some_and(|(lo, hi)| *k >= lo && *k <= hi)
                                    && !new.contains_key(k)
                            }),
                    );
                }
                // nothing held under the path and nothing to put there (an empty child of a branch):
                // no transaction, no root to forget (GAP-1214: one commit per empty child of every node)
                if gone.is_empty() && new.is_empty() {
                    continue;
                }
                ops.push(Op {
                    acct,
                    under,
                    gone,
                    new,
                });
            }
        }
        if ops.is_empty() {
            return Ok(());
        }
        // the kept branch hashes of the paths that change go; the others stay for the next round
        // (the writes below forget all of them, so they are set aside and put back)
        let mut below = std::mem::take(&mut *self.below.lock().unwrap_or_else(|e| e.into_inner()));
        for op in &ops {
            forget_below(&mut below, op.acct, &op.under);
            if op.acct.is_none() {
                // an account that goes takes its storage trie with it
                for h in &op.gone {
                    forget_below(&mut below, Some(*h), &HealNibbles::default());
                }
                for h in op.new.keys() {
                    forget_below(&mut below, Some(*h), &HealNibbles::default());
                }
            }
        }
        // accounts that go, and storage that starts over: each is its own transactions, and rare
        let mut accounts: Vec<(B256, Vec<u8>, bool)> = Vec::new();
        {
            let mut forgotten = Vec::new();
            {
                let rd = self.env.read().map_err(db)?;
                for op in ops.iter().filter(|o| o.acct.is_none()) {
                    for (h, v) in &op.new {
                        let acc = dec_account(v)?;
                        let old = match rd
                            .get_with(T::HashedAccounts, h.as_slice(), dec_account)
                            .map_err(db)?
                        {
                            Some(Ok(o)) => Some(o.storage_root),
                            Some(Err(e)) => return Err(e),
                            None => None,
                        };
                        if acc.storage_root == EMPTY_ROOT_HASH
                            && old.is_some_and(|r| r != EMPTY_ROOT_HASH)
                        {
                            forgotten.push(*h);
                        }
                        let dirty =
                            acc.storage_root != EMPTY_ROOT_HASH && old != Some(acc.storage_root);
                        accounts.push((*h, v.clone(), dirty));
                    }
                }
            }
            for op in ops.iter().filter(|o| o.acct.is_none()) {
                for h in &op.gone {
                    self.drop_account(h)?;
                }
            }
            for h in &forgotten {
                self.forget_storage(h)?;
            }
        }
        // the slots of the storage paths
        let mut slots: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for op in ops.iter().filter(|o| o.acct.is_some()) {
            let Some(a) = op.acct else { continue };
            for (k, v) in &op.new {
                let x =
                    U256::decode(&mut &v[..]).map_err(|e| StoreError(format!("slot leaf: {e}")))?;
                slots.push(([a.as_slice(), k.as_slice()].concat(), enc_slot_value(x)));
            }
        }
        self.txn(|tx| {
            for op in &ops {
                match op.acct {
                    None => forget_roots(tx, None, &op.under)?,
                    Some(a) => {
                        forget_roots(tx, Some(a), &op.under)?;
                        for k in &op.gone {
                            tx.del(T::HashedStorages, &[a.as_slice(), k.as_slice()].concat())?;
                        }
                    }
                }
            }
            for (h, v, dirty) in &accounts {
                tx.put(T::HashedAccounts, h.as_slice(), v)?;
                if *dirty {
                    tx.put(T::SnapProgress, &dkey(h), &[])?;
                }
            }
            for (k, v) in &slots {
                tx.put(T::HashedStorages, k, v)?;
            }
            Ok(())
        })?;
        *self.below.lock().unwrap_or_else(|e| e.into_inner()) = below;
        Ok(())
    }

    fn dirty(&self) -> R<Vec<(B256, B256)>> {
        let keys = {
            let rd = self.env.read().map_err(db)?;
            rd.prefix(T::SnapProgress, &[5]).map_err(db)?
        };
        let mut out = Vec::new();
        for (k, _) in keys {
            let h = k
                .get(1..33)
                .and_then(|b| B256::try_from(b).ok())
                .ok_or_else(|| StoreError("dirty key".into()))?;
            if let Some(a) = self.account(&h)? {
                if a.storage_root != EMPTY_ROOT_HASH {
                    out.push((h, a.storage_root));
                }
            }
        }
        Ok(out)
    }

    fn clean(&mut self, acct: &B256) -> R<()> {
        self.txn(|tx| tx.del(T::SnapProgress, &dkey(acct)))
    }

    fn clean_many(&mut self, accts: &[B256]) -> R<()> {
        self.txn(|tx| {
            for a in accts {
                tx.del(T::SnapProgress, &dkey(a))?;
            }
            Ok(())
        })
    }

    fn reconciled(&mut self) -> R<()> {
        let mut p = self.progress.clone();
        p.stale = false;
        self.txn(|tx| self.write_progress(tx, &p))?;
        self.progress = p;
        self.cursor = B256::ZERO;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2743: every phase line gives its unix time and the time of the phase before it; a progress
    /// line gives the time so far and does not end the phase.
    #[test]
    fn phase_lines_give_the_time_of_the_phase_before() {
        let mut at = None;
        let first = phase_line("accounts", &mut at);
        assert!(first.starts_with("snap: phase accounts (at "), "{first}");
        assert!(!first.contains("took"), "{first}");
        std::thread::sleep(Duration::from_millis(20));
        let p = phase_line("heal progress: 10 paths checked", &mut at);
        assert!(p.contains(", accounts for "), "{p}");
        let next = phase_line("heal pass done in 3 s: 84010 paths checked", &mut at);
        let took: u64 = next
            .split(", accounts took ")
            .nth(1)
            .and_then(|r| r.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{next}"));
        assert!(took >= 20, "{next}");
        let last = phase_line("storage", &mut at);
        assert!(last.contains(", heal pass done in 3 s took "), "{last}");
    }
}
