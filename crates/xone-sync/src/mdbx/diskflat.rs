//! [`DiskFlat`]: the flat account and storage state read from the MDBX tables `HashedAccounts` and
//! `HashedStorages` behind two bounded caches (`--state.disk`).
//!
//! The tables are the state. The store writes them in the block's own transaction; this view never
//! writes a row. After the commit the block's diff is written through to the caches
//! ([`FlatWrite::commit_written`]), after an unwind the changeset is ([`FlatWrite::set_hashed_account`]
//! and `set_hashed_slot` only touch the caches), so a cache entry is always what the table holds.
//! A cache entry may say "absent" (`None`, zero).
//!
//! A cache is two generations of a map: a read finds an entry in the young or the old one (and
//! moves it to the young); when the young one is full the old one is dropped and the young becomes
//! old. That is LRU within a factor of two, with no per-entry bookkeeping.
//!
//! The scans ([`FlatRead::hashed_accounts`], [`FlatRead::hashed_slots`]) read pages of [`PAGE`] rows
//! in short read transactions, so the iterator holds no transaction and no copy of the table.
//!
//! A read that fails (a damaged page, a full disk) cannot be reported through [`FlatRead`]: it
//! answers "absent" and sets [`DiskFlat::failed`], which the store checks before it commits and
//! after, and then stops. A block executed on a wrong answer never matches its header's state root.

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    hash::Hash,
    mem,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex, PoisonError,
    },
};

use alloy_primitives::{B256, U256};
use xone_db::mdbx::{prefix_end, Env, T};
use xone_state::{Account, ChangeSet, CowFlat, FlatRead, FlatWrite, HashedDiff};

use super::codec::dec_account;

/// Rows per read transaction of a scan.
pub const PAGE: usize = 20_000;

/// Entries of the young generation of the account cache and of the slot cache (the cache holds up
/// to twice as many).
pub const ACCOUNTS_GEN: usize = 100_000;
pub const SLOTS_GEN: usize = 500_000;

/// `--cache` of a default node, in megabytes: [`caps_for`] of it is about [`ACCOUNTS_GEN`] and
/// [`SLOTS_GEN`].
pub const DEFAULT_CACHE_MB: u32 = 4096;

/// Estimated bytes of one cache entry, key, value and map overhead (not measured): the budget is
/// spent against these.
const ACCOUNT_ENTRY_BYTES: u64 = 200;
const SLOT_ENTRY_BYTES: u64 = 160;

/// Entries per generation of the account cache and the slot cache for `--cache <cache_mb>`: 5 % of
/// the budget goes to the state caches (a fifth to accounts, the rest to slots), and each cache
/// holds two generations. At least one entry each.
pub fn caps_for(cache_mb: u32) -> (usize, usize) {
    let bytes = u64::from(cache_mb) * (1 << 20) / 20;
    let gen = |share: u64, entry: u64| usize::try_from(share / (2 * entry)).unwrap_or(usize::MAX);
    (
        gen(bytes / 5, ACCOUNT_ENTRY_BYTES).max(1),
        gen(bytes - bytes / 5, SLOT_ENTRY_BYTES).max(1),
    )
}

struct Gen<K, V> {
    young: HashMap<K, V>,
    old: HashMap<K, V>,
    cap: usize,
}

impl<K: Hash + Eq + Copy, V: Clone> Gen<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            young: HashMap::new(),
            old: HashMap::new(),
            cap: cap.max(1),
        }
    }

    fn get(&mut self, k: &K) -> Option<V> {
        if let Some(v) = self.young.get(k) {
            return Some(v.clone());
        }
        let v = self.old.remove(k)?;
        self.put(*k, v.clone());
        Some(v)
    }

    fn put(&mut self, k: K, v: V) {
        self.old.remove(&k);
        self.young.insert(k, v);
        if self.young.len() >= self.cap {
            self.old = mem::take(&mut self.young);
        }
    }

    fn len(&self) -> usize {
        self.young.len() + self.old.len()
    }

    fn remove(&mut self, k: &K) {
        self.young.remove(k);
        self.old.remove(k);
    }

    /// Whether `k` is cached, without promoting it.
    fn contains(&self, k: &K) -> bool {
        self.young.contains_key(k) || self.old.contains_key(k)
    }

    /// Up to `max` cached keys, the young generation (used most recently) first, without promoting any.
    fn hot(&self, max: usize) -> Vec<K> {
        self.young
            .keys()
            .chain(self.old.keys().filter(|k| !self.young.contains_key(k)))
            .take(max)
            .copied()
            .collect()
    }
}

/// Hit and miss counts, for the node's log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub account_hits: u64,
    pub account_misses: u64,
    pub slot_hits: u64,
    pub slot_misses: u64,
    /// Nanoseconds spent in database reads on a cache miss (`row_with`, pinned batch fills).
    pub read_ns: u64,
    pub cached: usize,
    /// Entries per generation of each cache (the cache holds up to twice as many).
    pub account_cap: usize,
    pub slot_cap: usize,
}

thread_local! {
    /// Pinned readers on this thread, innermost last.
    static PINS: RefCell<Vec<Arc<Pin>>> = const { RefCell::new(Vec::new()) };
}

/// Ids of [`DiskFlat`]s: a pin serves only the flat that took it.
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

type Row = Result<Option<Vec<u8>>, xone_db::mdbx::MdbxError>;

/// A flat-table key held inline: 32 bytes (account) or 64 bytes (account then slot). No heap
/// allocation per cold key.
#[derive(Clone, Copy)]
struct Key {
    buf: [u8; 64],
    len: u8,
}

impl Key {
    fn account(ha: &B256) -> Self {
        Self::of(&[ha.as_slice()])
    }

    fn slot(ha: &B256, hs: &B256) -> Self {
        Self::of(&[ha.as_slice(), hs.as_slice()])
    }

    fn of(parts: &[&[u8]]) -> Self {
        let mut k = Key {
            buf: [0; 64],
            len: 0,
        };
        for p in parts {
            let at = usize::from(k.len);
            k.buf[at..at + p.len()].copy_from_slice(p);
            k.len += u8::try_from(p.len()).unwrap_or(0); // at most 64 bytes in all
        }
        k
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
}

/// States of a [`Pin`] slot.
const IDLE: u8 = 0;
const REQ: u8 = 1;
const DONE: u8 = 2;
const STOP: u8 = 3;
/// The pin thread is gone (it panicked): no reply will come.
const DEAD: u8 = 4;

/// The one request/reply slot of a thread that holds a pinned MDBX read transaction:
/// the caller fills `keys` and sets [`REQ`], the pin thread fills `rows` and sets [`DONE`]. It is
/// reused for every read of the session, so a read allocates no channel.
struct Pin {
    /// The [`DiskFlat::id`] this pin serves.
    owner: u64,
    state: AtomicU8,
    keys: Mutex<Vec<(T, Key)>>,
    rows: Mutex<Vec<Row>>,
    /// The thread that pinned (the only one that sends requests) and the pin thread.
    caller: std::thread::Thread,
    worker: Mutex<Option<std::thread::Thread>>,
}

impl Pin {
    /// Parks until `done` holds for the state; returns it. Spinning first was slower on a busy
    /// host (swap fixture): the spinner takes the core the other side needs.
    fn wait(&self, done: impl Fn(u8) -> bool) -> u8 {
        loop {
            let s = self.state.load(Ordering::Acquire);
            if done(s) {
                return s;
            }
            std::thread::park();
        }
    }

    fn wake_worker(&self) {
        if let Some(w) = lock(&self.worker).as_ref() {
            w.unpark();
        }
    }

    /// Reads `keys` in the pinned transaction: one round trip for all of them.
    fn get_many(&self, keys: Vec<(T, Key)>) -> Option<Vec<Row>> {
        // a dead pin thread answers nothing: a request would wait forever
        if self.state.load(Ordering::Acquire) == DEAD {
            return None;
        }
        *lock(&self.keys) = keys;
        self.state.store(REQ, Ordering::Release);
        self.wake_worker();
        if self.wait(|s| s == DONE || s == DEAD) != DONE {
            return None;
        }
        let rows = mem::take(&mut *lock(&self.rows));
        self.state.store(IDLE, Ordering::Release);
        Some(rows)
    }

    /// The pin thread: answers requests from `rd` until [`STOP`].
    fn serve(&self, rd: &xone_db::mdbx::Rd<'_>) {
        /// Marks the slot dead if the loop unwinds, so the caller does not wait forever.
        struct Dead<'a>(&'a Pin);
        impl Drop for Dead<'_> {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    self.0.state.store(DEAD, Ordering::Release);
                    self.0.caller.unpark();
                }
            }
        }
        let _dead = Dead(self);
        while self.wait(|s| s == REQ || s == STOP) == REQ {
            let keys = mem::take(&mut *lock(&self.keys));
            let rows = keys.iter().map(|(t, k)| rd.get(*t, k.as_slice())).collect();
            *lock(&self.rows) = rows;
            self.state.store(DONE, Ordering::Release);
            self.caller.unpark();
        }
    }
}

/// A pinned MDBX read transaction for the current thread. Drop it before the store publishes a write.
pub struct PinGuard {
    pin: Arc<Pin>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for PinGuard {
    fn drop(&mut self) {
        PINS.with(|p| p.borrow_mut().retain(|x| !Arc::ptr_eq(x, &self.pin)));
        self.pin.state.store(STOP, Ordering::Release);
        self.pin.wake_worker();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

pub struct DiskFlat {
    /// Pins on this thread serve the flat with their owner id only: an RPC view's pin must not
    /// answer (and fill the cache of) the store's own flat on the same thread.
    id: u64,
    env: Arc<Env>,
    accounts: Mutex<Gen<B256, Option<Account>>>,
    slots: Mutex<Gen<(B256, B256), U256>>,
    failed: AtomicBool,
    /// Every failed read since creation, never cleared: readers other than the store (the RPC)
    /// compare it around their reads without touching [`Self::failed`].
    failures: AtomicU64,
    counts: [AtomicU64; 5],
    /// MDBX read transactions this view started.
    tx_opens: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl DiskFlat {
    pub fn new(env: Arc<Env>) -> Self {
        Self::with_caps(env, ACCOUNTS_GEN, SLOTS_GEN)
    }

    pub(crate) fn env(&self) -> Arc<Env> {
        self.env.clone()
    }

    /// Caches of `accounts` and `slots` entries per generation (tests use tiny ones, so that nearly
    /// every read goes to the tables).
    pub fn with_caps(env: Arc<Env>, accounts: usize, slots: usize) -> Self {
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            env,
            accounts: Mutex::new(Gen::new(accounts)),
            slots: Mutex::new(Gen::new(slots)),
            failed: AtomicBool::new(false),
            failures: AtomicU64::new(0),
            counts: Default::default(),
            tx_opens: AtomicU64::new(0),
        }
    }

    /// A read failed: an answer of this view may be wrong.
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> Stats {
        let c = |i: usize| self.counts[i].load(Ordering::Relaxed);
        let (accounts, slots) = (lock(&self.accounts), lock(&self.slots));
        Stats {
            account_hits: c(0),
            account_misses: c(1),
            slot_hits: c(2),
            slot_misses: c(3),
            read_ns: c(4),
            cached: accounts.len() + slots.len(),
            account_cap: accounts.cap,
            slot_cap: slots.cap,
        }
    }

    fn count(&self, i: usize) {
        self.counts[i].fetch_add(1, Ordering::Relaxed);
    }

    fn fail(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        self.failed.store(true, Ordering::Relaxed);
    }

    /// Failed reads since this view was created; unlike [`Self::failed`] never cleared.
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    /// Reads a row with `f` run on the stored bytes where they are read: from the database page itself
    /// inside the read transaction, so no owned copy is made first; a pinned read answers an owned row.
    fn row_with<X>(&self, t: T, key: &[u8], f: impl FnOnce(&[u8]) -> X) -> Option<Option<X>> {
        let start = std::time::Instant::now();
        let out = self.row_with_untimed(t, key, f);
        self.add_read_ns(start);
        out
    }

    fn add_read_ns(&self, start: std::time::Instant) {
        let ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.counts[4].fetch_add(ns, Ordering::Relaxed);
    }

    fn row_with_untimed<X>(
        &self,
        t: T,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> X,
    ) -> Option<Option<X>> {
        if let Some(v) = pinned_get(self.id, t, key) {
            return match v {
                Ok(v) => Some(v.map(|b| f(&b))),
                Err(_) => {
                    self.fail();
                    None
                }
            };
        }
        self.tx_opens.fetch_add(1, Ordering::Relaxed);
        match self.env.read().and_then(|rd| rd.get_with(t, key, f)) {
            Ok(v) => Some(v),
            Err(_) => {
                self.fail();
                None
            }
        }
    }

    /// Opens one read transaction and uses it for every cache miss on this thread until the guard is dropped.
    /// Do not hold the guard across a write publication.
    pub fn pin(&self) -> Option<PinGuard> {
        self.tx_opens.fetch_add(1, Ordering::Relaxed);
        let env = self.env.clone();
        let pin = Arc::new(Pin {
            owner: self.id,
            state: AtomicU8::new(IDLE),
            keys: Mutex::new(Vec::new()),
            rows: Mutex::new(Vec::new()),
            caller: std::thread::current(),
            worker: Mutex::new(None),
        });
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let p = pin.clone();
        let join = std::thread::Builder::new()
            .name("xone-mdbx-pin".into())
            .spawn(move || {
                let Ok(rd) = env.read() else {
                    let _ = ready_tx.send(false);
                    return;
                };
                let _ = ready_tx.send(true);
                p.serve(&rd);
            })
            .ok()?;
        *lock(&pin.worker) = Some(join.thread().clone());
        if !ready_rx.recv().ok().unwrap_or(false) {
            let _ = join.join();
            return None;
        }
        PINS.with(|p| p.borrow_mut().push(pin.clone()));
        Some(PinGuard {
            pin,
            join: Some(join),
        })
    }

    /// Read transactions started by this view (pinned sessions and unpinned misses).
    pub fn tx_opens(&self) -> u64 {
        self.tx_opens.load(Ordering::Relaxed)
    }

    /// Hashed accounts at or above `from`, in key order (resume).
    pub fn hashed_accounts_from(
        &self,
        from: Vec<u8>,
    ) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        Box::new(
            Scan::new(self, T::HashedAccounts, from, None).filter_map(|(k, v)| {
                let ha = B256::try_from(k.as_slice()).ok()?;
                match dec_account(&v) {
                    Some(a) => Some((ha, a)),
                    None => {
                        self.fail();
                        None
                    }
                }
            }),
        )
    }
}

impl DiskFlat {
    /// the accounts above 2^256, by key, read in 16 key ranges at once. One thread took 4.1 to
    /// 4.4 s for the whole `HashedAccounts` table on a cold page cache at each start of a mainnet node.
    pub fn wide_accounts(&self) -> Vec<(B256, Account)> {
        const PARTS: u16 = 16;
        let step = 256 / PARTS;
        let bound = |i: u16| u8::try_from(i * step).unwrap_or(u8::MAX);
        std::thread::scope(|sc| {
            let jobs: Vec<_> = (0..PARTS)
                .map(|i| {
                    let from = vec![bound(i)];
                    let end = (i + 1 < PARTS).then(|| vec![bound(i + 1)]);
                    sc.spawn(move || {
                        self.hashed_accounts_range(from, end)
                            .filter(|(_, a)| a.balance.is_wide())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            jobs.into_iter()
                .flat_map(|j| j.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .collect()
        })
    }

    fn hashed_accounts_range(
        &self,
        from: Vec<u8>,
        end: Option<Vec<u8>>,
    ) -> impl Iterator<Item = (B256, Account)> + '_ {
        Scan::new(self, T::HashedAccounts, from, end).filter_map(|(k, v)| {
            let ha = B256::try_from(k.as_slice()).ok()?;
            match dec_account(&v) {
                Some(a) => Some((ha, a)),
                None => {
                    self.fail();
                    None
                }
            }
        })
    }
}

fn pinned_get(owner: u64, t: T, key: &[u8]) -> Option<Row> {
    pinned_get_many(owner, vec![(t, Key::of(&[key]))])?.pop()
}

/// Reads `keys` in the innermost transaction this thread pinned for flat `owner`, in one round
/// trip; `None` when no such pin is active. A pin whose thread is gone answers every key with an
/// error, so the read is counted as failed: a fresh transaction would be newer than the pinned one.
fn pinned_get_many(owner: u64, keys: Vec<(T, Key)>) -> Option<Vec<Row>> {
    let pin = PINS.with(|p| p.borrow().iter().rev().find(|x| x.owner == owner).cloned())?;
    let n = keys.len();
    Some(pin.get_many(keys).unwrap_or_else(|| {
        (0..n)
            .map(|_| Err(xone_db::mdbx::MdbxError::busy()))
            .collect()
    }))
}

/// fewer cold keys than this are left to the executor's own serial prefetch; a thread
/// costs more. A test sets it to 0 to run the parallel path on a small block ([`set_warm_min`]).
static WARM_MIN: AtomicUsize = AtomicUsize::new(64);

/// Sets the cold-key count from which [`FlatRead::warm`] reads on threads (tests).
#[doc(hidden)]
pub fn set_warm_min(n: usize) {
    WARM_MIN.store(n, Ordering::Relaxed);
}
/// Threads of one warm pass (each opens one read transaction).
const WARM_THREADS: usize = 8;

impl DiskFlat {
    /// Reads the table rows of the uncached `keys` on up to [`WARM_THREADS`] threads, each in its
    /// own read transaction, and drops what it read: the pages are then in memory for the serial
    /// reads that follow. The caches, the counters and the failure flag are not touched, so a
    /// row read here from a newer transaction than the pinned one can never be served.
    fn warm_rows(&self, cold: &[(T, Key)]) {
        if cold.is_empty() || cold.len() < WARM_MIN.load(Ordering::Relaxed) {
            return;
        }
        let cores = xone_primitives::cpus::cpus();
        let threads = cores.clamp(1, WARM_THREADS);
        let chunk = cold.len().div_ceil(threads);
        // the import thread waits for the scope: that wall time is read time (not a per-thread sum)
        let start = std::time::Instant::now();
        std::thread::scope(|s| {
            for part in cold.chunks(chunk) {
                let env = &self.env;
                s.spawn(move || {
                    let Ok(rd) = env.read() else {
                        return;
                    };
                    for (t, key) in part {
                        let _ = rd.get_with(*t, key.as_slice(), |r| r.len());
                    }
                });
            }
        });
        self.add_read_ns(start);
    }

    /// The table keys of the uncached `keys`, each once.
    fn cold_keys(&self, keys: &[(B256, Option<B256>)]) -> Vec<(T, Key)> {
        let accounts = lock(&self.accounts);
        let slots = lock(&self.slots);
        let mut seen = std::collections::HashSet::new();
        keys.iter()
            .filter(|k| seen.insert(**k))
            .filter_map(|(ha, hs)| match hs {
                None => (!accounts.contains(ha)).then(|| (T::HashedAccounts, Key::account(ha))),
                Some(hs) => {
                    (!slots.contains(&(*ha, *hs))).then(|| (T::HashedStorages, Key::slot(ha, hs)))
                }
            })
            .collect()
    }

    /// with a pin active on this thread, reads the `cold` rows in the pinned transaction in
    /// one round trip and caches them, absent rows as absent. That is the transaction every other
    /// read of the session uses, so the cache holds what those reads would have answered. Without
    /// a pin it does nothing (a row of a newer transaction must never be cached for a pinned one).
    fn fill_pinned(&self, cold: Vec<(T, Key)>) {
        if cold.is_empty() {
            return;
        }
        let start = std::time::Instant::now();
        let rows = pinned_get_many(self.id, cold.clone());
        let Some(rows) = rows else {
            return;
        };
        self.add_read_ns(start);
        let mut accounts = lock(&self.accounts);
        let mut slots = lock(&self.slots);
        for ((t, key), row) in cold.into_iter().zip(rows) {
            let Ok(row) = row else {
                self.fail();
                continue;
            };
            let key = key.as_slice();
            let ha = B256::from_slice(&key[..32]);
            if t == T::HashedAccounts {
                let acc = match row {
                    None => None,
                    Some(b) => match dec_account(&b) {
                        Some(a) => Some(a),
                        None => {
                            self.fail();
                            continue;
                        }
                    },
                };
                self.count(1);
                accounts.put(ha, acc);
            } else {
                let v = match row {
                    None => U256::ZERO,
                    Some(b) if b.len() <= 32 => U256::from_be_slice(&b),
                    Some(_) => {
                        self.fail();
                        continue;
                    }
                };
                self.count(3);
                slots.put((ha, B256::from_slice(&key[32..])), v);
            }
        }
    }
}

/// The hashed keys of the account cache and of the slot cache ([`DiskFlat::hot_keys`]).
pub type HotKeys = (Vec<B256>, Vec<(B256, B256)>);

/// Keys read per round of [`DiskFlat::prefill`]: the deadline is checked between rounds.
const PREFILL_ROUND: usize = 4_096;

impl DiskFlat {
    /// The hashed keys of the account cache and the slot cache for a keys-only warm-start file
    /// (`xone_node::warm_keys`): the young generation of each cache first, at most a fifth of `max`
    /// accounts (the share of the account cache in `caps_for`) and the rest slots. No value.
    pub fn hot_keys(&self, max: usize) -> HotKeys {
        let accounts = lock(&self.accounts).hot(max / 5);
        let slots = lock(&self.slots).hot(max - accounts.len());
        (accounts, slots)
    }

    /// Reads the uncached `accounts` and `slots` through the normal read path, which caches them,
    /// in rounds of [`PREFILL_ROUND`] keys (the rows of a round are first read on threads, as
    /// [`FlatRead::warm`] does), and stops at `deadline`. Returns the keys read.
    ///
    /// Only for a view that nothing else reads or writes yet (the store at start, before the
    /// import runs): a row read here and a block's write-through to the caches must not race, or the
    /// cache could keep the older row. Every answer still comes from the tables, so a wrong key
    /// list only warms the wrong keys.
    pub fn prefill(
        &self,
        accounts: &[B256],
        slots: &[(B256, B256)],
        deadline: std::time::Instant,
    ) -> usize {
        let keys: Vec<(B256, Option<B256>)> = accounts
            .iter()
            .map(|a| (*a, None))
            .chain(slots.iter().map(|(a, s)| (*a, Some(*s))))
            .collect();
        let mut read = 0;
        for round in keys.chunks(PREFILL_ROUND) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let cold = self.cold_keys(round);
            self.warm_rows(&cold);
            for (t, key) in &cold {
                let k = key.as_slice();
                let ha = B256::from_slice(&k[..32]);
                if *t == T::HashedAccounts {
                    let _ = self.hashed_account(ha);
                } else {
                    let _ = self.hashed_storage(ha, B256::from_slice(&k[32..]));
                }
            }
            read += cold.len();
        }
        read
    }
}

impl FlatRead for DiskFlat {
    fn warm(&self, keys: &[(B256, Option<B256>)]) {
        let cold = self.cold_keys(keys);
        self.warm_rows(&cold);
        self.fill_pinned(cold);
    }

    fn hashed_account(&self, ha: B256) -> Option<Account> {
        if let Some(a) = lock(&self.accounts).get(&ha) {
            self.count(0);
            return a;
        }
        self.count(1);
        let acc = match self.row_with(T::HashedAccounts, ha.as_slice(), dec_account)? {
            None => None,
            Some(Some(a)) => Some(a),
            Some(None) => {
                self.fail();
                return None;
            }
        };
        lock(&self.accounts).put(ha, acc.clone());
        acc
    }

    fn hashed_storage(&self, ha: B256, hs: B256) -> U256 {
        if let Some(v) = lock(&self.slots).get(&(ha, hs)) {
            self.count(2);
            return v;
        }
        self.count(3);
        let key = [ha.as_slice(), hs.as_slice()].concat();
        let v = match self.row_with(T::HashedStorages, &key, |r| {
            if r.len() <= 32 {
                Ok(U256::from_be_slice(r))
            } else {
                Err(())
            }
        }) {
            None => return U256::ZERO,
            Some(None) => U256::ZERO,
            Some(Some(Ok(v))) => v,
            Some(Some(Err(()))) => {
                self.fail();
                return U256::ZERO;
            }
        };
        lock(&self.slots).put((ha, hs), v);
        v
    }

    fn hashed_accounts(&self) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        self.hashed_accounts_from(Vec::new())
    }

    fn hashed_slots(&self, ha: B256) -> Box<dyn Iterator<Item = (B256, U256)> + '_> {
        Box::new(
            Scan::new(
                self,
                T::HashedStorages,
                ha.to_vec(),
                prefix_end(ha.as_slice()),
            )
            .filter_map(|(k, v)| {
                let hs = B256::try_from(k.get(32..)?).ok()?;
                if v.len() > 32 {
                    self.fail();
                    return None;
                }
                Some((hs, U256::from_be_slice(&v)))
            }),
        )
    }
}

/// Rows of `t` from `next` up to `end`, one page per read transaction.
struct Scan<'a> {
    flat: &'a DiskFlat,
    t: T,
    next: Option<Vec<u8>>,
    end: Option<Vec<u8>>,
    page: VecDeque<(Vec<u8>, Vec<u8>)>,
}

impl<'a> Scan<'a> {
    fn new(flat: &'a DiskFlat, t: T, from: Vec<u8>, end: Option<Vec<u8>>) -> Self {
        Self {
            flat,
            t,
            next: Some(from),
            end,
            page: VecDeque::new(),
        }
    }
}

impl Iterator for Scan<'_> {
    type Item = (Vec<u8>, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.page.is_empty() {
            let from = self.next.take()?;
            let rows = match self
                .flat
                .env
                .read()
                .and_then(|rd| rd.range_limit(self.t, &from, self.end.as_deref(), PAGE))
            {
                Ok(r) => r,
                Err(_) => {
                    self.flat.fail();
                    return None;
                }
            };
            if rows.len() == PAGE {
                // the key after the last one of the page
                self.next = rows.last().map(|(k, _)| [k.as_slice(), &[0]].concat());
            }
            self.page = rows.into();
        }
        self.page.pop_front()
    }
}

/// Cache writes only: the tables are the store's to write, and it has done so (a block commit) or
/// is about to read them back (an unwind).
impl FlatWrite for DiskFlat {
    fn set_hashed_account(&mut self, ha: B256, account: Option<Account>) {
        lock(&self.accounts).put(ha, account);
    }

    fn set_hashed_slot(&mut self, ha: B256, hs: B256, value: U256) {
        lock(&self.slots).put((ha, hs), value);
    }

    /// Writes the block through to the caches: every account the diff lists, every slot it lists,
    /// and every slot the changeset lists that the diff does not (those of a deleted account, now
    /// zero).
    fn commit_written(&mut self, diff: &HashedDiff, cs: &ChangeSet) {
        let mut slots = lock(&self.slots);
        for &(ha, hs) in cs.storage.keys().chain(diff.storage.keys()) {
            let v = if matches!(diff.accounts.get(&ha), Some(None)) {
                U256::ZERO
            } else {
                diff.storage.get(&(ha, hs)).copied().unwrap_or(U256::ZERO)
            };
            slots.put((ha, hs), v);
        }
        drop(slots);
        let mut accounts = lock(&self.accounts);
        for (ha, new) in &diff.accounts {
            accounts.put(*ha, new.clone());
        }
        // the diff holds the storage root before the block; the row holds the trie's
        for ha in diff
            .storage
            .keys()
            .map(|k| k.0)
            .chain(diff.wiped.iter().copied())
        {
            accounts.remove(&ha);
        }
    }
}

/// The flat state of a store: the whole state in memory, or the tables behind caches.
#[allow(clippy::large_enum_variant)] // one per store, never moved in a hot path
pub enum Flat {
    Mem(CowFlat),
    Disk(DiskFlat),
}

impl FlatRead for Flat {
    fn warm(&self, keys: &[(B256, Option<B256>)]) {
        if let Flat::Disk(f) = self {
            f.warm(keys);
        }
    }
    fn hashed_account(&self, ha: B256) -> Option<Account> {
        match self {
            Flat::Mem(f) => f.hashed_account(ha),
            Flat::Disk(f) => f.hashed_account(ha),
        }
    }
    fn hashed_storage(&self, ha: B256, hs: B256) -> U256 {
        match self {
            Flat::Mem(f) => f.hashed_storage(ha, hs),
            Flat::Disk(f) => f.hashed_storage(ha, hs),
        }
    }
    fn hashed_accounts(&self) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        match self {
            Flat::Mem(f) => f.hashed_accounts(),
            Flat::Disk(f) => f.hashed_accounts(),
        }
    }
    fn hashed_slots(&self, ha: B256) -> Box<dyn Iterator<Item = (B256, U256)> + '_> {
        match self {
            Flat::Mem(f) => f.hashed_slots(ha),
            Flat::Disk(f) => f.hashed_slots(ha),
        }
    }
    fn hashed_accounts_from(&self, from: B256) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        match self {
            Flat::Mem(f) => f.hashed_accounts_from(from),
            Flat::Disk(f) => f.hashed_accounts_from(from.to_vec()),
        }
    }
}

impl FlatWrite for Flat {
    fn set_hashed_account(&mut self, ha: B256, account: Option<Account>) {
        match self {
            Flat::Mem(f) => f.set_hashed_account(ha, account),
            Flat::Disk(f) => f.set_hashed_account(ha, account),
        }
    }
    fn set_hashed_slot(&mut self, ha: B256, hs: B256, value: U256) {
        match self {
            Flat::Mem(f) => f.set_hashed_slot(ha, hs, value),
            Flat::Disk(f) => f.set_hashed_slot(ha, hs, value),
        }
    }
    fn commit_written(&mut self, diff: &HashedDiff, cs: &ChangeSet) {
        match self {
            Flat::Mem(f) => f.commit_written(diff, cs),
            Flat::Disk(f) => f.commit_written(diff, cs),
        }
    }
}

impl Flat {
    /// [`DiskFlat::pin`] when this is a disk flat; `None` for the in-memory one.
    pub fn pin(&self) -> Option<PinGuard> {
        match self {
            Flat::Disk(f) => f.pin(),
            Flat::Mem(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cold key held inline is the bytes the table is keyed by, for both table shapes.
    #[test]
    fn inline_key_is_the_table_key() {
        let (a, s) = (B256::repeat_byte(1), B256::repeat_byte(2));
        assert_eq!(Key::account(&a).as_slice(), a.as_slice());
        assert_eq!(
            Key::slot(&a, &s).as_slice(),
            [a.as_slice(), s.as_slice()].concat()
        );
    }
    use crate::mdbx::{
        changeset_of, check_reverted,
        history::{root_at, HistState},
        put_account, put_slot, revert_block, write_diff, Preimages,
    };
    use alloy_primitives::{keccak256, Address};
    use proptest::prelude::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering as O},
    };
    use xone_primitives::WideBalance;
    use xone_state::{MemFlat, StateDiff, StateRead};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let d = std::env::temp_dir().join(format!(
                "xone-diskflat-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, O::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&d);
            Self(d)
        }
        fn env(&self) -> Arc<Env> {
            let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
            Arc::new(Env::open(&self.0, &names).unwrap())
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn acc(nonce: u64) -> Account {
        Account {
            nonce,
            balance: WideBalance::from(U256::from(nonce * 7)),
            ..Account::default()
        }
    }

    fn addr(i: u8) -> Address {
        Address::repeat_byte(i + 1)
    }

    #[derive(Debug, Clone)]
    enum Op {
        Block(Vec<(u8, Option<u64>)>, Vec<(u8, u8, u8)>, Vec<u8>),
        Unwind,
        Restart,
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            6 => (
                prop::collection::vec((0u8..4, prop::option::of(1u64..4)), 0..4),
                prop::collection::vec((0u8..4, 0u8..4, 0u8..3), 0..6),
                prop::collection::vec(0u8..4, 0..3),
            )
                .prop_map(|(a, s, w)| Op::Block(a, s, w)),
            2 => Just(Op::Unwind),
            1 => Just(Op::Restart),
        ]
    }

    fn same(disk: &DiskFlat, mem: &MemFlat) {
        for i in 0..4 {
            let ha = keccak256(addr(i));
            assert_eq!(
                disk.hashed_account(ha),
                mem.hashed_account(ha),
                "account {i}"
            );
            assert_eq!(
                disk.hashed_slots(ha).collect::<Vec<_>>(),
                mem.hashed_slots(ha).collect::<Vec<_>>(),
                "slots of {i}"
            );
            for j in 0..4 {
                let hs = keccak256(B256::repeat_byte(j + 1));
                assert_eq!(disk.hashed_storage(ha, hs), mem.hashed_storage(ha, hs));
            }
        }
        assert_eq!(
            disk.hashed_accounts().collect::<Vec<_>>(),
            mem.hashed_accounts().collect::<Vec<_>>()
        );
        assert!(!disk.failed());
    }

    /// the ranged scan finds every wide account of the table, in each of its key ranges.
    #[test]
    fn the_ranged_wide_scan_finds_every_wide_account() {
        let dir = Dir::new();
        let env = dir.env();
        let mut d = StateDiff::default();
        let mut want = Vec::new();
        for i in 0..=255u8 {
            let a = Address::repeat_byte(i);
            let mut account = acc(u64::from(i) + 1);
            if i % 7 == 0 {
                // a 33-byte balance: above 2^256
                let mut b = vec![1u8];
                b.extend_from_slice(&[i; 32]);
                account.balance = WideBalance::from_be_bytes(&b);
                assert!(account.balance.is_wide());
                want.push((keccak256(a), account.clone()));
            }
            d.accounts.insert(a, Some(account));
        }
        let tx = env.write().unwrap();
        write_diff(&tx, 1, &d, true, Preimages::All).unwrap();
        tx.commit().unwrap();
        let disk = DiskFlat::new(env);
        let mut got = disk.wide_accounts();
        got.sort_by_key(|(k, _)| *k);
        want.sort_by_key(|(k, _)| *k);
        assert_eq!(got, want);
        let serial: Vec<_> = disk
            .hashed_accounts()
            .filter(|(_, a)| a.balance.is_wide())
            .collect();
        assert_eq!(got, serial);
        assert!(!disk.failed());
    }

    /// The disk flat state, driven the way the store drives it (rows first, then the cache), against
    /// a `MemFlat` that applies the same blocks, unwinds and restarts.
    fn run(ops: Vec<Op>, caps: (usize, usize)) {
        let dir = Dir::new();
        let env = dir.env();
        let mut disk = DiskFlat::with_caps(env.clone(), caps.0, caps.1);
        let mut mem = MemFlat::default();
        let mut stack: Vec<(u64, ChangeSet)> = Vec::new();
        // archive: the state after every block of the stack, to check the history rows against
        let mut states = vec![MemFlat::default()];
        for op in ops {
            match op {
                Op::Block(accounts, slots, wipe) => {
                    let n = u64::try_from(stack.len()).unwrap() + 1;
                    let mut d = StateDiff::default();
                    for (i, a) in accounts {
                        d.accounts.insert(addr(i), a.map(acc));
                    }
                    for (i, j, v) in slots {
                        d.storage
                            .insert((addr(i), B256::repeat_byte(j + 1)), U256::from(v));
                    }
                    // ADR-011: an account that ends as `Some` may be deleted and created again
                    for w in wipe {
                        if matches!(d.accounts.get(&addr(w)), Some(Some(_))) {
                            d.wiped.insert(addr(w));
                        }
                    }
                    let tx = env.write().unwrap();
                    write_diff(&tx, n, &d, true, Preimages::All).unwrap();
                    tx.commit().unwrap();
                    let cs = d.apply(&mut mem).unwrap();
                    let from_rows = changeset_of(&env.read().unwrap(), n).unwrap();
                    assert_eq!(from_rows, cs, "the rows hold the changeset");
                    disk.commit_written(&d.hashed(), &from_rows);
                    stack.push((n, cs));
                    states.push(mem.clone());
                }
                Op::Unwind => {
                    if let Some((n, cs)) = stack.pop() {
                        let tx = env.write().unwrap();
                        let reverted = revert_block(&tx, n).unwrap();
                        tx.commit().unwrap();
                        // B-4: what the unwind reverts is the changeset the model holds
                        let model = [(n, std::sync::Arc::new(cs.clone()))];
                        let check = check_reverted(&model, &[(n, reverted)]);
                        assert!(
                            check.mismatches.is_empty(),
                            "reverted rows: {}",
                            check.mismatches.join("; ")
                        );
                        cs.revert(&mut mem);
                        cs.revert(&mut disk);
                        states.pop();
                    }
                }
                Op::Restart => disk = DiskFlat::with_caps(env.clone(), caps.0, caps.1),
            }
            same(&disk, &mem);
            history_is_every_state(&env, &stack, &states);
        }
    }

    /// The history rows give the state after every block of the stack, and hold the rows of those
    /// blocks only: an unwind removed the rows of the blocks it popped.
    fn history_is_every_state(env: &Env, stack: &[(u64, ChangeSet)], states: &[MemFlat]) {
        let rd = env.read().unwrap();
        for (k, want) in states.iter().enumerate() {
            let k = u64::try_from(k).unwrap();
            let h = HistState::new(&rd, k);
            for i in 0..4 {
                let ha = keccak256(addr(i));
                assert_eq!(
                    h.account(addr(i)),
                    want.hashed_account(ha),
                    "block {k} account {i}"
                );
                for j in 0..4 {
                    let s = B256::repeat_byte(j + 1);
                    assert_eq!(
                        h.storage(addr(i), s),
                        want.hashed_storage(ha, keccak256(s)),
                        "block {k} slot {i}/{j}"
                    );
                }
            }
            assert!(h.failed().is_none());
            assert_eq!(
                root_at(&rd, k).unwrap(),
                xone_state::trie::flat_root(want),
                "root at {k}"
            );
            // pages of one and two rows cross every page boundary of both scans
            for page in [1, 2, 3] {
                assert_eq!(
                    super::super::history::root_at_paged(&rd, k, page).unwrap(),
                    xone_state::trie::flat_root(want),
                    "root at {k}, page {page}"
                );
            }
        }
        let (a, s) = stack.iter().fold((0, 0), |(a, s), (_, cs)| {
            (a + cs.accounts.len(), s + cs.storage.len())
        });
        assert_eq!(rd.entries(T::AccountHistory).unwrap(), a);
        assert_eq!(rd.entries(T::StorageHistory).unwrap(), s);
    }

    /// an account is decoded where it is read; the value is exact, an absent row is `None`, and a row that
    /// does not decode is the same explicit failure as before (no account, `failed` set).
    #[test]
    fn an_account_row_is_decoded_in_place_exactly_or_fails() {
        let dir = Dir::new();
        let env = dir.env();
        let a = Account {
            nonce: 9,
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(30))),
            ..Account::default()
        };
        let (ok, bad, absent) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let tx = env.write().unwrap();
        tx.put(T::HashedAccounts, ok.as_slice(), &a.rlp()).unwrap();
        tx.put(T::HashedAccounts, bad.as_slice(), &[0xff, 0x01])
            .unwrap();
        tx.commit().unwrap();
        // caps of 1: nothing stays cached, every read goes to the table
        let disk = DiskFlat::with_caps(env, 1, 1);
        assert_eq!(disk.hashed_account(ok), Some(a.clone()));
        assert_eq!(disk.hashed_account(absent), None);
        assert!(!disk.failed());
        assert_eq!(disk.hashed_account(bad), None);
        assert!(disk.failed(), "a malformed row sets the failure flag");
        assert_eq!(
            disk.hashed_account(ok),
            Some(a),
            "and the next read is unaffected"
        );
    }

    /// a damaged history row is an error at every page size, never a root.
    #[test]
    fn a_damaged_history_row_is_an_error_not_a_root() {
        let dir = Dir::new();
        let env = dir.env();
        let mut d = StateDiff::default();
        d.accounts.insert(addr(0), Some(acc(1)));
        let tx = env.write().unwrap();
        write_diff(&tx, 1, &d, true, Preimages::All).unwrap();
        let mut d2 = StateDiff::default();
        d2.accounts.insert(addr(0), Some(acc(2)));
        write_diff(&tx, 2, &d2, true, Preimages::All).unwrap();
        tx.commit().unwrap();
        let rd = env.read().unwrap();
        assert!(root_at(&rd, 1).is_ok());
        drop(rd);
        // a history key of the wrong length
        let tx = env.write().unwrap();
        tx.put(T::AccountHistory, &[7u8; 5], &[0]).unwrap();
        tx.commit().unwrap();
        let rd = env.read().unwrap();
        for page in [1, 2, 4096] {
            let e = super::super::history::root_at_paged(&rd, 1, page).err();
            assert!(
                e.is_some_and(|e| e.to_string().contains("key of 5 bytes")),
                "page {page}"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn disk_flat_equals_mem_flat(ops in prop::collection::vec(op(), 1..24)) {
            run(ops.clone(), (1, 1)); // every read goes to the tables
            run(ops.clone(), (2, 3));
            run(ops, (100, 100)); // everything stays cached
        }
    }

    /// the parallel warm reads the cold rows and leaves every cache, counter and read
    /// result as it was: the reads after it equal those of a flat that was never warmed.
    #[test]
    fn warming_changes_no_read_result_cache_or_counter() {
        let dir = Dir::new();
        let env = dir.env();
        let tx = env.write().unwrap();
        let mut keys = vec![];
        for i in 0..300u64 {
            let ha = keccak256(i.to_be_bytes());
            put_account(&tx, &ha, &acc(i).rlp()).unwrap();
            let hs = keccak256((i + 1_000).to_be_bytes());
            put_slot(&tx, &ha, &hs, &U256::from(i + 7).to_be_bytes::<32>()).unwrap();
            keys.push((ha, None));
            keys.push((ha, Some(hs)));
        }
        // absent rows are warmed too
        keys.push((B256::repeat_byte(0xee), None));
        keys.push((B256::repeat_byte(0xee), Some(B256::repeat_byte(1))));
        tx.commit().unwrap();
        let warmed = DiskFlat::new(env.clone());
        let cold = DiskFlat::new(env);
        let before = warmed.stats();
        warmed.warm(&keys);
        // the wait for the prefetch is read time, a clock; no count changes
        let nt = |d: &DiskFlat| Stats {
            read_ns: 0,
            ..d.stats()
        };
        assert_eq!(
            nt(&warmed),
            Stats {
                read_ns: 0,
                ..before
            },
            "nothing cached or counted"
        );
        assert_eq!(warmed.failures(), 0);
        for (ha, hs) in &keys {
            match hs {
                None => assert_eq!(warmed.hashed_account(*ha), cold.hashed_account(*ha)),
                Some(hs) => {
                    assert_eq!(
                        warmed.hashed_storage(*ha, *hs),
                        cold.hashed_storage(*ha, *hs)
                    );
                }
            }
        }
        assert_eq!(nt(&warmed), nt(&cold));
        // cached keys are skipped: a second pass over a warm cache reads nothing
        warmed.warm(&keys);
        assert_eq!(nt(&warmed), nt(&cold));
    }

    #[test]
    fn a_miss_adds_read_time_and_a_hit_adds_none() {
        let dir = Dir::new();
        let env = dir.env();
        let a = keccak256(addr(0));
        let tx = env.write().unwrap();
        put_account(&tx, &a, &acc(1).rlp()).unwrap();
        tx.commit().unwrap();
        let flat = DiskFlat::new(env);
        assert_eq!(flat.stats().read_ns, 0);
        flat.hashed_account(a);
        let after_miss = flat.stats().read_ns;
        assert!(after_miss > 0, "a miss reads the table");
        flat.hashed_account(a);
        assert_eq!(flat.stats().read_ns, after_miss, "a hit does not");
    }

    #[test]
    fn the_parallel_prefetch_wait_is_read_time() {
        let dir = Dir::new();
        let env = dir.env();
        let a = keccak256(addr(0));
        let tx = env.write().unwrap();
        put_account(&tx, &a, &acc(1).rlp()).unwrap();
        tx.commit().unwrap();
        let flat = DiskFlat::new(env);
        set_warm_min(0);
        flat.warm_rows(&[(T::HashedAccounts, Key::of(&[a.as_slice()]))]);
        set_warm_min(64);
        assert!(
            flat.stats().read_ns > 0,
            "the import thread waited for the scope"
        );
    }

    /// a pinned session answers from its own snapshot, through the batched warm and the
    /// single reads alike: rows written after the pin are not seen, and absent rows are cached as
    /// absent, so a second read of them is a hit.
    #[test]
    fn a_pinned_session_warms_from_its_snapshot_and_caches_absent_rows() {
        let dir = Dir::new();
        let env = dir.env();
        let (a, b, gone) = (keccak256(addr(0)), keccak256(addr(1)), keccak256(addr(2)));
        let (s1, s2) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let tx = env.write().unwrap();
        put_account(&tx, &a, &acc(1).rlp()).unwrap();
        put_slot(&tx, &a, &s1, &U256::from(5).to_be_bytes::<32>()).unwrap();
        tx.commit().unwrap();
        let disk = DiskFlat::new(env.clone());
        let pin = disk.pin().expect("pin");
        // committed after the pin: a changed row, a new account, a new slot
        let tx = env.write().unwrap();
        put_account(&tx, &a, &acc(2).rlp()).unwrap();
        put_account(&tx, &b, &acc(3).rlp()).unwrap();
        put_slot(&tx, &a, &s1, &U256::from(6).to_be_bytes::<32>()).unwrap();
        put_slot(&tx, &a, &s2, &U256::from(7).to_be_bytes::<32>()).unwrap();
        tx.commit().unwrap();
        let warmed = [(a, None), (b, None), (a, Some(s1)), (a, Some(s2))];
        disk.warm(&warmed);
        let st = disk.stats();
        assert_eq!((st.account_misses, st.slot_misses), (2, 2), "one batch");
        assert_eq!(disk.tx_opens(), 1, "warmed in the pinned transaction");
        assert_eq!(disk.hashed_account(a), Some(acc(1)));
        assert_eq!(disk.hashed_account(b), None);
        assert_eq!(disk.hashed_storage(a, s1), U256::from(5));
        assert_eq!(disk.hashed_storage(a, s2), U256::ZERO);
        // a single miss in the session reads the snapshot too, and its absence is cached
        assert_eq!(disk.hashed_account(gone), None);
        assert_eq!(disk.hashed_storage(b, s1), U256::ZERO);
        let st = disk.stats();
        assert_eq!((st.account_hits, st.slot_hits), (2, 2));
        assert_eq!(disk.hashed_account(gone), None);
        assert_eq!(disk.hashed_storage(b, s1), U256::ZERO);
        let st2 = disk.stats();
        assert_eq!((st2.account_hits, st2.slot_hits), (3, 3), "absent rows hit");
        assert_eq!(
            (st2.account_misses, st2.slot_misses),
            (st.account_misses, st.slot_misses)
        );
        assert_eq!(disk.tx_opens(), 1);
        assert!(!disk.failed());
        drop(pin);
        // a fresh view after the pin sees the newer rows
        let fresh = DiskFlat::new(env);
        assert_eq!(fresh.hashed_account(a), Some(acc(2)));
        assert_eq!(fresh.hashed_storage(a, s2), U256::from(7));
    }

    /// nested pins answer from the innermost one; dropping it returns to the outer one.
    #[test]
    fn nested_pins_answer_from_the_innermost() {
        let dir = Dir::new();
        let env = dir.env();
        let a = keccak256(addr(0));
        let disk = DiskFlat::with_caps(env.clone(), 1, 1);
        let outer = disk.pin().expect("outer");
        let tx = env.write().unwrap();
        put_account(&tx, &a, &acc(4).rlp()).unwrap();
        tx.commit().unwrap();
        {
            let _inner = disk.pin().expect("inner");
            assert_eq!(disk.hashed_account(a), Some(acc(4)));
        }
        // caps of 1 are a cache of one generation: a second key evicts `a`
        let _ = disk.hashed_account(keccak256(addr(1)));
        let _ = disk.hashed_account(keccak256(addr(2)));
        assert_eq!(disk.hashed_account(a), None, "the outer snapshot");
        drop(outer);
    }

    /// a pin serves the flat that took it only: another flat on the same thread (the store's own,
    /// read while an RPC view is pinned) reads the newest rows and caches no stale one.
    /// a read through a pin whose thread died counts as failed and opens no newer transaction.
    #[test]
    fn a_read_through_a_dead_pin_fails() {
        let dir = Dir::new();
        let env = dir.env();
        let a = keccak256(addr(0));
        let view = DiskFlat::new(env.clone());
        let mut pin = view.pin().expect("pin");
        let tx = env.write().unwrap();
        put_account(&tx, &a, &acc(5).rlp()).unwrap();
        tx.commit().unwrap();
        // end the pin thread as its panic guard would leave it
        pin.pin.state.store(STOP, Ordering::Release);
        pin.pin.wake_worker();
        pin.join.take().unwrap().join().unwrap();
        pin.pin.state.store(DEAD, Ordering::Release);
        assert_eq!(view.hashed_account(a), None);
        assert_eq!(view.failures(), 1);
    }

    #[test]
    fn a_pin_serves_only_its_own_flat() {
        let dir = Dir::new();
        let env = dir.env();
        let a = keccak256(addr(0));
        let view = DiskFlat::new(env.clone());
        let store = DiskFlat::new(env.clone());
        let _pin = view.pin().expect("pin");
        let tx = env.write().unwrap();
        put_account(&tx, &a, &acc(5).rlp()).unwrap();
        tx.commit().unwrap();
        assert_eq!(view.hashed_account(a), None, "the pinned snapshot");
        assert_eq!(store.hashed_account(a), Some(acc(5)), "the newest rows");
    }

    #[test]
    fn a_scan_pages_through_a_table() {
        let dir = Dir::new();
        let env = dir.env();
        let n = PAGE * 5 / 2 + 7;
        let tx = env.write().unwrap();
        let mut keys = Vec::new();
        for i in 0..n {
            let ha = keccak256(i.to_be_bytes());
            put_account(&tx, &ha, &acc(1).rlp()).unwrap();
            keys.push(ha);
        }
        // one account with more slots than a page, and its neighbours with a few
        keys.sort();
        let big = keys[n / 2];
        for i in 0..PAGE + 3 {
            put_slot(
                &tx,
                &big,
                &keccak256(i.to_be_bytes()),
                &U256::from(1).to_be_bytes::<32>(),
            )
            .unwrap();
        }
        for ha in [keys[n / 2 - 1], keys[n / 2 + 1]] {
            put_slot(
                &tx,
                &ha,
                &B256::repeat_byte(1),
                &U256::from(9).to_be_bytes::<32>(),
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let disk = DiskFlat::new(env);
        let got: Vec<B256> = disk.hashed_accounts().map(|(k, _)| k).collect();
        assert_eq!(got, keys);
        let slots: Vec<_> = disk.hashed_slots(big).collect();
        assert_eq!(slots.len(), PAGE + 3);
        assert!(slots.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(disk.hashed_slots(keys[n / 2 - 1]).count(), 1);
        assert_eq!(disk.hashed_slots(keys[n / 2 + 1]).count(), 1);
        assert_eq!(disk.hashed_slots(keys[0]).count(), 0);
        assert!(!disk.failed());
    }

    /// the caches follow `--cache`: the default gives the old fixed sizes (within 10 %), the
    /// size grows with the budget, a tiny budget still caches one entry, and `stats` reports it.
    #[test]
    fn cache_sizes_follow_the_budget() {
        let (a, s) = caps_for(DEFAULT_CACHE_MB);
        assert!(a.abs_diff(ACCOUNTS_GEN) * 10 <= ACCOUNTS_GEN, "{a}");
        assert!(s.abs_diff(SLOTS_GEN) * 10 <= SLOTS_GEN, "{s}");
        let (a2, s2) = caps_for(DEFAULT_CACHE_MB * 2);
        assert!(a2 > a && s2 > s);
        assert_eq!(caps_for(0), (1, 1));
        assert!(caps_for(u32::MAX).0 > a);
        let dir = std::env::temp_dir().join(format!("xone-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(&dir, &names).unwrap());
        let (ca, cs) = caps_for(64);
        let disk = DiskFlat::with_caps(env, ca, cs);
        let st = disk.stats();
        assert_eq!((st.account_cap, st.slot_cap), (ca, cs));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The hot keys of a warm-start file: young generation first, a fifth of the cap to accounts;
    /// a prefill of a fresh view reads them into its caches through the tables, skips what is
    /// cached and stops at its deadline.
    #[test]
    fn hot_keys_then_prefill_fills_a_fresh_view() {
        let d = Dir::new();
        let env = d.env();
        let f = DiskFlat::new(env.clone());
        let accts: Vec<B256> = (0u8..8).map(B256::repeat_byte).collect();
        let val = |a: &B256| U256::from(accts.iter().position(|x| x == a).unwrap() + 1);
        let tx = env.write().unwrap();
        for a in &accts {
            let k = [a.as_slice(), B256::ZERO.as_slice()].concat();
            tx.put(T::HashedStorages, &k, &val(a).to_be_bytes_trimmed_vec())
                .unwrap();
        }
        tx.commit().unwrap();
        for a in &accts {
            let _ = f.hashed_account(*a);
            assert!(!f.hashed_storage(*a, B256::ZERO).is_zero());
        }
        let (ha, hs) = f.hot_keys(10);
        assert_eq!((ha.len(), hs.len()), (2, 8));
        let (ha, hs) = f.hot_keys(1_000);
        assert_eq!((ha.len(), hs.len()), (8, 8));

        let g = DiskFlat::new(env.clone());
        // a deadline already past reads nothing
        assert_eq!(g.prefill(&ha, &hs, std::time::Instant::now()), 0);
        assert_eq!(g.stats().cached, 0);
        let far = std::time::Instant::now() + std::time::Duration::from_secs(60);
        assert_eq!(g.prefill(&ha, &hs, far), 16);
        assert_eq!(g.stats().cached, 16);
        // cached keys are not read again, and the values are those of the tables
        assert_eq!(g.prefill(&ha, &hs, far), 0);
        let before = g.stats();
        for (a, s) in &hs {
            assert_eq!(g.hashed_storage(*a, *s), val(a));
        }
        assert_eq!(g.stats().slot_misses, before.slot_misses);
        assert!(!g.failed());
    }

    #[test]
    fn a_pinned_session_reuses_one_read_transaction_for_misses() {
        let dir = Dir::new();
        let env = dir.env();
        let tx = env.write().unwrap();
        for i in 0..8u8 {
            put_account(&tx, &keccak256(addr(i)), &acc(u64::from(i) + 1).rlp()).unwrap();
        }
        tx.commit().unwrap();
        let disk = DiskFlat::with_caps(env.clone(), 1, 1);
        for i in 0..8u8 {
            assert!(disk.hashed_account(keccak256(addr(i))).is_some());
        }
        assert!(
            disk.tx_opens() >= 8,
            "unpinned misses each open a transaction: {}",
            disk.tx_opens()
        );
        let disk = DiskFlat::with_caps(env, 1, 1);
        {
            let _pin = disk.pin().expect("pin");
            for i in 0..8u8 {
                assert!(disk.hashed_account(keccak256(addr(i))).is_some());
            }
            assert_eq!(disk.tx_opens(), 1, "the session opens one transaction");
        }
        // the pin is gone: a later miss of an uncached key opens a new transaction
        let ghost = keccak256(addr(9));
        let _ = disk.hashed_account(ghost);
        assert_eq!(disk.tx_opens(), 2);
    }
}
