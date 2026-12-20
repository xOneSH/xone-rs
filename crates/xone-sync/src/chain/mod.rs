//! The chain manager. [`Chain`] owns the store behind two locks:
//!
//! * `import`, a mutex that serialises writers (insert, reorg, set-head);
//! * `store`, a read-write lock held only for the length of one store call.
//!
//! Consensus reads (header verification and everything it derives: epoch context, gap snapshot,
//! penalties) run before the import lock is taken, through a [`Reader`] that locks per call. A
//! consensus read therefore never waits for the import lock and the import lock never waits for a
//! consensus read (an xOneGo lesson: one lock across verification and execution deadlocked at the first
//! cold epoch switch). Spec: `spec/chain/insert.md`.

use alloy_primitives::B256;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use xone_chainspec::{check_required, ChainSpec, RequiredBlockMismatch};
use xone_consensus::{v2::commit::Link, verify::HeaderError};
use xone_primitives::Header;
use xone_state::{Missing, StateRead};

use crate::{executor::BlockExecutor, store::Store};

pub mod fork_choice;
pub mod held;
pub mod insert;
pub mod invalid;
pub mod lock_rank;
pub mod pipeline;
pub mod reorg;
pub mod resume;
pub mod set_head;
pub mod side_index;

pub use insert::{InsertError, Outcome};
pub use reorg::ReorgError;
pub use resume::{ResumeError, Resumed};
pub use set_head::SetHeadError;

/// Read-only view of the chain for consensus code. Every call takes the store lock for its own
/// duration and releases it before returning, so a caller may take as long as it likes between calls.
pub trait ChainRead {
    fn header(&self, hash: B256) -> Option<Header>;
    fn canonical_hash(&self, number: u64) -> Option<B256>;
    /// Runs `f` on the post-state of `hash`. The state is borrowed from the store, so it cannot
    /// leave the closure; the lock is released when the closure returns.
    fn with_state(&self, hash: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing>;
    fn committed(&self) -> Option<Link>;
}

/// Header verification, with everything it reads. Called with no import lock held. The production
/// implementation builds the `Context` of `xone_consensus::verify` from `chain` and calls
/// `HeaderVerifier`; `now` is the caller's clock in seconds.
pub trait HeaderCheck: Sync {
    fn check(
        &self,
        chain: &dyn ChainRead,
        header: &Header,
        parent: &Header,
        now: u64,
    ) -> Result<(), HeaderError>;

    /// Called after `set-head` (geth `InvalidateCaches`, `engine_v2/engine.go:3455`): drop any cache
    /// keyed by a block above `new_head`.
    fn invalidate(&self, _new_head: u64) {}
}

impl<F> HeaderCheck for F
where
    F: Fn(&dyn ChainRead, &Header, &Header, u64) -> Result<(), HeaderError> + Sync,
{
    fn check(
        &self,
        chain: &dyn ChainRead,
        header: &Header,
        parent: &Header,
        now: u64,
    ) -> Result<(), HeaderError> {
        self(chain, header, parent, now)
    }
}

pub struct Chain<S, E, H> {
    pub(crate) spec: ChainSpec,
    pub(crate) exec: E,
    pub(crate) check: H,
    /// `--eth.requiredblocks`: a block at one of these heights with another hash is refused.
    required: Vec<(u64, B256)>,
    pub(crate) store: Arc<RwLock<S>>,
    import: Mutex<()>,
    /// Blocks proven invalid.
    invalid: Mutex<invalid::InvalidBlocks>,
    /// Commit thread and the at-most-one in-flight block.
    pub(crate) pipeline: Mutex<Option<Arc<pipeline::Pipeline<S>>>>,
    /// Held by a commit and by every other writer: a commit that builds its rows under a read lock
    /// lets no writer in between.
    pub(crate) gate: Arc<Mutex<()>>,
    /// the next block executes and roots over the head plus the block in flight.
    overlap: std::sync::atomic::AtomicBool,
    /// Blocks executed over a block in flight, and those of them that ran again on the committed parent.
    pub(crate) overlapped: [std::sync::atomic::AtomicU64; 2],
    /// executed `newPayload` records not yet in the store.
    held: Mutex<held::Held>,
    /// Mirror of `store.committed()` so live RPC (`finalized`) never blocks behind a store writer.
    committed_cache: Arc<Mutex<Option<Link>>>,
}

/// The store's write lock taken through the writers' gate ([`Chain::wr`]).
pub(crate) struct WriteGuard<'a, S: Store> {
    g: RwLockWriteGuard<'a, S>,
    _gate: MutexGuard<'a, ()>,
    committed_cache: &'a Mutex<Option<Link>>,
}

impl<S: Store> Drop for WriteGuard<'_, S> {
    fn drop(&mut self) {
        *self
            .committed_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = self.g.committed();
    }
}

impl<S: Store> std::ops::Deref for WriteGuard<'_, S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.g
    }
}

impl<S: Store> std::ops::DerefMut for WriteGuard<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.g
    }
}

/// [`ChainRead`] over a [`Chain`]'s store lock.
pub struct Reader<'a, S> {
    store: &'a RwLock<S>,
    committed_cache: &'a Mutex<Option<Link>>,
}

impl<S: Store> ChainRead for Reader<'_, S> {
    fn header(&self, hash: B256) -> Option<Header> {
        lock_rank::assert_store_before_history();
        self.store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .header(hash)
    }
    fn canonical_hash(&self, number: u64) -> Option<B256> {
        lock_rank::assert_store_before_history();
        self.store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .canonical_hash(number)
    }
    fn with_state(&self, hash: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        lock_rank::assert_store_before_history();
        let g = self.store.read().unwrap_or_else(PoisonError::into_inner);
        let before = g.state_read_failures();
        let view = g.state_at(hash)?;
        f(&*view);
        // a disk read that failed answered "absent" or zero: report it instead of that value
        if g.state_read_failures() != before {
            return Err(Missing::ReadFailed);
        }
        Ok(())
    }
    fn committed(&self) -> Option<Link> {
        if let Ok(s) = self.store.try_read() {
            let c = s.committed();
            *self
                .committed_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = c;
            return c;
        }
        *self
            .committed_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl<S: Store, E: BlockExecutor, H: HeaderCheck> Chain<S, E, H> {
    pub fn new(spec: ChainSpec, store: S, exec: E, check: H) -> Self {
        let initial_committed = store.committed();
        Self {
            spec,
            exec,
            check,
            required: Vec::new(),
            store: Arc::new(RwLock::new(store)),
            import: Mutex::new(()),
            invalid: Mutex::new(invalid::InvalidBlocks::default()),
            pipeline: Mutex::new(None),
            gate: Arc::new(Mutex::new(())),
            overlap: std::sync::atomic::AtomicBool::new(false),
            overlapped: Default::default(),
            held: Mutex::new(held::Held::new(held::ENGINE_HOLD_CAP)),
            committed_cache: Arc::new(Mutex::new(initial_committed)),
        }
    }

    /// `--sync.overlap`: a block of a run executes and its state root is computed over the head
    /// plus the block whose commit is in flight, while that commit builds its rows. Memory state only;
    /// a disk-state store keeps the sequential path.
    pub fn set_overlap(&self, on: bool) {
        self.overlap.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// The heights whose hash a header chain must carry (the node's merged required-block list).
    pub fn set_required_blocks(&mut self, required: Vec<(u64, B256)>) {
        self.required = required;
    }

    /// `Err` if `header` is at a required height with another hash.
    pub fn check_required(&self, header: &Header) -> Result<(), RequiredBlockMismatch> {
        check_required(&self.required, header.number, header.hash())
    }

    /// The block executor.
    pub fn executor(&self) -> &E {
        &self.exec
    }

    /// Invalid blocks kept in memory, newest first.
    pub fn bad_blocks(&self) -> Vec<(alloy_primitives::B256, u64, String)> {
        self.invalid().list()
    }

    /// `(entries, hits)` of the invalid-block record.
    pub fn invalid_blocks(&self) -> (usize, u64) {
        self.invalid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stats()
    }

    pub(crate) fn invalid(&self) -> std::sync::MutexGuard<'_, invalid::InvalidBlocks> {
        self.invalid.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reader(&self) -> Reader<'_, S> {
        Reader {
            store: self.store.as_ref(),
            committed_cache: self.committed_cache.as_ref(),
        }
    }

    pub fn head(&self) -> (u64, B256) {
        self.rd().head()
    }

    pub fn committed(&self) -> Option<Link> {
        if let Ok(s) = self.store.try_read() {
            let c = s.committed();
            *self
                .committed_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = c;
            return c;
        }
        *self
            .committed_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// True when the V2 rules apply to `number` (geth `keepsV2Head`: above the switch block).
    pub fn is_v2(&self, number: u64) -> bool {
        self.spec.xdpos.is_v2(number)
    }

    /// Runs `f` on the store under the read lock (checkpoints, rows, test inspection).
    pub fn with_store<R>(&self, f: impl FnOnce(&S) -> R) -> R {
        f(&self.rd())
    }

    /// Non-blocking store read (`None` when a writer holds or waits for the store lock).
    pub fn try_with_store<R>(&self, f: impl FnOnce(&S) -> R) -> Option<R> {
        self.store.try_read().ok().map(|s| f(&s))
    }

    /// Flushes queued commits and runs `f` under the import and store write locks.
    /// This serializes external store writes, including pruning, history backfill,
    /// Engine API tags, witness storage, and pending payload bytecode eviction, with imports.
    pub fn with_store_mut<R>(&self, f: impl FnOnce(&mut S) -> R) -> R {
        let _g = self.import.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = self.flush_pipeline();
        f(&mut self.wr())
    }

    /// [`Self::with_store_mut`] that waits for no lock: `None`, and `f` not run, when the import
    /// lock, a block commit in flight, the writers' gate or the store lock (a reader or a writer)
    /// is busy. For work that can be left to a later call (the prune and freeze after an import).
    pub fn try_with_store_mut<R>(&self, f: impl FnOnce(&mut S) -> R) -> Option<R> {
        let _g = match self.import.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        // every insert flushes its commit before it lets the import lock go: one in flight here
        // belongs to a run still being staged, and waiting for it is waiting for its store write
        if self
            .started_pipeline()
            .is_some_and(|p| p.inflight_header().is_some())
        {
            return None;
        }
        let mut g = self.try_wr()?;
        Some(f(&mut g))
    }

    /// The store, for the owner of the chain between calls (arming a test store, inspecting it).
    pub fn store_mut(&mut self) -> &mut S {
        // drop a commit thread so this Arc is unique
        if let Some(p) = self
            .pipeline
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = p.flush();
            drop(p);
        }
        let Some(store) = Arc::get_mut(&mut self.store) else {
            panic!("store_mut: the commit thread still holds the store");
        };
        store.get_mut().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn into_store(self) -> S {
        if let Some(p) = self.started_pipeline() {
            let _ = p.flush();
        }
        let store = self.store;
        drop(self.pipeline);
        match Arc::try_unwrap(store) {
            Ok(lock) => lock.into_inner().unwrap_or_else(PoisonError::into_inner),
            Err(_) => panic!("into_store: the commit thread still holds the store"),
        }
    }

    pub(crate) fn rd(&self) -> RwLockReadGuard<'_, S> {
        lock_rank::assert_store_before_history();
        self.store.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn wr(&self) -> WriteGuard<'_, S> {
        lock_rank::assert_store_before_history();
        let gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        WriteGuard {
            g: self.store.write().unwrap_or_else(PoisonError::into_inner),
            _gate: gate,
            committed_cache: self.committed_cache.as_ref(),
        }
    }

    /// [`Self::wr`] that waits for nothing: `None` when the gate or the store lock is busy.
    fn try_wr(&self) -> Option<WriteGuard<'_, S>> {
        lock_rank::assert_store_before_history();
        let gate = match self.gate.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        let g = match self.store.try_write() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(WriteGuard {
            g,
            _gate: gate,
            committed_cache: self.committed_cache.as_ref(),
        })
    }

    /// (blocks executed over a block in flight, of them run again on the committed parent).
    pub fn overlap_stats(&self) -> (u64, u64) {
        let [a, b] = &self.overlapped;
        (
            a.load(std::sync::atomic::Ordering::Relaxed),
            b.load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Whether `--sync.overlap` is on.
    pub fn overlapping(&self) -> bool {
        self.overlap()
    }

    pub(crate) fn overlap(&self) -> bool {
        self.overlap.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn lock_import(&self) -> MutexGuard<'_, ()> {
        self.import.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
