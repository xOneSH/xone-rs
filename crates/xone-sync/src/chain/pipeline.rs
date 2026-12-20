//! One-block-in-flight commit pipeline.
//!
//! Block N's ADR-005 S1–S7 run on a commit thread. The import thread may execute N+1 on
//! a snapshot of the published head plus N's uncommitted diff. The head is published only
//! after N's MDBX commit returns. The hand-off channel holds at most one block; a commit
//! failure stops the import.

use std::sync::{
    mpsc::{self, Receiver, SyncSender},
    Arc, Mutex, PoisonError, RwLock,
};

use alloy_primitives::B256;
use xone_consensus::v2::commit::Link;
use xone_state::{Missing, OverlayRead, StateDiff, StateRead};

use super::insert::InsertError;
use super::Chain;
use crate::{
    executor::BlockExecutor,
    store::{Record, Store, StoreError},
};

enum Job<S> {
    Commit {
        rec: Box<Record>,
        floor: Option<Link>,
        ack: mpsc::Sender<Result<(), StoreError>>,
        store: Arc<RwLock<S>>,
        /// No other writer while it commits ([`Store::commit_through`]).
        gate: Arc<Mutex<()>>,
        committed_cache: Arc<Mutex<Option<Link>>>,
        /// build the rows under a read lock.
        split: bool,
    },
    Stop,
}

pub(crate) struct Pipeline<S> {
    tx: SyncSender<Job<S>>,
    inflight: Mutex<Option<Inflight>>,
}

struct Inflight {
    hash: B256,
    parent: B256,
    header: xone_primitives::Header,
    diff: Arc<StateDiff>,
    ack: Receiver<Result<(), StoreError>>,
}

impl<S: Store + Send + Sync + 'static> Pipeline<S> {
    pub(crate) fn spawn() -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<Job<S>>(1);
        let p = Arc::new(Self {
            tx,
            inflight: Mutex::new(None),
        });
        let _ = std::thread::Builder::new()
            .name("xone-commit".into())
            .spawn(move || worker(rx));
        p
    }
}

fn worker<S: Store>(rx: Receiver<Job<S>>) {
    while let Ok(job) = rx.recv() {
        match job {
            Job::Stop => break,
            Job::Commit {
                rec,
                floor,
                ack,
                store,
                gate,
                committed_cache,
                split,
            } => {
                let t = std::time::Instant::now();
                let r = crate::timing::time(crate::timing::Stage::Commit, || {
                    let _gate = lock(&gate);
                    if split {
                        S::commit_through(&store, &rec, floor)
                    } else {
                        store
                            .write()
                            .unwrap_or_else(PoisonError::into_inner)
                            .commit_block(&rec, floor)
                    }
                });
                if r.is_ok() {
                    crate::timing::set_last_commit(t.elapsed());
                    crate::timing::block(rec.block.header.gas_used);
                    if let Ok(s) = store.try_read() {
                        *lock(&committed_cache) = s.committed();
                    }
                }
                // release the store before the acknowledgement: the caller that receives it may take the store
                // back (`Chain::into_store`) or close the datadir at once
                drop(store);
                let _ = ack.send(r);
            }
        }
    }
}

fn lock<'a, T>(m: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<S> Pipeline<S> {
    /// The header of the block in flight.
    pub(crate) fn inflight_header(&self) -> Option<xone_primitives::Header> {
        lock(&self.inflight).as_ref().map(|i| i.header.clone())
    }

    pub(crate) fn flush(&self) -> Result<(), StoreError> {
        let Some(inf) = lock(&self.inflight).take() else {
            return Ok(());
        };
        crate::timing::time(crate::timing::Stage::Wait, || {
            inf.ack.recv().unwrap_or(Err(StoreError::Damaged(
                "commit thread ended before publication".into(),
            )))
        })
    }
}

/// Published snapshot plus the in-flight parent's diff. `root_with` waits for that parent
/// to publish, then uses the committed view.
struct WaitingRoot<S, B> {
    inner: OverlayRead<B>,
    parent: B256,
    pipeline: Arc<Pipeline<S>>,
    store: Arc<RwLock<S>>,
}

impl<S: Store, B: StateRead> StateRead for WaitingRoot<S, B> {
    fn account(&self, address: alloy_primitives::Address) -> Option<xone_state::Account> {
        self.inner.account(address)
    }
    fn storage(&self, address: alloy_primitives::Address, slot: B256) -> alloy_primitives::U256 {
        self.inner.storage(address, slot)
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        match self.inner.root_with(diff) {
            Ok(r) => Ok(r),
            Err(Missing::NoRoot) => {
                self.pipeline.flush().map_err(|_| Missing::NoRoot)?;
                super::lock_rank::assert_store_before_history();
                let g = self.store.read().unwrap_or_else(PoisonError::into_inner);
                let root = g.state_at(self.parent)?.root_with(diff);
                root
            }
            Err(e) => Err(e),
        }
    }
}

impl<S: Store + Send + Sync + 'static, E: BlockExecutor, H: super::HeaderCheck> Chain<S, E, H> {
    fn pipeline(&self) -> Arc<Pipeline<S>> {
        self.pipeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(Pipeline::spawn)
            .clone()
    }

    fn inflight_parent_diff(&self, parent: B256) -> Result<Option<StateDiff>, InsertError> {
        let Some(p) = self.started_pipeline() else {
            return Ok(None);
        };
        let hash = lock(&p.inflight).as_ref().map(|i| i.hash);
        match hash {
            Some(h) if h == parent => Ok(lock(&p.inflight).as_ref().map(|i| (*i.diff).clone())),
            Some(_) => {
                self.flush_pipeline()?;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    /// Hand off `rec` to the commit thread (after flushing any previous in-flight commit).
    pub(crate) fn handoff_commit(
        &self,
        rec: Record,
        floor: Option<Link>,
    ) -> Result<(), InsertError> {
        self.flush_pipeline()?;
        let p = self.pipeline();
        let (ack_tx, ack_rx) = mpsc::channel();
        let inf = Inflight {
            hash: rec.block.hash(),
            parent: rec.block.parent(),
            header: rec.block.header.clone(),
            diff: Arc::new(rec.diff.clone()),
            ack: ack_rx,
        };
        p.tx.send(Job::Commit {
            rec: Box::new(rec),
            floor,
            ack: ack_tx,
            store: Arc::clone(&self.store),
            gate: Arc::clone(&self.gate),
            committed_cache: Arc::clone(&self.committed_cache),
            split: self.overlap(),
        })
        .map_err(|_| StoreError::Damaged("commit thread is gone".into()))?;
        *lock(&p.inflight) = Some(inf);
        Ok(())
    }

    /// the block in flight, as (hash, its parent, its diff).
    pub(crate) fn inflight_block(&self) -> Option<(B256, B256, Arc<StateDiff>)> {
        let p = self.started_pipeline()?;
        let g = lock(&p.inflight);
        g.as_ref().map(|i| (i.hash, i.parent, Arc::clone(&i.diff)))
    }

    /// [`ChainRead::with_state`] that also opens the block in flight, as the head plus its diff.
    pub fn with_state_open(
        &self,
        hash: B256,
        f: &mut dyn FnMut(&dyn StateRead),
    ) -> Result<(), Missing> {
        if let Some((h, parent, diff)) = self.inflight_block().filter(|(h, _, _)| *h == hash) {
            let g = self.rd();
            if g.head().1 == parent && h == hash {
                if let Some(view) = g.state_with(parent, &diff) {
                    f(&*view);
                    return Ok(());
                }
            }
        }
        super::ChainRead::with_state(&self.reader(), hash, f)
    }

    /// The in-flight parent's diff, when `parent` is still committing: execution then runs on a snapshot of the
    /// published head plus that diff. `None` when it is not: the parent's own post-state (`Store::state_at`) is used,
    /// as before the pipelined commit, because a copied snapshot cannot compute a state root.
    pub(crate) fn inflight_overlay(&self, parent: B256) -> Result<Option<StateDiff>, InsertError> {
        self.inflight_parent_diff(parent)
    }

    /// Parent state for execution while the parent commits: a snapshot of the published head plus the parent's
    /// diff; `root_with` waits for publication.
    pub(crate) fn parent_view_with_overlay(
        &self,
        parent: B256,
        published: B256,
        diff: StateDiff,
    ) -> Result<Box<dyn StateRead + Send>, InsertError> {
        let base = self
            .rd()
            .snapshot_state(published)
            .map_err(|_| InsertError::UnknownParent {
                number: 0,
                parent: published,
            })?;
        Ok(Box::new(WaitingRoot {
            inner: OverlayRead {
                base,
                diffs: vec![diff],
            },
            parent,
            pipeline: self.pipeline(),
            store: Arc::clone(&self.store),
        }))
    }
}

impl<S> Drop for Pipeline<S> {
    fn drop(&mut self) {
        let _ = self.tx.send(Job::Stop);
    }
}

impl<S, E, H> Chain<S, E, H> {
    /// The commit pipeline, when a commit was ever handed off.
    pub(crate) fn started_pipeline(&self) -> Option<Arc<Pipeline<S>>> {
        self.pipeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Wait until the in-flight commit has published, or return its error.
    pub fn flush_pipeline(&self) -> Result<(), StoreError> {
        match self.started_pipeline() {
            Some(p) => p.flush(),
            None => Ok(()),
        }
    }
}
