//! #2356: executed Engine API payloads held in memory until a forkchoice needs them.
//!
//! `engine_newPayload` answers VALID once the block has executed and its state root matches. Its
//! record (block, receipts, state diff) stays here instead of going into a side-block write
//! transaction on the `newPayload` path. A forkchoice that extends the head with it commits it
//! straight from memory. Any other use (a child payload, a reorg, a record read through the
//! store) first writes every held record to the store as a side block, so the store paths see what
//! they saw before.
//!
//! Durability contract: a held block is not on disk. A crash loses it; the restart opens the last
//! durable head and the consensus client sends the payload again. The held set is bounded by
//! [`ENGINE_HOLD_CAP`]: a payload above the cap first writes the oldest held record (backpressure on
//! `newPayload`, never unbounded memory).

use crate::store::Record;
use alloy_primitives::B256;
use std::collections::{HashMap, VecDeque};

/// The executed payloads held in memory at most. Engine API traffic holds one or two (the head
/// payload, sometimes a competing one) between a `newPayload` and its forkchoice.
pub const ENGINE_HOLD_CAP: usize = 64;

/// Held records in arrival order.
#[derive(Debug)]
pub(crate) struct Held {
    order: VecDeque<B256>,
    recs: HashMap<B256, Record>,
    pub(crate) cap: usize,
}

impl Held {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::new(),
            recs: HashMap::new(),
            cap: cap.max(1),
        }
    }

    pub(crate) fn contains(&self, hash: &B256) -> bool {
        self.recs.contains_key(hash)
    }

    pub(crate) fn get(&self, hash: &B256) -> Option<&Record> {
        self.recs.get(hash)
    }

    pub(crate) fn len(&self) -> usize {
        self.recs.len()
    }

    /// Adds `rec`; returns the oldest records above the cap, which the caller writes to the store.
    pub(crate) fn push(&mut self, rec: Record) -> Vec<Record> {
        let h = rec.block.hash();
        if self.recs.insert(h, rec).is_none() {
            self.order.push_back(h);
        }
        let mut over = Vec::new();
        while self.recs.len() > self.cap {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(r) = self.recs.remove(&old) {
                over.push(r);
            }
        }
        over
    }

    pub(crate) fn take(&mut self, hash: &B256) -> Option<Record> {
        let r = self.recs.remove(hash)?;
        self.order.retain(|h| h != hash);
        Some(r)
    }

    /// Drops the records numbered `below` or lower (#2712); returns how many.
    pub(crate) fn prune(&mut self, below: u64) -> usize {
        let before = self.recs.len();
        self.recs.retain(|_, r| r.block.number() > below);
        let recs = &self.recs;
        self.order.retain(|h| recs.contains_key(h));
        before - self.recs.len()
    }

    /// Every held record, oldest first; the set is left empty.
    pub(crate) fn drain(&mut self) -> Vec<Record> {
        let mut out = Vec::with_capacity(self.recs.len());
        for h in self.order.drain(..) {
            if let Some(r) = self.recs.remove(&h) {
                out.push(r);
            }
        }
        out
    }
}

use super::{Chain, HeaderCheck};
use crate::{executor::BlockExecutor, store::Store, store::StoreError};
use std::sync::{MutexGuard, PoisonError};

impl<S, E, H> Chain<S, E, H> {
    pub(crate) fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the number of executed payloads held in memory (#2356); at least 1.
    pub fn set_engine_hold_cap(&self, cap: usize) {
        self.held().cap = cap.max(1);
    }

    /// The executed payloads held in memory, not yet on disk (#2356).
    pub fn held_payloads(&self) -> usize {
        self.held().len()
    }

    /// Whether `hash` is an executed payload held only in memory (#2356).
    pub fn is_held(&self, hash: B256) -> bool {
        self.held().contains(&hash)
    }
}

impl<S: Store + Send + Sync + 'static, E: BlockExecutor, H: HeaderCheck> Chain<S, E, H> {
    /// The record of `hash`: a held payload first, then the store (#2356).
    pub fn record_any(&self, hash: B256) -> Option<Record> {
        if let Some(r) = self.held().get(&hash) {
            return Some(r.clone());
        }
        self.rd().record(hash)
    }

    /// Keeps an executed `newPayload` record in memory. Above the cap the oldest held records are
    /// written to the store first (backpressure). A record with a balance the store refuses goes the
    /// store path at once, so its error is the one `put_side` reports. Caller holds the import lock.
    pub(crate) fn hold(&self, rec: Record) -> Result<(), StoreError> {
        let legal = rec
            .diff
            .accounts
            .values()
            .flatten()
            .all(|a| a.balance.check_legal().is_ok());
        if !legal {
            self.flush_pipeline()?;
            return self.wr().put_side(&rec);
        }
        let over = self.held().push(rec);
        if !over.is_empty() {
            self.flush_pipeline()?;
            let mut w = self.wr();
            for r in &over {
                w.put_side(r)?;
            }
        }
        Ok(())
    }

    /// Writes every held record to the store as a side block, oldest first, so the store paths
    /// (child execution, reorg, record reads) find them. Caller holds the import lock.
    pub(crate) fn persist_held(&self) -> Result<(), StoreError> {
        let all = self.held().drain();
        if all.is_empty() {
            return Ok(());
        }
        self.flush_pipeline()?;
        let mut w = self.wr();
        for (i, r) in all.iter().enumerate() {
            if let Err(e) = w.put_side(r) {
                drop(w);
                // the records not written stay held: a later forkchoice can still use them
                let mut h = self.held();
                for r in all.into_iter().skip(i) {
                    let _ = h.push(r);
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// Takes the import lock and [`Self::persist_held`] (an outside caller that needs every
    /// executed payload in the store, as an RPC that reads side records through the store).
    pub fn persist_held_payloads(&self) -> Result<(), StoreError> {
        let _import = self.lock_import();
        self.persist_held()
    }

    /// #2712: drops every non-canonical block numbered `below` or lower, held or stored; returns
    /// how many. Takes the import lock.
    pub fn prune_side(&self, below: u64) -> Result<usize, StoreError> {
        let _import = self.lock_import();
        let held = self.held().prune(below);
        self.flush_pipeline()?;
        Ok(held + self.wr().prune_side(below)?)
    }

    pub(crate) fn take_held(&self, hash: B256) -> Option<Record> {
        self.held().take(&hash)
    }

    /// The first canonical block a crash may lose (deferred group commit), `None` when every
    /// committed block is on disk. A forkchoice reports `safe` and `finalized` only below it.
    pub fn first_volatile(&self) -> Option<u64> {
        self.rd().first_volatile()
    }

    /// Makes every committed block durable: the commit in flight lands, then the store syncs its
    /// deferred group (#2356).
    pub fn make_durable(&self) -> Result<(), StoreError> {
        self.flush_pipeline()?;
        self.wr().make_steady()
    }

    /// The forkchoice half of the durable-head contract (#2356): before a forkchoice reports block
    /// `top` (its safe or finalized block) the commit in flight lands and, when `top` is at or
    /// above the first block a crash may lose, the store syncs. Returns whether it synced.
    pub fn ensure_durable_through(&self, top: Option<u64>) -> Result<bool, StoreError> {
        let Some(n) = top else {
            return Ok(false);
        };
        self.flush_pipeline()?;
        match self.first_volatile() {
            Some(v) if n >= v => {
                self.wr().make_steady()?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}
