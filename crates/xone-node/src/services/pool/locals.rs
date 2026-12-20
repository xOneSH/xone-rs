//! transactions submitted through the node's own RPC are tracked, written to a journal and
//! offered again on each new head until their nonce is spent (geth `core/txpool/locals`). The
//! senders named by `--txpool.locals` also pass under the price floor and are not evicted for
//! price ([`xone_builder::txpool::locals`]). `--txpool.nolocals` leaves all of it off.
//!
//! The journal has the format of [`super::super::pool_backup`]: each local submission is appended,
//! and the file is rewritten to the transactions still tracked every `--txpool.rejournal` and at
//! shutdown. At start its transactions are added back through normal admission.
//!
//! An append is not synced on the submission path (geth's journal is not synced either): one
//! `fdatasync` per `eth_sendRawTransaction` cost about 9 ms each on a loaded host. The
//! appends since the last sync are put on the device once per new head ([`PoolShared::sync_journal`]),
//! so a process crash loses nothing and a power loss loses at most the submissions of one block.

use super::PoolShared;
use alloy_primitives::{Address, Bytes, B256};
use std::{path::PathBuf, sync::PoisonError, time::Duration};
use xone_builder::txpool::{
    locals::{LocalTracker, Tracked},
    PoolTx,
};

use crate::services::{core::now, pool_backup};

/// The operator's settings for local transactions.
#[derive(Debug, Clone, Default)]
pub struct LocalCfg {
    /// `--txpool.locals`.
    pub senders: Vec<Address>,
    /// `--txpool.journal`, resolved; None: no journal.
    pub journal: Option<PathBuf>,
    /// `--txpool.rejournal`.
    pub rejournal_secs: u64,
}

pub(super) struct Locals {
    tracker: LocalTracker,
    journal: Option<PathBuf>,
    rejournal: Duration,
    /// appends not synced yet
    unsynced: bool,
}

impl PoolShared {
    /// Turns local transactions on with `cfg`.
    pub fn set_locals(&self, cfg: LocalCfg) {
        self.lock().pool.set_locals(cfg.senders.iter().copied());
        *self.locals_lock() = Some(Locals {
            tracker: LocalTracker::default(),
            journal: cfg.journal,
            rejournal: Duration::from_secs(cfg.rejournal_secs.max(1)),
            unsynced: false,
        });
    }

    /// `--txpool.priority-senders`.
    pub fn set_priority(&self, senders: impl IntoIterator<Item = Address>) {
        self.lock().pool.set_priority(senders);
    }

    /// The priority senders, for the block order.
    pub fn priority_senders(&self) -> std::collections::BTreeSet<Address> {
        self.lock().pool.priority().clone()
    }

    fn locals_lock(&self) -> std::sync::MutexGuard<'_, Option<Locals>> {
        self.locals.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How often the journal is rewritten; None when there is no journal.
    pub fn rejournal_every(&self) -> Option<Duration> {
        self.locals_lock()
            .as_ref()
            .filter(|l| l.journal.is_some())
            .map(|l| l.rejournal)
    }

    /// How many local transactions are tracked.
    pub fn locals_tracked(&self) -> usize {
        self.locals_lock().as_ref().map_or(0, |l| l.tracker.len())
    }

    /// Track a transaction the local RPC admitted as `hash`, and append it to the journal.
    pub(super) fn track_local(&self, hash: B256, raw: &[u8]) {
        let profile = self.frame_profile();
        let mut g = self.locals_lock();
        let Some(l) = g.as_mut() else { return };
        let Ok(t) = PoolTx::decode_in(raw, self.core.spec.chain_id, profile) else {
            return;
        };
        let raw = Bytes::copy_from_slice(raw);
        let tracked = Tracked {
            from: t.from(),
            nonce: t.tx.nonce,
            raw: raw.clone(),
        };
        if !l.tracker.track(hash, tracked) {
            return;
        }
        if let Some(j) = &l.journal {
            match pool_backup::append(j, &raw, now()) {
                Ok(()) => l.unsynced = true,
                Err(e) => {
                    tracing::warn!(target: "xone_node::pool", "local journal append failed: {e}")
                }
            }
        }
    }

    /// Put the journal appends since the last sync on the device (called once per new head).
    /// None when there is nothing to sync. The sync runs outside the locals lock, so a
    /// submission does not wait for it.
    pub fn sync_journal(&self) -> Option<std::io::Result<()>> {
        let j = {
            let mut g = self.locals_lock();
            let l = g.as_mut()?;
            if !l.unsynced {
                return None;
            }
            l.unsynced = false;
            l.journal.clone()?
        };
        let r = pool_backup::sync(&j);
        if r.is_err() {
            if let Some(l) = self.locals_lock().as_mut() {
                l.unsynced = true;
            }
        }
        Some(r)
    }

    /// On a new head: drop the tracked transactions whose nonce is spent and add back the ones the
    /// pool no longer holds. Returns how many went back in.
    pub fn resubmit_locals(&self) -> usize {
        let missing = {
            let mut l = self.locals_lock();
            let Some(l) = l.as_mut() else { return 0 };
            let g = self.lock();
            match self.on_head(|st| g.pool.recheck_locals(st, &mut l.tracker)) {
                Ok((m, _)) => m,
                Err(_) => return 0,
            }
        };
        if missing.is_empty() {
            return 0;
        }
        let refs: Vec<&[u8]> = missing.iter().map(|r| r.as_ref()).collect();
        let n = self
            .add_journal_raws(&refs)
            .iter()
            .filter(|r| r.is_ok())
            .count();
        if n > 0 {
            tracing::info!(target: "xone_node::pool", "{n} local transactions offered again");
        }
        n
    }

    /// Rewrite the journal to the tracked transactions. None without a journal.
    pub fn rejournal(&self) -> Option<std::io::Result<usize>> {
        let g = self.locals_lock();
        let l = g.as_ref()?;
        let j = l.journal.as_ref()?;
        let txs: Vec<(Bytes, u128)> = l.tracker.raws().into_iter().map(|r| (r, 0)).collect();
        Some(pool_backup::save(j, &txs, pool_backup::MAX_BYTES, now()))
    }

    /// At start: add the journal's transactions back through admission and track them again.
    /// Returns `(read, accepted)`; None without a journal.
    pub fn load_journal(&self) -> Option<std::io::Result<(usize, usize)>> {
        let path = self.locals_lock().as_ref()?.journal.clone()?;
        let raws = match pool_backup::load(&path) {
            Ok((_, r)) => r,
            Err(e) => return Some(Err(e)),
        };
        let mut ok = 0;
        for raw in &raws {
            if let Ok(h) = self.add_journal_raws(&[raw.as_ref()]).remove(0) {
                self.track_local(h, raw);
                ok += 1;
            }
        }
        Some(self.rejournal()?.map(|_| (raws.len(), ok)))
    }
}
