//! Bounded state-root worker (#845).
//!
//! A background thread warms persisted trie paths on an immutable parent
//! [`NodeRows`] while the block executes. Hints are speculative: a full
//! channel drops them, and mid-block reverts are never applied as updates.
//! The authoritative root is always computed after every XDC transaction,
//! reward, TRC21, deletion, recreation, and system change, by
//! [`crate::StateRead::root_with`] on the complete diff. The worker is joined
//! or cancelled before a block outcome is published; a failed spawn falls
//! back to the serial path. Piped hints plus `root_with` and a serial
//! `root_with` therefore produce the same root.

use crate::mpt::{prefetch_keys, NodeRows, PREFETCH_MAX_BYTES, PREFETCH_MAX_ROWS};
use crate::StateDiff;
use alloy_primitives::{keccak256, Address, B256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

/// Bound on queued hint batches. A full queue drops the hint.
const BOUND: usize = 64;

enum Msg {
    Hint {
        accounts: Vec<B256>,
        slots: Vec<(B256, B256)>,
    },
    Stop,
}

/// A background path-warming worker on an immutable parent view.
pub struct RootTask {
    tx: Option<SyncSender<Msg>>,
    join: Option<JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
}

impl RootTask {
    /// Starts the worker over `rows`. A spawn failure leaves a no-op task
    /// (serial `root_with` is unchanged).
    pub fn spawn(rows: Arc<dyn NodeRows>) -> Self {
        let (tx, rx) = mpsc::sync_channel(BOUND);
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let join = thread::Builder::new()
            .name("xone-root".into())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    if flag.load(Ordering::Relaxed) {
                        break;
                    }
                    match msg {
                        Msg::Stop => break,
                        Msg::Hint { accounts, slots } => {
                            if accounts.is_empty() && slots.is_empty() {
                                continue;
                            }
                            let keys = prefetch_keys(accounts, slots, PREFETCH_MAX_ROWS);
                            rows.warm(&keys, PREFETCH_MAX_ROWS, PREFETCH_MAX_BYTES);
                        }
                    }
                }
            })
            .ok();
        Self {
            tx: join.is_some().then_some(tx),
            join,
            cancel,
        }
    }

    /// Speculative hashed-key hints. A full channel drops the batch.
    pub fn hint(
        &self,
        accounts: impl IntoIterator<Item = Address>,
        slots: impl IntoIterator<Item = (Address, B256)>,
    ) {
        let Some(tx) = self.tx.as_ref() else {
            return;
        };
        let accounts: Vec<B256> = accounts.into_iter().map(keccak256).collect();
        let slots: Vec<(B256, B256)> = slots
            .into_iter()
            .map(|(a, s)| (keccak256(a), keccak256(s)))
            .collect();
        let _ = tx.try_send(Msg::Hint { accounts, slots });
    }

    /// Final hint of every account, wipe, and slot in the complete diff.
    pub fn hint_diff(&self, diff: &StateDiff) {
        self.hint(
            diff.accounts
                .keys()
                .copied()
                .chain(diff.wiped.iter().copied()),
            diff.storage.keys().copied(),
        );
    }

    /// Drains queued hints and joins. Call before the authoritative `root_with`.
    pub fn finish(mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Msg::Stop);
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }

    fn abort(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.tx.take();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for RootTask {
    fn drop(&mut self) {
        self.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct CountWarm {
        n: AtomicUsize,
    }

    impl NodeRows for CountWarm {
        fn node(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn warm(&self, keys: &[Vec<u8>], max_rows: usize, _: usize) -> usize {
            let k = keys.len().min(max_rows);
            self.n.fetch_add(k, Ordering::Relaxed);
            k
        }
    }

    #[test]
    fn finish_drains_and_joins() {
        let rows = Arc::new(CountWarm {
            n: AtomicUsize::new(0),
        });
        let t = RootTask::spawn(rows.clone());
        t.hint([Address::ZERO], [(Address::ZERO, B256::ZERO)]);
        t.finish();
        assert!(rows.n.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn cancel_joins_without_requiring_hints() {
        let rows = Arc::new(CountWarm {
            n: AtomicUsize::new(0),
        });
        drop(RootTask::spawn(rows));
    }
}
