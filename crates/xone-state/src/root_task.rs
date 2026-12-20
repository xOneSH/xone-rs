//! Bounded state-root worker.
//!
//! A background thread receives speculative hints while the block executes and
//! is joined before the block outcome is published. It does not read trie rows:
//! a prefix probe loads keys that are not nodes, and [`crate::StateTrie`] loads
//! a stub when the walk reaches it. The authoritative root is always computed
//! after every XDC transaction, reward, TRC21, deletion, recreation, and system
//! change, by [`crate::StateRead::root_with`] on the complete diff. A failed
//! spawn falls back to the serial path.

use crate::mpt::NodeRows;
use crate::StateDiff;
use alloy_primitives::{Address, B256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

/// Bound on queued hint batches. A full queue drops the hint.
const BOUND: usize = 64;

enum Msg {
    Hint,
    Stop,
}

/// Joined before the state root is computed. It does not read trie rows.
pub struct RootTask {
    tx: Option<SyncSender<Msg>>,
    join: Option<JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
}

impl RootTask {
    /// Starts the worker. A spawn failure leaves a no-op task (serial `root_with`
    /// is unchanged). `rows` is the parent view the hints were going to warm;
    /// they are not warmed (see the module doc).
    pub fn spawn(rows: Arc<dyn NodeRows>) -> Self {
        let _ = rows;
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
                        Msg::Hint => {}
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

    /// Records a hint. The worker does not read trie rows for it.
    pub fn hint(
        &self,
        _accounts: impl IntoIterator<Item = Address>,
        _slots: impl IntoIterator<Item = (Address, B256)>,
    ) {
        let Some(tx) = self.tx.as_ref() else {
            return;
        };
        let _ = tx.try_send(Msg::Hint);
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
        assert_eq!(rows.n.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn cancel_joins_without_requiring_hints() {
        let rows = Arc::new(CountWarm {
            n: AtomicUsize::new(0),
        });
        drop(RootTask::spawn(rows));
    }
}
