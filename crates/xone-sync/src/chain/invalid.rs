//! Blocks proven invalid by execution (#825): a bounded, memory-only record by block hash, so a block
//! delivered again (by any peer) or a descendant of it is refused without executing anything.
//!
//! Only failures that follow from the block's own committed contents and its parent state are
//! recorded: an execution error with no failed state read, and a receipts, bloom, gas, access-list
//! or state-root mismatch after the body matched its header. A body that does not match its header,
//! a header check (clock, consensus reads), a missing parent or parent state, and store errors are
//! never recorded. The chain spec of a [`super::Chain`] is fixed, and a restart starts empty, so a
//! rule change cannot leave a stale entry; the oldest entry goes first when full.

use std::{
    collections::{HashMap, VecDeque},
    sync::atomic::{AtomicU64, Ordering},
};

use alloy_primitives::B256;

/// Entries kept.
pub const INVALID_KEPT: usize = 1024;

#[derive(Debug, Default)]
pub struct InvalidBlocks {
    by: HashMap<B256, (u64, String)>,
    order: VecDeque<B256>,
    /// Inserts refused from the record.
    hits: AtomicU64,
}

impl InvalidBlocks {
    pub fn note(&mut self, hash: B256, number: u64, reason: String) {
        if self.by.insert(hash, (number, reason)).is_none() {
            self.order.push_back(hash);
        }
        while self.order.len() > INVALID_KEPT {
            if let Some(h) = self.order.pop_front() {
                self.by.remove(&h);
            }
        }
    }

    /// The number and reason of `hash`, counting a hit.
    pub fn get(&self, hash: &B256) -> Option<(u64, String)> {
        let r = self.by.get(hash).cloned();
        if r.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    /// `(entries, hits)`.
    pub fn stats(&self) -> (usize, u64) {
        (self.by.len(), self.hits.load(Ordering::Relaxed))
    }

    /// Known invalid blocks, newest first, without counting a hit.
    pub fn list(&self) -> Vec<(B256, u64, String)> {
        self.order
            .iter()
            .rev()
            .filter_map(|h| self.by.get(h).map(|(n, r)| (*h, *n, r.clone())))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_entry_leaves_first() {
        let mut b = InvalidBlocks::default();
        let h = |i: u64| B256::from(alloy_primitives::U256::from(i));
        for i in 0..=u64::try_from(INVALID_KEPT).unwrap_or(u64::MAX) {
            b.note(h(i), i, "bad".into());
        }
        assert!(
            b.get(&h(0)).is_none(),
            "evicted: it is executed again, never refused"
        );
        assert_eq!(b.get(&h(1)).map(|e| e.0), Some(1));
        assert_eq!(b.stats(), (INVALID_KEPT, 1));
        let listed = b.list();
        assert_eq!(listed[0].1, u64::try_from(INVALID_KEPT).unwrap());
        assert_eq!(listed.len(), INVALID_KEPT);
    }
}
