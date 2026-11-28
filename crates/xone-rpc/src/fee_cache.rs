//! `eth_feeHistory` inputs by block hash (#788): each transaction's effective tip and the gas it
//! used, so overlapping requests decode no receipt and recover no sender again.
//!
//! The key is the block hash: a block's rows never change, and which block is canonical at a height
//! is looked up for every request (`hash_by_number`), apart from this cache. A block a reorg
//! displaced is simply never asked for again and leaves first in, first out. Bounded by the number
//! of rows held, not blocks, so large blocks cannot grow it past [`FEE_ROWS`].

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use alloy_primitives::{B256, U256};

/// Transaction rows held across all blocks.
pub const FEE_ROWS: usize = 1 << 18;

/// `(effective tip, gas used)` of each transaction of one block, in block order.
pub type Rows = Arc<Vec<(U256, u64)>>;

#[derive(Debug, Default)]
pub struct FeeCache {
    map: HashMap<B256, Rows>,
    order: VecDeque<B256>,
    rows: usize,
    hits: u64,
    misses: u64,
}

impl FeeCache {
    pub fn get(&mut self, hash: &B256) -> Option<Rows> {
        let r = self.map.get(hash).cloned();
        match r {
            Some(_) => self.hits += 1,
            None => self.misses += 1,
        }
        r
    }

    pub fn put(&mut self, hash: B256, rows: Rows) {
        if rows.len() > FEE_ROWS {
            return;
        }
        self.rows += rows.len();
        if let Some(old) = self.map.insert(hash, rows) {
            self.rows -= old.len();
        } else {
            self.order.push_back(hash);
        }
        while self.rows > FEE_ROWS {
            let Some(h) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.map.remove(&h) {
                self.rows -= old.len();
            }
        }
    }

    /// `(blocks, rows, hits, misses)`.
    pub fn stats(&self) -> (usize, usize, u64, u64) {
        (self.map.len(), self.rows, self.hits, self.misses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_by_rows_and_counted() {
        let mut c = FeeCache::default();
        let h = |i: u64| B256::from(U256::from(i));
        let big = Arc::new(vec![(U256::ZERO, 1u64); FEE_ROWS / 2]);
        c.put(h(1), big.clone());
        c.put(h(2), big.clone());
        assert!(c.get(&h(1)).is_some());
        c.put(h(3), Arc::new(vec![(U256::ZERO, 1)]));
        assert!(c.get(&h(1)).is_none(), "the oldest block left");
        assert!(c.get(&h(3)).is_some());
        assert_eq!(c.stats(), (2, FEE_ROWS / 2 + 1, 2, 1));
        c.put(h(4), Arc::new(vec![(U256::ZERO, 1); FEE_ROWS + 1]));
        assert!(
            c.get(&h(4)).is_none(),
            "a block above the bound is not held"
        );
    }
}
