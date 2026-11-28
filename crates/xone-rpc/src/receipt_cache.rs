//! Decoded receipts by block hash, bounded in bytes (issue #488; geth keeps recent receipts of
//! `GetReceiptsByHash` in an LRU).
//!
//! The key is the block hash, so a reorg cannot make an entry wrong: the receipts of a hash never
//! change. What is canonical, and whether the receipts were pruned, is decided by the caller before
//! it asks (`ChainApi::history`, `tx_location`), not by this cache.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use alloy_primitives::{Bytes, B256};
use xone_consensus::verify::Receipt;

/// Bytes the cache may hold: the raw length of each cached block plus [`PER_RECEIPT`] per receipt.
pub const CACHE_BYTES: usize = 32 << 20;
/// The receipt cache budget for `--cache <cache_mb>` megabytes: 1/128 of it (32 MiB at the default
/// 4096), at least 1 MiB.
pub fn cache_bytes_for(cache_mb: u32) -> usize {
    usize::try_from(u64::from(cache_mb) * (1 << 20) / 128)
        .unwrap_or(CACHE_BYTES)
        .max(1 << 20)
}

/// What a decoded receipt costs beyond its raw bytes (the structs and the log vectors).
const PER_RECEIPT: usize = 128;

#[derive(Default)]
pub struct ReceiptCache {
    map: HashMap<B256, (Arc<Vec<Receipt>>, usize)>,
    /// Oldest first. ponytail: first in, first out; an LRU if the hit rate ever matters.
    order: VecDeque<B256>,
    bytes: usize,
}

impl ReceiptCache {
    pub fn get(&self, hash: &B256) -> Option<Arc<Vec<Receipt>>> {
        self.map.get(hash).map(|(r, _)| r.clone())
    }

    /// Keeps `receipts` for `hash` unless the block alone is above `limit`; drops the oldest blocks
    /// until the total is at most `limit`.
    pub fn put(&mut self, hash: B256, raw: &[Bytes], receipts: Arc<Vec<Receipt>>, limit: usize) {
        let cost = raw.iter().map(|r| r.len() + PER_RECEIPT).sum::<usize>();
        if cost > limit || self.map.contains_key(&hash) {
            return;
        }
        while self.bytes + cost > limit {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some((_, c)) = self.map.remove(&old) {
                self.bytes -= c;
            }
        }
        self.map.insert(hash, (receipts, cost));
        self.order.push_back(hash);
        self.bytes += cost;
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(n: usize) -> Vec<Bytes> {
        vec![Bytes::from(vec![0u8; n])]
    }

    #[test]
    fn the_total_stays_under_the_limit_and_a_large_block_is_not_kept() {
        let mut c = ReceiptCache::default();
        let limit = 1000;
        let rc = Arc::new(Vec::new());
        for i in 0..20u8 {
            c.put(B256::repeat_byte(i), &raw(200), rc.clone(), limit);
            assert!(c.bytes() <= limit);
        }
        // the newest are held, the oldest are gone
        assert!(c.get(&B256::repeat_byte(19)).is_some());
        assert!(c.get(&B256::repeat_byte(0)).is_none());
        c.put(B256::repeat_byte(99), &raw(5000), rc.clone(), limit);
        assert!(
            c.get(&B256::repeat_byte(99)).is_none(),
            "above the limit alone"
        );
        assert!(
            c.get(&B256::repeat_byte(19)).is_some(),
            "and nothing was evicted for it"
        );
    }

    #[test]
    fn the_budget_follows_cache_and_the_default_is_the_old_constant() {
        assert_eq!(cache_bytes_for(4096), CACHE_BYTES);
        assert_eq!(cache_bytes_for(8192), 2 * CACHE_BYTES);
        assert_eq!(cache_bytes_for(1024), CACHE_BYTES / 4);
        assert_eq!(cache_bytes_for(0), 1 << 20);
    }
}
