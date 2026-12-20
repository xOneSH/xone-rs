//! Analysed bytecode by code hash, kept across transactions and blocks (ethrex keeps the jumpdest
//! analysis the same way). Code is immutable by hash, so an entry never goes stale; the cache only
//! saves the analysis ([`Code::analyse`]: the jumpdest scan and the padding copy) on every
//! account load.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex, PoisonError,
    },
};

use alloy_primitives::{Bytes, B256};
use xone_evm::code::Code;

/// The default bound: 64 MiB of contract code.
pub const DEFAULT_CODE_CACHE_BYTES: usize = 64 << 20;

/// A bounded map from code hash to analysed [`Code`]; the oldest entries leave first once the
/// raw code held passes the bound.
pub struct CodeCache {
    limit: usize,
    inner: Mutex<Inner>,
    counts: Counts,
}

/// Lookups since the cache was made: a hit is code found by `get`, a miss is code analysed after the
/// store was read. Bytes are raw code bytes. Read the change over a span with [`CodeCache::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub hits: u64,
    pub misses: u64,
    pub hit_bytes: u64,
    pub miss_bytes: u64,
}

#[derive(Default)]
struct Counts {
    hits: AtomicU64,
    misses: AtomicU64,
    hit_bytes: AtomicU64,
    miss_bytes: AtomicU64,
}

#[derive(Default)]
struct Inner {
    map: HashMap<B256, Code>,
    order: VecDeque<(B256, usize)>,
    bytes: usize,
}

impl Default for CodeCache {
    fn default() -> Self {
        Self::new(DEFAULT_CODE_CACHE_BYTES)
    }
}

impl CodeCache {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            inner: Mutex::new(Inner::default()),
            counts: Counts::default(),
        }
    }

    pub fn get(&self, hash: &B256) -> Option<Code> {
        let found = self.lock().map.get(hash).cloned();
        if let Some(b) = &found {
            self.counts.hits.fetch_add(1, Relaxed);
            self.counts.hit_bytes.fetch_add(
                u64::try_from(b.original_bytes().len()).unwrap_or(u64::MAX),
                Relaxed,
            );
        }
        found
    }

    /// The lookup counters so far.
    pub fn stats(&self) -> Stats {
        let c = &self.counts;
        Stats {
            hits: c.hits.load(Relaxed),
            misses: c.misses.load(Relaxed),
            hit_bytes: c.hit_bytes.load(Relaxed),
            miss_bytes: c.miss_bytes.load(Relaxed),
        }
    }

    /// Analyses `code` (stored under `hash`) and keeps the result, unless it alone passes the bound.
    pub fn analyse(&self, hash: B256, code: Bytes) -> Code {
        let len = code.len();
        self.counts.misses.fetch_add(1, Relaxed);
        self.counts
            .miss_bytes
            .fetch_add(u64::try_from(len).unwrap_or(u64::MAX), Relaxed);
        let b = Code::analyse(code);
        if len > self.limit {
            return b;
        }
        let mut g = self.lock();
        if g.map.insert(hash, b.clone()).is_none() {
            g.order.push_back((hash, len));
            g.bytes += len;
        }
        while g.bytes > self.limit {
            let Some((h, n)) = g.order.pop_front() else {
                break;
            };
            g.map.remove(&h);
            g.bytes -= n;
        }
        b
    }

    /// Code hashes kept, newest first, at most `max`.
    pub fn hot_hashes(&self, max: usize) -> Vec<B256> {
        let g = self.lock();
        g.order.iter().rev().take(max).map(|(h, _)| *h).collect()
    }

    /// Keeps the analysis of `code` under `hash` without counting a miss. Empty code, code
    /// larger than the bound, and a hash already kept are left as they are.
    pub fn warm(&self, hash: B256, code: Bytes) {
        let len = code.len();
        if len == 0 || len > self.limit {
            return;
        }
        let mut g = self.lock();
        if g.map.contains_key(&hash) {
            return;
        }
        let b = Code::analyse(code);
        g.map.insert(hash, b);
        g.order.push_back((hash, len));
        g.bytes += len;
        while g.bytes > self.limit {
            let Some((h, n)) = g.order.pop_front() else {
                break;
            };
            g.map.remove(&h);
            g.bytes -= n;
        }
    }

    /// The number of entries and the raw code bytes they hold.
    pub fn size(&self) -> (usize, usize) {
        let g = self.lock();
        (g.map.len(), g.bytes)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;

    #[test]
    fn a_cached_bytecode_is_the_fresh_analysis() {
        let c = CodeCache::new(1_000);
        // PUSH1 4, JUMP, INVALID, JUMPDEST, STOP
        let code = Bytes::from_static(&[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00]);
        let h = keccak256(&code);
        let first = c.analyse(h, code.clone());
        assert_eq!(first, Code::analyse(code.clone()));
        assert_eq!(c.get(&h), Some(Code::analyse(code)));
        assert_eq!(c.size(), (1, 6));
        let s = c.stats();
        assert_eq!((s.hits, s.hit_bytes, s.misses, s.miss_bytes), (1, 6, 1, 6));
    }

    #[test]
    fn the_oldest_code_leaves_once_the_bound_is_passed() {
        let c = CodeCache::new(10);
        let code = |b: u8| Bytes::from(vec![b; 4]);
        for b in 0..3u8 {
            c.analyse(keccak256(code(b)), code(b));
        }
        // 12 bytes held over a bound of 10: the first went
        assert_eq!(c.size(), (2, 8));
        assert_eq!(c.get(&keccak256(code(0))), None);
        assert!(c.get(&keccak256(code(2))).is_some());
        // larger than the bound alone: analysed, not kept
        let big = Bytes::from(vec![0u8; 11]);
        c.analyse(keccak256(&big), big.clone());
        assert_eq!(c.get(&keccak256(&big)), None);
    }

    #[test]
    fn warm_keeps_the_newest_hashes_and_does_not_count_a_miss() {
        let c = CodeCache::new(10);
        let code = |b: u8| Bytes::from(vec![b; 4]);
        c.warm(keccak256(code(1)), code(1));
        c.warm(keccak256(code(2)), code(2));
        c.warm(keccak256(code(1)), code(1));
        assert_eq!(c.stats().misses, 0);
        assert_eq!(c.hot_hashes(1), vec![keccak256(code(2))]);
        assert_eq!(c.get(&keccak256(code(1))), Some(Code::analyse(code(1))));
        c.warm(B256::ZERO, Bytes::new());
        c.warm(
            keccak256(Bytes::from(vec![0; 11])),
            Bytes::from(vec![0; 11]),
        );
        assert_eq!(c.size().0, 2);
    }
}
