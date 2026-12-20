//! evm2's analysed bytecode by code hash, kept across transactions and blocks, as
//! `xone-executor`'s `code_cache` keeps revm's. evm2 makes a new `Evm` for every transaction, and
//! `Bytecode::from_stored` pads (allocates and copies) the code and leaves the jump table empty,
//! so without this every transaction that loads a contract paid one copy of its code and one
//! jumpdest analysis. An entry is an `Arc`: every transaction shares its jump table, analysed once.
//!
//! Code is immutable by hash, so an entry never goes stale, and code made in a block that is
//! later dropped is still that hash's code. Code is kept only when it hashes to the hash it was
//! read under, so a state that pairs a hash with other code cannot put that code in front of
//! another state. `from_stored` does not depend on the fork, so the hash alone is the key. The
//! bound is the revm cache's default: 64 MiB of raw code, oldest out first.

use ::evm2::bytecode::Bytecode;
use alloy_primitives::{keccak256, Bytes, B256};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex, PoisonError,
    },
};

/// The bound: 64 MiB of raw contract code.
const LIMIT: usize = 64 << 20;

/// Lookups since the process started: a hit is code found in the cache, a miss is code evm2
/// prepared (`from_stored`) after the state was read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub hits: u64,
    pub misses: u64,
}

#[derive(Default)]
struct Inner {
    map: HashMap<B256, Bytecode>,
    order: VecDeque<(B256, usize)>,
    bytes: usize,
}

struct Cache {
    limit: usize,
    inner: Mutex<Option<Inner>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

static CODE: Cache = Cache::new(LIMIT);

impl Cache {
    const fn new(limit: usize) -> Self {
        Self {
            limit,
            inner: Mutex::new(None),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// evm2's bytecode of `code`, read under `hash`.
    fn get(&self, hash: B256, code: Bytes) -> Bytecode {
        if code.is_empty() {
            return Bytecode::from_stored(code);
        }
        if let Some(b) = self
            .lock()
            .get_or_insert_with(Inner::default)
            .map
            .get(&hash)
        {
            self.hits.fetch_add(1, Relaxed);
            return b.clone();
        }
        self.misses.fetch_add(1, Relaxed);
        let len = code.len();
        let keep = len <= self.limit && keccak256(&code) == hash;
        let b = Bytecode::from_stored(code);
        if keep {
            let mut g = self.lock();
            let g = g.get_or_insert_with(Inner::default);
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
        }
        b
    }

    fn stats(&self) -> Stats {
        Stats {
            hits: self.hits.load(Relaxed),
            misses: self.misses.load(Relaxed),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Inner>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// evm2's bytecode of `code`, the code stored under `hash`: the cached one when there is one.
pub(crate) fn bytecode(hash: B256, code: Bytes) -> Bytecode {
    CODE.get(hash, code)
}

/// The cache's lookups since the process started.
pub fn stats() -> Stats {
    CODE.stats()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same(a: &Bytecode, b: &Bytecode) -> bool {
        std::ptr::eq(a.bytes_slice().as_ptr(), b.bytes_slice().as_ptr())
    }

    #[test]
    fn a_second_load_shares_the_first_bytecode() {
        let c = Cache::new(1_000);
        // PUSH1 4, JUMP, INVALID, JUMPDEST, STOP
        let code = Bytes::from_static(&[0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00]);
        let h = keccak256(&code);
        let first = c.get(h, code.clone());
        let second = c.get(h, code.clone());
        assert!(same(&first, &second), "one bytecode, one jump table");
        assert_eq!(c.stats(), Stats { hits: 1, misses: 1 });
        assert_eq!(
            first.original_bytes(),
            Bytecode::from_stored(code).original_bytes()
        );
    }

    #[test]
    fn code_that_is_not_its_hash_is_not_kept() {
        let c = Cache::new(1_000);
        let code = Bytes::from_static(&[0x60, 0x00, 0x00]);
        let wrong = B256::repeat_byte(7);
        let a = c.get(wrong, code.clone());
        let b = c.get(wrong, code);
        assert!(!same(&a, &b));
        assert_eq!(c.stats(), Stats { hits: 0, misses: 2 });
    }

    #[test]
    fn the_oldest_code_leaves_once_the_bound_is_passed() {
        let c = Cache::new(10);
        let code = |b: u8| Bytes::from(vec![b; 4]);
        for b in 1..=3u8 {
            c.get(keccak256(code(b)), code(b));
        }
        // 12 bytes over a bound of 10: the first went, the last stayed
        c.get(keccak256(code(1)), code(1));
        c.get(keccak256(code(3)), code(3));
        assert_eq!(c.stats(), Stats { hits: 1, misses: 4 });
        // larger than the bound alone: prepared, not kept
        let big = Bytes::from(vec![1u8; 11]);
        c.get(keccak256(&big), big.clone());
        c.get(keccak256(&big), big);
        assert_eq!(c.stats(), Stats { hits: 1, misses: 6 });
    }
}
