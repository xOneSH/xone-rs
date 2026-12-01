//! Censorship detector (`--txpool.censor.detect`): read-only. A pool transaction from or to a watched
//! address that a block with room for it leaves out counts as a miss; after N misses it is reported once.
//! Specification: Nethermind `CensorshipDetector.Plugin`. The pool and the blocks are never changed.

use alloy_primitives::{Address, B256};
use std::collections::{BTreeMap, BTreeSet};

/// Tracked transactions; a watched transaction past this is not tracked.
pub const MAX_TRACKED: usize = 1024;

/// A block had room for a transaction when its unused gas covers the transaction's gas limit.
pub fn had_room(gas_used: u64, gas_limit: u64, tx_gas: u64) -> bool {
    gas_limit.saturating_sub(gas_used) >= tx_gas
}

/// A pending transaction as the detector needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watched {
    pub hash: B256,
    pub from: Address,
    pub to: Option<Address>,
    pub gas: u64,
}

/// A transaction that stayed out of `misses` blocks that had room for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub hash: B256,
    pub from: Address,
    pub to: Option<Address>,
    pub misses: u64,
    pub block: u64,
}

struct Entry {
    w: Watched,
    misses: u64,
}

pub struct Detector {
    addrs: BTreeSet<Address>,
    blocks: u64,
    tracked: BTreeMap<B256, Entry>,
}

impl Detector {
    /// `blocks` is at least 1.
    pub fn new(addrs: impl IntoIterator<Item = Address>, blocks: u64) -> Self {
        Self {
            addrs: addrs.into_iter().collect(),
            blocks: blocks.max(1),
            tracked: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.tracked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tracked.is_empty()
    }

    /// A new head: `included` are its transaction hashes, `pool` the pending transactions after it
    /// (any address; the watched ones are picked here). A tracked transaction the block included, or
    /// the pool no longer holds, is forgotten. One still pending counts a miss when the block had room.
    /// Returns the transactions that reached N misses with this block, each once.
    pub fn on_block(
        &mut self,
        number: u64,
        gas_used: u64,
        gas_limit: u64,
        included: &BTreeSet<B256>,
        pool: &[Watched],
    ) -> Vec<Report> {
        let live: BTreeSet<B256> = pool.iter().map(|w| w.hash).collect();
        self.tracked
            .retain(|h, _| live.contains(h) && !included.contains(h));
        let mut out = Vec::new();
        for e in self.tracked.values_mut() {
            if had_room(gas_used, gas_limit, e.w.gas) {
                e.misses += 1;
                if e.misses == self.blocks {
                    out.push(Report {
                        hash: e.w.hash,
                        from: e.w.from,
                        to: e.w.to,
                        misses: e.misses,
                        block: number,
                    });
                }
            }
        }
        for w in pool {
            if self.tracked.len() >= MAX_TRACKED {
                break;
            }
            if (self.addrs.contains(&w.from) || w.to.is_some_and(|t| self.addrs.contains(&t)))
                && !included.contains(&w.hash)
            {
                self.tracked
                    .entry(w.hash)
                    .or_insert(Entry { w: *w, misses: 0 });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(n: u8, from: u8, gas: u64) -> Watched {
        Watched {
            hash: B256::repeat_byte(n),
            from: Address::repeat_byte(from),
            to: None,
            gas,
        }
    }

    #[test]
    fn room_is_unused_gas_against_tx_gas() {
        assert!(had_room(90, 100, 10));
        assert!(!had_room(91, 100, 10));
        assert!(!had_room(200, 100, 1));
    }

    #[test]
    fn skipped_tx_is_reported_once_after_n_blocks_with_room() {
        let mut d = Detector::new([Address::repeat_byte(1)], 3);
        let pool = [w(1, 1, 21_000), w(2, 9, 21_000)];
        let none = BTreeSet::new();
        // block 1 only notes the tx; the unwatched one is never tracked
        assert!(d.on_block(1, 0, 1_000_000, &none, &pool).is_empty());
        assert_eq!(d.len(), 1);
        assert!(d.on_block(2, 0, 1_000_000, &none, &pool).is_empty());
        // a full block is skipped, not counted
        assert!(d.on_block(3, 999_999, 1_000_000, &none, &pool).is_empty());
        assert!(d.on_block(4, 0, 1_000_000, &none, &pool).is_empty());
        let r = d.on_block(5, 0, 1_000_000, &none, &pool);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].block, r[0].misses), (5, 3));
        assert!(d.on_block(6, 0, 1_000_000, &none, &pool).is_empty());
    }

    #[test]
    fn included_or_dropped_tx_is_forgotten() {
        let mut d = Detector::new([Address::repeat_byte(1)], 2);
        let pool = [w(1, 1, 21_000)];
        d.on_block(1, 0, 1_000_000, &BTreeSet::new(), &pool);
        d.on_block(2, 0, 1_000_000, &BTreeSet::new(), &pool);
        let inc = BTreeSet::from([B256::repeat_byte(1)]);
        assert!(d.on_block(3, 0, 1_000_000, &inc, &[]).is_empty());
        assert!(d.is_empty());
    }
}
