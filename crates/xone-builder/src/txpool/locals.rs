//! Local transactions (#2297): geth `--txpool.locals` and `core/txpool/locals/tx_tracker.go`.
//!
//! * Local senders ([`Pool::set_locals`]): the operator's own accounts. Their transactions pass
//!   under the price floor and are never chosen for price eviction or pending truncation. Every
//!   other check and cap stays. Only addresses the operator names are local: a node with a public
//!   RPC cannot be used to bypass the price floor.
//! * The [`LocalTracker`]: transactions submitted through the node's own RPC. The caller offers
//!   the missing ones again on each new head ([`Pool::recheck_locals`]) and drops one when its
//!   nonce is spent, so a reorg or an eviction does not lose it. The tracker is bounded.

use super::Pool;
use alloy_primitives::{Address, Bytes, B256};
use std::collections::{BTreeMap, BTreeSet};
use xone_state::StateRead;

/// Local senders kept; later ones are ignored.
pub const MAX_LOCAL_SENDERS: usize = 1024;
/// Tracked local transactions; a submission past this is not tracked (it is still pooled).
pub const MAX_TRACKED: usize = 4096;

/// One tracked local transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracked {
    pub from: Address,
    pub nonce: u64,
    /// The consensus encoding, as submitted.
    pub raw: Bytes,
}

/// Local transactions by hash, bounded by its cap.
#[derive(Debug, Clone)]
pub struct LocalTracker {
    txs: BTreeMap<B256, Tracked>,
    cap: usize,
}

impl Default for LocalTracker {
    fn default() -> Self {
        Self::new(MAX_TRACKED)
    }
}

impl LocalTracker {
    pub fn new(cap: usize) -> Self {
        Self {
            txs: BTreeMap::new(),
            cap,
        }
    }

    /// Starts tracking `hash`. False when the tracker is full and does not hold it.
    pub fn track(&mut self, hash: B256, t: Tracked) -> bool {
        if self.txs.len() >= self.cap && !self.txs.contains_key(&hash) {
            return false;
        }
        // a replacement (same sender and nonce) supersedes the old one
        self.txs
            .retain(|h, o| *h == hash || o.from != t.from || o.nonce != t.nonce);
        self.txs.insert(hash, t);
        true
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    pub fn contains(&self, hash: &B256) -> bool {
        self.txs.contains_key(hash)
    }

    /// The encodings, by sender and then nonce: the order in which they can execute.
    pub fn raws(&self) -> Vec<Bytes> {
        let mut v: Vec<&Tracked> = self.txs.values().collect();
        v.sort_by_key(|t| (t.from, t.nonce));
        v.into_iter().map(|t| t.raw.clone()).collect()
    }
}

impl Pool {
    /// Sets the local senders (`--txpool.locals`), at most [`MAX_LOCAL_SENDERS`].
    pub fn set_locals(&mut self, senders: impl IntoIterator<Item = Address>) {
        self.locals = senders.into_iter().take(MAX_LOCAL_SENDERS).collect();
        self.protected = self.locals.union(&self.priority).copied().collect();
    }

    /// Sets the priority senders (#2309, `--txpool.priority-senders`), at most
    /// [`MAX_LOCAL_SENDERS`]. Their transactions are never chosen for price eviction, and the
    /// producer orders them first after the special transactions. The price floor, every validity
    /// check and the per-sender slot limits stay.
    pub fn set_priority(&mut self, senders: impl IntoIterator<Item = Address>) {
        self.priority = senders.into_iter().take(MAX_LOCAL_SENDERS).collect();
        self.protected = self.locals.union(&self.priority).copied().collect();
    }

    pub fn priority(&self) -> &BTreeSet<Address> {
        &self.priority
    }

    pub fn is_local(&self, a: &Address) -> bool {
        self.locals.contains(a)
    }

    pub fn locals(&self) -> &BTreeSet<Address> {
        &self.locals
    }

    /// On a new head: drops from `t` each transaction whose nonce the head `state` has spent, and
    /// returns the encodings of the others the pool no longer holds, by sender and nonce, to be
    /// offered again. Also returns how many were dropped.
    pub fn recheck_locals<S: StateRead>(
        &self,
        state: &S,
        t: &mut LocalTracker,
    ) -> (Vec<Bytes>, usize) {
        let before = t.txs.len();
        t.txs
            .retain(|_, x| state.account(x.from).map_or(0, |a| a.nonce) <= x.nonce);
        let dropped = before - t.txs.len();
        let mut missing: Vec<&Tracked> = t
            .txs
            .iter()
            .filter(|(h, _)| !self.has(h))
            .map(|(_, x)| x)
            .collect();
        missing.sort_by_key(|x| (x.from, x.nonce));
        (
            missing.into_iter().map(|x| x.raw.clone()).collect(),
            dropped,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(from: u8, nonce: u64) -> Tracked {
        Tracked {
            from: Address::repeat_byte(from),
            nonce,
            raw: Bytes::from(vec![from, u8::try_from(nonce).unwrap()]),
        }
    }

    #[test]
    fn the_tracker_is_bounded_orders_by_sender_and_nonce_and_keeps_the_replacement() {
        let mut k = LocalTracker::new(2);
        assert!(k.track(B256::repeat_byte(1), t(2, 1)));
        assert!(k.track(B256::repeat_byte(2), t(1, 0)));
        assert!(!k.track(B256::repeat_byte(3), t(3, 0)), "full");
        assert_eq!(k.raws(), vec![t(1, 0).raw, t(2, 1).raw]);
        // same sender and nonce: the new hash replaces the old one
        assert!(!k.track(B256::repeat_byte(4), t(2, 1)), "full and new hash");
        let mut k = LocalTracker::new(3);
        k.track(B256::repeat_byte(1), t(2, 1));
        k.track(B256::repeat_byte(4), t(2, 1));
        assert_eq!(k.len(), 1);
        assert!(k.contains(&B256::repeat_byte(4)));
    }
}
