//! Test doubles (feature `testkit`, tests only): [`MemChain`], the one in-memory [`BlockReader`]
//! that the tests of every crate share.

use crate::chain::{BlockReader, HeaderView, PenaltyHistory, SignTx};
use alloy_primitives::{Address, B256};
use std::collections::BTreeMap;

/// Headers, sign-transaction bodies and earlier epoch penalties in memory.
/// Headers and unnumbered bodies are keyed by hash. Numbered bodies also check the height.
/// `Default` is a chain that has no block, so every read is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemChain {
    pub headers: BTreeMap<B256, HeaderView>,
    pub bodies: BTreeMap<B256, Vec<SignTx>>,
    /// Use this instead of `bodies` for entries that must match the requested block number.
    pub numbered_bodies: BTreeMap<(u64, B256), Vec<SignTx>>,
    /// `history[back]` is the answer of [`PenaltyHistory::penalties`] for any hash.
    pub history: Vec<Vec<Address>>,
}

impl BlockReader for MemChain {
    fn header(&self, hash: B256, _number: u64) -> Option<HeaderView> {
        self.headers.get(&hash).copied()
    }

    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        self.numbered_bodies
            .get(&(number, hash))
            .or_else(|| self.bodies.get(&hash))
            .cloned()
    }
}

impl PenaltyHistory for MemChain {
    fn penalties(&self, _hash: B256, back: usize) -> Option<Vec<Address>> {
        self.history.get(back).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_use_the_hash_and_check_the_number_for_numbered_bodies() {
        let h = B256::repeat_byte(1);
        let numbered_hash = B256::repeat_byte(3);
        let view = HeaderView {
            number: 5,
            hash: h,
            parent_hash: B256::ZERO,
            miner: Address::ZERO,
            epoch_switch: false,
        };
        let c = MemChain {
            headers: [(h, view)].into(),
            bodies: [(h, Vec::new())].into(),
            numbered_bodies: [((5, numbered_hash), Vec::new())].into(),
            history: vec![vec![Address::repeat_byte(2)]],
        };
        assert_eq!(c.header(h, 9), Some(view));
        assert_eq!(c.sign_txs(h, 0), Some(Vec::new()));
        assert_eq!(c.sign_txs(numbered_hash, 5), Some(Vec::new()));
        assert_eq!(c.sign_txs(numbered_hash, 6), None);
        assert_eq!(c.header(B256::ZERO, 5), None);
        assert_eq!(
            c.penalties(B256::ZERO, 0),
            Some(vec![Address::repeat_byte(2)])
        );
        assert_eq!(c.penalties(h, 1), None);
        assert_eq!(MemChain::default().sign_txs(h, 5), None);
    }
}
