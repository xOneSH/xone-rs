//! Calculate a proposed state root and the hashed trie updates of a bounded delta,
//! without committing them (#795).
//!
//! The view is not mutated: a later [`StateRead::root_with`] of the same or another
//! delta still starts from the original state.

use alloy_primitives::B256;

use crate::{
    changeset::{HashedDiff, StateDiff},
    provider::{Missing, StateRead},
};

/// The derived root and the hashed account / storage updates of one proposed delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub root: B256,
    pub updates: HashedDiff,
}

/// Compute the post-state root of `diff` on top of `view` and the hashed trie
/// updates that would be written if this delta were committed. `view` is left
/// as it was.
pub fn propose(view: &dyn StateRead, diff: &StateDiff) -> Result<Proposal, Missing> {
    let root = view.root_with(diff)?;
    Ok(Proposal {
        root,
        updates: diff.hashed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{trie::flat_root, Account, MemFlat, StateProvider};
    use alloy_primitives::{keccak256, Address, U256};

    fn addr(i: u8) -> Address {
        Address::repeat_byte(i)
    }

    #[test]
    fn proposed_root_matches_a_commit_and_the_base_is_untouched() {
        let mut seed = MemFlat::default();
        let mut genesis = StateDiff::default();
        genesis.accounts.insert(
            addr(1),
            Some(Account {
                nonce: 1,
                balance: U256::from(100).into(),
                ..Default::default()
            }),
        );
        genesis.apply(&mut seed).unwrap();
        let p = StateProvider::new(seed, 0, keccak256(0u64.to_be_bytes()), 16);
        let base = p.root();
        let (_, hash) = p.head();

        let mut d = StateDiff::default();
        d.accounts.insert(
            addr(2),
            Some(Account {
                nonce: 0,
                balance: U256::from(7).into(),
                ..Default::default()
            }),
        );
        d.storage.insert(
            (addr(1), alloy_primitives::B256::repeat_byte(1)),
            U256::from(9),
        );

        let mut want = p.flat().clone();
        d.apply(&mut want).unwrap();
        let want_root = flat_root(&want);

        let proposal = propose(&p.at(hash).unwrap(), &d).unwrap();
        assert_eq!(proposal.root, want_root);
        assert_eq!(proposal.updates, d.hashed());
        // the provider was not committed
        assert_eq!(p.root(), base);
        assert_eq!(p.head(), (0, hash));
        // a second propose still starts from the original state
        let again = propose(&p.at(hash).unwrap(), &d).unwrap();
        assert_eq!(again.root, want_root);
        assert_eq!(p.root(), base);
    }
}
