//! Per-block changesets (ADR-005 `AccountChangeSets`, `StorageChangeSets`), keyed by hash.
//!
//! A changeset stores the whole previous record of every touched account and the previous value
//! of every touched slot, never a delta, so nonce, balance (wide included) and code hash revert
//! together. [`HashedDiff::apply`] returns the changeset of the block it applied;
//! [`ChangeSet::revert`] undoes exactly that. The executor's [`StateDiff`] is keyed by address
//! and slot; it is hashed once ([`StateDiff::hashed`]) and the stores only ever see hashes.

use crate::{flat::FlatWrite, Account};
use alloy_primitives::{keccak256, Address, B256, U256};
use std::collections::{BTreeMap, BTreeSet};
use xone_primitives::WideBalanceError;

/// The new values a block writes. `None` for an account deletes it together with all of its
/// storage; slots of a surviving account are listed explicitly (zero removes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateDiff {
    pub accounts: BTreeMap<Address, Option<Account>>,
    pub storage: BTreeMap<(Address, B256), U256>,
    /// Accounts whose storage is wiped before this diff's slot writes (ADR-011, #443).
    /// An account listed as `None` is already wiped and need not appear here. An account
    /// listed as `Some` and in `wiped` was deleted and recreated in the same block.
    pub wiped: BTreeSet<Address>,
}

/// A diff keyed by `keccak(address)` and `(keccak(address), keccak(slot))`: what the flat tables
/// and the trie take. Its other use is the changeset below.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HashedDiff {
    pub accounts: BTreeMap<B256, Option<Account>>,
    pub storage: BTreeMap<(B256, B256), U256>,
    /// Hashed addresses whose storage is wiped before slot writes (ADR-011, #443).
    pub wiped: BTreeSet<B256>,
}

/// The values a block overwrote: the previous record of each touched account (`None` = absent)
/// and the previous value of each touched slot (zero = absent). It has the shape of a diff on
/// purpose: reverting is writing it back.
pub type ChangeSet = HashedDiff;

/// Hashed keys for one [`StateDiff`], with each address and each slot hashed only once
/// (refs #2401). `write_diff` and the incremental trie share this so the commit path does
/// not hash the same key again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyHashes {
    pub diff: HashedDiff,
    pub address: BTreeMap<Address, B256>,
    pub slot: BTreeMap<B256, B256>,
}

impl StateDiff {
    /// Hashes every address and slot in this diff once and builds the hash-keyed form.
    pub fn key_hashes(&self) -> KeyHashes {
        let mut address = BTreeMap::<Address, B256>::new();
        let mut slot = BTreeMap::<B256, B256>::new();
        let mut hash_addr =
            |a: Address| -> B256 { *address.entry(a).or_insert_with(|| keccak256(a)) };
        let mut hash_slot = |s: B256| -> B256 { *slot.entry(s).or_insert_with(|| keccak256(s)) };
        let mut accounts = BTreeMap::new();
        for (a, x) in &self.accounts {
            accounts.insert(hash_addr(*a), x.clone());
        }
        let mut storage = BTreeMap::new();
        for (&(a, s), v) in &self.storage {
            storage.insert((hash_addr(a), hash_slot(s)), *v);
        }
        let wiped = self.wiped.iter().copied().map(hash_addr).collect();
        KeyHashes {
            diff: HashedDiff {
                accounts,
                storage,
                wiped,
            },
            address,
            slot,
        }
    }

    pub fn hashed(&self) -> HashedDiff {
        self.key_hashes().diff
    }

    /// #1463: `self` followed by `later` as one diff on `self`'s parent, so a root can be asked
    /// for a block whose parent is a side block (the side diffs, oldest first, then the block's).
    /// A deletion or wipe in `later` drops the earlier slot writes of that account; a
    /// recreation after an earlier deletion keeps the wipe of the parent's slots.
    pub fn then(&self, later: &Self) -> Self {
        let mut out = self.clone();
        // `apply` ignores slots of an account the same diff deletes: drop them before a later
        // recreation could make them count
        out.storage
            .retain(|(a, _), _| !matches!(self.accounts.get(a), Some(None)));
        for (a, v) in &later.accounts {
            let cleared = v.is_none() || later.wiped.contains(a);
            if cleared {
                out.storage.retain(|(sa, _), _| sa != a);
            }
            let was_deleted = matches!(out.accounts.get(a), Some(None));
            if v.is_none() {
                out.wiped.remove(a);
            } else if cleared || was_deleted {
                out.wiped.insert(*a);
            }
            out.accounts.insert(*a, v.clone());
        }
        for a in &later.wiped {
            if !later.accounts.contains_key(a) {
                out.storage.retain(|(sa, _), _| sa != a);
                out.wiped.insert(*a);
            }
        }
        for (k, v) in &later.storage {
            out.storage.insert(*k, *v);
        }
        out
    }

    /// The changes in `self` that are not already in `earlier` (both vs the same parent).
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            accounts: self
                .accounts
                .iter()
                .filter(|(a, v)| earlier.accounts.get(*a) != Some(*v))
                .map(|(a, v)| (*a, v.clone()))
                .collect(),
            storage: self
                .storage
                .iter()
                .filter(|(k, v)| earlier.storage.get(k) != Some(*v))
                .map(|(k, v)| (*k, *v))
                .collect(),
            wiped: self
                .wiped
                .iter()
                .copied()
                .filter(|a| !earlier.wiped.contains(a))
                .collect(),
        }
    }

    /// Writes the diff and returns its changeset. Fails, before any write, if a balance is above
    /// the legal bound (`WideBalance::check_legal`).
    pub fn apply(&self, flat: &mut impl FlatWrite) -> Result<ChangeSet, WideBalanceError> {
        let hashed = self.hashed();
        // checked before anything is noted or written
        for a in hashed.accounts.values().flatten() {
            a.balance.check_legal()?;
        }
        flat.note_preimages(self);
        hashed.apply(flat)
    }
}

impl HashedDiff {
    /// See [`StateDiff::apply`].
    pub fn apply(&self, flat: &mut impl FlatWrite) -> Result<ChangeSet, WideBalanceError> {
        for a in self.accounts.values().flatten() {
            a.balance.check_legal()?;
        }
        let mut cs = ChangeSet::default();
        for (ha, new) in &self.accounts {
            cs.accounts.insert(*ha, flat.hashed_account(*ha));
            if new.is_none() || (new.is_some() && self.wiped.contains(ha)) {
                let old: Vec<_> = flat.hashed_slots(*ha).collect();
                for (hs, v) in old {
                    cs.storage.insert((*ha, hs), v);
                    flat.set_hashed_slot(*ha, hs, U256::ZERO);
                }
            }
        }
        // a wiped account that is not also listed in `accounts` still loses its storage
        for ha in &self.wiped {
            if self.accounts.contains_key(ha) {
                continue;
            }
            cs.accounts
                .entry(*ha)
                .or_insert_with(|| flat.hashed_account(*ha));
            let old: Vec<_> = flat.hashed_slots(*ha).collect();
            for (hs, v) in old {
                cs.storage.insert((*ha, hs), v);
                flat.set_hashed_slot(*ha, hs, U256::ZERO);
            }
        }
        for (&(ha, hs), &v) in &self.storage {
            if matches!(self.accounts.get(&ha), Some(None)) {
                continue; // storage of a deleted account is already wiped
            }
            // A wiped slot keeps the value recorded by the wipe: that is the true previous one.
            cs.storage
                .entry((ha, hs))
                .or_insert_with(|| flat.hashed_storage(ha, hs));
            flat.set_hashed_slot(ha, hs, v);
        }
        for (ha, new) in &self.accounts {
            flat.set_hashed_account(*ha, new.clone());
        }
        Ok(cs)
    }

    pub fn revert(&self, flat: &mut impl FlatWrite) {
        for (ha, old) in &self.accounts {
            flat.set_hashed_account(*ha, old.clone());
        }
        for (&(ha, hs), &v) in &self.storage {
            flat.set_hashed_slot(ha, hs, v);
        }
    }
}

#[cfg(test)]
mod tx_hist_tests {
    use super::*;
    use crate::Account;
    use alloy_primitives::{Address, U256};

    fn acc(n: u64, bal: u64) -> Account {
        Account {
            nonce: n,
            balance: xone_primitives::WideBalance::from(U256::from(bal)),
            ..Account::default()
        }
    }

    #[test]
    fn since_isolates_the_second_write() {
        let a = Address::repeat_byte(1);
        let first = StateDiff {
            accounts: [(a, Some(acc(1, 10)))].into(),
            ..StateDiff::default()
        };
        let both = StateDiff {
            accounts: [(a, Some(acc(2, 20)))].into(),
            ..StateDiff::default()
        };
        let second = both.since(&first);
        assert_eq!(second.accounts.get(&a).unwrap().as_ref().unwrap().nonce, 2);
        assert!(first.since(&StateDiff::default()).accounts.contains_key(&a));
    }
}

#[cfg(test)]
mod key_hashes_tests {
    use super::*;
    use alloy_primitives::Address;

    fn naive_hashed(d: &StateDiff) -> HashedDiff {
        HashedDiff {
            accounts: d
                .accounts
                .iter()
                .map(|(a, x)| (keccak256(a), x.clone()))
                .collect(),
            storage: d
                .storage
                .iter()
                .map(|(&(a, s), v)| ((keccak256(a), keccak256(s)), *v))
                .collect(),
            wiped: d.wiped.iter().map(keccak256).collect(),
        }
    }

    #[test]
    fn key_hashes_match_one_keccak_per_key_and_the_naive_diff() {
        let a1 = Address::repeat_byte(1);
        let a2 = Address::repeat_byte(2);
        let s1 = B256::repeat_byte(9);
        let s2 = B256::repeat_byte(8);
        let mut d = StateDiff::default();
        d.accounts.insert(
            a1,
            Some(Account {
                nonce: 1,
                ..Account::default()
            }),
        );
        d.accounts.insert(a2, None);
        d.storage.insert((a1, s1), U256::from(11));
        d.storage.insert((a1, s2), U256::from(12));
        d.wiped.insert(a1);
        let k = d.key_hashes();
        assert_eq!(k.diff, naive_hashed(&d));
        assert_eq!(k.address.len(), 2);
        assert_eq!(k.slot.len(), 2);
        assert_eq!(k.address[&a1], keccak256(a1));
        assert_eq!(k.slot[&s1], keccak256(s1));
        assert_eq!(k.diff, d.hashed());
    }
}
