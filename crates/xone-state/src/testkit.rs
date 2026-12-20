//! Test doubles (feature `testkit`, tests only): [`MemState`], the one in-memory [`StateRead`] that
//! the tests of every crate share.

use crate::{Account, Missing, StateDiff, StateRead};
use alloy_primitives::{Address, B256, U256};
use std::collections::BTreeMap;

/// Accounts and storage slots in maps.
///
/// A read looks in `accounts` (or `slots`) first. When the key is absent, `every_account` (or
/// `every_slot`) gives the value that every address reads; then the account is absent and the slot
/// is zero. `root` is what [`StateRead::root_with`] answers; `None` is [`Missing::NoRoot`], the
/// trait default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemState {
    pub accounts: BTreeMap<Address, Account>,
    pub slots: BTreeMap<(Address, B256), U256>,
    /// The account of every address that is not in `accounts`.
    pub every_account: Option<Account>,
    /// Slot values that every address reads when `slots` has no entry for it.
    pub every_slot: BTreeMap<B256, U256>,
    /// The answer of `root_with` for any diff.
    pub root: Option<B256>,
}

impl MemState {
    /// A state that holds these accounts and no storage.
    pub fn accounts(accounts: impl IntoIterator<Item = (Address, Account)>) -> Self {
        Self {
            accounts: accounts.into_iter().collect(),
            ..Self::default()
        }
    }

    /// A state that holds these slots and no accounts.
    pub fn slots(slots: impl IntoIterator<Item = ((Address, B256), U256)>) -> Self {
        Self {
            slots: slots.into_iter().collect(),
            ..Self::default()
        }
    }

    /// A state where every address reads these slot values, and no account exists.
    pub fn words(words: impl IntoIterator<Item = (B256, U256)>) -> Self {
        Self {
            every_slot: words.into_iter().collect(),
            ..Self::default()
        }
    }

    /// A state where every address is `account`, with no storage.
    pub fn every(account: Account) -> Self {
        Self {
            every_account: Some(account),
            ..Self::default()
        }
    }

    pub fn with_account(mut self, address: Address, account: Account) -> Self {
        self.accounts.insert(address, account);
        self
    }

    pub fn with_slot(mut self, address: Address, slot: B256, value: U256) -> Self {
        self.slots.insert((address, slot), value);
        self
    }

    /// `root_with` answers `root` for any diff.
    pub fn with_root(mut self, root: B256) -> Self {
        self.root = Some(root);
        self
    }
}

impl StateRead for MemState {
    fn account(&self, address: Address) -> Option<Account> {
        self.accounts
            .get(&address)
            .or(self.every_account.as_ref())
            .cloned()
    }

    fn storage(&self, address: Address, slot: B256) -> U256 {
        self.slots
            .get(&(address, slot))
            .or_else(|| self.every_slot.get(&slot))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    fn root_with(&self, _diff: &StateDiff) -> Result<B256, Missing> {
        self.root.ok_or(Missing::NoRoot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_in_the_map_wins_over_the_value_of_every_address() {
        let (a, b, k) = (Address::repeat_byte(1), Address::repeat_byte(2), B256::ZERO);
        let one = Account {
            nonce: 1,
            ..Account::default()
        };
        let s = MemState {
            every_slot: [(k, U256::from(7))].into(),
            ..MemState::every(Account::default())
        }
        .with_account(a, one.clone())
        .with_slot(a, k, U256::from(3));
        assert_eq!(s.account(a), Some(one));
        assert_eq!(s.account(b), Some(Account::default()));
        assert_eq!(s.storage(a, k), U256::from(3));
        assert_eq!(s.storage(b, k), U256::from(7));
        assert_eq!(s.storage(b, B256::with_last_byte(1)), U256::ZERO);
    }

    #[test]
    fn an_empty_state_reads_nothing_and_has_no_root() {
        let s = MemState::default();
        assert_eq!(s.account(Address::ZERO), None);
        assert_eq!(s.storage(Address::ZERO, B256::ZERO), U256::ZERO);
        assert_eq!(s.root_with(&StateDiff::default()), Err(Missing::NoRoot));
        assert_eq!(
            s.with_root(B256::ZERO).root_with(&StateDiff::default()),
            Ok(B256::ZERO)
        );
    }
}
