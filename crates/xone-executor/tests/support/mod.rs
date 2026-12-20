use alloy_primitives::{Address, Bytes, B256, U256};
use std::collections::BTreeMap;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_executor::Env;
use xone_primitives::WideBalance;
use xone_state::{trie::root_after, Account, FlatWrite, MemFlat, Missing, StateDiff, StateRead};

/// Accounts, code and slots in maps; no headers, no masternodes, no burn.
#[derive(Default)]
pub struct World {
    pub accounts: BTreeMap<Address, Account>,
    pub codes: BTreeMap<B256, Bytes>,
    pub slots: BTreeMap<(Address, B256), U256>,
    /// What slot 1 of an account reads when `slots` has no entry for it.
    pub slot_one: U256,
    /// A `Sync` view for the parallel path, and a zero state root (the test compares the diffs).
    pub parallel_view: bool,
}

impl StateRead for World {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        if self.parallel_view {
            Some(self)
        } else {
            None
        }
    }
    fn account(&self, a: Address) -> Option<Account> {
        self.accounts.get(&a).cloned()
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        let default = if k == B256::with_last_byte(1) {
            self.slot_one
        } else {
            U256::ZERO
        };
        self.slots.get(&(a, k)).copied().unwrap_or(default)
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, Missing> {
        if self.parallel_view {
            return Ok(B256::ZERO);
        }
        let mut flat = MemFlat::default();
        for (a, acc) in &self.accounts {
            flat.set_account(*a, Some(acc.clone()));
        }
        Ok(root_after(&flat, diff))
    }
}

impl BlockReader for World {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl Env for World {
    fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
        if self.parallel_view {
            Some(self)
        } else {
            None
        }
    }
    fn hash_of(&self, _: u64) -> Option<B256> {
        None
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.accounts
            .iter()
            .filter(|(_, a)| a.balance.is_wide())
            .map(|(k, a)| (*k, a.balance.clone()))
            .collect()
    }
    fn code(&self, h: B256) -> Option<Bytes> {
        self.codes.get(&h).cloned()
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}
