#![allow(clippy::expect_used)] // test double: a poisoned lock is the failure report

use alloy_primitives::{Address, Bytes, B256, U256};
use std::collections::BTreeMap;
use std::sync::Mutex;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_primitives::WideBalance;
use xone_state::{Account, StateRead};

use crate::Env;

pub type WarmKeys = Vec<(Address, Option<B256>)>;

#[derive(Default)]
pub struct MemEnv {
    pub accounts: BTreeMap<Address, Account>,
    pub slots: BTreeMap<(Address, B256), U256>,
    pub codes: BTreeMap<B256, Bytes>,
    pub hashes: BTreeMap<u64, B256>,
    /// Every account the state was asked for, in order.
    pub reads: Mutex<Vec<Address>>,
    /// Every key list the state was asked to warm, in order.
    pub warmed: Mutex<Vec<WarmKeys>>,
}

impl StateRead for MemEnv {
    fn account(&self, a: Address) -> Option<Account> {
        self.reads.lock().expect("reads lock").push(a);
        self.accounts.get(&a).cloned()
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.slots.get(&(a, k)).copied().unwrap_or(U256::ZERO)
    }
    fn root_with(&self, _: &xone_state::StateDiff) -> Result<B256, xone_state::Missing> {
        Ok(B256::ZERO)
    }
    fn warm(&self, keys: &[(Address, Option<B256>)]) {
        self.warmed.lock().expect("warmed lock").push(keys.to_vec());
    }
}
impl BlockReader for MemEnv {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}
impl Env for MemEnv {
    fn hash_of(&self, n: u64) -> Option<B256> {
        self.hashes.get(&n).copied()
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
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
