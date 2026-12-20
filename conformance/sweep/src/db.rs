use crate::case::{AcctIn, Case};
use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
    sync::{Arc, Mutex},
};
use xone_evm::api::{AccountView, State};

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("the transaction reads the hash of block {0}, which the case does not hold")]
    MissingBlockHash(u64),
}
pub fn u256(s: &str) -> U256 {
    U256::from_str(s).unwrap_or_default()
}

pub fn addr(s: &str) -> Address {
    Address::from_str(s).unwrap_or_default()
}

pub fn bytes(s: &str) -> Bytes {
    Bytes::from_str(s).unwrap_or_default()
}

pub fn code_hash(code: &Bytes) -> B256 {
    if code.is_empty() {
        KECCAK256_EMPTY
    } else {
        keccak256(code)
    }
}

/// What a replay read that the case does not hold.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Misses {
    pub accounts: BTreeSet<Address>,
    pub slots: BTreeSet<(Address, U256)>,
}

/// Shared with the caller of a replay, which keeps it after the database is consumed.
pub type MissLog = Arc<Mutex<Misses>>;

/// The prestate of one case. Missing accounts and slots read as empty, as in the archive's
/// `prestateTracer`, which drops empty accounts and zero slots.
pub struct CaseDb {
    accounts: BTreeMap<Address, (AccountView, BTreeMap<U256, U256>)>,
    hashes: BTreeMap<u64, B256>,
    /// When set, every read of an account or slot the case does not hold is written here.
    log: Option<MissLog>,
}

impl CaseDb {
    pub fn new(c: &Case) -> Self {
        Self::logged(c, None)
    }

    pub fn logged(c: &Case, log: Option<MissLog>) -> Self {
        let accounts = c
            .pre
            .iter()
            .map(|(a, i): (&String, &AcctIn)| {
                let code = bytes(i.code.as_deref().unwrap_or("0x"));
                let info = AccountView {
                    balance: u256(i.balance.as_deref().unwrap_or("0x0")),
                    nonce: i.nonce.unwrap_or(0),
                    code_hash: code_hash(&code),
                    code: Some(code),
                };
                let storage = i.storage.iter().map(|(k, v)| (u256(k), u256(v))).collect();
                (addr(a), (info, storage))
            })
            .collect();
        let hashes = c
            .hashes
            .iter()
            .map(|(n, h)| (*n, B256::from_str(h).unwrap_or_default()))
            .collect();
        Self {
            accounts,
            hashes,
            log,
        }
    }

    fn miss(&self, f: impl FnOnce(&mut Misses)) {
        if let Some(l) = &self.log {
            f(&mut l.lock().unwrap());
        }
    }
}

/// XDC replay cases run without EIP-7610, so `has_storage` keeps its default answer.
impl State for CaseDb {
    type Error = DbError;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, DbError> {
        let found = self.accounts.get(&a).map(|(i, _)| i.clone());
        if found.is_none() {
            self.miss(|m| {
                m.accounts.insert(a);
            });
        }
        Ok(found)
    }
    fn code(&mut self, h: B256) -> Result<Bytes, DbError> {
        Ok(self
            .accounts
            .values()
            .find(|(i, _)| i.code_hash == h)
            .and_then(|(i, _)| i.code.clone())
            .unwrap_or_default())
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, DbError> {
        let found = self.accounts.get(&a).and_then(|(_, s)| s.get(&k).copied());
        if found.is_none() {
            self.miss(|m| {
                m.accounts.insert(a);
                m.slots.insert((a, k));
            });
        }
        Ok(found.unwrap_or_default())
    }
    fn block_hash(&mut self, n: u64) -> Result<B256, DbError> {
        self.hashes
            .get(&n)
            .copied()
            .ok_or(DbError::MissingBlockHash(n))
    }
}
