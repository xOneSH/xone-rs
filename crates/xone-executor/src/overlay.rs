//! The state a block works on: the parent's state read-only, plus what the block has written so
//! far. It is the revm `Database` of every transaction of the block, and at the end of the block
//! it is the [`StateDiff`].

use crate::Env;
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_trie::EMPTY_ROOT_HASH;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};
use xone_evm::backend::{
    database_interface::DBErrorMarker,
    primitives::KECCAK_EMPTY,
    state::{AccountInfo, Bytecode, EvmState},
    Database,
};
use xone_evm::engine::{Changed, CommitState};
use xone_primitives::{WideBalance, WideBalanceError};
use xone_state::{Account, StateDiff, StateRead};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OverlayError {
    #[error("the code {0} is not in the code store")]
    MissingCode(B256),
    #[error("the hash of block {0} is not available")]
    MissingHash(u64),
    #[error("account {0} is created after it was deleted in the same block: not supported")]
    #[deprecated(note = "recreation is supported; this variant is never returned")]
    Recreated(Address),
    #[error(transparent)]
    Balance(#[from] WideBalanceError),
}

impl DBErrorMarker for OverlayError {}

pub struct Overlay<'a, S, E> {
    base: &'a S,
    env: &'a E,
    accounts: BTreeMap<Address, Option<Account>>,
    storage: BTreeMap<(Address, B256), U256>,
    /// Accounts deleted in this block: their base storage no longer exists.
    wiped: BTreeSet<Address>,
    codes: BTreeMap<B256, Bytes>,
    /// While a transaction runs under EIP-7928: every account and slot it reads, with the value it
    /// had at the first read (geth `getStateObject` and `GetCommittedState` record each access,
    /// `core/state/statedb.go:632-636`, `state_object.go:186-190`).
    rec: RefCell<Option<Reads>>,
    /// BLOCKHASH of this number or above is zero (geth `GetHashFn` with the un-overridden header
    /// as reference, under `blockOverrides.number`).
    pub(crate) hash_limit: u64,
    /// The fork runs before Prague: an EIP-7702 designator is plain code
    /// ([`xone_evm::code::Code::before_prague`]). Applied on the way out, so the shared code cache
    /// keeps one analysis per hash.
    pub(crate) pre_prague: bool,
}

/// What one transaction read, with the value before it ran.
#[derive(Default)]
pub struct Reads {
    pub accounts: BTreeMap<Address, Option<Account>>,
    pub slots: BTreeMap<(Address, B256), U256>,
}

impl<'a, S: StateRead, E: Env> Overlay<'a, S, E> {
    pub fn new(base: &'a S, env: &'a E) -> Self {
        Self {
            base,
            env,
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
            wiped: BTreeSet::new(),
            codes: BTreeMap::new(),
            rec: RefCell::new(None),
            hash_limit: u64::MAX,
            pre_prague: false,
        }
    }

    /// A disposable copy of this overlay's writes, reading through the same parent view.
    /// Writes on the copy never reach this overlay (geth `statedb.Copy()` for a probe).
    pub(crate) fn throwaway(&self) -> Self {
        Self {
            base: self.base,
            env: self.env,
            accounts: self.accounts.clone(),
            storage: self.storage.clone(),
            wiped: self.wiped.clone(),
            codes: self.codes.clone(),
            rec: RefCell::new(None),
            hash_limit: self.hash_limit,
            pre_prague: self.pre_prague,
        }
    }

    /// Starts recording the reads of a transaction.
    pub fn record(&mut self) {
        *self.rec.get_mut() = Some(Reads::default());
    }

    /// Whether the running record already holds a read of `a`.
    pub fn recorded_account(&self, a: Address) -> bool {
        self.rec
            .borrow()
            .as_ref()
            .is_some_and(|r| r.accounts.contains_key(&a))
    }

    /// Drops a read of `a` from the running record.
    pub fn forget_account(&mut self, a: Address) {
        if let Some(r) = self.rec.get_mut().as_mut() {
            r.accounts.remove(&a);
        }
    }

    /// Stops recording and returns what was read, `None` when nothing was recording.
    pub fn take_reads(&mut self) -> Option<Reads> {
        self.rec.get_mut().take()
    }

    pub fn account(&self, a: Address) -> Option<Account> {
        let x = match self.accounts.get(&a) {
            Some(x) => x.clone(),
            None => self.base.account(a),
        };
        if let Some(r) = self.rec.borrow_mut().as_mut() {
            r.accounts.entry(a).or_insert_with(|| x.clone());
        }
        x
    }

    /// A slot as this block sees it (geth `GetState`).
    pub fn slot(&self, a: Address, k: B256) -> U256 {
        let v = if let Some(v) = self.storage.get(&(a, k)) {
            *v
        } else if self.wiped.contains(&a) {
            U256::ZERO
        } else {
            self.base.storage(a, k)
        };
        if let Some(r) = self.rec.borrow_mut().as_mut() {
            r.slots.entry((a, k)).or_insert(v);
        }
        v
    }

    /// Remove an account and its storage (SELFDESTRUCT, EIP-161 deletion, the `TIPSigning` wipe).
    pub fn delete(&mut self, a: Address) {
        self.accounts.insert(a, None);
        self.wiped.insert(a);
        self.storage.retain(|(x, _), _| *x != a);
    }

    /// Write an account record. With `eip158` an empty one is deleted instead (geth
    /// `Finalise(deleteEmptyObjects)`); returns whether the account is kept.
    fn set(&mut self, a: Address, acc: Account, eip158: bool) -> Result<bool, OverlayError> {
        let empty = acc.nonce == 0
            && acc.balance == WideBalance::default()
            && acc.code_hash == KECCAK_EMPTY;
        if eip158 && empty {
            self.delete(a);
            return Ok(false);
        }
        // A wipe plus a later create in the same block is a recreation (ADR-011):
        // `wiped` stays set so unread slots are zero, not the parent's values.
        self.accounts.insert(a, Some(acc));
        Ok(true)
    }

    /// `AddBalance` with the EIP-161 finalise that follows it: an account left empty is deleted.
    pub fn credit(&mut self, a: Address, amount: U256, eip158: bool) -> Result<(), OverlayError> {
        let mut acc = self.account(a).unwrap_or_else(blank);
        acc.balance = acc.balance.checked_add(amount)?;
        self.set(a, acc, eip158).map(|_| ())
    }

    /// geth `misc.ApplyDAOHardFork`: every DAO drain account's balance moves to the refund
    /// contract, `AddBalance` then `SubBalance` as geth does. Both create a missing account (geth
    /// `getOrNewStateObject`); EIP-161 deletes an empty one where it applies.
    pub fn dao_drain(&mut self, eip158: bool) -> Result<(), OverlayError> {
        use xone_chainspec::dao::{DAO_DRAIN, DAO_REFUND};
        for a in DAO_DRAIN {
            let v = self.account(a).map_or(U256::ZERO, |x| x.balance.low());
            self.credit(DAO_REFUND, v, eip158)?;
            self.debit(a, v, eip158)?;
        }
        Ok(())
    }

    /// geth `SetState`: writing a slot of an account that does not exist creates it.
    pub fn set_slot(&mut self, a: Address, k: B256, v: U256) {
        if self.account(a).is_none() {
            self.accounts.insert(a, Some(blank()));
        }
        self.storage.insert((a, k), v);
    }

    /// `SubBalance` with the EIP-161 finalise that follows it.
    pub fn debit(&mut self, a: Address, amount: U256, eip158: bool) -> Result<(), OverlayError> {
        let mut acc = self.account(a).unwrap_or_else(blank);
        acc.balance = acc.balance.checked_sub(amount)?;
        self.set(a, acc, eip158).map(|_| ())
    }

    /// geth `SetCode`: the account is created if it does not exist; balance, nonce and storage stay.
    pub fn set_code(&mut self, a: Address, code: Bytes) -> Result<(), OverlayError> {
        let mut acc = self.account(a).unwrap_or_else(blank);
        acc.code_hash = alloy_primitives::keccak256(&code);
        self.codes.insert(acc.code_hash, code);
        self.set(a, acc, true).map(|_| ())
    }

    /// geth `StateOverride.Apply` for one account: the fields given replace the account's, `state`
    /// replaces its whole storage, `state_diff` the slots it names. Nothing is deleted when the
    /// result is empty: geth's override account exists for the call.
    pub fn override_account(
        &mut self,
        a: Address,
        balance: Option<U256>,
        nonce: Option<u64>,
        code: Option<&Bytes>,
        state: Option<&BTreeMap<B256, B256>>,
        state_diff: Option<&BTreeMap<B256, B256>>,
    ) {
        let mut acc = self.account(a).unwrap_or_else(blank);
        if let Some(n) = nonce {
            acc.nonce = n;
        }
        if let Some(b) = balance {
            acc.balance = WideBalance::from(b);
        }
        if let Some(c) = code {
            acc.code_hash = alloy_primitives::keccak256(c);
            self.codes.insert(acc.code_hash, c.clone());
        }
        if state.is_some() {
            self.wiped.insert(a);
            self.storage.retain(|(x, _), _| *x != a);
        }
        self.accounts.insert(a, Some(acc));
        for (k, v) in state.into_iter().chain(state_diff).flatten() {
            self.storage.insert((a, *k), U256::from_be_bytes(v.0));
        }
    }

    /// A `--dev` fixture (`dev_patch`): the fields given replace the account's (a wide
    /// balance as it is), each slot given is set, a zero one cleared.
    pub(crate) fn patch_account(
        &mut self,
        a: Address,
        balance: Option<&WideBalance>,
        add: Option<U256>,
        nonce: Option<u64>,
        code: Option<&Bytes>,
        storage: &BTreeMap<B256, U256>,
    ) {
        let mut acc = self.account(a).unwrap_or_else(blank);
        if let Some(n) = nonce {
            acc.nonce = n;
        }
        if let Some(b) = balance {
            acc.balance = b.clone();
        }
        if let Some(x) = add {
            acc.balance = acc
                .balance
                .checked_add(x)
                .unwrap_or_else(|_| acc.balance.clone());
        }
        if let Some(c) = code {
            acc.code_hash = alloy_primitives::keccak256(c);
            self.codes.insert(acc.code_hash, c.clone());
        }
        self.accounts.insert(a, Some(acc));
        for (k, v) in storage {
            self.storage.insert((a, *k), *v);
        }
    }

    pub fn set_nonce(&mut self, a: Address, nonce: u64) -> Result<(), OverlayError> {
        let mut acc = self.account(a).unwrap_or_else(blank);
        acc.nonce = nonce;
        self.set(a, acc, true).map(|_| ())
    }

    /// Take over what one transaction changed, as revm's state of it. `true_balance` gives the
    /// full balance of an account (the journal's side map holds it when it is above 2^256,
    /// `xone_evm::journal::account_true_balance`). The block loop commits through
    /// [`xone_evm::engine::BlockEvm::commit_tx`] instead; this stays for the callers that still
    /// hold revm's state.
    pub fn commit(
        &mut self,
        state: EvmState,
        true_balance: impl Fn(&Address, &xone_evm::backend::state::Account) -> WideBalance,
        eip158: bool,
    ) -> Result<(), OverlayError> {
        self.commit_changes(
            state
                .iter()
                .map(|(a, acct)| (*a, Changed::from_revm(acct, true_balance(a, acct)))),
            eip158,
        )
    }

    /// Merge a committed per-transaction diff into this overlay.
    pub fn apply_committed(&mut self, diff: StateDiff, codes: BTreeMap<B256, Bytes>) {
        for a in &diff.wiped {
            self.wiped.insert(*a);
            self.storage.retain(|(x, _), _| x != a);
        }
        for (a, acc) in diff.accounts {
            self.accounts.insert(a, acc);
        }
        for (k, v) in diff.storage {
            self.storage.insert(k, v);
        }
        self.codes.extend(codes);
    }

    /// A snapshot of [`Self::take`] that does not empty the overlay.
    pub fn peek_diff(&self) -> StateDiff {
        let wiped: std::collections::BTreeSet<Address> = self
            .wiped
            .iter()
            .copied()
            .filter(|a| matches!(self.accounts.get(a), Some(Some(_))))
            .collect();
        let accounts = self
            .accounts
            .iter()
            .filter(|(a, new)| wiped.contains(*a) || self.base.account(**a) != **new)
            .map(|(a, new)| (*a, new.clone()))
            .collect();
        let storage = self
            .storage
            .iter()
            .filter(|((a, k), v)| {
                if wiped.contains(a) {
                    **v != U256::ZERO
                } else {
                    self.base.storage(*a, *k) != **v
                }
            })
            .map(|(k, v)| (*k, *v))
            .collect();
        StateDiff {
            accounts,
            storage,
            wiped,
        }
    }

    /// What the block wrote, as the diff against the base, and the code it deployed.
    pub fn take(&mut self) -> (StateDiff, BTreeMap<B256, Bytes>) {
        let wiped: std::collections::BTreeSet<Address> = self
            .wiped
            .iter()
            .copied()
            .filter(|a| matches!(self.accounts.get(a), Some(Some(_))))
            .collect();
        let accounts = std::mem::take(&mut self.accounts)
            .into_iter()
            // a recreated account stays listed even when its record equals the parent's: the marker
            // is only valid on an account the diff lists (`dec_diff` refuses any other)
            .filter(|(a, new)| wiped.contains(a) || self.base.account(*a) != *new)
            .collect();
        let storage = std::mem::take(&mut self.storage)
            .into_iter()
            .filter(|((a, k), v)| {
                if wiped.contains(a) {
                    *v != U256::ZERO
                } else {
                    self.base.storage(*a, *k) != *v
                }
            })
            .collect();
        self.wiped.clear();
        (
            StateDiff {
                accounts,
                storage,
                wiped,
            },
            std::mem::take(&mut self.codes),
        )
    }
}

/// Take over what one transaction changed (revm `DatabaseCommit`, with geth's `Finalise`): an
/// untouched account is skipped, a self-destructed one is deleted, and with `eip158` a touched
/// account that ends empty is deleted too.
impl<S: StateRead, E: Env> CommitState for Overlay<'_, S, E> {
    type Error = OverlayError;

    fn commit_changes<'c>(
        &mut self,
        changes: impl Iterator<Item = (Address, Changed<'c>)>,
        eip158: bool,
    ) -> Result<(), OverlayError> {
        for (a, acct) in changes {
            // EIP-7928: a slot the transaction loaded or wrote, even in a reverted frame or on an
            // account it created, is an access; revm does not read those from this overlay.
            if let Some(r) = self.rec.get_mut().as_mut() {
                for (k, s) in acct.slots() {
                    r.slots.entry((a, k)).or_insert(s.original);
                }
            }
            if !acct.touched() {
                continue;
            }
            if acct.selfdestructed() {
                self.delete(a);
                continue;
            }
            // a recreation over storage the account had before (an engine that reports it apart
            // from a self-destruct, evm2): the old slots go, the new ones follow
            if acct.wiped() {
                self.delete(a);
            }
            let old = self.account(a);
            let new = Account {
                nonce: acct.nonce(),
                balance: acct.balance().clone(),
                storage_root: old.as_ref().map_or(EMPTY_ROOT_HASH, |o| o.storage_root),
                code_hash: acct.code_hash(),
            };
            let slots: Vec<_> = acct
                .slots()
                .filter(|(_, s)| s.changed)
                .map(|(k, s)| (k, s.present))
                .collect();
            if new.code_hash != KECCAK_EMPTY {
                if let Some(code) = acct.code() {
                    self.codes.insert(new.code_hash, code);
                }
            }
            if self.set(a, new, eip158)? {
                for (k, v) in slots {
                    self.storage.insert((a, k), v);
                }
            }
        }
        Ok(())
    }

    fn exists(&self, a: Address) -> bool {
        self.account(a).is_some()
    }
}

fn blank() -> Account {
    Account::default()
}

/// The block's state so far, for readers of system-contract state (canonical v3 per-transaction
/// `GetOwner`, `coinbaseOwnerPerTxBlock`).
impl<S: StateRead, E: Env> StateRead for Overlay<'_, S, E> {
    fn account(&self, a: Address) -> Option<Account> {
        Overlay::account(self, a)
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.slot(a, k)
    }
}

/// EIP-7610: the account's storage root before this block (gone once the block deleted the
/// account), or a non-zero slot an earlier transaction of this block wrote.
impl<S: StateRead, E: Env> xone_evm::journal::StorageProbe for Overlay<'_, S, E> {
    fn has_storage(&mut self, a: Address) -> bool {
        let root = self
            .account(a)
            .is_some_and(|acc| acc.storage_root != EMPTY_ROOT_HASH);
        root || self
            .storage
            .range((a, B256::ZERO)..=(a, B256::repeat_byte(0xff)))
            .any(|(_, v)| !v.is_zero())
    }
}

impl<S: StateRead, E: Env> Overlay<'_, S, E> {
    /// The analysed code of hash `h`, as every fork from Prague runs it.
    fn analysed(&mut self, h: B256) -> Result<Bytecode, OverlayError> {
        if h == KECCAK_EMPTY {
            return Ok(Bytecode::default());
        }
        // code deployed by this block: not in the shared cache until the block commits
        if let Some(c) = self.codes.get(&h) {
            return Ok(xone_evm::code::Code::analyse(c.clone()).into_revm());
        }
        let cache = self.env.code_cache();
        if let Some(b) = cache.and_then(|c| c.get(&h)) {
            return Ok(b.into_revm());
        }
        let code = self.env.code(h).ok_or(OverlayError::MissingCode(h))?;
        Ok(match cache {
            Some(c) => c.analyse(h, code),
            None => xone_evm::code::Code::analyse(code),
        }
        .into_revm())
    }
}

impl<S: StateRead, E: Env> Database for Overlay<'_, S, E> {
    type Error = OverlayError;

    fn basic(&mut self, a: Address) -> Result<Option<AccountInfo>, OverlayError> {
        let Some(acc) = self.account(a) else {
            return Ok(None);
        };
        let code = Some(self.code_by_hash(acc.code_hash)?);
        Ok(Some(AccountInfo {
            // the EVM sees the balance modulo 2^256; the journal's side map holds the true one
            balance: acc.balance.low(),
            nonce: acc.nonce,
            code_hash: acc.code_hash,
            code,
            ..Default::default()
        }))
    }

    fn code_by_hash(&mut self, h: B256) -> Result<Bytecode, OverlayError> {
        let b = self.analysed(h)?;
        Ok(if self.pre_prague {
            xone_evm::code::Code::before_prague(b)
        } else {
            b
        })
    }

    fn storage(&mut self, a: Address, k: U256) -> Result<U256, OverlayError> {
        Ok(self.slot(a, B256::from(k.to_be_bytes::<32>())))
    }

    fn block_hash(&mut self, n: u64) -> Result<B256, OverlayError> {
        if n >= self.hash_limit {
            return Ok(B256::ZERO);
        }
        self.env.hash_of(n).ok_or(OverlayError::MissingHash(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::MemEnv as Mem;
    use alloy_primitives::address;
    use xone_state::{FlatRead, FlatWrite, MemFlat};

    /// geth `ApplyDAOHardFork`: a drain account's balance moves to the refund contract; before
    /// EIP-161 a missing drain account is created empty, as geth's `SubBalance` does.
    #[test]
    fn the_dao_drain_moves_every_balance_to_the_refund_contract() {
        use xone_chainspec::dao::{DAO_DRAIN, DAO_REFUND};
        let mut base = Mem::default();
        base.accounts.insert(
            DAO_DRAIN[0],
            Account {
                nonce: 1,
                balance: WideBalance::from(U256::from(9u64)),
                ..Default::default()
            },
        );
        let mut ov = Overlay::new(&base, &base);
        ov.dao_drain(false).unwrap();
        assert_eq!(
            ov.account(DAO_REFUND).unwrap().balance,
            WideBalance::from(U256::from(9u64))
        );
        assert_eq!(
            ov.account(DAO_DRAIN[0]).unwrap().balance,
            WideBalance::default()
        );
        assert_eq!(ov.account(DAO_DRAIN[0]).unwrap().nonce, 1);
        assert!(ov.account(DAO_DRAIN[115]).is_some());
        let mut ov = Overlay::new(&base, &base);
        ov.dao_drain(true).unwrap();
        assert!(
            ov.account(DAO_DRAIN[115]).is_none(),
            "EIP-161 deletes the empty one"
        );
    }

    #[test]
    fn delete_then_credit_in_the_same_block_recreates_the_account() {
        let a = address!("0x00000000000000000000000000000000000000aa");
        let mut base = Mem::default();
        base.accounts.insert(
            a,
            Account {
                nonce: 7,
                balance: WideBalance::from(U256::from(9u64)),
                ..Default::default()
            },
        );
        base.slots
            .insert((a, B256::from([1u8; 32])), U256::from(42u64));
        let mut ov = Overlay::new(&base, &base);
        ov.delete(a);
        assert!(ov.account(a).is_none());
        assert_eq!(ov.slot(a, B256::from([1u8; 32])), U256::ZERO);
        ov.credit(a, U256::from(3u64), false).unwrap();
        let acc = ov.account(a).unwrap();
        assert_eq!(acc.nonce, 0);
        assert_eq!(acc.balance, WideBalance::from(U256::from(3u64)));
        assert_eq!(ov.slot(a, B256::from([1u8; 32])), U256::ZERO);
        ov.set_slot(a, B256::from([2u8; 32]), U256::from(5u64));
        let (diff, _) = ov.take();
        assert!(diff.wiped.contains(&a));
        assert!(diff.accounts.get(&a).unwrap().is_some());
        assert_eq!(
            diff.storage.get(&(a, B256::from([2u8; 32]))).copied(),
            Some(U256::from(5u64))
        );
        assert!(!diff.storage.contains_key(&(a, B256::from([1u8; 32]))));
    }

    /// The revm side, end to end: transaction 1 SELFDESTRUCTs a contract that has storage in the
    /// parent state, transaction 2 of the same block creates a contract at that address (CREATE2)
    /// that writes one slot. Both transactions are committed to the overlay as revm hands them over
    /// (`Overlay::commit`); the diff of the block then has the marker, the new slot only, and a
    /// state root equal to a state built from the new incarnation alone; the revert restores the
    #[test]
    fn selfdestruct_then_create2_in_one_block_replaces_the_old_incarnation() {
        use xone_evm::backend::state::{
            Account as RAccount, AccountInfo as RInfo, AccountStatus, EvmStorageSlot,
        };
        use xone_state::trie::flat_root;
        let a = address!("0x00000000000000000000000000000000000000dd");
        let (s1, s2, s3) = (
            B256::from([1u8; 32]),
            B256::from([2u8; 32]),
            B256::from([3u8; 32]),
        );
        let mut flat = MemFlat::default();
        flat.set_account(
            a,
            Some(Account {
                nonce: 1,
                code_hash: alloy_primitives::keccak256([0x60u8]),
                ..Account::default()
            }),
        );
        flat.set_slot(a, s1, U256::from(11u64));
        flat.set_slot(a, s2, U256::from(22u64));
        let root0 = flat_root(&flat);
        let bal = |_: &Address, acc: &RAccount| WideBalance::from(acc.info.balance);
        let key = |k: B256| U256::from_be_bytes(k.0);

        let mut base = Mem::default();
        base.accounts
            .insert(a, FlatRead::account(&flat, a).unwrap());
        base.slots.insert((a, s1), U256::from(11u64));
        base.slots.insert((a, s2), U256::from(22u64));
        let mut ov = Overlay::new(&base, &base);
        // tx 1: SELFDESTRUCT (touched and self-destructed)
        let mut dead = RAccount::from(RInfo {
            nonce: 1,
            code_hash: alloy_primitives::keccak256([0x60u8]),
            ..RInfo::default()
        });
        dead.status = AccountStatus::Touched | AccountStatus::SelfDestructed;
        let mut st = EvmState::default();
        st.insert(a, dead);
        ov.commit(st, bal, true).unwrap();
        assert!(ov.account(a).is_none());
        // tx 2: CREATE2 at the same address, nonce 1, one new slot
        let mut born = RAccount::from(RInfo {
            nonce: 1,
            balance: U256::from(7u64),
            ..RInfo::default()
        });
        born.status = AccountStatus::Touched | AccountStatus::Created;
        born.storage.insert(
            key(s3),
            EvmStorageSlot::new_changed(U256::ZERO, U256::from(33u64), Default::default()),
        );
        let mut st = EvmState::default();
        st.insert(a, born);
        ov.commit(st, bal, true).unwrap();
        assert_eq!(ov.slot(a, s1), U256::ZERO);
        let (diff, _) = ov.take();
        assert!(diff.wiped.contains(&a), "the old incarnation is wiped");
        assert_eq!(diff.storage.len(), 1);
        assert_eq!(diff.storage[&(a, s3)], U256::from(33u64));

        // the flat state after the block is the new incarnation alone, and the revert is exact
        let mut after = flat.clone();
        let cs = diff.apply(&mut after).unwrap();
        let mut fresh = MemFlat::default();
        fresh.set_account(
            a,
            Some(Account {
                nonce: 1,
                balance: WideBalance::from(U256::from(7u64)),
                ..Account::default()
            }),
        );
        fresh.set_slot(a, s3, U256::from(33u64));
        assert_eq!(flat_root(&after), flat_root(&fresh));
        assert_eq!(FlatRead::storage(&after, a, s1), U256::ZERO);
        assert_eq!(FlatRead::storage(&after, a, s2), U256::ZERO);
        cs.revert(&mut after);
        assert_eq!(flat_root(&after), root0);
    }

    /// A recreated account whose record equals the parent's stays listed in the diff with its marker
    /// (the marker is valid only on a listed account), and only its new slots are written.
    #[test]
    fn a_recreated_account_equal_to_the_parents_stays_listed() {
        let a = address!("0x00000000000000000000000000000000000000cc");
        let mut base = Mem::default();
        base.accounts.insert(a, Account::default());
        base.slots
            .insert((a, B256::from([1u8; 32])), U256::from(42u64));
        let mut ov = Overlay::new(&base, &base);
        ov.delete(a);
        // back to the very record the parent holds
        ov.credit(a, U256::ZERO, false).unwrap();
        ov.set_slot(a, B256::from([2u8; 32]), U256::from(5u64));
        let (diff, _) = ov.take();
        assert!(diff.wiped.contains(&a));
        assert!(
            diff.accounts.contains_key(&a),
            "the marker needs a listed account"
        );
        assert_eq!(diff.storage.len(), 1);
    }

    #[test]
    fn revert_restores_the_original_account_and_slot() {
        let a = address!("0x00000000000000000000000000000000000000bb");
        let mut flat = MemFlat::default();
        flat.set_account(
            a,
            Some(Account {
                nonce: 2,
                balance: WideBalance::from(U256::from(8u64)),
                ..Default::default()
            }),
        );
        let slot = B256::from([3u8; 32]);
        flat.set_slot(a, slot, U256::from(11u64));
        let mut base = Mem::default();
        base.accounts
            .insert(a, FlatRead::account(&flat, a).unwrap());
        base.slots.insert((a, slot), U256::from(11u64));
        let mut ov = Overlay::new(&base, &base);
        ov.delete(a);
        ov.credit(a, U256::from(1u64), false).unwrap();
        ov.set_slot(a, B256::from([4u8; 32]), U256::from(9u64));
        let (diff, _) = ov.take();
        drop(ov);
        let mut live = flat;
        let cs = diff.apply(&mut live).unwrap();
        assert!(FlatRead::account(&live, a).is_some());
        assert_eq!(FlatRead::storage(&live, a, slot), U256::ZERO);
        cs.revert(&mut live);
        assert_eq!(FlatRead::account(&live, a).unwrap().nonce, 2);
        assert_eq!(FlatRead::storage(&live, a, slot), U256::from(11u64));
    }

    /// EIP-7928: a slot that a transaction wrote and then reverted, here on an account
    /// it created, is not read from the overlay by revm; `commit` must still list it as a read.
    #[test]
    fn commit_records_slots_revm_never_loaded() {
        let a = address!("0x00000000000000000000000000000000000000cc");
        let base = Mem::default();
        let mut ov = Overlay::new(&base, &base);
        ov.record();
        let mut acct = xone_evm::backend::state::Account::new_not_existing(
            xone_evm::backend::state::TransactionId::ZERO,
        );
        acct.storage.insert(
            U256::from(7u64),
            xone_evm::backend::state::EvmStorageSlot::new(
                U256::ZERO,
                xone_evm::backend::state::TransactionId::ZERO,
            ),
        );
        let mut state = EvmState::default();
        state.insert(a, acct);
        ov.commit(state, |_, _| WideBalance::default(), true)
            .unwrap();
        let reads = ov.take_reads().unwrap();
        let k = B256::from(U256::from(7u64).to_be_bytes::<32>());
        assert_eq!(reads.slots.get(&(a, k)), Some(&U256::ZERO));
    }
}
