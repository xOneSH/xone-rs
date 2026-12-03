//! Journal wrapper that gives revm geth-XDC wide-balance semantics (wide-balance spike, option B).
//!
//! revm stores balances as U256 and its transfer, selfdestruct and affordability code cannot see
//! a wider value. [`WideJournal`] wraps `Journal<DB>` and keeps the true value of a wide account in
//! a side map ([`SideMap`]) with its own undo log, kept in step with revm's checkpoints. The wrapped
//! low part always stays in `AccountInfo::balance`, so BALANCE, SELFBALANCE and the rest of revm
//! see exactly what geth's `GetBalance` returns.
//!
//! Accounts below 2^256 take a fast path that calls stock revm. A credit above the legal bound
//! (2^264-1) is never wrapped: it sets [`WideJournal::fault`] and fails the transaction.

use alloy_primitives::{Address, B256, U256};
use revm::{
    context::Journal,
    context_interface::{
        context::{SStoreResult, SelfDestructResult, StateLoad},
        journaled_state::{
            account::{JournaledAccount, JournaledAccountTr},
            AccountInfoLoad, AccountLoad, JournalCheckpoint, JournalLoadErasedError,
            JournalLoadError, JournalTr, TransferError,
        },
        Database,
    },
    primitives::{
        hardfork::SpecId, AddressMap, AddressSet, HashSet, Log, StorageKey, StorageValue,
    },
    state::{Account, Bytecode, EvmState, EvmStorageSlot},
};
use std::collections::HashMap;
use xone_primitives::{WideBalance, WideBalanceError};

/// Option B storage: true balances of wide accounts plus an undo log.
#[derive(Debug, Default)]
pub struct SideMap {
    map: HashMap<Address, WideBalance>,
    log: Vec<(Address, Option<WideBalance>)>,
    marks: Vec<usize>,
}

impl SideMap {
    fn set(&mut self, a: Address, v: Option<WideBalance>) {
        let old = match &v {
            Some(w) => self.map.insert(a, w.clone()),
            None => self.map.remove(&a),
        };
        self.log.push((a, old));
    }
    fn mark(&mut self) {
        self.marks.push(self.log.len());
    }
    fn commit(&mut self) {
        self.marks.pop();
    }
    fn revert(&mut self) {
        let to = self.marks.pop().unwrap_or(0);
        while self.log.len() > to {
            let Some((a, old)) = self.log.pop() else {
                break;
            };
            match old {
                Some(w) => self.map.insert(a, w),
                None => self.map.remove(&a),
            };
        }
    }
    fn clear_log(&mut self) {
        self.log.clear();
        self.marks.clear();
    }
    /// Drop the entry of a deleted account (after the state is applied).
    pub fn forget(&mut self, a: &Address) {
        self.map.remove(a);
    }
    pub fn insert(&mut self, a: Address, w: WideBalance) {
        self.map.insert(a, w);
    }
    pub fn get(&self, a: &Address) -> Option<&WideBalance> {
        self.map.get(a)
    }
}

/// The true balance of an account: the side-map value if it carries one, else the low part.
pub fn account_true_balance(acc: &Account, side: Option<&WideBalance>) -> WideBalance {
    side.cloned()
        .unwrap_or_else(|| WideBalance::from(acc.info.balance))
}

/// EIP-7610: whether an account holds storage in the state the transaction starts from.
/// A create into such an address is a collision. The executor's state overlay answers it; a
/// database that cannot tell (the in-memory test databases) says no.
pub trait StorageProbe {
    fn has_storage(&mut self, _a: Address) -> bool {
        false
    }
}

impl<T: StorageProbe + ?Sized> StorageProbe for &mut T {
    fn has_storage(&mut self, a: Address) -> bool {
        (**self).has_storage(a)
    }
}

impl<T> StorageProbe for revm::database::CacheDB<T> {}
impl StorageProbe for revm::database::EmptyDB {}

pub struct WideJournal<DB: Database + StorageProbe> {
    pub inner: Journal<DB>,
    pub side: SideMap,
    /// First credit above the legal bound seen in this transaction. The handler turns it into an
    /// error before the transaction is committed.
    pub fault: Option<WideBalanceError>,
    /// EIP-7610: a create into an address with storage is a collision (Ethereum rules).
    pub eip7610: bool,
    /// Canonical XDPoSChain v3 SELFDESTRUCT: the whole wide balance moves (see `selfdestruct`).
    pub wide_balance_fix: bool,
    /// EIP-8298 (Bogota): accounts that adopted code through `SETCODEFROM` in this transaction.
    /// The block access list records their code change as the adopted hash; the executor takes it
    /// after each transaction.
    pub adopted: Vec<Address>,
    /// Accounts that adopted code during their own initcode: the code stays and the create
    /// deposits nothing (EELS `process_create`), so the deposit's `set_code` is dropped.
    pub initcode_adopted: Vec<Address>,
    /// `adopted.len()` at each open checkpoint: a reverted frame forgets its adoptions.
    adopted_marks: Vec<usize>,
    /// EIP-8141 (Bogota): the frame transaction being executed, `None` for any other.
    pub frame: Option<Box<crate::frame_exec::FrameCx>>,
    /// The frame context at each open checkpoint: a reverted call forgets its `APPROVE` and its
    /// cross-frame refills (EELS `copy_frame_context`).
    approval_marks: Vec<Option<crate::frame_exec::FrameMark>>,
}

static MAX: U256 = U256::MAX;

/// `JournaledAccount` that applies the geth balance rules.
pub struct WideAcct<'a, DB: Database + StorageProbe> {
    inner: JournaledAccount<'a, DB>,
    side: &'a mut SideMap,
    addr: Address,
}

impl<DB: Database + StorageProbe> WideAcct<'_, DB> {
    /// True when the account carries a wide value (no allocation).
    fn carries(&self) -> bool {
        self.side.map.contains_key(&self.addr)
    }

    fn true_balance(&self) -> WideBalance {
        account_true_balance(self.inner.account(), self.side.map.get(&self.addr))
    }

    fn set_true(&mut self, new: WideBalance) {
        self.inner.set_balance(new.low());
        let wide = new.is_wide();
        self.side.set(self.addr, wide.then_some(new));
    }
}

impl<DB: Database + StorageProbe> JournaledAccountTr for WideAcct<'_, DB> {
    fn account(&self) -> &Account {
        self.inner.account()
    }
    fn sload(
        &mut self,
        key: StorageKey,
        skip_cold_load: bool,
    ) -> Result<StateLoad<&mut EvmStorageSlot>, JournalLoadErasedError> {
        self.inner.sload(key, skip_cold_load)
    }
    fn sstore(
        &mut self,
        key: StorageKey,
        new: StorageValue,
        skip_cold_load: bool,
    ) -> Result<StateLoad<SStoreResult>, JournalLoadErasedError> {
        self.inner.sstore(key, new, skip_cold_load)
    }
    fn load_code(&mut self) -> Result<&Bytecode, JournalLoadErasedError> {
        self.inner.load_code()
    }
    /// geth `CanTransfer` is true for any wide account, so every affordability check
    /// in revm (`balance >= amount`, amounts are U256) must pass for it.
    fn balance(&self) -> &U256 {
        if self.carries() {
            &MAX
        } else {
            self.inner.balance()
        }
    }
    fn nonce(&self) -> u64 {
        self.inner.nonce()
    }
    fn code_hash(&self) -> &B256 {
        self.inner.code_hash()
    }
    fn code(&self) -> Option<&Bytecode> {
        self.inner.code()
    }
    fn touch(&mut self) {
        self.inner.touch()
    }
    fn unsafe_mark_cold(&mut self) {
        self.inner.unsafe_mark_cold()
    }
    /// geth `SetBalance`: sets the value and clears `BigBalance`.
    fn set_balance(&mut self, balance: U256) {
        if self.carries() {
            self.set_true(WideBalance::from(balance));
        } else {
            self.inner.set_balance(balance);
        }
    }
    fn incr_balance(&mut self, balance: U256) -> bool {
        // Narrow fast path: no wide value and no overflow, plain revm.
        if !self.carries()
            && self
                .inner
                .account()
                .info
                .balance
                .checked_add(balance)
                .is_some()
        {
            return self.inner.incr_balance(balance);
        }
        match self.true_balance().checked_add(balance) {
            Ok(v) => {
                self.set_true(v);
                true
            }
            Err(_) => false,
        }
    }
    fn decr_balance(&mut self, balance: U256) -> bool {
        if !self.carries() {
            return self.inner.decr_balance(balance);
        }
        match self.true_balance().checked_sub(balance) {
            Ok(v) => {
                self.set_true(v);
                true
            }
            Err(_) => false,
        }
    }
    fn bump_nonce(&mut self) -> bool {
        self.inner.bump_nonce()
    }
    fn set_nonce(&mut self, nonce: u64) {
        self.inner.set_nonce(nonce)
    }
    fn unsafe_set_nonce(&mut self, nonce: u64) {
        self.inner.unsafe_set_nonce(nonce)
    }
    fn set_code(&mut self, code_hash: B256, code: Bytecode) {
        self.inner.set_code(code_hash, code)
    }
    fn set_code_and_hash_slow(&mut self, code: Bytecode) {
        self.inner.set_code_and_hash_slow(code)
    }
    fn delegate(&mut self, address: Address) {
        self.inner.delegate(address)
    }
}

impl<DB: Database + StorageProbe> WideJournal<DB> {
    fn mark_approvals(&mut self) {
        let m = self.frame.as_ref().map(|f| f.mark());
        self.approval_marks.push(m);
    }

    fn carries(&self, a: &Address) -> bool {
        self.side.map.contains_key(a)
    }

    /// True balance of a loaded account.
    pub fn true_balance(&mut self, a: Address) -> Result<WideBalance, DB::Error> {
        let acc = self.inner.load_account(a)?.data;
        Ok(account_true_balance(acc, self.side.get(&a)))
    }

    /// Set the true balance with journaling (the wrapped part goes to `AccountInfo::balance`).
    fn set_true(&mut self, a: Address, new: WideBalance) -> Result<(), DB::Error> {
        let acc = self.inner.load_account_mut(a)?.data;
        WideAcct {
            inner: acc,
            side: &mut self.side,
            addr: a,
        }
        .set_true(new);
        Ok(())
    }

    /// Carry metadata only (the low part was already moved by revm).
    fn set_carry_only(&mut self, a: Address, new: &WideBalance) {
        self.side.set(a, new.is_wide().then(|| new.clone()));
    }

    /// EIP-7610: storage this transaction holds for `a`, else the state it starts from. An account
    /// this transaction created has none of the older storage.
    fn has_storage(&mut self, a: Address) -> bool {
        if let Some(acc) = self.inner.inner.state.get(&a) {
            if acc.storage.values().any(|s| !s.present_value.is_zero()) {
                return true;
            }
            if acc.is_created() {
                return false;
            }
        }
        self.inner.database.has_storage(a)
    }

    fn fail(&mut self, e: WideBalanceError) {
        self.fault.get_or_insert(e);
    }
}

type R<T, DB> = Result<T, <DB as Database>::Error>;

impl<DB: Database + StorageProbe> JournalTr for WideJournal<DB> {
    type Database = DB;
    type State = EvmState;
    type JournaledAccount<'a>
        = WideAcct<'a, DB>
    where
        DB: 'a;

    fn new(database: DB) -> Self {
        Self {
            inner: Journal::new(database),
            side: SideMap::default(),
            fault: None,
            eip7610: false,
            wide_balance_fix: false,
            adopted: Vec::new(),
            initcode_adopted: Vec::new(),
            adopted_marks: Vec::new(),
            frame: None,
            approval_marks: Vec::new(),
        }
    }
    fn db_and_state(&self) -> (&DB, &EvmState) {
        self.inner.db_and_state()
    }
    fn db_and_state_mut(&mut self) -> (&mut DB, &mut EvmState) {
        self.inner.db_and_state_mut()
    }
    fn sload_skip_cold_load(
        &mut self,
        a: Address,
        k: StorageKey,
        s: bool,
    ) -> Result<StateLoad<StorageValue>, JournalLoadError<DB::Error>> {
        self.inner.sload_skip_cold_load(a, k, s)
    }
    fn sstore_skip_cold_load(
        &mut self,
        a: Address,
        k: StorageKey,
        v: StorageValue,
        s: bool,
    ) -> Result<StateLoad<SStoreResult>, JournalLoadError<DB::Error>> {
        self.inner.sstore_skip_cold_load(a, k, v, s)
    }
    fn tload(&mut self, a: Address, k: StorageKey) -> StorageValue {
        self.inner.tload(a, k)
    }
    fn tstore(&mut self, a: Address, k: StorageKey, v: StorageValue) {
        self.inner.tstore(a, k, v)
    }
    fn log(&mut self, l: Log) {
        self.inner.log(l)
    }
    fn take_logs(&mut self) -> Vec<Log> {
        self.inner.take_logs()
    }
    fn logs(&self) -> &[Log] {
        self.inner.logs()
    }

    /// geth moves `GetBalance(this)`, the wrapped part, then `SubBalance(this, low)`: the
    /// high part stays behind (and is deleted with the account unless EIP-6780 keeps it).
    /// With [`Self::wide_balance_fix`] (canonical v3 `opSelfdestruct`, a `big.Int` balance) the
    /// whole value moves to another beneficiary and nothing stays behind.
    fn selfdestruct(
        &mut self,
        address: Address,
        target: Address,
        skip_cold_load: bool,
    ) -> Result<StateLoad<SelfDestructResult>, JournalLoadError<DB::Error>> {
        let old = self
            .true_balance(address)
            .map_err(JournalLoadError::DBError)?;
        let old_low = old.low();
        let mut res = self.inner.selfdestruct(address, target, skip_cold_load)?;
        // canonical v3 charges the new-account gas on `balance.Sign() != 0` (the whole value),
        // revm looked only at the low part
        if self.wide_balance_fix && old.is_wide() {
            res.data.had_value = true;
        }
        let after = self
            .inner
            .load_account(address)
            .map_err(JournalLoadError::DBError)?
            .data
            .info
            .balance;
        let moved = if !old_low.is_zero() && after.is_zero() {
            old_low
        } else {
            U256::ZERO
        };
        // revm always empties the source for another beneficiary, so the high part goes too
        let full = self.wide_balance_fix && address != target && old.is_wide();
        if !moved.is_zero() || full {
            // revm moved (and wrapped) the low part; bring the carried part in step.
            if address != target {
                // The target's low part already changed. Its true value is the carried one,
                // or (if narrow) the new low minus what was moved.
                let acc = self
                    .inner
                    .load_account(target)
                    .map_err(JournalLoadError::DBError)?
                    .data;
                let t = self
                    .side
                    .get(&target)
                    .cloned()
                    .unwrap_or_else(|| WideBalance::from(acc.info.balance.wrapping_sub(moved)));
                let new = if full {
                    t.checked_add_wide(&old)
                } else {
                    t.checked_add(moved)
                };
                match new {
                    Ok(new) => self.set_carry_only(target, &new),
                    Err(e) => self.fail(e),
                }
            }
            let rest = if full {
                Ok(WideBalance::default())
            } else {
                old.checked_sub(moved)
            };
            match rest {
                Ok(rest) => self.set_carry_only(address, &rest),
                Err(e) => self.fail(e),
            }
        }
        Ok(res)
    }

    fn warm_access_list(&mut self, l: AddressMap<HashSet<StorageKey>>) {
        self.inner.warm_access_list(l)
    }
    fn warm_coinbase_account(&mut self, a: Address) {
        self.inner.warm_coinbase_account(a)
    }
    fn warm_precompiles(&mut self, a: &AddressSet) {
        self.inner.warm_precompiles(a)
    }
    fn precompile_addresses(&self) -> &AddressSet {
        self.inner.precompile_addresses()
    }
    fn set_spec_id(&mut self, s: SpecId) {
        self.inner.set_spec_id(s)
    }
    fn set_eip7708_config(&mut self, d: bool, e: bool) {
        self.inner.set_eip7708_config(d, e)
    }
    fn touch_account(&mut self, a: Address) {
        self.inner.touch_account(a)
    }

    fn transfer(&mut self, from: Address, to: Address, v: U256) -> R<Option<TransferError>, DB> {
        self.inner.load_account(from)?;
        self.inner.load_account(to)?;
        Ok(self.transfer_loaded(from, to, v))
    }

    /// geth `CanTransfer` (true for wide senders, else `low >= v`) then `SubBalance`/`AddBalance`.
    fn transfer_loaded(&mut self, from: Address, to: Address, v: U256) -> Option<TransferError> {
        // Narrow fast path: neither side carries a wide value and nothing overflows.
        let st = &self.inner.state;
        if let (Some(f), Some(t)) = (st.get(&from), st.get(&to)) {
            if !self.carries(&from)
                && !self.carries(&to)
                && f.info.balance >= v
                && t.info.balance.checked_add(v).is_some()
            {
                return self.inner.transfer_loaded(from, to, v);
            }
        }
        let f = self.true_balance(from).ok()?;
        if from == to {
            return f.checked_sub(v).err().map(|_| TransferError::OutOfFunds);
        }
        if v.is_zero() {
            self.inner.touch_account(to);
            return None;
        }
        let Ok(new_from) = f.checked_sub(v) else {
            return Some(TransferError::OutOfFunds);
        };
        let new_to = match self.true_balance(to).ok()?.checked_add(v) {
            Ok(x) => x,
            Err(_) => return Some(TransferError::OverflowPayment),
        };
        self.set_true(from, new_from).ok()?;
        self.set_true(to, new_to).ok()?;
        None
    }

    fn caller_accounting_journal_entry(&mut self, a: Address, old: U256, bump: bool) {
        #[expect(deprecated)]
        self.inner.caller_accounting_journal_entry(a, old, bump)
    }
    fn balance_incr(&mut self, a: Address, v: U256) -> R<(), DB> {
        match self.true_balance(a)?.checked_add(v) {
            Ok(new) => self.set_true(a, new),
            Err(e) => {
                self.fail(e);
                Ok(())
            }
        }
    }
    fn nonce_bump_journal_entry(&mut self, a: Address) {
        #[expect(deprecated)]
        self.inner.nonce_bump_journal_entry(a)
    }
    fn load_account(&mut self, a: Address) -> R<StateLoad<&Account>, DB> {
        self.inner.load_account(a)
    }
    fn load_account_with_code(&mut self, a: Address) -> R<StateLoad<&Account>, DB> {
        self.inner.load_account_with_code(a)
    }
    fn load_account_delegated(&mut self, a: Address) -> R<StateLoad<AccountLoad>, DB> {
        self.inner.load_account_delegated(a)
    }
    fn load_account_mut_skip_cold_load(
        &mut self,
        a: Address,
        skip: bool,
    ) -> Result<StateLoad<WideAcct<'_, DB>>, JournalLoadError<DB::Error>> {
        let l = self.inner.load_account_mut_skip_cold_load(a, skip)?;
        Ok(StateLoad {
            data: WideAcct {
                inner: l.data,
                side: &mut self.side,
                addr: a,
            },
            is_cold: l.is_cold,
        })
    }
    fn load_account_mut_optional_code(
        &mut self,
        a: Address,
        code: bool,
    ) -> R<StateLoad<WideAcct<'_, DB>>, DB> {
        let l = self.inner.load_account_mut_optional_code(a, code)?;
        Ok(StateLoad {
            data: WideAcct {
                inner: l.data,
                side: &mut self.side,
                addr: a,
            },
            is_cold: l.is_cold,
        })
    }
    fn set_code_with_hash(&mut self, a: Address, c: Bytecode, h: B256) {
        if let Some(i) = self.initcode_adopted.iter().position(|x| *x == a) {
            self.initcode_adopted.swap_remove(i);
            let kept = self
                .inner
                .state
                .get(&a)
                .is_some_and(|x| x.info.code_hash != revm::primitives::KECCAK_EMPTY);
            if kept {
                return;
            }
        }
        self.inner.set_code_with_hash(a, c, h)
    }

    fn checkpoint(&mut self) -> JournalCheckpoint {
        self.side.mark();
        self.adopted_marks.push(self.adopted.len());
        self.mark_approvals();
        self.inner.checkpoint()
    }
    fn checkpoint_commit(&mut self) {
        self.side.commit();
        self.adopted_marks.pop();
        self.approval_marks.pop();
        self.inner.checkpoint_commit()
    }
    fn checkpoint_revert(&mut self, cp: JournalCheckpoint) {
        self.side.revert();
        if let Some(n) = self.adopted_marks.pop() {
            self.adopted.truncate(n);
        }
        if let (Some(Some(m)), Some(f)) = (self.approval_marks.pop(), self.frame.as_mut()) {
            f.restore(m);
        }
        self.inner.checkpoint_revert(cp)
    }

    /// revm debits the creator's low part (wrapping) and credits the new account; only the
    /// carried part of the creator needs adjusting.
    fn create_account_checkpoint(
        &mut self,
        caller: Address,
        address: Address,
        balance: U256,
        spec: SpecId,
    ) -> Result<JournalCheckpoint, TransferError> {
        // EIP-7610 (geth `evm.create`: `GetStorageRoot(address) != EmptyRootHash`); revm checks
        // only the nonce and the code. Nothing is journaled yet, so a plain error is a clean revert.
        if self.eip7610 && self.has_storage(address) {
            return Err(TransferError::CreateCollision);
        }
        let pre = self.true_balance(caller).ok();
        let cp = self
            .inner
            .create_account_checkpoint(caller, address, balance, spec)?;
        self.side.mark();
        self.adopted_marks.push(self.adopted.len());
        self.mark_approvals();
        if let (Some(pre), false) = (pre, balance.is_zero()) {
            let new = pre
                .checked_sub(balance)
                .map_err(|_| TransferError::OutOfFunds)?;
            self.set_carry_only(caller, &new);
        }
        Ok(cp)
    }
    fn depth(&self) -> usize {
        self.inner.depth()
    }
    fn commit_tx(&mut self) {
        self.side.clear_log();
        self.inner.commit_tx()
    }
    fn discard_tx(&mut self) {
        self.fault = None;
        self.side.clear_log();
        self.adopted.clear();
        self.initcode_adopted.clear();
        self.adopted_marks.clear();
        self.frame = None;
        self.approval_marks.clear();
        self.inner.discard_tx()
    }
    fn finalize(&mut self) -> EvmState {
        self.side.clear_log();
        self.inner.finalize()
    }
    fn load_account_info_skip_cold_load(
        &mut self,
        a: Address,
        code: bool,
        skip: bool,
    ) -> Result<AccountInfoLoad<'_>, JournalLoadError<DB::Error>> {
        self.inner.load_account_info_skip_cold_load(a, code, skip)
    }
}

/// The revm inspector hooks read the journal entries of the current frame.
impl<DB: Database + StorageProbe> revm::inspector::JournalExt for WideJournal<DB> {
    fn journal(&self) -> &[revm::context::JournalEntry] {
        revm::inspector::JournalExt::journal(&self.inner)
    }
}
