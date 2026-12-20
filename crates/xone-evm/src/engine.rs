//! The block-level engine seam: what the executor does with the EVM of a block between and after
//! its transactions, without reaching into the engine's context or journal.
//!
//! A block runs every transaction and system call on one EVM over the block's mutable state (the
//! executor's overlay). After each one the executor commits what it changed into that state,
//! and keeps the wide-balance side table in step. Those steps
//! are [`BlockEvm`]; the state side is [`CommitState`], which sees each changed account as a
//! [`Changed`] and never a revm type. revm is the only implementation; a second engine implements
//! [`BlockEvm`] for its own EVM over the same [`CommitState`]. Zero behaviour change.

use crate::{
    handler::{XdcChain, XdcEvm, XdcHandler},
    journal::{account_true_balance, StorageProbe},
};
use alloy_primitives::{Address, Bytes, Log, TxKind, B256, U256};
use revm::{
    context::{either::Either, result::EVMError, ContextSetters, TxEnv},
    context_interface::{
        result::{ExecutionResult, HaltReason, OutOfGasError, ResultGas},
        JournalTr,
    },
    handler::{Handler, SystemCallTx},
    state::{Account, EvmState},
    Database,
};
use xone_primitives::WideBalance;

/// One storage slot of a [`Changed`] account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    /// The value before the transaction.
    pub original: U256,
    /// The value after it.
    pub present: U256,
    /// Whether the transaction changed it.
    pub changed: bool,
}

/// One account a finished transaction left behind, borrowed from the engine.
pub struct Changed<'a>(Inner<'a>);

enum Inner<'a> {
    Revm {
        acct: &'a Account,
        balance: WideBalance,
    },
    Owned(&'a ChangedAccount),
}

/// A changed account in owned, engine-neutral form: what an engine without revm's `Account`
/// hands [`CommitState`] (evm2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangedAccount {
    pub touched: bool,
    /// The account is gone: it is deleted.
    pub selfdestructed: bool,
    /// The storage the account had before the transaction is gone (a recreation); [`Self::slots`]
    /// holds every non-zero slot it has now.
    pub wiped: bool,
    pub nonce: u64,
    pub balance: WideBalance,
    pub code_hash: B256,
    /// The code when it changed to non-empty code.
    pub code: Option<Bytes>,
    pub slots: Vec<(B256, Slot)>,
}

impl<'a> Changed<'a> {
    /// The revm adapter's constructor: `balance` is the true (wide) balance.
    pub fn from_revm(acct: &'a Account, balance: WideBalance) -> Self {
        Self(Inner::Revm { acct, balance })
    }
    /// A neutral account's view.
    pub fn from_account(acct: &'a ChangedAccount) -> Self {
        Self(Inner::Owned(acct))
    }
    /// Whether the transaction touched the account; an untouched one changes nothing. A
    /// self-destructed account changed even when untouched: a writable STATICCALL before
    /// `TIPXDCXCancellationFee` does not touch its callee, and a SELFDESTRUCT there still deletes
    /// it (canonical XDPoSChain).
    pub fn touched(&self) -> bool {
        match &self.0 {
            Inner::Revm { acct, .. } => acct.is_touched() || acct.is_selfdestructed(),
            Inner::Owned(c) => c.touched,
        }
    }
    /// Whether the account self-destructed: it is deleted.
    pub fn selfdestructed(&self) -> bool {
        match &self.0 {
            Inner::Revm { acct, .. } => acct.is_selfdestructed(),
            Inner::Owned(c) => c.selfdestructed,
        }
    }
    /// Whether the storage the account had before the transaction is gone. revm reports that as
    /// a self-destruct, so only a neutral account sets it.
    pub fn wiped(&self) -> bool {
        match &self.0 {
            Inner::Revm { .. } => false,
            Inner::Owned(c) => c.wiped,
        }
    }
    pub fn nonce(&self) -> u64 {
        match &self.0 {
            Inner::Revm { acct, .. } => acct.info.nonce,
            Inner::Owned(c) => c.nonce,
        }
    }
    /// The true balance, above 2^256 for a wide account.
    pub fn balance(&self) -> &WideBalance {
        match &self.0 {
            Inner::Revm { balance, .. } => balance,
            Inner::Owned(c) => &c.balance,
        }
    }
    pub fn code_hash(&self) -> B256 {
        match &self.0 {
            Inner::Revm { acct, .. } => acct.info.code_hash,
            Inner::Owned(c) => c.code_hash,
        }
    }
    /// The account's code when the engine holds it, as deployed (no analysis padding).
    pub fn code(&self) -> Option<Bytes> {
        match &self.0 {
            Inner::Revm { acct, .. } => acct.info.code.as_ref().map(|c| c.original_bytes()),
            Inner::Owned(c) => c.code.clone(),
        }
    }
    /// Every slot the transaction loaded or wrote, keyed as stored.
    pub fn slots(&self) -> impl Iterator<Item = (B256, Slot)> + '_ {
        match &self.0 {
            Inner::Revm { acct, .. } => Either::Left(acct.storage.iter().map(|(k, s)| {
                (
                    B256::from(k.to_be_bytes::<32>()),
                    Slot {
                        original: s.original_value,
                        present: s.present_value,
                        changed: s.is_changed(),
                    },
                )
            })),
            Inner::Owned(c) => Either::Right(c.slots.iter().copied()),
        }
    }
}

/// How a system call (EIP-4788, EIP-2935, the EIP-7002/7251 queues) ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemOutcome {
    Success(Bytes),
    Revert(Bytes),
    /// The halt reason, as the engine prints it.
    Halt(String),
}

/// A system call that could not run.
#[derive(Debug)]
pub enum SystemCallError<E> {
    /// The block state failed a read.
    State(E),
    /// The engine refused the call, as it prints the reason.
    Evm(String),
}

/// Gas of one finished transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxGas {
    /// What the transaction pays for (the receipt's gas used).
    pub used: u64,
    /// Its share of the block's regular gas (EIP-8037).
    pub block_regular: u64,
    /// Its share of the block's state gas (EIP-8037).
    pub block_state: u64,
    /// Gas spent before refunds.
    pub total_spent: u64,
}

impl TxGas {
    fn from_revm(g: &ResultGas) -> Self {
        Self {
            used: g.tx_gas_used(),
            block_regular: g.block_regular_gas_used(),
            block_state: g.block_state_gas_used(),
            total_spent: g.total_gas_spent(),
        }
    }
}

/// Why a transaction halted (all gas spent, no `REVERT`). `{:?}` prints the engine's own name.
#[derive(Clone, PartialEq, Eq)]
pub struct Halt(HaltReason);

impl Halt {
    /// geth `core/vm/errors.go` text of the halt.
    pub fn geth_text(&self) -> String {
        halt_text(&self.0)
    }
}

impl std::fmt::Debug for Halt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0, f)
    }
}

/// geth `core/vm/errors.go` text of a revm halt.
pub fn halt_text(h: &HaltReason) -> String {
    match h {
        HaltReason::OutOfGas(OutOfGasError::InvalidOperand) => "gas uint64 overflow".to_owned(),
        HaltReason::OutOfGas(_) => "out of gas".to_owned(),
        HaltReason::OpcodeNotFound | HaltReason::NotActivated | HaltReason::InvalidFEOpcode => {
            "invalid opcode".to_owned()
        }
        HaltReason::InvalidJump => "invalid jump destination".to_owned(),
        HaltReason::StackUnderflow => "stack underflow".to_owned(),
        HaltReason::StackOverflow => "stack limit reached 1024".to_owned(),
        HaltReason::OutOfOffset => "return data out of bounds".to_owned(),
        HaltReason::CreateCollision => "contract address collision".to_owned(),
        HaltReason::NonceOverflow => "nonce uint64 overflow".to_owned(),
        HaltReason::CreateContractSizeLimit => "max code size exceeded".to_owned(),
        HaltReason::CreateContractStartingWithEF => {
            "invalid code: must not begin with 0xef".to_owned()
        }
        HaltReason::CreateInitCodeSizeLimit => "max initcode size exceeded".to_owned(),
        HaltReason::StateChangeDuringStaticCall | HaltReason::CallNotAllowedInsideStatic => {
            "write protection".to_owned()
        }
        HaltReason::OutOfFunds => "insufficient balance for transfer".to_owned(),
        HaltReason::CallTooDeep => "max call depth exceeded".to_owned(),
        HaltReason::PrecompileError | HaltReason::PrecompileErrorWithContext(_) => {
            "precompiled contract failed".to_owned()
        }
        other => other.to_string(),
    }
}

/// How a transaction ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxEnd {
    Success { logs: Vec<Log>, output: Bytes },
    Revert(Bytes),
    Halt(Halt),
}

/// A finished, not yet committed transaction: follow it with [`BlockEvm::commit_tx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOutcome {
    pub gas: TxGas,
    pub end: TxEnd,
}

impl TxOutcome {
    fn from_revm(r: ExecutionResult) -> Self {
        match r {
            ExecutionResult::Success {
                gas, logs, output, ..
            } => Self {
                gas: TxGas::from_revm(&gas),
                end: TxEnd::Success {
                    logs,
                    output: output.into_data(),
                },
            },
            ExecutionResult::Revert { gas, output, .. } => Self {
                gas: TxGas::from_revm(&gas),
                end: TxEnd::Revert(output),
            },
            ExecutionResult::Halt { gas, reason, .. } => Self {
                gas: TxGas::from_revm(&gas),
                end: TxEnd::Halt(Halt(reason)),
            },
        }
    }

    /// Whether the transaction succeeded.
    pub fn success(&self) -> bool {
        matches!(self.end, TxEnd::Success { .. })
    }
}

/// A transaction that could not run.
#[derive(Debug)]
pub enum TxError<E> {
    /// The block state failed a read.
    State(E),
    /// The engine refused the transaction, as it prints the reason.
    Evm(String),
}

/// The transaction of a geth `CallContractWithState` probe: a message from `caller` to `to`, no
/// value, no fee, nonce 0, legacy type, no chain id. Run it after [`BlockEvm::message_mode`].
pub fn message_call(caller: Address, to: Address, gas_limit: u64, data: Bytes) -> TxEnv {
    TxEnv {
        tx_type: 0,
        caller,
        gas_limit,
        gas_price: 0,
        gas_priority_fee: None,
        kind: TxKind::Call(to),
        value: U256::ZERO,
        data,
        nonce: 0,
        chain_id: None,
        ..TxEnv::default()
    }
}

/// The block's mutable state as the engine commits into it.
pub trait CommitState {
    type Error;
    /// Take over what one transaction (or system call) changed. `eip158`: a touched account that
    /// ends empty is deleted.
    fn commit_changes<'a>(
        &mut self,
        changes: impl Iterator<Item = (Address, Changed<'a>)>,
        eip158: bool,
    ) -> Result<(), Self::Error>;
    /// Whether the account exists after the commits so far.
    fn exists(&self, a: Address) -> bool;
}

/// What the executor does with a block's EVM between its transactions.
pub trait BlockEvm {
    /// The block's mutable state the EVM reads and the executor commits into.
    type State;
    /// The read error of that state.
    type ReadError;
    /// The block's state, to read or write outside a transaction.
    fn block_state(&mut self) -> &mut Self::State;
    /// Set the true balance of a wide account (above 2^256) for the rest of the block.
    fn set_wide(&mut self, a: Address, w: WideBalance);
    /// Drop the side entry of an account that no longer exists.
    fn forget_wide(&mut self, a: &Address);
    /// Whether `a` has code in the block's state so far (loads it into the EVM).
    fn has_code(&mut self, a: Address) -> Result<bool, Self::ReadError>;
    /// The engine's own transaction input.
    type Tx;
    /// The XDC per-transaction knobs (token fee, deferred fee credit) and the block's rules.
    fn chain(&mut self) -> &mut XdcChain;
    /// Run the next transactions as geth `ApplyMessage` does for a probe: no nonce check, no
    /// EIP-3607 sender check, no block gas limit, no base-fee check.
    fn message_mode(&mut self);
    /// Set the transaction [`Self::run_tx`] runs.
    fn set_tx(&mut self, tx: Self::Tx);
    /// Run the set transaction, uncommitted and uninspected: follow it with
    /// [`Self::commit_tx`].
    fn run_tx(&mut self) -> Result<TxOutcome, TxError<Self::ReadError>>;
    /// Run a system call from the system address to `to` with `data`, uncommitted: follow it
    /// with [`Self::commit_tx`].
    fn system_call(
        &mut self,
        to: Address,
        data: Bytes,
    ) -> Result<SystemOutcome, SystemCallError<Self::ReadError>>;
    /// What a finished transaction or system call changed, before it is committed (a tracer may
    /// read it first).
    type Changes;
    /// End the transaction or system call: take what it changed out of the engine.
    fn finish_tx(&mut self) -> Self::Changes;
    /// Commit finished changes into [`Self::block_state`].
    fn commit(
        &mut self,
        changes: Self::Changes,
        eip158: bool,
    ) -> Result<(), <Self::State as CommitState>::Error>
    where
        Self::State: CommitState;
    /// As [`Self::commit`], then drop the side entries of the accounts it deleted. Returns the
    /// accounts it changed.
    fn commit_touched(
        &mut self,
        changes: Self::Changes,
        eip158: bool,
    ) -> Result<Vec<Address>, <Self::State as CommitState>::Error>
    where
        Self::State: CommitState;
    /// [`Self::finish_tx`], then [`Self::commit`].
    #[inline]
    fn commit_tx(&mut self, eip158: bool) -> Result<(), <Self::State as CommitState>::Error>
    where
        Self::State: CommitState,
    {
        let changes = self.finish_tx();
        self.commit(changes, eip158)
    }
    /// [`Self::finish_tx`], then [`Self::commit_touched`].
    #[inline]
    fn commit_tx_touched(
        &mut self,
        eip158: bool,
    ) -> Result<Vec<Address>, <Self::State as CommitState>::Error>
    where
        Self::State: CommitState,
    {
        let changes = self.finish_tx();
        self.commit_touched(changes, eip158)
    }
}

impl<DB: Database + StorageProbe, I> BlockEvm for XdcEvm<DB, I> {
    type State = DB;
    type ReadError = DB::Error;
    type Changes = EvmState;
    type Tx = TxEnv;

    #[inline]
    fn chain(&mut self) -> &mut XdcChain {
        &mut self.ctx.chain
    }

    fn message_mode(&mut self) {
        let cfg = &mut self.ctx.cfg;
        cfg.disable_nonce_check = true;
        cfg.disable_eip3607 = true;
        cfg.disable_block_gas_limit = true;
        // geth `vm.Config{NoBaseFee: true}` with zero fee fields: no fee-cap check, BASEFEE unchanged
        cfg.disable_base_fee = true;
    }

    #[inline]
    fn set_tx(&mut self, tx: TxEnv) {
        self.ctx.set_tx(tx);
    }

    fn run_tx(&mut self) -> Result<TxOutcome, TxError<DB::Error>> {
        XdcHandler::<DB, I>::default()
            .run(self)
            .map(TxOutcome::from_revm)
            .map_err(|e| match e {
                EVMError::Database(err) => TxError::State(err),
                other => TxError::Evm(other.to_string()),
            })
    }

    #[inline]
    fn block_state(&mut self) -> &mut DB {
        &mut self.ctx.journaled_state.inner.database
    }

    #[inline]
    fn set_wide(&mut self, a: Address, w: WideBalance) {
        self.ctx.journaled_state.side.insert(a, w);
    }

    #[inline]
    fn forget_wide(&mut self, a: &Address) {
        self.ctx.journaled_state.side.forget(a);
    }

    fn has_code(&mut self, a: Address) -> Result<bool, DB::Error> {
        Ok(!self
            .ctx
            .journaled_state
            .load_account_with_code(a)?
            .info
            .is_empty_code_hash())
    }

    fn system_call(
        &mut self,
        to: Address,
        data: Bytes,
    ) -> Result<SystemOutcome, SystemCallError<DB::Error>> {
        // XdcHandler, not revm's MainnetHandler: its `tx_gas` splits the EIP-8037 system-call budget.
        self.ctx
            .set_tx(<TxEnv as SystemCallTx>::new_system_tx(to, data));
        let result = XdcHandler::<DB, I>::default()
            .run_system_call(self)
            .map_err(|e| match e {
                EVMError::Database(err) => SystemCallError::State(err),
                other => SystemCallError::Evm(other.to_string()),
            })?;
        Ok(match result {
            ExecutionResult::Success { output, .. } => SystemOutcome::Success(output.into_data()),
            ExecutionResult::Revert { output, .. } => SystemOutcome::Revert(output),
            ExecutionResult::Halt { reason, .. } => SystemOutcome::Halt(format!("{reason:?}")),
        })
    }

    #[inline]
    fn finish_tx(&mut self) -> EvmState {
        self.ctx.journaled_state.finalize()
    }

    fn commit(&mut self, state: EvmState, eip158: bool) -> Result<(), <DB as CommitState>::Error>
    where
        DB: CommitState,
    {
        let j = &mut self.ctx.journaled_state;
        let side = &j.side;
        j.inner.database.commit_changes(
            state.iter().map(|(a, acct)| {
                (
                    *a,
                    Changed::from_revm(acct, account_true_balance(acct, side.get(a))),
                )
            }),
            eip158,
        )
    }

    fn commit_touched(
        &mut self,
        state: EvmState,
        eip158: bool,
    ) -> Result<Vec<Address>, <DB as CommitState>::Error>
    where
        DB: CommitState,
    {
        let touched: Vec<Address> = state.keys().copied().collect();
        self.commit(state, eip158)?;
        let j = &mut self.ctx.journaled_state;
        for a in &touched {
            if !j.inner.database.exists(*a) {
                j.side.forget(a);
            }
        }
        Ok(touched)
    }
}

/// A system call from `caller` (not the system address) to `to` with `data`, uncommitted:
/// follow it with [`BlockEvm::commit_tx`]. Used by the devnet Exit Path 2 dispatch, where
/// `0x88` checks that `msg.sender` is the legacy owner of the candidate.
#[cfg(feature = "pq-devnet")]
pub fn system_call_with_caller<DB: Database + StorageProbe, I>(
    evm: &mut XdcEvm<DB, I>,
    caller: Address,
    to: Address,
    data: Bytes,
) -> Result<SystemOutcome, SystemCallError<DB::Error>> {
    evm.ctx
        .set_tx(<TxEnv as SystemCallTx>::new_system_tx_with_caller(
            caller, to, data,
        ));
    let result = XdcHandler::<DB, I>::default()
        .run_system_call(evm)
        .map_err(|e| match e {
            EVMError::Database(err) => SystemCallError::State(err),
            other => SystemCallError::Evm(other.to_string()),
        })?;
    Ok(match result {
        ExecutionResult::Success { output, .. } => SystemOutcome::Success(output.into_data()),
        ExecutionResult::Revert { output, .. } => SystemOutcome::Revert(output),
        ExecutionResult::Halt { reason, .. } => SystemOutcome::Halt(format!("{reason:?}")),
    })
}

#[cfg(test)]
mod halt_tests {
    use super::*;

    /// The neutral halt prints what the executor printed from revm's reason before the seam: the
    /// geth text for receipts and traces, revm's own name for `{:?}` (the apply probes' error).
    #[test]
    fn a_halt_prints_the_geth_text_and_the_engine_name() {
        let h = Halt(HaltReason::OutOfGas(OutOfGasError::InvalidOperand));
        assert_eq!(h.geth_text(), "gas uint64 overflow");
        assert_eq!(format!("{h:?}"), "OutOfGas(InvalidOperand)");
        assert_eq!(
            Halt(HaltReason::InvalidJump).geth_text(),
            "invalid jump destination"
        );
        assert_eq!(
            Halt(HaltReason::CallNotAllowedInsideStatic).geth_text(),
            "write protection"
        );
    }
}
