//! One message on the state after a block, for `eth_call` and `eth_estimateGas` (geth-XDC
//! `internal/ethapi/api.go` `doCall`/`applyMessage` and `eth/gasestimator/gasestimator.go`).
//!
//! The message runs on a throw-away [`Overlay`] over the given view: nothing it writes reaches the
//! view. The block context is the header of the selected block (number, time, gas limit,
//! difficulty, base fee, the sealer as coinbase), with geth's simulation switches:
//! `SkipNonceChecks`, `SkipTransactionChecks` (no EOA check), no block gas pool other than the
//! caller's cap, `SkipExecutionGasCapCheck`, and `NoBaseFee` (a zero gas price zeroes the base fee).

use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::Instant,
};

use alloy_primitives::{Address, Bytes, B256, U256};
use revm::{
    context::{result::EVMError, ContextSetters, TxEnv},
    context_interface::result::{
        ExecutionResult, HaltReason, InvalidTransaction, OutOfGasError, Output,
    },
    context_interface::{ContextTr, JournalTr},
    handler::Handler,
    inspector::{Inspector, InspectorHandler, NoOpInspector},
    interpreter::interpreter::EthInterpreter,
    primitives::TxKind,
};
use xone_chainspec::ChainSpec;
use xone_evm::{
    fees::block_author,
    handler::{build_evm_inspected, XdcCtx, XdcEvm, XdcHandler, XdcTxError},
    journal::account_true_balance,
    spec::{rules_at, XdcBlock},
};
use xone_primitives::Header;
use xone_state::{system_contracts::validator_0x88, StateDiff, StateRead};

use crate::{
    live::{LiveHooks, LiveTxOutcome},
    overlay::Overlay,
    trace::{prestate, AccessListTracer, TraceKind, TxTrace, TxTracer},
    Env,
};

/// geth `params.TxGas`.
const TX_GAS: u64 = 21_000;
/// geth `params.CallStipend`.
const CALL_STIPEND: u64 = 2_300;
/// geth `estimateGasErrorRatio` (`internal/ethapi/api.go`): 0.015, as a fraction.
const ERROR_RATIO_NUM: u128 = 15;
const ERROR_RATIO_DEN: u128 = 1000;

/// The message of an `eth_call` (geth `TransactionArgs.ToMessage` input).
#[derive(Debug, Clone, Default)]
pub struct CallMsg {
    pub from: Address,
    pub to: Option<Address>,
    pub gas: u64,
    pub gas_price: Option<U256>,
    pub max_fee: Option<U256>,
    pub max_priority_fee: Option<U256>,
    pub value: U256,
    pub data: Bytes,
    /// geth `StateOverride` and `BlockOverrides`: applied to the throw-away state and block
    /// context of this message only.
    pub overrides: Overrides,
    /// The EIP-2930 list of the message (geth `TransactionArgs.AccessList`).
    pub access_list: AccessList,
    /// EIP-4844 blob fee cap and versioned hashes, when the call carries them.
    pub blob_fee_cap: Option<U256>,
    pub blob_hashes: Vec<B256>,
    /// EIP-7702 authorization list of the message.
    pub authorizations: Vec<crate::tx::Auth>,
}

/// geth `override.OverrideAccount`: the fields to replace in one account for one call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountOverride {
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code: Option<Bytes>,
    /// Replaces the whole storage of the account.
    pub state: Option<BTreeMap<B256, B256>>,
    /// Replaces the slots given; the others stay.
    pub state_diff: Option<BTreeMap<B256, B256>>,
    /// `movePrecompileToAddress` of `eth_simulateV1` (ethereum_rules only).
    pub move_precompile_to: Option<alloy_primitives::Address>,
}

/// geth `override.BlockOverrides`: the fields of the block context to replace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockOverrides {
    pub number: Option<u64>,
    pub difficulty: Option<U256>,
    pub time: Option<u64>,
    pub gas_limit: Option<u64>,
    pub coinbase: Option<Address>,
    pub base_fee: Option<U256>,
    /// `prevRandao` / `random` (geth `BlockOverrides.Random`).
    pub prev_randao: Option<B256>,
    /// `blobBaseFee`: EVM blob gas price only. The header's `excessBlobGas` is unchanged.
    pub blob_base_fee: Option<U256>,
}

/// The overrides of one call (geth `eth_call` parameters 2 and 3, `traceConfig.stateOverrides`
/// and `blockOverrides`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    pub accounts: BTreeMap<Address, AccountOverride>,
    pub block: BlockOverrides,
}

impl Overrides {
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.block == BlockOverrides::default()
    }

    /// geth `StateOverride.Apply`: both `state` and `stateDiff` for one account is refused.
    fn apply<V: StateRead, E: Env>(&self, o: &mut Overlay<'_, V, E>) -> Result<(), CallError> {
        for (a, x) in &self.accounts {
            if x.state.is_some() && x.state_diff.is_some() {
                return Err(CallError::Override(format!(
                    "account {a} has both 'state' and 'stateDiff'"
                )));
            }
            o.override_account(
                *a,
                x.balance,
                x.nonce,
                x.code.as_ref(),
                x.state.as_ref(),
                x.state_diff.as_ref(),
            );
        }
        Ok(())
    }
}

/// How the message ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallStatus {
    Success,
    /// `REVERT`: the output holds the revert data.
    Revert,
    /// Any other VM error, with geth's `core/vm/errors.go` text.
    Halt(String),
}

#[derive(Debug, Clone)]
pub struct CallResult {
    pub output: Bytes,
    /// geth `ExecutionResult.UsedGas`: after refunds.
    pub gas_used: u64,
    /// geth `ExecutionResult.MaxUsedGas`: before refunds.
    pub max_used: u64,
    pub status: CallStatus,
    /// Logs emitted by the message, including EIP-7708 transfer logs on Amsterdam.
    pub logs: Vec<alloy_primitives::Log>,
}

impl CallResult {
    pub fn failed(&self) -> bool {
        self.status != CallStatus::Success
    }
}

/// A message geth refuses before it runs (`preCheck`, `buyGas`, intrinsic gas), with geth's text,
/// or a state read that failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// Raise the gas limit (geth `ErrIntrinsicGas`, `ErrFloorDataGas`).
    #[error("{0}")]
    GasTooLow(String),
    /// Lower the gas limit (geth `ErrGasLimitTooHigh`).
    #[error("{0}")]
    GasTooHigh(String),
    #[error("{0}")]
    Invalid(String),
    /// A state override geth refuses before it runs the message: its text is the whole error.
    #[error("{0}")]
    Override(String),
    #[error("state: {0}")]
    State(String),
    /// The caller's cancel flag was set while the EVM ran (geth `execution aborted`).
    #[error("execution aborted: the request deadline passed or the request was cancelled")]
    Aborted,
}

/// geth `newRevertError` and `abi.UnpackRevert`: `execution reverted`, with the reason of an
/// `Error(string)` or `Panic(uint256)` payload.
pub fn revert_message(data: &[u8]) -> String {
    match revert_reason(data) {
        Some(r) => format!("execution reverted: {r}"),
        None => "execution reverted".to_owned(),
    }
}

pub(crate) fn revert_reason(data: &[u8]) -> Option<String> {
    let (selector, rest) = (data.get(..4)?, data.get(4..)?);
    let word = |i: usize| rest.get(i * 32..i * 32 + 32);
    let small = |w: &[u8]| -> Option<usize> { usize::try_from(U256::from_be_slice(w)).ok() };
    match selector {
        [0x08, 0xc3, 0x79, 0xa0] => {
            let off = small(word(0)?)?;
            let len_at = rest.get(off..off.checked_add(32)?)?;
            let len = small(len_at)?;
            let start = off.checked_add(32)?;
            let s = rest.get(start..start.checked_add(len)?)?;
            Some(String::from_utf8_lossy(s).into_owned())
        }
        [0x4e, 0x48, 0x7b, 0x71] => {
            let code = U256::from_be_slice(word(0)?);
            let known = match u64::try_from(code).unwrap_or(u64::MAX) {
                0x00 => "generic panic",
                0x01 => "assert(false)",
                0x11 => "arithmetic underflow or overflow",
                0x12 => "division or modulo by zero",
                0x21 => "enum overflow",
                0x22 => "invalid encoded storage byte array accessed",
                0x31 => "out-of-bounds array access; popping on an empty array",
                0x32 => "out-of-bounds access of an array or bytesSlice",
                0x41 => "out of memory",
                0x51 => "uninitialized function",
                _ => return Some(format!("unknown panic code: {code:#x}")),
            };
            Some(known.to_owned())
        }
        _ => None,
    }
}

/// The opcode and stack depth of the last EVM step: the detail geth puts in the text of an
/// invalid-opcode or stack halt, which revm's `HaltReason` does not carry.
#[derive(Default)]
struct LastStep(Option<(u8, usize)>);

impl<CTX: ContextTr> Inspector<CTX, EthInterpreter> for LastStep {
    fn step(&mut self, interp: &mut revm::interpreter::Interpreter<EthInterpreter>, _: &mut CTX) {
        use revm::interpreter::interpreter_types::Jumps;
        self.0 = Some((interp.bytecode.opcode(), interp.stack.len()));
    }
}

/// Halts every frame at its next step once `cancel` is set (geth `evm.Cancel` on context end).
/// One relaxed load per step; the halted result is discarded by the caller.
struct CancelStep<'c>(&'c AtomicBool);

impl<CTX: ContextTr> Inspector<CTX, EthInterpreter> for CancelStep<'_> {
    fn step(&mut self, interp: &mut revm::interpreter::Interpreter<EthInterpreter>, _: &mut CTX) {
        if self.0.load(Ordering::Relaxed) {
            interp.halt(revm::interpreter::InstructionResult::OutOfGas);
        }
    }
}

/// Whether geth's text of halt `h` names the opcode or the stack depth.
fn needs_step(h: &HaltReason) -> bool {
    matches!(
        h,
        HaltReason::OpcodeNotFound
            | HaltReason::NotActivated
            | HaltReason::InvalidFEOpcode
            | HaltReason::StackUnderflow
            | HaltReason::StackOverflow
    )
}

/// geth `core/vm/errors.go` text of halt `h`, with the opcode and stack depth of the halting step
/// when known: `invalid opcode: <OP>`, `stack underflow (<len> <=> <pops>)`,
/// `stack limit reached <len> (<1024 + pops - pushes>)` (geth `minStack` / `maxStack`).
pub(crate) fn halt_text_at(h: &HaltReason, step: Option<(u8, usize)>) -> String {
    let Some((op, len)) = step.filter(|_| needs_step(h)) else {
        return halt_text(h);
    };
    let (pops, pushes) = revm::bytecode::OpCode::new(op).map_or((0, 0), |o| {
        (usize::from(o.inputs()), usize::from(o.outputs()))
    });
    match h {
        HaltReason::StackUnderflow => format!("stack underflow ({len} <=> {pops})"),
        HaltReason::StackOverflow => {
            format!("stack limit reached {len} ({})", 1024 + pops - pushes)
        }
        _ => format!("invalid opcode: {}", crate::trace::op_name(op)),
    }
}

/// geth `core/vm/contracts.go` text of a direct call to the blake2F precompile (0x09) that it
/// refuses: `errBlake2FInvalidInputLength`, `errBlake2FInvalidFinalFlag`. revm reports any
/// precompile failure as one halt, so the text is read from the input.
fn blake2f_text(m: &CallMsg) -> Option<&'static str> {
    if m.to != Some(Address::with_last_byte(9)) {
        return None;
    }
    match m.data.len() {
        213 if m.data[212] > 1 => Some("invalid final flag"),
        213 => None,
        _ => Some("invalid input length"),
    }
}

/// geth `core/vm/errors.go` text of a halt, without the detail of [`halt_text_at`].
pub(crate) fn halt_text(h: &HaltReason) -> String {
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

/// geth `core/error.go` text of a message refused before execution.
fn invalid(e: &InvalidTransaction, m: &CallMsg) -> CallError {
    match e {
        InvalidTransaction::LackOfFundForMaxFee { fee, balance } => CallError::Invalid(format!(
            "insufficient funds for gas * price + value: address {} have {balance} want {fee}",
            m.from
        )),
        InvalidTransaction::GasPriceLessThanBasefee => CallError::Invalid(format!(
            "max fee per gas less than block base fee: address {}",
            m.from
        )),
        InvalidTransaction::PriorityFeeGreaterThanMaxFee => CallError::Invalid(format!(
            "max priority fee per gas higher than max fee per gas: address {}",
            m.from
        )),
        InvalidTransaction::CallGasCostMoreThanGasLimit {
            initial_gas,
            gas_limit,
        } => CallError::GasTooLow(format!(
            "intrinsic gas too low: have {gas_limit}, want {initial_gas}"
        )),
        InvalidTransaction::GasFloorMoreThanGasLimit {
            gas_floor,
            gas_limit,
        } => CallError::GasTooLow(format!(
            "insufficient gas for floor data gas cost: have {gas_limit}, want {gas_floor}"
        )),
        InvalidTransaction::TxGasLimitGreaterThanCap { gas_limit, cap } => CallError::GasTooHigh(
            format!("transaction gas limit too high (cap: {cap}, tx: {gas_limit})"),
        ),
        other => CallError::Invalid(other.to_string()),
    }
}

/// geth `TransactionArgs.ToTransaction(LegacyTxType).Hash()` once the list is set: `CallDefaults`
/// gives a block with a base fee a zero fee cap, so the message is type 2 there unless a gas price
/// is set, type 1 otherwise.
fn unsigned_hash(
    spec: &ChainSpec,
    m: &CallMsg,
    nonce: u64,
    list: &AccessList,
    base_fee: bool,
) -> B256 {
    let dynamic = m.gas_price.is_none() && (base_fee || m.max_fee.is_some());
    crate::tx::Tx {
        ty: if dynamic { 2 } else { 1 },
        chain_id: Some(spec.chain_id),
        nonce,
        gas_price: (if dynamic { m.max_fee } else { m.gas_price }).unwrap_or(U256::ZERO),
        priority_fee: dynamic.then(|| m.max_priority_fee.unwrap_or(U256::ZERO)),
        gas: m.gas,
        to: m.to,
        value: m.value,
        data: m.data.clone(),
        access_list: list
            .iter()
            .map(|(address, keys)| crate::tx::AccessItem {
                address: *address,
                keys: keys.clone(),
            })
            .collect(),
        from: m.from,
        blob_fee_cap: None,
        blob_hashes: vec![],
        authorizations: vec![],
        frame: None,
    }
    .unsigned_hash()
}

/// geth `preCheck`: `ErrTxTypeNotSupported` for a list before Berlin.
fn not_berlin(from: Address) -> CallError {
    CallError::Invalid(format!(
        "transaction type not supported: access list tx (sender {from})"
    ))
}

/// The effective gas price of `m` under `base_fee` (geth `ToMessage`): the legacy price, or
/// `min(tip + baseFee, feeCap)`; zero when no price field is set.
fn price_of(m: &CallMsg, base_fee: Option<U256>) -> U256 {
    match (base_fee, m.gas_price) {
        (_, Some(p)) => p,
        (None, None) => U256::ZERO,
        (Some(b), None) => {
            let cap = m.max_fee.unwrap_or(U256::ZERO);
            let tip = m.max_priority_fee.unwrap_or(U256::ZERO);
            if cap.is_zero() && tip.is_zero() {
                U256::ZERO
            } else {
                cap.min(tip.saturating_add(b))
            }
        }
    }
}

fn tx_env(
    spec: &ChainSpec,
    m: &CallMsg,
    base_fee: Option<U256>,
    acl: bool,
) -> Result<TxEnv, CallError> {
    let list: &[(Address, Vec<B256>)] = if acl { &m.access_list } else { &[] };
    let narrow = |v: U256| {
        u128::try_from(v).map_err(|_| CallError::Invalid("gas price above 2^128".to_owned()))
    };
    let dynamic = base_fee.is_some() && m.gas_price.is_none();
    let (mut tx_type, gas_price, gas_priority_fee) = if dynamic {
        let cap = m.max_fee.unwrap_or(U256::ZERO);
        let tip = m.max_priority_fee.unwrap_or(U256::ZERO);
        (2u8, narrow(cap)?, Some(narrow(tip)?))
    } else if !list.is_empty() {
        (1u8, narrow(price_of(m, base_fee))?, None)
    } else {
        (0u8, narrow(price_of(m, base_fee))?, None)
    };
    if !m.authorizations.is_empty() {
        tx_type = 4;
    } else if !m.blob_hashes.is_empty() || m.blob_fee_cap.is_some() {
        tx_type = 3;
    }
    let authorization_list = m
        .authorizations
        .iter()
        .map(|a| {
            revm::context_interface::either::Either::Left(
                revm::context_interface::transaction::SignedAuthorization::new_unchecked(
                    revm::context_interface::transaction::Authorization {
                        chain_id: a.chain_id,
                        address: a.address,
                        nonce: a.nonce,
                    },
                    a.y,
                    a.r,
                    a.s,
                ),
            )
        })
        .collect();
    Ok(TxEnv {
        tx_type,
        caller: m.from,
        gas_limit: m.gas,
        gas_price,
        gas_priority_fee,
        kind: m.to.map_or(TxKind::Create, TxKind::Call),
        value: m.value,
        data: m.data.clone(),
        nonce: 0,
        chain_id: (tx_type >= 1).then_some(spec.chain_id),
        access_list: list
            .iter()
            .map(
                |(address, keys)| revm::context::transaction::AccessListItem {
                    address: *address,
                    storage_keys: keys.clone(),
                },
            )
            .collect::<Vec<_>>()
            .into(),
        blob_hashes: m.blob_hashes.clone(),
        max_fee_per_blob_gas: m
            .blob_fee_cap
            .and_then(|v| u128::try_from(v).ok())
            .unwrap_or(0),
        authorization_list,
    })
}

/// An EIP-2930 list: addresses with their storage keys.
pub type AccessList = Vec<(Address, Vec<B256>)>;

/// The most rounds of [`create_access_list`] before it gives up (geth has no bound; the list
/// only grows, so it settles within a few).
const ACCESS_LIST_ROUNDS: usize = 32;

/// geth `AccessList` (`internal/ethapi/api.go`): runs `m` with the access list it produced in
/// the previous round until the list stops changing; the list and the result of the last run.
/// The sender, the recipient (or the created address) and the precompiles of the block are left
/// out of the list unless the call reads their storage, as geth's `AccessListTracer` does.
pub fn create_access_list<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    cancel: &AtomicBool,
) -> Result<(AccessList, CallResult), CallError> {
    let given_r = rules_at(spec, header.number, header.timestamp, header.difficulty)
        .map_err(|e| CallError::Invalid(e.to_string()))?;
    let number = m.overrides.block.number.unwrap_or(header.number);
    let mut r = rules_at(spec, number, header.timestamp, header.difficulty)
        .map_err(|e| CallError::Invalid(e.to_string()))?;
    // Audit finding F-2026-20591: a block-number override cannot re-enable disabled XDCx
    // precompiles (0x1e, 0x28) once the anchor block has turned them off.
    r.xdcx_precompiles &= given_r.xdcx_precompiles;
    let mut excl = xone_evm::precompiles::row(spec, &r, number).warm();
    excl.insert(m.from);
    let to = match m.to {
        Some(t) => t,
        None => {
            let nonce = m
                .overrides
                .accounts
                .get(&m.from)
                .and_then(|x| x.nonce)
                .unwrap_or_else(|| view.account(m.from).map_or(0, |a| a.nonce));
            m.from.create(nonce)
        }
    };
    excl.insert(to);
    let nonce = m
        .overrides
        .accounts
        .get(&m.from)
        .and_then(|x| x.nonce)
        .unwrap_or_else(|| view.account(m.from).map_or(0, |a| a.nonce));
    // geth: "failed to apply transaction: <hash of the unsigned message> err: <err>"
    let failed = |list: &AccessList, e: CallError| {
        CallError::Invalid(format!(
            "failed to apply transaction: {:#x} err: {e}",
            unsigned_hash(spec, m, nonce, list, header.base_fee.is_some())
        ))
    };
    // geth sets the list of every round, so before Berlin even the first is refused
    if !spec.berlin.is_active(number) {
        return Err(failed(&m.access_list, not_berlin(m.from)));
    }
    let mut prev = AccessListTracer::new(excl.clone(), &m.access_list);
    for _ in 0..ACCESS_LIST_ROUNDS {
        if cancel.load(Ordering::Relaxed) {
            return Err(CallError::Invalid("request cancelled".to_owned()));
        }
        let list = prev.list();
        let msg = CallMsg {
            access_list: list.clone(),
            ..m.clone()
        };
        let tracer = AccessListTracer::new(excl.clone(), &list);
        let (res, evm) = run_msg(spec, view, header, env, &msg, tracer, true, false)
            .map_err(|e| failed(&list, e))?;
        if evm.inspector == prev {
            return Ok((list, res));
        }
        prev = evm.inspector;
    }
    Err(CallError::Invalid(
        "the access list did not settle".to_owned(),
    ))
}

/// Runs `m` on `view`, the state after `header`, with `header` as the block context (geth
/// `doCall`). The view is not changed.
pub fn call<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
) -> Result<CallResult, CallError> {
    run_msg(spec, view, header, env, m, NoOpInspector, false, false).map(|(res, _)| res)
}

/// [`call`] that stops the running EVM when `cancel` is set: the RPC deadline or a dropped
/// request ends the execution itself, not only the wait for it.
pub fn call_cancellable<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    cancel: &AtomicBool,
) -> Result<CallResult, CallError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let r =
        run_msg(spec, view, header, env, m, CancelStep(cancel), true, false).map(|(res, _)| res);
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    r
}

/// Like [`call_cancellable`], and the state the message wrote (never applied to `view`).
pub fn call_with_state<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    cancel: &AtomicBool,
) -> Result<(CallResult, StateDiff, BTreeMap<B256, Bytes>), CallError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let (res, mut evm) = run_msg(spec, view, header, env, m, CancelStep(cancel), true, false)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let state = evm.ctx.journaled_state.finalize();
    let sides: BTreeMap<Address, xone_primitives::WideBalance> = state
        .keys()
        .filter_map(|a| {
            evm.ctx
                .journaled_state
                .side
                .get(a)
                .cloned()
                .map(|w| (*a, w))
        })
        .collect();
    evm.ctx
        .journaled_state
        .db_and_state_mut()
        .0
        .commit(
            state,
            |a, acct| account_true_balance(acct, sides.get(a)),
            true,
        )
        .map_err(|e: crate::overlay::OverlayError| CallError::State(e.to_string()))?;
    let (diff, codes) = evm.ctx.journaled_state.db_and_state_mut().0.take();
    Ok((res, diff, codes))
}

/// [`call`] with a live hook (JavaScript tracers): the call result and the hook's `result`.
#[allow(clippy::too_many_arguments)]
pub fn call_traced_live<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    hook: Rc<RefCell<dyn LiveHooks>>,
    budget: u64,
    deadline: Option<Instant>,
    cancel: &AtomicBool,
) -> Result<(CallResult, LiveTxOutcome), CallError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let tracer = TxTracer::new(None).with_live(hook, budget, deadline);
    let inspect = tracer.inspects();
    let (res, mut evm) = run_msg(spec, view, header, env, m, tracer, inspect, false)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let error = match &res.status {
        CallStatus::Success => None,
        CallStatus::Revert => Some("execution reverted".to_owned()),
        CallStatus::Halt(s) => Some(s.clone()),
    };
    let outcome = LiveTxOutcome {
        typ: if m.to.is_none() { "CREATE" } else { "CALL" },
        from: m.from,
        to: m.to,
        input: m.data.clone(),
        gas: m.gas,
        gas_used: res.gas_used,
        gas_price: m.gas_price.unwrap_or(U256::ZERO),
        value: m.value,
        block: header.number,
        output: res.output.clone(),
        error,
        intrinsic_gas: 21_000,
        block_hash: header.hash(),
        tx_index: 0,
        tx_hash: B256::ZERO,
        coinbase: evm.ctx.block.beneficiary,
        result: serde_json::Value::Null,
    };
    let out = evm
        .inspector
        .live_finish(&mut evm.ctx, outcome)
        .map_err(CallError::Invalid)?;
    Ok((res, out))
}

/// Like [`call_traced_live`], but also returns the state diff so a sequence can apply it and
/// run the next item. The base view is not written.
#[allow(
    clippy::too_many_arguments,
    reason = "live tracing needs independent view, environment, hook, budget, deadline and cancellation inputs"
)]
pub fn call_traced_live_with_state<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    hook: Rc<RefCell<dyn LiveHooks>>,
    budget: u64,
    deadline: Option<Instant>,
    cancel: &AtomicBool,
) -> Result<(CallResult, LiveTxOutcome, StateDiff, BTreeMap<B256, Bytes>), CallError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let tracer = TxTracer::new(None).with_live(hook, budget, deadline);
    let inspect = tracer.inspects();
    let (res, mut evm) = run_msg(spec, view, header, env, m, tracer, inspect, false)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let error = match &res.status {
        CallStatus::Success => None,
        CallStatus::Revert => Some("execution reverted".to_owned()),
        CallStatus::Halt(s) => Some(s.clone()),
    };
    let outcome = LiveTxOutcome {
        typ: if m.to.is_none() { "CREATE" } else { "CALL" },
        from: m.from,
        to: m.to,
        input: m.data.clone(),
        gas: m.gas,
        gas_used: res.gas_used,
        gas_price: m.gas_price.unwrap_or(U256::ZERO),
        value: m.value,
        block: header.number,
        output: res.output.clone(),
        error,
        intrinsic_gas: 21_000,
        block_hash: header.hash(),
        tx_index: 0,
        tx_hash: B256::ZERO,
        coinbase: evm.ctx.block.beneficiary,
        result: serde_json::Value::Null,
    };
    let out = evm
        .inspector
        .live_finish(&mut evm.ctx, outcome)
        .map_err(CallError::Invalid)?;
    let state = evm.ctx.journaled_state.finalize();
    let sides: std::collections::BTreeMap<Address, xone_primitives::WideBalance> = state
        .keys()
        .filter_map(|a| {
            evm.ctx
                .journaled_state
                .side
                .get(a)
                .cloned()
                .map(|w| (*a, w))
        })
        .collect();
    evm.ctx
        .journaled_state
        .db_and_state_mut()
        .0
        .commit(
            state,
            |a, acct| account_true_balance(acct, sides.get(a)),
            true,
        )
        .map_err(|e: crate::overlay::OverlayError| CallError::State(e.to_string()))?;
    let (diff, codes) = evm.ctx.journaled_state.db_and_state_mut().0.take();
    Ok((res, out, diff, codes))
}

/// [`call`] with tracer `kind` (geth `debug_traceCall`): the result and the trace of the message.
pub fn call_traced<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    kind: TraceKind,
) -> Result<(CallResult, TxTrace), CallError> {
    let tracer = TxTracer::new(Some(kind));
    let inspect = tracer.inspects();
    let (res, mut evm) = run_msg(spec, view, header, env, m, tracer, inspect, false)?;
    let trace = match kind {
        TraceKind::Call { .. }
        | TraceKind::Struct(_)
        | TraceKind::Opcodes
        | TraceKind::Console
        | TraceKind::Keccak
        | TraceKind::Erc7562(_) => evm
            .inspector
            .finish(m.gas, res.gas_used, res.failed(), res.output.clone())
            .ok_or_else(|| CallError::Invalid("a call trace without a frame".to_owned()))?,
        TraceKind::Prestate(cfg) => {
            let state = evm.ctx.journaled_state.finalize();
            prestate(
                evm.ctx.journaled_state.db_and_state_mut().0,
                &state,
                cfg,
                evm.ctx.block.beneficiary,
            )
            .map_err(|e| CallError::State(e.to_string()))?
        }
    };
    Ok((res, trace))
}

/// Like [`call_traced`], but also returns the state diff so a caller can apply it to a throw-away
/// overlay and run the next message. The base view is not written.
pub fn call_traced_with_state<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    kind: TraceKind,
    cancel: &AtomicBool,
) -> Result<(CallResult, TxTrace, StateDiff, BTreeMap<B256, Bytes>), CallError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let tracer = TxTracer::new(Some(kind));
    let inspect = tracer.inspects();
    let (res, mut evm) = run_msg(spec, view, header, env, m, tracer, inspect, false)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let trace = match kind {
        TraceKind::Call { .. }
        | TraceKind::Struct(_)
        | TraceKind::Opcodes
        | TraceKind::Console
        | TraceKind::Keccak
        | TraceKind::Erc7562(_) => evm
            .inspector
            .finish(m.gas, res.gas_used, res.failed(), res.output.clone())
            .ok_or_else(|| CallError::Invalid("a call trace without a frame".to_owned()))?,
        TraceKind::Prestate(cfg) => {
            let state = evm.ctx.journaled_state.finalize();
            let trace = prestate(
                evm.ctx.journaled_state.db_and_state_mut().0,
                &state,
                cfg,
                evm.ctx.block.beneficiary,
            )
            .map_err(|e| CallError::State(e.to_string()))?;
            // prestate already finalized once; still commit the journal onto the overlay
            let sides: std::collections::BTreeMap<Address, xone_primitives::WideBalance> = state
                .keys()
                .filter_map(|a| {
                    evm.ctx
                        .journaled_state
                        .side
                        .get(a)
                        .cloned()
                        .map(|w| (*a, w))
                })
                .collect();
            evm.ctx
                .journaled_state
                .db_and_state_mut()
                .0
                .commit(
                    state,
                    |a, acct| account_true_balance(acct, sides.get(a)),
                    true,
                )
                .map_err(|e: crate::overlay::OverlayError| CallError::State(e.to_string()))?;
            let (diff, codes) = evm.ctx.journaled_state.db_and_state_mut().0.take();
            return Ok((res, trace, diff, codes));
        }
    };
    let state = evm.ctx.journaled_state.finalize();
    let sides: std::collections::BTreeMap<Address, xone_primitives::WideBalance> = state
        .keys()
        .filter_map(|a| {
            evm.ctx
                .journaled_state
                .side
                .get(a)
                .cloned()
                .map(|w| (*a, w))
        })
        .collect();
    evm.ctx
        .journaled_state
        .db_and_state_mut()
        .0
        .commit(
            state,
            |a, acct| account_true_balance(acct, sides.get(a)),
            true,
        )
        .map_err(|e: crate::overlay::OverlayError| CallError::State(e.to_string()))?;
    let (diff, codes) = evm.ctx.journaled_state.db_and_state_mut().0.take();
    Ok((res, trace, diff, codes))
}

type MsgEvm<'a, V, E, I> = XdcEvm<Overlay<'a, V, E>, I>;

/// The body of [`call`] with inspector `insp`, called when `inspect`; the EVM is returned with
/// the message's changes still in its journal.
#[allow(clippy::too_many_arguments)]
fn run_msg<'a, V: StateRead, E: Env, I>(
    spec: &ChainSpec,
    view: &'a V,
    header: &Header,
    env: &'a E,
    m: &CallMsg,
    insp: I,
    inspect: bool,
    rerun: bool,
) -> Result<(CallResult, MsgEvm<'a, V, E, I>), CallError>
where
    I: Inspector<XdcCtx<Overlay<'a, V, E>>, EthInterpreter>,
{
    let given = header;
    // geth `NewEVMBlockContext`: the coinbase is the engine's author of the header.
    let author = match block_author(spec, header) {
        Ok(a) => a,
        Err(_) => header.coinbase,
    };
    let given_r = rules_at(spec, given.number, given.timestamp, given.difficulty)
        .map_err(|e| CallError::Invalid(e.to_string()))?;
    // geth `BlockOverrides.Apply`: the rules follow the overridden number
    let b = &m.overrides.block;
    let author = b.coinbase.unwrap_or(author);
    let header = &Header {
        number: b.number.unwrap_or(header.number),
        difficulty: b.difficulty.unwrap_or(header.difficulty),
        timestamp: b.time.unwrap_or(header.timestamp),
        gas_limit: b.gas_limit.unwrap_or(header.gas_limit),
        base_fee: b.base_fee.or(header.base_fee),
        ..header.clone()
    };
    let mut r = rules_at(spec, header.number, header.timestamp, header.difficulty)
        .map_err(|e| CallError::Invalid(e.to_string()))?;
    // Audit finding F-2026-20591: never re-enable XDCx privacy precompiles below
    // TIPXDCXMinerDisable when the anchor block already has them disabled.
    r.xdcx_precompiles &= given_r.xdcx_precompiles;
    let owner = if r.fee_to_owner {
        validator_0x88::candidate_owner(view, author)
    } else {
        None
    };
    let price = price_of(m, header.base_fee);
    let block = XdcBlock {
        number: header.number,
        timestamp: header.timestamp,
        beneficiary: author,
        gas_limit: header.gas_limit,
        difficulty: header.difficulty,
        base_fee: header
            .base_fee
            .map(u64::try_from)
            .transpose()
            .map_err(|_| CallError::Invalid("base fee above 2^64".to_owned()))?,
        prevrandao: Some(b.prev_randao.unwrap_or(header.mix_digest)),
        excess_blob_gas: header.excess_blob_gas,
        blob_base_fee: b
            .blob_base_fee
            .map(|v| u128::try_from(v).unwrap_or(u128::MAX)),
        slot_num: header.slot_number.unwrap_or(0),
    };
    let header_fee = r.header_has_basefee;
    // geth `preCheck`: a list before Berlin is refused
    let berlin = spec.berlin.is_active(header.number);
    if !berlin && !m.access_list.is_empty() {
        return Err(not_berlin(m.from));
    }
    // XDC prices gas as Istanbul from Berlin until EIP-1559, where revm neither takes nor charges a
    // list; geth `IntrinsicGas` still charges it, so the list's price is held out of the gas limit
    // and added to the gas used. ponytail: the refund cap sees the lower gas used; no refunding
    // message is known to carry a list in that window.
    let list_gas = if berlin && r.spec_id < revm::primitives::hardfork::SpecId::BERLIN {
        m.access_list
            .iter()
            .map(|(_, k)| u64::try_from(k.len()).map_or(u64::MAX, |n| n.saturating_mul(1900)))
            .fold(0u64, |t, k| t.saturating_add(2400).saturating_add(k))
    } else {
        0
    };
    let given_gas = m.gas;
    let shifted;
    let m = if list_gas > 0 {
        shifted = CallMsg {
            gas: m.gas.saturating_sub(list_gas),
            access_list: vec![],
            ..m.clone()
        };
        &shifted
    } else {
        m
    };
    let acl = berlin;
    let mut overlay = Overlay::new(view, env);
    overlay.hash_limit = given.number;
    m.overrides.apply(&mut overlay)?;
    let mut evm = build_evm_inspected(overlay, spec, r, &block, owner, insp);
    // geth `StateOverride.Apply` on the precompile set: an overridden precompile address stops
    // being a precompile, `movePrecompileToAddress` moves it (Ethereum rules; XDC keeps only explicit moves)
    let moves = crate::simulate::sim_precompile_moves(spec.ethereum_rules, &m.overrides);
    if !moves.is_empty() {
        evm.precompiles.apply_moves(&moves);
    }
    // geth `SkipNonceChecks`, `SkipTransactionChecks`, the caller's gas pool instead of the
    // block's, `SkipExecutionGasCapCheck` (EIP-7825 only: from EIP-8037 the cap splits the gas).
    evm.ctx.cfg.disable_nonce_check = true;
    evm.ctx.cfg.disable_eip3607 = true;
    evm.ctx.cfg.disable_block_gas_limit = true;
    if !revm::context_interface::Cfg::is_amsterdam_eip8037_enabled(&evm.ctx.cfg) {
        evm.ctx.cfg.tx_gas_limit_cap = Some(u64::MAX);
    }
    // geth `applyMessage`: "Lower the basefee to 0 to avoid breaking EVM invariants".
    if price.is_zero() && header_fee {
        evm.ctx.block.basefee = 0;
    }
    for (a, w) in env.wide_balances() {
        evm.ctx.journaled_state.side.insert(a, w);
    }
    // an overridden balance replaces the true balance too
    for (a, x) in &m.overrides.accounts {
        if x.balance.is_some() {
            evm.ctx.journaled_state.side.forget(a);
        }
    }
    evm.ctx.set_tx(tx_env(
        spec,
        m,
        header.base_fee.filter(|_| header_fee),
        acl,
    )?);
    let mut handler = XdcHandler::<Overlay<'a, V, E>, I>::default();
    let result = if inspect {
        handler.inspect_run(&mut evm)
    } else {
        handler.run(&mut evm)
    }
    .map_err(|e| match e {
        EVMError::Transaction(XdcTxError::Invalid(
            InvalidTransaction::CallGasCostMoreThanGasLimit {
                initial_gas,
                gas_limit,
            },
        )) if list_gas > 0 => CallError::GasTooLow(format!(
            "intrinsic gas too low: have {}, want {}",
            given_gas.max(gas_limit),
            initial_gas + list_gas
        )),
        EVMError::Transaction(XdcTxError::Invalid(t)) => invalid(&t, m),
        EVMError::Database(e) => CallError::State(e.to_string()),
        other => CallError::Invalid(other.to_string()),
    })?;
    let res = match result {
        ExecutionResult::Success {
            gas, output, logs, ..
        } => CallResult {
            output: match output {
                Output::Call(b) => b,
                Output::Create(b, _) => b,
            },
            gas_used: gas.tx_gas_used() + list_gas,
            max_used: gas.total_gas_spent() + list_gas,
            status: CallStatus::Success,
            logs,
        },
        ExecutionResult::Revert { gas, output, .. } => CallResult {
            output,
            gas_used: gas.tx_gas_used() + list_gas,
            max_used: gas.total_gas_spent() + list_gas,
            status: CallStatus::Revert,
            logs: vec![],
        },
        ExecutionResult::Halt { gas, reason, .. } => {
            // the rare halt whose text names the step: run the message again to see it
            let step = if needs_step(&reason) && !rerun {
                let (_, e) = run_msg(spec, view, given, env, m, LastStep::default(), true, true)?;
                e.inspector.0
            } else {
                None
            };
            CallResult {
                output: Bytes::new(),
                gas_used: gas.tx_gas_used() + list_gas,
                max_used: gas.total_gas_spent() + list_gas,
                status: CallStatus::Halt(
                    Some(&reason)
                        .filter(|r| {
                            matches!(
                                r,
                                HaltReason::PrecompileError
                                    | HaltReason::PrecompileErrorWithContext(_)
                            )
                        })
                        .and_then(|_| blake2f_text(m))
                        .map_or_else(|| halt_text_at(&reason, step), str::to_owned),
                ),
                logs: vec![],
            }
        }
    };
    Ok((res, evm))
}

/// Why an estimate has no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EstimateError {
    /// The message reverts at the highest allowed gas: the revert data.
    #[error("execution reverted")]
    Reverted(Bytes),
    #[error("{0}")]
    Failed(String),
}

/// geth `gasestimator.Estimate`: the lowest gas limit, within 1.5 %, at which `m` succeeds on
/// `view`. `m.gas` below 21000 means "not given" (the header's gas limit is the ceiling);
/// `gas_cap` 0 means no cap. `cancel` is read between runs.
/// Most reads one estimate keeps. Past it, reads go straight to the view: the cache is a
/// request-local speed-up with a memory ceiling, never a limit on what an estimate may read.
const READ_CACHE_MAX: usize = 65_536;

/// A request-local cache of the reads of one immutable state view, shared by the probes of one
/// estimate. It holds only values the view returned (`StateRead` has no error path, so no failed
/// read is stored as zero); every probe still gets its own write overlay, so no probe write is
/// ever visible to the next. Dropping it (the estimate returns or is cancelled) frees it.
struct ReadCache<'a, V> {
    inner: &'a V,
    accounts: Mutex<HashMap<Address, Option<xone_state::Account>>>,
    slots: Mutex<HashMap<(Address, B256), U256>>,
}

impl<'a, V: StateRead> ReadCache<'a, V> {
    fn new(inner: &'a V) -> Self {
        Self {
            inner,
            accounts: Mutex::default(),
            slots: Mutex::default(),
        }
    }
}

impl<V: StateRead> StateRead for ReadCache<'_, V> {
    fn account(&self, address: Address) -> Option<xone_state::Account> {
        let mut c = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(a) = c.get(&address) {
            return a.clone();
        }
        let a = self.inner.account(address);
        if c.len() < READ_CACHE_MAX {
            c.insert(address, a.clone());
        }
        a
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        let mut c = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = c.get(&(address, slot)) {
            return *v;
        }
        let v = self.inner.storage(address, slot);
        if c.len() < READ_CACHE_MAX {
            c.insert((address, slot), v);
        }
        v
    }
}

pub fn estimate_gas<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    gas_cap: u64,
    cancel: &AtomicBool,
) -> Result<u64, EstimateError> {
    estimate_over(
        spec,
        &ReadCache::new(view),
        header,
        env,
        m,
        EstimateOpts {
            gas_cap,
            ratio_num: ERROR_RATIO_NUM,
        },
        cancel,
    )
}

/// [`estimate_gas`] without the error ratio: the search runs until the lowest gas limit at which the
/// message succeeds is found. GraphQL `estimateGas` answers this way (the Hive graphql fixtures
/// expect 21000 and 111953, not a value within 1.5 % above them).
pub fn estimate_gas_exact<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    gas_cap: u64,
    cancel: &AtomicBool,
) -> Result<u64, EstimateError> {
    estimate_over(
        spec,
        &ReadCache::new(view),
        header,
        env,
        m,
        EstimateOpts {
            gas_cap,
            ratio_num: 0,
        },
        cancel,
    )
}

/// The caller's choices of one estimate: the gas cap (0: none) and the error ratio numerator over
/// [`ERROR_RATIO_DEN`] at which the search stops (0: the lowest limit that succeeds).
#[derive(Clone, Copy)]
struct EstimateOpts {
    gas_cap: u64,
    ratio_num: u128,
}

fn estimate_over<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    opts: EstimateOpts,
    cancel: &AtomicBool,
) -> Result<u64, EstimateError> {
    let EstimateOpts { gas_cap, ratio_num } = opts;
    let mut hi = if m.gas >= TX_GAS {
        m.gas
    } else {
        header.gas_limit
    };
    if spec.is_osaka_at(header.number, header.timestamp)
        && !spec.is_amsterdam_at(header.number, header.timestamp)
    {
        hi = hi.min(1 << 24);
    }
    let fee_cap = m.max_fee.or(m.gas_price).unwrap_or(U256::ZERO);
    if !fee_cap.is_zero() {
        let over = m.overrides.accounts.get(&m.from).and_then(|x| x.balance);
        let balance =
            over.unwrap_or_else(|| view.account(m.from).map_or(U256::ZERO, |a| a.balance.low()));
        let wide = over.is_none() && view.account(m.from).is_some_and(|a| a.balance.is_wide());
        if !wide {
            // geth: `Value` defaults to 0, so a zero balance refuses even a zero-value call
            if m.value >= balance {
                return Err(EstimateError::Failed(
                    "insufficient funds for transfer".to_owned(),
                ));
            }
            let mut available = balance - m.value;
            // geth gasestimator: the blob fee is paid first, the rest bounds the gas
            if spec.is_cancun_at(header.number, header.timestamp) && !m.blob_hashes.is_empty() {
                let usage = U256::from(m.blob_hashes.len())
                    .saturating_mul(U256::from(131_072u64))
                    .saturating_mul(m.blob_fee_cap.unwrap_or(U256::ZERO));
                if usage >= available {
                    return Err(EstimateError::Failed(
                        "insufficient funds for gas * price + value".to_owned(),
                    ));
                }
                available -= usage;
            }
            let allowance = available / fee_cap;
            if let Ok(a) = u64::try_from(allowance) {
                hi = hi.min(a);
            }
        }
    }
    if gas_cap != 0 {
        hi = hi.min(gas_cap);
    }
    let run = |gas: u64| -> Result<(bool, Option<CallResult>), EstimateError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(EstimateError::Failed("request cancelled".to_owned()));
        }
        let msg = CallMsg { gas, ..m.clone() };
        match call_cancellable(spec, view, header, env, &msg, cancel) {
            Ok(res) => Ok((res.failed(), Some(res))),
            Err(CallError::Aborted) => Err(EstimateError::Failed(CallError::Aborted.to_string())),
            // geth applies the overrides before `execute`: no "failed with N gas" in front
            Err(CallError::Override(m)) => Err(EstimateError::Failed(m)),
            Err(CallError::GasTooLow(_) | CallError::GasTooHigh(_)) => Ok((true, None)),
            Err(e) => Err(EstimateError::Failed(format!("failed with {gas} gas: {e}"))),
        }
    };
    // a plain transfer to an account without code costs exactly 21000
    if m.data.is_empty() {
        if let Some(to) = m.to {
            let no_code = view
                .account(to)
                .is_none_or(|a| a.code_hash == revm::primitives::KECCAK_EMPTY);
            if no_code {
                // geth `Estimate` ignores an error of this first try: the run at `hi` reports it
                if let Ok((false, Some(res))) = run(TX_GAS) {
                    return Ok(res.gas_used);
                }
            }
        }
    }
    let (failed, res) = run(hi)?;
    let res = match (failed, res) {
        (false, Some(res)) => res,
        (_, Some(res)) if res.status == CallStatus::Revert => {
            return Err(EstimateError::Reverted(res.output));
        }
        (
            _,
            Some(CallResult {
                status: CallStatus::Halt(h),
                ..
            }),
        ) if h != "out of gas" => return Err(EstimateError::Failed(h)),
        _ => {
            return Err(EstimateError::Failed(format!(
                "gas required exceeds allowance ({hi})"
            )));
        }
    };
    let mut lo = res.gas_used.saturating_sub(1);
    let optimistic = (res.max_used + CALL_STIPEND) * 64 / 63;
    if optimistic < hi {
        if run(optimistic)?.0 {
            lo = optimistic;
        } else {
            hi = optimistic;
        }
    }
    while lo + 1 < hi {
        // (hi - lo) / hi < 1.5 %
        if u128::from(hi - lo) * ERROR_RATIO_DEN < u128::from(hi) * ratio_num {
            break;
        }
        let mid = (lo + (hi - lo) / 2).min(lo.saturating_mul(2));
        if run(mid)?.0 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok(hi)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a direct call to blake2F (0x09) that the precompile refuses says why, as geth does.
    #[test]
    fn blake2f_failures_have_geths_text() {
        let to = Some(Address::with_last_byte(9));
        let msg = |to, len: usize, flag: u8| {
            let mut data = vec![0u8; len];
            if let Some(last) = data.last_mut() {
                *last = flag;
            }
            CallMsg {
                to,
                data: data.into(),
                ..CallMsg::default()
            }
        };
        assert_eq!(blake2f_text(&msg(to, 0, 0)), Some("invalid input length"));
        assert_eq!(blake2f_text(&msg(to, 212, 0)), Some("invalid input length"));
        assert_eq!(blake2f_text(&msg(to, 213, 2)), Some("invalid final flag"));
        assert_eq!(blake2f_text(&msg(to, 213, 1)), None);
        assert_eq!(
            blake2f_text(&msg(Some(Address::with_last_byte(8)), 0, 0)),
            None
        );
    }

    use crate::trace::PrestateConfig;
    use alloy_primitives::{address, keccak256, B256};
    use std::collections::BTreeMap;
    use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
    use xone_primitives::WideBalance;
    use xone_state::Account;

    const STORE: Address = address!("00000000000000000000000000000000000000aa");
    const REVERT: Address = address!("00000000000000000000000000000000000000bb");
    const RICH: Address = address!("00000000000000000000000000000000000000cc");

    #[derive(Default)]
    struct Mem {
        accounts: BTreeMap<Address, Account>,
        codes: BTreeMap<B256, Bytes>,
    }

    impl Mem {
        fn contract(&mut self, a: Address, code: &[u8]) {
            let h = keccak256(code);
            self.codes.insert(h, Bytes::copy_from_slice(code));
            self.accounts.insert(
                a,
                Account {
                    code_hash: h,
                    ..Account::default()
                },
            );
        }
    }

    impl StateRead for Mem {
        fn account(&self, a: Address) -> Option<Account> {
            self.accounts.get(&a).cloned()
        }
        fn storage(&self, _: Address, _: B256) -> U256 {
            U256::ZERO
        }
    }
    impl BlockReader for Mem {
        fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
            None
        }
        fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
            None
        }
    }
    impl Env for Mem {
        fn hash_of(&self, _: u64) -> Option<B256> {
            None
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

    fn setup() -> (ChainSpec, Mem, Header) {
        let mut m = Mem::default();
        // SSTORE(0, 42); MSTORE(0, SLOAD(0)); RETURN(0, 32)
        m.contract(
            STORE,
            &[
                0x60, 0x2a, 0x60, 0x00, 0x55, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
                0x00, 0xf3,
            ],
        );
        // REVERT(0, 0)
        m.contract(REVERT, &[0x60, 0x00, 0x60, 0x00, 0xfd]);
        m.accounts.insert(
            RICH,
            Account {
                balance: WideBalance::from(U256::from(10u64).pow(U256::from(18u64))),
                ..Account::default()
            },
        );
        let header = Header {
            number: 1_000,
            gas_limit: 50_000_000,
            timestamp: 1_600_000_000,
            ..Header::default()
        };
        (xone_chainspec::apothem(), m, header)
    }

    fn msg(to: Address) -> CallMsg {
        CallMsg {
            to: Some(to),
            gas: 50_000_000,
            ..CallMsg::default()
        }
    }

    #[test]
    fn the_call_tracer_sees_the_top_frame_and_a_revert() {
        let (spec, m, h) = setup();
        let kind = TraceKind::Call {
            only_top_call: false,
            with_log: false,
        };
        let (res, t) = call_traced(&spec, &m, &h, &m, &msg(STORE), kind).unwrap();
        let TxTrace::Call(f) = t else {
            panic!("not a call trace")
        };
        assert_eq!(f.kind, "CALL");
        assert_eq!(f.to, Some(STORE));
        assert_eq!(f.gas, 50_000_000);
        assert_eq!(f.gas_used, res.gas_used);
        assert_eq!(f.output.as_ref(), Some(&res.output));
        assert!(f.error.is_none() && f.calls.is_empty());
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg(REVERT), kind).unwrap();
        let TxTrace::Call(f) = t else {
            panic!("not a call trace")
        };
        assert_eq!(f.error.as_deref(), Some("execution reverted"));
    }

    #[test]
    fn the_prestate_tracer_reports_the_slot_before_and_after() {
        let (spec, m, h) = setup();
        let slot = B256::ZERO;
        let (_, t) = call_traced(
            &spec,
            &m,
            &h,
            &m,
            &msg(STORE),
            TraceKind::Prestate(PrestateConfig::default()),
        )
        .unwrap();
        let TxTrace::Prestate { pre, post: None } = t else {
            panic!("not a prestate trace")
        };
        assert_eq!(pre[&STORE].storage[&slot], B256::ZERO);
        assert!(pre[&STORE].code.is_some());
        let (_, t) = call_traced(
            &spec,
            &m,
            &h,
            &m,
            &msg(STORE),
            TraceKind::Prestate(PrestateConfig {
                diff_mode: true,
                ..Default::default()
            }),
        )
        .unwrap();
        let TxTrace::Prestate {
            pre,
            post: Some(post),
        } = t
        else {
            panic!("not a diff")
        };
        // geth leaves a slot that was zero out of `pre`
        assert!(pre.contains_key(&STORE) && !pre[&STORE].storage.contains_key(&slot));
        assert_eq!(post[&STORE].storage[&slot], B256::from(U256::from(42u64)));
    }

    #[test]
    fn the_prestate_diff_keeps_zero_before_slots_of_a_deleted_account() {
        let (spec, mut m, h) = setup();
        let gone = address!("00000000000000000000000000000000000000dd");
        // SSTORE(0, 42); SELFDESTRUCT(0)
        m.contract(gone, &[0x60, 0x2a, 0x60, 0x00, 0x55, 0x60, 0x00, 0xff]);
        let cfg = PrestateConfig {
            diff_mode: true,
            ..Default::default()
        };
        let (res, t) =
            call_traced(&spec, &m, &h, &m, &msg(gone), TraceKind::Prestate(cfg)).unwrap();
        assert!(!res.failed());
        let TxTrace::Prestate { pre, .. } = t else {
            panic!("not a prestate trace")
        };
        // geth skips a deleted account before it prunes the empty slot
        assert_eq!(pre[&gone].storage.get(&B256::ZERO), Some(&B256::ZERO));
    }

    #[test]
    fn the_prestate_options_drop_code_and_storage_and_keep_empty_accounts() {
        let (spec, m, h) = setup();
        let run = |cfg| {
            let (_, t) =
                call_traced(&spec, &m, &h, &m, &msg(STORE), TraceKind::Prestate(cfg)).unwrap();
            let TxTrace::Prestate { pre, post } = t else {
                panic!("not a prestate trace")
            };
            (pre, post)
        };
        let base = PrestateConfig::default();
        let diff = PrestateConfig {
            diff_mode: true,
            ..base
        };
        let (pre, _) = run(base);
        assert!(pre[&STORE].code.is_some() && pre[&STORE].code_hash.is_some());
        // geth drops an account whose stored fields are all empty, so with no code it goes
        let (pre, _) = run(PrestateConfig {
            disable_code: true,
            ..base
        });
        assert!(!pre.contains_key(&STORE) || pre[&STORE].code.is_none());
        let (pre, _) = run(PrestateConfig {
            disable_code: true,
            include_empty: true,
            ..base
        });
        assert!(pre[&STORE].code.is_none() && pre[&STORE].code_hash.is_none());
        assert!(!pre[&STORE].storage.is_empty());
        let (pre, _) = run(PrestateConfig {
            disable_storage: true,
            ..base
        });
        assert!(pre[&STORE].storage.is_empty() && pre[&STORE].code.is_some());
        let (pre, post) = run(PrestateConfig {
            disable_code: true,
            include_empty: true,
            ..diff
        });
        assert!(pre[&STORE].code.is_none());
        assert!(post.unwrap()[&STORE].code.is_none());
        let (pre, post) = run(PrestateConfig {
            disable_storage: true,
            ..diff
        });
        assert!(pre.get(&STORE).is_none_or(|a| a.storage.is_empty()));
        assert!(post
            .unwrap()
            .get(&STORE)
            .is_none_or(|a| a.storage.is_empty()));
        // the coinbase is empty before the call: only `includeEmpty` keeps it
        let (pre, _) = run(base);
        let n = pre.len();
        let (pre, _) = run(PrestateConfig {
            include_empty: true,
            ..base
        });
        assert!(pre.len() > n, "includeEmpty must add the empty accounts");
    }

    /// on Ethereum rules a code override at a precompile address runs the code, and
    /// `movePrecompileToAddress` moves the precompile (here sha256 of empty input).
    #[test]
    fn precompile_overrides_apply_to_a_single_call() {
        let (spec, m, h) = setup();
        let spec = spec.with_ethereum_rules();
        let ret42 = Bytes::from_static(&[0x60, 0x2a, 0x60, 0, 0x52, 0x60, 0x20, 0x60, 0, 0xf3]);
        let ov = |a, o| Overrides {
            accounts: BTreeMap::from([(a, o)]),
            ..Overrides::default()
        };
        let run = |to, overrides| {
            call(
                &spec,
                &m,
                &h,
                &m,
                &CallMsg {
                    overrides,
                    ..msg(to)
                },
            )
            .unwrap()
            .output
        };
        let ecrecover = Address::with_last_byte(1);
        assert!(run(ecrecover, Overrides::default()).is_empty());
        let code = AccountOverride {
            code: Some(ret42),
            ..AccountOverride::default()
        };
        let out = run(ecrecover, ov(ecrecover, code));
        assert_eq!(U256::from_be_slice(&out), U256::from(42u64));
        let sha = Address::with_last_byte(2);
        let to = Address::with_last_byte(0x23);
        assert!(run(to, Overrides::default()).is_empty());
        let mv = AccountOverride {
            move_precompile_to: Some(to),
            ..AccountOverride::default()
        };
        let out = run(to, ov(sha, mv));
        assert_eq!(out.len(), 32, "sha256 of empty input at the new address");
    }

    /// the `prevRandao` block override is the value of PREVRANDAO.
    #[test]
    fn prev_randao_override_is_applied() {
        let (spec, mut m, h) = setup();
        let spec = spec.with_ethereum_rules();
        let rd = address!("00000000000000000000000000000000000000ad");
        // MSTORE(0, PREVRANDAO); RETURN(0, 32)
        m.contract(rd, &[0x44, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        let want = B256::with_last_byte(1);
        let r = call(
            &spec,
            &m,
            &h,
            &m,
            &CallMsg {
                overrides: Overrides {
                    block: BlockOverrides {
                        prev_randao: Some(want),
                        ..BlockOverrides::default()
                    },
                    ..Overrides::default()
                },
                ..msg(rd)
            },
        )
        .unwrap();
        assert_eq!(B256::from_slice(&r.output), want);
    }

    #[test]
    fn overrides_change_the_call_only() {
        let (spec, m, h) = setup();
        // SLOAD(1) returned: MSTORE(0, SLOAD(1)); RETURN(0, 32)
        let reader = address!("00000000000000000000000000000000000000ab");
        let code = Bytes::from_static(&[
            0x60, 0x01, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ]);
        let slot = B256::with_last_byte(1);
        let val = B256::with_last_byte(7);
        let mut o = Overrides::default();
        o.accounts.insert(
            reader,
            AccountOverride {
                code: Some(code),
                state_diff: Some(BTreeMap::from([(slot, val)])),
                ..AccountOverride::default()
            },
        );
        let r = call(
            &spec,
            &m,
            &h,
            &m,
            &CallMsg {
                overrides: o.clone(),
                ..msg(reader)
            },
        )
        .unwrap();
        assert_eq!(U256::from_be_slice(&r.output), U256::from(7u64));
        assert_eq!(m.account(reader), None);
        // `state` and `stateDiff` together are refused
        if let Some(a) = o.accounts.get_mut(&reader) {
            a.state = Some(BTreeMap::new());
        }
        let e = call(
            &spec,
            &m,
            &h,
            &m,
            &CallMsg {
                overrides: o,
                ..msg(reader)
            },
        )
        .unwrap_err();
        assert!(
            e.to_string().contains("has both 'state' and 'stateDiff'"),
            "{e}"
        );
        // geth refuses it before the message runs: its own error, and an estimate does not put
        // "failed with N gas" in front of it
        assert!(matches!(e, CallError::Override(_)), "{e:?}");
        let est = estimate_gas(
            &spec,
            &m,
            &h,
            &m,
            &CallMsg {
                overrides: Overrides {
                    accounts: BTreeMap::from([(
                        reader,
                        AccountOverride {
                            state: Some(BTreeMap::new()),
                            state_diff: Some(BTreeMap::new()),
                            ..AccountOverride::default()
                        },
                    )]),
                    ..Overrides::default()
                },
                ..msg(reader)
            },
            0,
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert_eq!(
            est.to_string(),
            format!("account {reader} has both 'state' and 'stateDiff'")
        );
        // NUMBER returned under a block override
        let num = address!("00000000000000000000000000000000000000ac");
        let mut o = Overrides::default();
        o.accounts.insert(
            num,
            AccountOverride {
                code: Some(Bytes::from_static(&[
                    0x43, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
                ])),
                ..AccountOverride::default()
            },
        );
        o.block.number = Some(1_234);
        let r = call(
            &spec,
            &m,
            &h,
            &m,
            &CallMsg {
                overrides: o,
                ..msg(num)
            },
        )
        .unwrap();
        assert_eq!(U256::from_be_slice(&r.output), U256::from(1_234u64));
    }

    #[test]
    fn a_halt_names_the_opcode_and_stack_depth_as_geth() {
        let (spec, mut m, h) = setup();
        let mut overflow = vec![0x30u8; 1025]; // ADDRESS 1025 times
        overflow.push(0x00);
        let cases: [(&[u8], &str); 4] = [
            (&[0xfe], "invalid opcode: INVALID"),
            (&[0xef], "invalid opcode: opcode 0xef not defined"),
            (&[0x60, 0x01, 0x01], "stack underflow (1 <=> 2)"),
            (&overflow, "stack limit reached 1024 (1023)"),
        ];
        for ((code, want), b) in cases.into_iter().zip(0xc0u8..) {
            let a = Address::with_last_byte(b);
            m.contract(a, code);
            let res = call(&spec, &m, &h, &m, &msg(a)).unwrap();
            assert_eq!(
                res.status,
                CallStatus::Halt(want.to_owned()),
                "code {code:02x?}"
            );
        }
    }

    #[test]
    fn the_call_tracer_error_names_the_opcode_and_stack_depth_as_geth() {
        let (spec, mut m, h) = setup();
        let kind = TraceKind::Call {
            only_top_call: false,
            with_log: false,
        };
        for ((code, want), b) in [
            (&[0xfeu8][..], "invalid opcode: INVALID"),
            (&[0x60, 0x01, 0x01][..], "stack underflow (1 <=> 2)"),
        ]
        .into_iter()
        .zip(0xd0u8..)
        {
            let a = Address::with_last_byte(b);
            m.contract(a, code);
            let (_, t) = call_traced(&spec, &m, &h, &m, &msg(a), kind).unwrap();
            let TxTrace::Call(f) = t else {
                panic!("not a call trace")
            };
            assert_eq!(f.error.as_deref(), Some(want));
        }
    }

    #[test]
    fn the_access_list_holds_the_slots_read_and_settles() {
        let (spec, m, mut h) = setup();
        if let xone_chainspec::ForkBlock::At(n) = spec.eip1559 {
            h.number = n;
        }
        let no = AtomicBool::new(false);
        let (list, res) = create_access_list(&spec, &m, &h, &m, &msg(STORE), &no).unwrap();
        // the recipient is excluded as an address but its slot read keeps it in the list
        assert_eq!(list, vec![(STORE, vec![B256::ZERO])]);
        assert!(!res.failed());
        // the list makes the slot warm: the call costs less with it
        let plain = call(&spec, &m, &h, &m, &msg(STORE)).unwrap();
        assert_ne!(plain.gas_used, res.gas_used);
    }

    #[test]
    fn the_struct_logger_records_each_step_with_storage() {
        let (spec, m, h) = setup();
        let kind = TraceKind::Struct(crate::trace::StructConfig::default());
        let (res, t) = call_traced(&spec, &m, &h, &m, &msg(STORE), kind).unwrap();
        let TxTrace::Struct(r) = t else {
            panic!("not a struct trace")
        };
        assert!(!r.failed);
        assert_eq!(r.gas, res.gas_used);
        assert_eq!(r.return_value, res.output);
        // PUSH1 PUSH1 SSTORE PUSH1 SLOAD PUSH1 MSTORE PUSH1 PUSH1 RETURN
        let ops: Vec<u8> = r.logs.iter().map(|l| l.op).collect();
        assert_eq!(
            ops,
            [0x60, 0x60, 0x55, 0x60, 0x54, 0x60, 0x52, 0x60, 0x60, 0xf3]
        );
        assert!(r.logs.iter().all(|l| l.depth == 1));
        let sstore = &r.logs[2];
        assert!(sstore.gas_cost >= 20_000, "{}", sstore.gas_cost);
        let want = BTreeMap::from([(B256::ZERO, B256::from(U256::from(42u64)))]);
        assert_eq!(sstore.storage.as_ref(), Some(&want));
        assert_eq!(r.logs[4].storage.as_ref(), Some(&want));
        assert_eq!(r.logs[0].stack.as_deref(), Some(&[][..]));
        assert_eq!(r.logs[1].stack.as_deref(), Some(&[U256::from(42u64)][..]));
        assert!(r.logs[0].memory.is_none());
    }

    /// a loop run under the struct logger records a bounded number of steps and says so.
    #[test]
    fn the_struct_logger_stops_recording_at_the_step_limit() {
        let (spec, mut m, h) = setup();
        let a = Address::with_last_byte(0x77);
        // JUMPDEST PUSH1 0 JUMP
        m.contract(a, &[0x5b, 0x60, 0, 0x56]);
        let kind = TraceKind::Struct(crate::trace::StructConfig::default());
        let msg = CallMsg {
            gas: 3_000_000,
            ..msg(a)
        };
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg, kind).unwrap();
        let TxTrace::Struct(r) = t else {
            panic!("not a struct trace")
        };
        let max = crate::trace::MAX_STRUCT_LOG_STEPS;
        assert_eq!(r.logs.len(), max + 1);
        assert_eq!(r.logs[max].error.as_deref(), Some("trace step limit"));
        assert!(r.logs[..max].iter().all(|l| l.error.is_none()));
    }

    /// under `blockOverrides.number`, BLOCKHASH of the anchor block or above is zero
    /// (geth `GetHashFn` keeps the un-overridden header as reference), not a lookup.
    #[test]
    fn blockhash_at_or_above_the_anchor_is_zero_under_a_number_override() {
        let (spec, mut m, h) = setup();
        let a = Address::with_last_byte(0x79);
        // MSTORE(0, BLOCKHASH(NUMBER - 1)); RETURN(0, 32)
        m.contract(
            a,
            &[
                0x43, 0x60, 1, 0x90, 0x03, 0x40, 0x60, 0, 0x52, 0x60, 0x20, 0x60, 0, 0xf3,
            ],
        );
        for n in [h.number + 1, h.number + 10] {
            let mut msg = msg(a);
            msg.overrides.block.number = Some(n);
            let r = call(&spec, &m, &h, &m, &msg).unwrap();
            assert_eq!(r.status, CallStatus::Success, "{r:?}");
            assert_eq!(r.output, Bytes::from(vec![0u8; 32]));
        }
    }

    /// a loop of CALLs that each pass 256 KiB of memory as input stops keeping
    /// frames at the byte limit, with one frame carrying the error `trace limit`; the
    /// ERC-7562 tracer, built on the same frames, still gives its tree.
    #[test]
    fn the_call_tracers_stop_keeping_frames_at_the_byte_limit() {
        let (spec, mut m, h) = setup();
        let a = Address::with_last_byte(0x7a);
        // MSTORE8(0x3ffff, 1); loop: POP(CALL(GAS, 0xdead, 0, 0, 0x40000, 0, 0))
        m.contract(
            a,
            &[
                0x60, 1, 0x62, 0x03, 0xff, 0xff, 0x53, 0x5b, 0x60, 0, 0x60, 0, 0x62, 0x04, 0, 0,
                0x60, 0, 0x60, 0, 0x61, 0xde, 0xad, 0x5a, 0xf1, 0x50, 0x60, 7, 0x56,
            ],
        );
        let msg = CallMsg {
            gas: 1_000_000,
            ..msg(a)
        };
        let kind = TraceKind::Call {
            only_top_call: false,
            with_log: false,
        };
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg, kind).unwrap();
        let TxTrace::Call(root) = t else {
            panic!("not a call trace")
        };
        let kept: usize = root.calls.iter().map(|f| f.input.len()).sum();
        assert!(kept <= crate::trace::MAX_TRACE_BYTES, "{kept} bytes kept");
        let last = root.calls.last().unwrap();
        assert_eq!(last.error.as_deref(), Some("trace limit"));
        assert!(last.input.is_empty());
        assert_eq!(root.calls.iter().filter(|f| f.error.is_some()).count(), 1);
        let kind = TraceKind::Erc7562(Default::default());
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg, kind).unwrap();
        let TxTrace::Erc7562(e) = t else {
            panic!("not an erc7562 trace")
        };
        assert_eq!(e.calls.len(), root.calls.len());
        assert_eq!(
            e.calls.last().unwrap().call.error.as_deref(),
            Some("trace limit")
        );
    }

    /// the struct logger's `refund` is the transaction's counter (geth
    /// `StateDB.GetRefund`), so a child frame shows the refund its parent already earned.
    #[test]
    fn the_struct_logger_refund_is_the_transactions_counter() {
        let (spec, mut m, h) = setup();
        let (a, child) = (Address::with_last_byte(0x7b), Address::with_last_byte(0x7c));
        m.contract(child, &[0x00]);
        // SSTORE(0, 1); SSTORE(0, 0); CALL(GAS, child, 0, 0, 0, 0, 0); STOP
        m.contract(
            a,
            &[
                0x60, 1, 0x60, 0, 0x55, 0x60, 0, 0x60, 0, 0x55, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0,
                0x60, 0, 0x61, 0, 0x7c, 0x5a, 0xf1, 0x00,
            ],
        );
        let kind = TraceKind::Struct(crate::trace::StructConfig::default());
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg(a), kind).unwrap();
        let TxTrace::Struct(r) = t else {
            panic!("not a struct trace")
        };
        let at_call = r.logs.iter().find(|l| l.op == 0xf1).unwrap().refund;
        assert!(at_call > 0);
        let in_child = r.logs.iter().find(|l| l.depth == 2).unwrap().refund;
        assert_eq!(in_child, at_call);
        // back in the parent after the child returned
        assert_eq!(r.logs.last().unwrap().refund, at_call);
    }

    /// a deep stack in a loop stops at the byte limit, long before the step limit.
    #[test]
    fn the_struct_logger_stops_recording_at_the_byte_limit() {
        let (spec, mut m, h) = setup();
        let a = Address::with_last_byte(0x78);
        // 1000 x PUSH1 0, then JUMPDEST PUSH2 2000 JUMP: about 32 KiB of stack per step
        let mut code = [0x60, 0].repeat(1000);
        code.extend_from_slice(&[0x5b, 0x61, 0x07, 0xd0, 0x56]);
        m.contract(a, &code);
        let kind = TraceKind::Struct(crate::trace::StructConfig::default());
        let msg = CallMsg {
            gas: 60_000,
            ..msg(a)
        };
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg, kind).unwrap();
        let TxTrace::Struct(r) = t else {
            panic!("not a struct trace")
        };
        let kept: usize = r
            .logs
            .iter()
            .filter_map(|l| l.stack.as_ref())
            .map(|s| s.len() * 32)
            .sum();
        assert!(
            kept < crate::trace::MAX_TRACE_BYTES + 64 * 1024,
            "{kept} bytes kept"
        );
        let last = r.logs.last().unwrap();
        assert_eq!(last.error.as_deref(), Some("trace step limit"));
        assert_eq!(r.logs.iter().filter(|l| l.error.is_some()).count(), 1);
    }

    /// the opcode summary equals a reduction of the struct log, nested and failed calls
    /// included, and stays one entry per opcode however many steps run.
    #[test]
    fn the_console_tracer_decodes_without_changing_the_run() {
        let (spec, mut m, h) = setup();
        let caller = Address::repeat_byte(0x67);
        // mstore(0, sel || 0..); mstore(4, 7); CALL(gas, CONSOLE, 0, 0, 36, 0, 0); POP; STOP
        let sel = keccak256(b"log(uint256)");
        let mut code = vec![0x7f];
        code.extend_from_slice(&sel[..4]);
        code.extend_from_slice(&[0; 28]);
        code.extend_from_slice(&[0x60, 0, 0x52, 0x60, 7, 0x60, 4, 0x52]);
        code.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0x24, 0x60, 0, 0x60, 0, 0x73]);
        code.extend_from_slice(crate::console::CONSOLE.as_slice());
        code.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]);
        m.contract(caller, &code);
        let msg = CallMsg {
            gas: 1_000_000,
            ..msg(caller)
        };
        let plain = call(&spec, &m, &h, &m, &msg).unwrap();
        let (traced, t) = call_traced(&spec, &m, &h, &m, &msg, TraceKind::Console).unwrap();
        assert_eq!(
            (
                traced.status.clone(),
                traced.gas_used,
                traced.output.clone()
            ),
            (plain.status.clone(), plain.gas_used, plain.output.clone())
        );
        let TxTrace::Console(c) = t else {
            panic!("console")
        };
        assert_eq!(c.messages.len(), 1);
        assert_eq!(c.messages[0].args, Some(vec!["7".to_owned()]));
        assert_eq!(c.messages[0].depth, 2);
    }

    #[test]
    fn the_opcode_summary_is_the_struct_log_reduced() {
        let (spec, mut m, mut h) = setup();
        let caller = Address::repeat_byte(0x66);
        // CALL(gas, REVERT, 0, 0, 0, 0, 0); POP; CALL(gas, STORE, ...); STOP
        let mut code = Vec::new();
        for to in [REVERT, STORE] {
            code.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73]);
            code.extend_from_slice(to.as_slice());
            code.extend_from_slice(&[0x5a, 0xf1, 0x50]);
        }
        code.push(0x00);
        m.contract(caller, &code);
        let reduce = |to: Address, m: &Mem, h: &Header, gas: u64| {
            let msg = CallMsg { gas, ..msg(to) };
            let kind = TraceKind::Struct(crate::trace::StructConfig::default());
            let (_, t) = call_traced(&spec, m, h, m, &msg, kind).unwrap();
            let TxTrace::Struct(r) = t else {
                panic!("struct")
            };
            let mut want: BTreeMap<u8, (u64, u64)> = BTreeMap::new();
            for l in &r.logs {
                let e = want.entry(l.op).or_default();
                e.0 += 1;
                e.1 += l.gas_cost;
            }
            let (_, t) = call_traced(&spec, m, h, m, &msg, TraceKind::Opcodes).unwrap();
            let TxTrace::Opcodes(o) = t else {
                panic!("opcodes")
            };
            let got: BTreeMap<u8, (u64, u64)> =
                o.ops.iter().map(|s| (s.op, (s.count, s.gas))).collect();
            assert_eq!(got, want, "{to}");
            assert_eq!(usize::try_from(o.steps).ok(), Some(r.logs.len()));
            assert_eq!((o.gas, o.failed), (r.gas, r.failed));
            o
        };
        let o = reduce(caller, &m, &h, 50_000_000);
        assert!(
            !o.failed && o.ops.iter().any(|s| s.op == 0xfd),
            "the nested revert counts"
        );
        assert!(reduce(REVERT, &m, &h, 50_000_000).failed);
        // a loop until its gas ends: three opcodes, whatever the step count
        let looper = Address::repeat_byte(0x77);
        m.contract(looper, &[0x5b, 0x60, 0x00, 0x56]);
        h.gas_limit = 1 << 40;
        let msg = CallMsg {
            gas: 5_000_000,
            ..msg(looper)
        };
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg, TraceKind::Opcodes).unwrap();
        let TxTrace::Opcodes(o) = t else {
            panic!("opcodes")
        };
        assert!(o.failed && o.steps > 100_000, "{}", o.steps);
        assert_eq!(
            o.ops.iter().map(|s| s.op).collect::<Vec<_>>(),
            [0x56, 0x5b, 0x60]
        );
    }

    /// the preimage tracer maps the hash of each KECCAK256 input to the input.
    #[test]
    fn keccak_tracer_records_the_preimage() {
        let (spec, mut m, h) = setup();
        let c = Address::repeat_byte(0x78);
        // PUSH1 0xaa; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; KECCAK256; STOP
        m.contract(
            c,
            &[0x60, 0xaa, 0x60, 0, 0x52, 0x60, 0x20, 0x60, 0, 0x20, 0],
        );
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg(c), TraceKind::Keccak).unwrap();
        let TxTrace::Keccak(k) = t else {
            panic!("keccak")
        };
        let mut pre = [0u8; 32];
        pre[31] = 0xaa;
        let got: Vec<_> = k.iter().map(|(h, p)| (*h, p.to_vec())).collect();
        assert_eq!(got, [(alloy_primitives::keccak256(pre), pre.to_vec())]);
    }

    #[test]
    fn a_call_returns_the_output_and_leaves_the_view_alone() {
        let (spec, m, h) = setup();
        let r = call(&spec, &m, &h, &m, &msg(STORE)).unwrap();
        assert_eq!(r.status, CallStatus::Success);
        assert_eq!(U256::from_be_slice(&r.output), U256::from(42u64));
        assert!(r.gas_used > 21_000 + 20_000);
        // the write went to the overlay only
        assert_eq!(m.storage(STORE, B256::ZERO), U256::ZERO);
        assert_eq!(m.account(Address::ZERO), None);
    }

    /// an endless loop stops when the cancel flag is set while it runs, not at its gas end.
    #[test]
    fn a_cancelled_call_stops_the_running_evm() {
        let (spec, mut m, mut h) = setup();
        let looper = Address::repeat_byte(0x77);
        // JUMPDEST; PUSH1 0; JUMP
        m.contract(looper, &[0x5b, 0x60, 0x00, 0x56]);
        h.gas_limit = 1 << 50;
        let msg = CallMsg {
            gas: 1 << 50,
            ..msg(looper)
        };
        let cancel = AtomicBool::new(false);
        let t = std::time::Instant::now();
        let r = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(50));
                cancel.store(true, Ordering::Relaxed);
            });
            call_cancellable(&spec, &m, &h, &m, &msg, &cancel)
        });
        assert!(matches!(r, Err(CallError::Aborted)), "{r:?}");
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        // set before the call: nothing runs
        assert!(matches!(
            call_cancellable(&spec, &m, &h, &m, &msg, &cancel),
            Err(CallError::Aborted)
        ));
        // not set: the same path answers as `call`
        let off = AtomicBool::new(false);
        let r = call_cancellable(&spec, &m, &h, &m, &super::tests::msg(STORE), &off).unwrap();
        assert_eq!(U256::from_be_slice(&r.output), U256::from(42u64));
    }

    #[test]
    fn a_call_without_funds_or_nonce_runs_and_a_priced_one_needs_the_balance() {
        let (spec, m, h) = setup();
        // the zero address, unknown and without balance: no nonce, EOA or fee check at price 0
        let r = call(&spec, &m, &h, &m, &msg(STORE)).unwrap();
        assert!(!r.failed());
        let priced = CallMsg {
            gas_price: Some(U256::from(1u64)),
            from: address!("00000000000000000000000000000000000000dd"),
            ..msg(STORE)
        };
        let e = call(&spec, &m, &h, &m, &priced).unwrap_err();
        assert!(
            e.to_string()
                .starts_with("insufficient funds for gas * price + value: address 0x"),
            "{e}"
        );
        // a value alone needs the balance too, as on geth-XDC: the sender keeps its true balance
        // (`have 0 want 1`), in `eth_call` and in `eth_createAccessList`
        let valued = CallMsg {
            value: U256::from(1u64),
            from: priced.from,
            ..msg(STORE)
        };
        let e = call(&spec, &m, &h, &m, &valued).unwrap_err();
        assert!(
            e.to_string()
                .starts_with("insufficient funds for gas * price + value: address 0x")
                && e.to_string().contains("have 0 want 1"),
            "{e}"
        );
        let mut berlin = h.clone();
        if let xone_chainspec::ForkBlock::At(n) = spec.berlin {
            berlin.number = n;
        }
        let e = create_access_list(&spec, &m, &berlin, &m, &valued, &AtomicBool::new(false))
            .unwrap_err();
        assert!(e.to_string().contains("insufficient funds"), "{e}");
    }

    #[test]
    fn a_revert_and_too_little_gas_are_reported_as_geth_does() {
        let (spec, m, h) = setup();
        let r = call(&spec, &m, &h, &m, &msg(REVERT)).unwrap();
        assert_eq!(r.status, CallStatus::Revert);
        let low = CallMsg {
            gas: 20_000,
            ..msg(STORE)
        };
        let e = call(&spec, &m, &h, &m, &low).unwrap_err();
        assert_eq!(
            e.to_string(),
            "intrinsic gas too low: have 20000, want 21000"
        );
        let oog = CallMsg {
            gas: 30_000,
            ..msg(STORE)
        };
        let r = call(&spec, &m, &h, &m, &oog).unwrap();
        assert_eq!(r.status, CallStatus::Halt("out of gas".to_owned()));
    }

    struct Counting<'a> {
        inner: &'a Mem,
        accounts: std::sync::atomic::AtomicUsize,
        slots: std::sync::atomic::AtomicUsize,
    }
    impl StateRead for Counting<'_> {
        fn account(&self, a: Address) -> Option<Account> {
            self.accounts.fetch_add(1, Ordering::Relaxed);
            self.inner.account(a)
        }
        fn storage(&self, a: Address, s: B256) -> U256 {
            self.slots.fetch_add(1, Ordering::Relaxed);
            self.inner.storage(a, s)
        }
    }

    #[test]
    fn probes_share_one_read_cache_and_match_the_uncached_estimate() {
        let (spec, m, h) = setup();
        let no = AtomicBool::new(false);
        let m0 = CallMsg {
            gas: 0,
            ..msg(STORE)
        };
        let plain = Counting {
            inner: &m,
            accounts: 0.into(),
            slots: 0.into(),
        };
        let cached = Counting {
            inner: &m,
            accounts: 0.into(),
            slots: 0.into(),
        };
        let a = estimate_over(&spec, &plain, &h, &m, &m0, opts(50_000_000), &no);
        let b = estimate_gas(&spec, &cached, &h, &m, &m0, 50_000_000, &no);
        assert_eq!(a, b);
        assert!(a.is_ok());
        let (p, c) = (
            plain.slots.load(Ordering::Relaxed),
            cached.slots.load(Ordering::Relaxed),
        );
        assert_eq!(c, 1, "one storage read for all probes, uncached {p}");
        assert!(p > c);
        assert!(cached.accounts.load(Ordering::Relaxed) < plain.accounts.load(Ordering::Relaxed));
        // a revert and a cancel behave as on the uncached path
        let rv = CallMsg {
            gas: 0,
            ..msg(REVERT)
        };
        assert_eq!(
            estimate_gas(&spec, &m, &h, &m, &rv, 0, &no),
            estimate_over(&spec, &m, &h, &m, &rv, opts(0), &no)
        );
    }

    fn opts(gas_cap: u64) -> EstimateOpts {
        EstimateOpts {
            gas_cap,
            ratio_num: ERROR_RATIO_NUM,
        }
    }

    #[test]
    fn exact_estimate_is_the_lowest_limit_that_succeeds() {
        let (spec, m, h) = setup();
        let no = AtomicBool::new(false);
        let m0 = CallMsg {
            gas: 0,
            ..msg(STORE)
        };
        let ratio = estimate_gas(&spec, &m, &h, &m, &m0, 50_000_000, &no).unwrap();
        let exact = estimate_gas_exact(&spec, &m, &h, &m, &m0, 50_000_000, &no).unwrap();
        assert!(exact <= ratio, "{exact} vs {ratio}");
        let at = |gas: u64| call(&spec, &m, &h, &m, &CallMsg { gas, ..m0.clone() });
        assert!(!at(exact).unwrap().failed());
        assert!(at(exact - 1).map_or(true, |r| r.failed()));
    }

    #[test]
    fn estimate_finds_a_limit_that_succeeds() {
        let (spec, m, h) = setup();
        let no = AtomicBool::new(false);
        let at = |m2: &CallMsg| estimate_gas(&spec, &m, &h, &m, m2, 50_000_000, &no);
        let used = call(&spec, &m, &h, &m, &msg(STORE)).unwrap().gas_used;
        let est = at(&CallMsg {
            gas: 0,
            ..msg(STORE)
        })
        .unwrap();
        assert!(est >= used && est <= used + used / 50, "{est} vs {used}");
        let ok = call(
            &spec,
            &m,
            &h,
            &m,
            &CallMsg {
                gas: est,
                ..msg(STORE)
            },
        )
        .unwrap();
        assert!(!ok.failed());
        // a plain transfer to an account without code
        let plain = CallMsg {
            from: RICH,
            value: U256::from(1u64),
            gas: 0,
            ..msg(address!("00000000000000000000000000000000000000ee"))
        };
        assert_eq!(at(&plain).unwrap(), 21_000);
        assert_eq!(
            at(&CallMsg {
                gas: 0,
                ..msg(REVERT)
            })
            .unwrap_err(),
            EstimateError::Reverted(Bytes::new())
        );
        // geth: a priced estimate from an empty account refuses, even with zero value
        assert_eq!(
            at(&CallMsg {
                gas: 0,
                gas_price: Some(U256::from(1u64)),
                from: address!("00000000000000000000000000000000000000dd"),
                ..msg(STORE)
            })
            .unwrap_err(),
            EstimateError::Failed("insufficient funds for transfer".to_owned())
        );
        let cancelled = AtomicBool::new(true);
        assert!(estimate_gas(&spec, &m, &h, &m, &msg(STORE), 0, &cancelled).is_err());
    }

    #[test]
    fn estimate_subtracts_the_blob_fee_from_the_balance() {
        let (_, m, mut h) = setup();
        let spec = xone_chainspec::mainnet();
        h.number = u64::MAX / 2; // far past every block-number fork, Cancun included
        assert!(spec.is_cancun_at(h.number, h.timestamp));
        let no = AtomicBool::new(false);
        let gwei = U256::from(10u64).pow(U256::from(10u64));
        // balance 0.1 ETH, one blob at 10 gwei: geth ceiling 9_868_928
        let blob = CallMsg {
            from: RICH,
            gas: 0,
            max_fee: Some(gwei),
            blob_hashes: vec![B256::repeat_byte(1)],
            blob_fee_cap: Some(gwei),
            ..msg(STORE)
        };
        let mut m = m;
        m.accounts.get_mut(&RICH).unwrap().balance =
            WideBalance::from(U256::from(10u64).pow(U256::from(17u64)));
        let est = estimate_gas(&spec, &m, &h, &m, &blob, 0, &no).unwrap();
        assert!(est < 9_868_928, "{est}");
        // the blob fee alone exceeds the balance
        let broke = CallMsg {
            blob_fee_cap: Some(gwei * U256::from(1_000u64)),
            ..blob.clone()
        };
        assert_eq!(
            estimate_gas(&spec, &m, &h, &m, &broke, 0, &no).unwrap_err(),
            EstimateError::Failed("insufficient funds for gas * price + value".to_owned())
        );
    }

    #[test]
    fn revert_reasons_unpack_error_and_panic() {
        let mut e = vec![0x08, 0xc3, 0x79, 0xa0];
        e.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        e.extend_from_slice(&U256::from(2u64).to_be_bytes::<32>());
        let mut s = [0u8; 32];
        s[..2].copy_from_slice(b"no");
        e.extend_from_slice(&s);
        assert_eq!(revert_message(&e), "execution reverted: no");
        let mut p = vec![0x4e, 0x48, 0x7b, 0x71];
        p.extend_from_slice(&U256::from(0x11u64).to_be_bytes::<32>());
        assert_eq!(
            revert_message(&p),
            "execution reverted: arithmetic underflow or overflow"
        );
        assert_eq!(revert_message(&[]), "execution reverted");
    }

    #[test]
    fn block_number_override_does_not_reenable_xdcx_precompiles() {
        let (_, mut m, mut h) = setup();
        let spec = xone_chainspec::mainnet();
        let disable = match spec.effective.tip_xdcx_miner_disable {
            xone_chainspec::ForkBlock::At(b) => b,
            _ => panic!("mainnet must disable XDCx miner"),
        };
        h.number = disable;
        let ring_precompile = Address::with_last_byte(0x1e);
        let bulletproof_precompile = Address::with_last_byte(0x28);
        let mut msg_pre = msg(ring_precompile);
        msg_pre.gas = 500_000;
        msg_pre.overrides.block.number = Some(disable - 1);

        // Post-disable head with pre-disable block override must NOT invoke 0x1e or 0x28 at flat gas.
        let r_ring = call(&spec, &m, &h, &m, &msg_pre).unwrap();
        assert_eq!(r_ring.status, CallStatus::Success, "{r_ring:?}");
        assert_eq!(r_ring.gas_used, 21_000);

        msg_pre.to = Some(bulletproof_precompile);
        let r_bp = call(&spec, &m, &h, &m, &msg_pre).unwrap();
        assert_eq!(r_bp.status, CallStatus::Success, "{r_bp:?}");
        assert_eq!(r_bp.gas_used, 21_000);

        // Access list warmup must also treat 0x1e as non-precompile under the override.
        let reader = Address::with_last_byte(0xcc);
        // PUSH1 0x1e BALANCE POP STOP
        m.contract(reader, &[0x60, 0x1e, 0x31, 0x50, 0x00]);
        let mut acl_msg = msg(reader);
        acl_msg.overrides.block.number = Some(disable - 1);
        let (acl, acl_res) =
            create_access_list(&spec, &m, &h, &m, &acl_msg, &AtomicBool::new(false)).unwrap();
        assert_eq!(acl_res.status, CallStatus::Success);
        assert!(
            acl.iter().any(|e| e.0 == ring_precompile),
            "0x1e must stay in access list when not an active precompile"
        );

        // Pre-disable anchor block without downward crossing still executes 0x1e.
        h.number = disable - 1;
        let mut pre_msg = msg(ring_precompile);
        pre_msg.gas = 500_000;
        let r_active = call(&spec, &m, &h, &m, &pre_msg).unwrap();
        assert!(
            matches!(r_active.status, CallStatus::Halt(_)) || r_active.gas_used >= 100_000,
            "{r_active:?}"
        );
    }
}
