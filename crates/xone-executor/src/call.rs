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
        atomic::{AtomicBool, AtomicU64, Ordering},
        Mutex,
    },
    time::Instant,
};

use alloy_primitives::{Address, Bytes, B256, U256};
use xone_chainspec::ChainSpec;
use xone_evm::backend::{
    context::{result::EVMError, ContextSetters, TxEnv},
    context_interface::result::{ExecutionResult, HaltReason, InvalidTransaction, Output},
    context_interface::JournalTr,
    handler::Handler,
    inspector::{Inspector, InspectorHandler, NoOpInspector},
    interpreter::interpreter::EthInterpreter,
    primitives::TxKind,
};
use xone_evm::hooks::Hooked;
use xone_evm::{
    fees::block_author,
    handler::{build_evm_inspected, XdcCtx, XdcEvm, XdcHandler, XdcTxError},
    journal::account_true_balance,
    spec::{rules_at, XdcBlock, XdcRules},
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

/// Bytes of EVM memory one call message may use (`--rpc.evm-memory-limit`); 0 adds no cap.
/// Set once at start by the RPC service; every call, estimate and trace of the process reads it.
static CALL_MEMORY_LIMIT: AtomicU64 = AtomicU64::new(0);

/// Caps the EVM memory of each later call message at `bytes` (0 removes the cap). A message that
/// needs more halts like an out-of-gas run (revm `MemoryLimitOOG`).
pub fn set_call_memory_limit(bytes: u64) {
    CALL_MEMORY_LIMIT.store(bytes, Ordering::Relaxed);
}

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
    /// The message stands for a type `0x50` of this mode and algorithm, and is charged its
    /// PQ intrinsic gas on top ([`PqCall`]).
    pub pq: Option<PqCall>,
}

/// A call message priced as a type `0x50` (`pq-devnet` builds, from `pqTxBlock`): the
/// `mode` and `pqAlg` of the call object. The message runs as its type 2 twin and is charged the
/// PQ intrinsic gas the block charges such a transaction (`pq_devnet::message_gas`): an `auth` of
/// the fixed size of `pq_alg`, the mode 0 key at its FIPS size, the PQ verify and the registry
/// words. Without the feature, or before the row, the message is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqCall {
    pub mode: u8,
    pub pq_alg: u16,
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
/// invalid-opcode or stack halt, which revm's `HaltReason` does not carry. On the neutral hooks,
/// so either engine can feed it.
#[derive(Default)]
struct LastStep(Option<HaltStep>);

impl xone_evm::hooks::Tracer for LastStep {
    const FRAMES: bool = false;
    fn step(&mut self, s: &xone_evm::hooks::Step<'_>) {
        self.0 = Some(halt_step(s));
    }
}

/// Halts every frame at its next step once `cancel` is set (geth `evm.Cancel` on context end),
/// on the neutral hooks, so on either engine ([`Tracer::stops`]). One relaxed load per step; the
/// halted result is discarded by the caller.
struct CancelStep<'c>(&'c AtomicBool);

impl xone_evm::hooks::Tracer for CancelStep<'_> {
    const FRAMES: bool = false;
    #[inline]
    fn stops(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// The opcode of a step, its stack depth and the stack items it needs: what geth's text of an
/// invalid-opcode or stack halt names.
pub(crate) type HaltStep = (u8, usize, usize);

/// [`HaltStep`] of step `s`. The EIP-8024 ops take their depth from the immediate (geth
/// `decodeSingle`, `decodePair`); the others need their fixed inputs.
pub(crate) fn halt_step(s: &xone_evm::hooks::Step<'_>) -> HaltStep {
    let op = s.op();
    let need = match op {
        0xe6 | 0xe7 => (usize::from(s.imm()) + 145) % 256 + usize::from(op == 0xe7),
        0xe8 => {
            let k = usize::from(s.imm() ^ 143);
            let (q, r) = (k / 16, k % 16);
            if q < r {
                r + 2
            } else {
                30 - q
            }
        }
        _ => xone_evm::backend::bytecode::OpCode::new(op).map_or(0, |o| usize::from(o.inputs())),
    };
    (op, s.stack_len(), need)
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
            | HaltReason::StateChangeDuringStaticCall
    )
}

/// geth `core/vm/errors.go` text of halt `h`, with the opcode and stack depth of the halting step
/// when known: `invalid opcode: <OP>`, `stack underflow (<len> <=> <pops>)`,
/// `stack limit reached <len> (<1024 + pops - pushes>)` (geth `minStack` / `maxStack`).
pub(crate) fn halt_text_at(h: &HaltReason, step: Option<HaltStep>) -> String {
    let Some((op, len, need)) = step.filter(|_| needs_step(h)) else {
        return halt_text(h);
    };
    let (pops, pushes) = xone_evm::backend::bytecode::OpCode::new(op).map_or((0, 0), |o| {
        (usize::from(o.inputs()), usize::from(o.outputs()))
    });
    match h {
        // geth checks the stack before it runs an op, so a short stack is the error even where
        // revm reports a write in a static call first (TSTORE, SSTORE, LOG, CALL with value) or
        // halts a DUP, SWAP, DUPN, SWAPN or EXCHANGE with StackOverflow
        HaltReason::StackUnderflow
        | HaltReason::StackOverflow
        | HaltReason::StateChangeDuringStaticCall
            if len < need =>
        {
            format!("stack underflow ({len} <=> {need})")
        }
        HaltReason::StackUnderflow => format!("stack underflow ({len} <=> {need})"),
        HaltReason::StateChangeDuringStaticCall => halt_text(h),
        HaltReason::StackOverflow => {
            format!("stack limit reached {len} ({})", 1024 + pops - pushes)
        }
        _ => format!("invalid opcode: {}", crate::trace::op_name(op)),
    }
}

/// geth `core/vm/contracts.go` text of a direct call to the blake2F precompile (0x09) that it
/// refuses: `errBlake2FInvalidInputLength`, `errBlake2FInvalidFinalFlag`. revm reports any
/// precompile failure as one halt, so the text is read from the input.
/// The text of a message's halt: geth's, with the step for the halts that name it
/// ([`needs_step`]), or the blake2f precompile's own.
fn halt_status_text(reason: &HaltReason, step: Option<HaltStep>, m: &CallMsg) -> String {
    Some(reason)
        .filter(|r| {
            matches!(
                r,
                HaltReason::PrecompileError | HaltReason::PrecompileErrorWithContext(_)
            )
        })
        .and_then(|_| blake2f_text(m))
        .map_or_else(|| halt_text_at(reason, step), str::to_owned)
}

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

/// geth `core/vm/contracts.go` text of a failed modexp (0x05) frame given `gas`. geth prices
/// the input before it checks it, so lengths past the EIP-7823 limit of 1024 bytes are out of gas
/// unless the frame can pay for them; revm checks the limit first and reports a precompile error.
/// revm only refuses lengths on Osaka (over 1024) or when base or modulus does not fit a usize,
/// where every fork's price is far past any gas, so the EIP-7883 price decides on all forks.
pub(crate) fn modexp_text(input: &[u8], gas: u64) -> &'static str {
    use xone_evm::backend::primitives::U256;
    let word = |i: usize| {
        let mut b = [0u8; 32];
        if let Some(s) = input.get(i..) {
            let n = s.len().min(32);
            b[..n].copy_from_slice(&s[..n]);
        }
        U256::from_be_bytes(b)
    };
    let len = |i| u64::try_from(word(i)).unwrap_or(u64::MAX);
    let (base, exp, modl) = (len(0), len(32), len(64));
    // geth `expHead`: the exponent's first 32 bytes (at most its length), when the input has any
    let rest = input.get(96..).unwrap_or(&[]);
    let head = match usize::try_from(base) {
        Ok(b) if rest.len() > b => {
            let n = usize::try_from(exp.min(32)).unwrap_or(32);
            let mut v = [0u8; 32];
            for (k, x) in v[32 - n..].iter_mut().enumerate() {
                *x = rest.get(b + k).copied().unwrap_or(0);
            }
            U256::from_be_bytes(v)
        }
        _ => U256::ZERO,
    };
    let max_len = base.max(modl);
    let mult = if max_len <= 32 {
        U256::from(16)
    } else {
        let w = U256::from(max_len.div_ceil(8));
        w * w * U256::from(2)
    };
    let bits = u64::try_from(head.bit_len()).unwrap_or(256);
    let iters = if exp <= 32 {
        bits.saturating_sub(1)
    } else {
        16u64
            .saturating_mul(exp - 32)
            .saturating_add(bits.max(1) - 1)
    }
    .max(1);
    let price = mult.saturating_mul(U256::from(iters));
    if price.max(U256::from(500)) > U256::from(gas) {
        "out of gas"
    } else {
        "one or more of base/exponent/modulus length exceeded 1024 bytes"
    }
}

/// geth `core/vm/errors.go` text of a halt, without the detail of [`halt_text_at`].
pub(crate) use xone_evm::engine::halt_text;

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
        authorities: vec![],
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

/// Effective nonce of `m.from` after `m.overrides`, capped below `u64::MAX` so an overridden
/// `u64::MAX` nonce does not trip `NonceOverflowInTransaction` under `disable_nonce_check`.
fn caller_nonce<V: StateRead>(view: &V, m: &CallMsg) -> u64 {
    let n = m
        .overrides
        .accounts
        .get(&m.from)
        .and_then(|x| x.nonce)
        .unwrap_or_else(|| view.account(m.from).map_or(0, |a| a.nonce));
    if n == u64::MAX {
        0
    } else {
        n
    }
}

fn tx_env(
    spec: &ChainSpec,
    m: &CallMsg,
    nonce: u64,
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
            xone_evm::backend::context_interface::either::Either::Left(
                xone_evm::backend::context_interface::transaction::SignedAuthorization::new_unchecked(
                    xone_evm::backend::context_interface::transaction::Authorization {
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
        nonce,
        chain_id: (tx_type >= 1).then_some(spec.chain_id),
        access_list: list
            .iter()
            .map(
                |(address, keys)| xone_evm::backend::context::transaction::AccessListItem {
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
        let tracer = Hooked::new(AccessListTracer::new(excl.clone(), &list));
        let (res, evm) = run_msg(spec, view, header, env, &msg, tracer, true, false)
            .map_err(|e| failed(&list, e))?;
        if evm.inspector.0 == prev {
            return Ok((list, res));
        }
        prev = evm.inspector.0;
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
    let r = run_msg(
        spec,
        view,
        header,
        env,
        m,
        Hooked::new(CancelStep(cancel)),
        true,
        false,
    )
    .map(|(res, _)| res);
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
    let (res, mut evm) = run_msg(
        spec,
        view,
        header,
        env,
        m,
        Hooked::new(CancelStep(cancel)),
        true,
        false,
    )?;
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
    let mut tracer = TxTracer::new(None).with_live(hook, budget, deadline);
    // `--exec.backend evm2`: the hook runs on the neutral hooks, so on evm2
    if let Some(done) = live_on_evm2(spec, view, header, env, m, &mut tracer, |res, coinbase| {
        live_outcome(spec, m, header, res, coinbase)
    })? {
        if cancel.load(Ordering::Relaxed) {
            return Err(CallError::Aborted);
        }
        return Ok(done);
    }
    let inspect = tracer.inspects();
    let (res, mut evm) = run_msg(spec, view, header, env, m, tracer, inspect, false)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(CallError::Aborted);
    }
    let outcome = live_outcome(spec, m, header, &res, evm.ctx.block.beneficiary);
    let out = evm
        .inspector
        .live_finish(&mut evm.ctx, outcome)
        .map_err(CallError::Invalid)?;
    Ok((res, out))
}

fn msg_intrinsic(spec: &ChainSpec, header: &Header, m: &CallMsg) -> u64 {
    let slots = (m.access_list.iter()).fold(0u64, |a, (_, k)| {
        a.saturating_add(u64::try_from(k.len()).unwrap_or(0))
    });
    crate::intrinsic_of_parts(
        spec,
        header,
        &m.data,
        m.to.is_none(),
        (
            u64::try_from(m.access_list.len()).unwrap_or(u64::MAX),
            slots,
        ),
        m.value,
        m.to == Some(m.from),
    )
}

/// The transaction context of a live-traced message (JS `result(ctx, db)`).
fn live_outcome(
    spec: &ChainSpec,
    m: &CallMsg,
    header: &Header,
    res: &CallResult,
    coinbase: Address,
) -> LiveTxOutcome {
    let error = match &res.status {
        CallStatus::Success => None,
        CallStatus::Revert => Some("execution reverted".to_owned()),
        CallStatus::Halt(s) => Some(s.clone()),
    };
    LiveTxOutcome {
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
        intrinsic_gas: msg_intrinsic(spec, header, m),
        block_hash: header.hash(),
        tx_index: 0,
        tx_hash: B256::ZERO,
        coinbase,
        result: serde_json::Value::Null,
    }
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
        intrinsic_gas: msg_intrinsic(spec, header, m),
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
    let mut tracer = TxTracer::new(Some(kind));
    if let Some((r, pre)) = traced_on_evm2(spec, view, header, env, m, kind, &mut tracer)? {
        let trace = match pre {
            Some(t) => t,
            None => tracer
                .finish(m.gas, r.gas_used, r.failed(), r.output.clone())
                .ok_or_else(|| CallError::Invalid("a call trace without a frame".to_owned()))?,
        };
        return Ok((r, trace));
    }
    let inspect = tracer.inspects();
    let (res, mut evm) = run_msg(spec, view, header, env, m, tracer, inspect, false)?;
    halt_top(spec, view, header, m, &res, &mut evm)?;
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
    halt_top(spec, view, header, m, &res, &mut evm)?;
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

/// `debug_traceCall` on evm2 (`--exec.backend evm2`) when `tracer` runs on the neutral hooks: the
/// message runs as on revm ([`msg_setup`], [`tx_env`], the state overrides) with evm2's message
/// mode, `tracer` fed. `None` sends it to revm, with `tracer` untouched: another tracer, a
/// message this path does not take (an access list XDC prices apart, authorizations, moved
/// precompiles), the wide-balance guard, or evm2 refused it (revm gives the verdict and its text).
#[cfg(feature = "evm2-backend")]
fn traced_on_evm2<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    kind: TraceKind,
    tracer: &mut TxTracer,
) -> Result<Option<(CallResult, Option<TxTrace>)>, CallError> {
    use xone_evm::api::DbState;
    // the prestateTracer runs on the neutral hooks in place of `tracer`
    let prestate = match kind {
        TraceKind::Prestate(cfg) => Some(cfg),
        _ => None,
    };
    if prestate.is_none() && !tracer.neutral() {
        if crate::engine2::backend() == xone_evm::api::Engine::Evm2 {
            crate::engine2::on_revm("a traced message on revm's interpreter (XDC struct log)");
        }
        return Ok(None);
    }
    msg_on_evm2(
        spec,
        view,
        header,
        env,
        m,
        prestate.is_some(),
        tracer,
        |overlay, r, _, _, pre, _| match (pre, prestate) {
            // the earlier values from the state before the message (nothing was committed)
            (Some(p), Some(cfg)) => p
                .finish(&mut DbState(overlay), &r.diff, cfg)
                .map(Some)
                .map_err(|e| CallError::State(e.to_string())),
            _ => Ok(None),
        },
    )
}

/// A live (JS) hook's message on evm2 (`--exec.backend evm2`): the result and the hook's
/// `result(ctx, db)`, read from the message's changes over the state it ran on. `None` sends it
/// to revm, as [`traced_on_evm2`].
#[cfg(feature = "evm2-backend")]
fn live_on_evm2<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    tracer: &mut TxTracer,
    outcome: impl FnOnce(&CallResult, Address) -> LiveTxOutcome,
) -> Result<Option<(CallResult, LiveTxOutcome)>, CallError> {
    use xone_evm::api::{DbState, DiffPeek};
    if !tracer.neutral_live() {
        return Ok(None);
    }
    let got = msg_on_evm2(
        spec,
        view,
        header,
        env,
        m,
        false,
        tracer,
        |overlay, r, res, coinbase, _, tracer| {
            // evm2 names a halt its own way: the text revm gives, from the top frame's end
            let mut res = res.clone();
            if let (CallStatus::Halt(_), Some((top, step))) = (&res.status, tracer.live_top_halt())
            {
                use xone_evm::backend::interpreter::SuccessOrHalt;
                if let SuccessOrHalt::Halt(reason) = SuccessOrHalt::<HaltReason>::from(top) {
                    let step = step.filter(|_| needs_step(&reason));
                    res.status = CallStatus::Halt(halt_status_text(&reason, step, m));
                }
            }
            let o = outcome(&res, coinbase);
            let mut db = DiffPeek {
                state: DbState(overlay),
                diff: &r.diff,
            };
            let o = tracer
                .live_finish_with(&mut db, o)
                .map_err(CallError::Invalid)?;
            Ok((res, o))
        },
    )?;
    Ok(got.map(|(_, done)| done))
}

/// A message on evm2 with `tracer` (or, with `prestate`, the prestateTracer in its place); `then`
/// reads what the tracer needs of the run (its diff over the state it ran on) before the state
/// is dropped. `None` sends it to revm, with `tracer` untouched: a message this path does not take
/// (an access list XDC prices apart, authorizations, moved precompiles), the wide-balance guard,
/// or evm2 refused it (revm gives the verdict and its text).
#[cfg(feature = "evm2-backend")]
#[allow(clippy::too_many_arguments)]
fn msg_on_evm2<V: StateRead, E: Env, R>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    m: &CallMsg,
    prestate: bool,
    tracer: &mut TxTracer,
    then: impl FnOnce(
        &mut Overlay<'_, V, E>,
        &xone_evm::api::BlockTxRun,
        &CallResult,
        Address,
        Option<crate::prestate::PrestateTracer>,
        &mut TxTracer,
    ) -> Result<R, CallError>,
) -> Result<Option<(CallResult, R)>, CallError> {
    use crate::engine2::on_revm;
    use xone_evm::api::{self, DbState, Engine, ExecError};
    if crate::engine2::backend() != Engine::Evm2 {
        return Ok(None);
    }
    let s = msg_setup(spec, view, header, m)?;
    if CALL_MEMORY_LIMIT.load(Ordering::Relaxed) > 0 {
        // the memory cap is enforced on revm only
        on_revm("a traced message under --rpc.evm-memory-limit");
        return Ok(None);
    }
    if s.r.proof_frames {
        // the EIP-8141 claim-only verifier addresses are a revm handler rule; evm2 has none
        on_revm("a traced message under proofFramesTime");
        return Ok(None);
    }
    if s.list_gas > 0
        || s.m.pq.is_some()
        || !s.m.authorizations.is_empty()
        || !crate::simulate::sim_precompile_moves(spec.ethereum_rules, &s.m.overrides).is_empty()
    {
        on_revm("a traced message evm2 does not take here (list priced apart, a type 0x50, authorizations, moved precompiles)");
        return Ok(None);
    }
    let mut overlay = Overlay::new(view, env);
    overlay.hash_limit = header.number;
    overlay.pre_prague =
        !s.r.spec_id
            .is_enabled_in(xone_evm::backend::primitives::hardfork::SpecId::PRAGUE);
    s.m.overrides.apply(&mut overlay)?;
    let mut block = s.block;
    // geth `applyMessage`: "Lower the basefee to 0 to avoid breaking EVM invariants"
    if s.price.is_zero() && s.header_fee {
        block.base_fee = Some(0);
    }
    let t = tx_env(
        spec,
        &s.m,
        caller_nonce(view, &s.m),
        s.header.base_fee.filter(|_| s.header_fee),
        s.acl,
    )?;
    let input = input_of(t);
    // the accounts above 2^256; an overridden balance replaces the true balance
    let wide = env
        .wide_balances()
        .into_iter()
        .filter(|(a, w)| {
            w.is_wide()
                && s.m
                    .overrides
                    .accounts
                    .get(a)
                    .is_none_or(|x| x.balance.is_none())
        })
        .map(|(a, _)| a)
        .collect();
    let mut pre =
        prestate.then(|| crate::prestate::PrestateTracer::new(&input, block.beneficiary, &s.r));
    if pre.is_none() {
        tracer.live_rules(&s.r);
    }
    let run = match pre.as_mut() {
        Some(p) => api::evm2_call_tx(
            DbState(&mut overlay),
            spec,
            s.r,
            &block,
            s.owner,
            &wide,
            &input,
            Some(p),
        ),
        None => api::evm2_call_tx(
            DbState(&mut overlay),
            spec,
            s.r,
            &block,
            s.owner,
            &wide,
            &input,
            Some(&mut *tracer),
        ),
    };
    Ok(match run {
        // a halt carries evm2's name for it, not revm's text: `debug_traceCall` reads only the
        // trace, whose frames name the error
        Ok(Ok(r)) => {
            crate::engine2::on_evm2();
            let res = CallResult {
                output: if r.halt.is_some() {
                    Bytes::new()
                } else {
                    r.output.clone()
                },
                gas_used: r.result.gas_used,
                max_used: r.total_gas_spent,
                status: match &r.halt {
                    Some(h) => CallStatus::Halt(h.clone()),
                    None if r.result.success => CallStatus::Success,
                    None => CallStatus::Revert,
                },
                logs: r.result.logs.clone(),
            };
            let extra = then(&mut overlay, &r, &res, block.beneficiary, pre, tracer)?;
            Some((res, extra))
        }
        Ok(Err(_)) => {
            on_revm("a traced message flagged by the wide-balance guard");
            None
        }
        Err(ExecError::Database(e)) => return Err(CallError::State(e.to_string())),
        Err(_) => {
            on_revm("a traced message evm2 refused; revm gives the verdict");
            None
        }
    })
}

/// Without the evm2 backend every message runs on revm.
#[cfg(not(feature = "evm2-backend"))]
fn live_on_evm2<V: StateRead, E: Env>(
    _: &ChainSpec,
    _: &V,
    _: &Header,
    _: &E,
    _: &CallMsg,
    _: &mut TxTracer,
    _: impl FnOnce(&CallResult, Address) -> LiveTxOutcome,
) -> Result<Option<(CallResult, LiveTxOutcome)>, CallError> {
    Ok(None)
}

/// Without the evm2 backend every message runs on revm.
#[cfg(not(feature = "evm2-backend"))]
fn traced_on_evm2<V: StateRead, E: Env>(
    _: &ChainSpec,
    _: &V,
    _: &Header,
    _: &E,
    _: &CallMsg,
    _: TraceKind,
    _: &mut TxTracer,
) -> Result<Option<(CallResult, Option<TxTrace>)>, CallError> {
    Ok(None)
}

/// The neutral input of a message's revm environment. An EIP-7702 authorization keeps only its
/// tuple (the authority is left zero): the input serves the evm2 run, which takes no
/// authorizations here, and the top-frame synthesis, which reads only their count.
pub(crate) fn input_of(t: TxEnv) -> xone_evm::api::TxInput {
    use xone_evm::backend::context_interface::either::Either;
    xone_evm::api::TxInput {
        ty: t.tx_type,
        caller: t.caller,
        to: t.kind.to().copied(),
        value: t.value,
        data: t.data,
        nonce: t.nonce,
        gas_limit: t.gas_limit,
        gas_price: t.gas_price,
        priority_fee: t.gas_priority_fee,
        chain_id: t.chain_id,
        access_list: t
            .access_list
            .iter()
            .map(|i| (i.address, i.storage_keys.clone()))
            .collect(),
        authorizations: t
            .authorization_list
            .iter()
            .map(|a| {
                let (chain_id, address, nonce) = match a {
                    Either::Left(s) => (s.chain_id, s.address, s.nonce),
                    Either::Right(r) => (*r.chain_id(), *r.address(), r.nonce()),
                };
                xone_evm::api::Auth {
                    chain_id,
                    address,
                    nonce,
                    authority: Some(Address::ZERO),
                }
            })
            .collect(),
        token_fee: None,
        blob_hashes: t.blob_hashes,
        max_fee_per_blob_gas: t.max_fee_per_blob_gas,
    }
}

/// geth `haltTopFrame` on the revm call path: a halted message that entered no frame still
/// reports its top frame ([`TxTracer::halt_top_frame`]).
fn halt_top<'a, V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    m: &CallMsg,
    res: &CallResult,
    evm: &mut MsgEvm<'a, V, E, TxTracer>,
) -> Result<(), CallError> {
    use xone_evm::backend::context_interface::Cfg;
    if matches!(res.status, CallStatus::Halt(_)) {
        let r = msg_setup(spec, view, header, m)?.r;
        let cap = evm.ctx.cfg.tx_gas_limit_cap();
        let input = input_of(evm.ctx.tx.clone());
        evm.inspector.halt_top_frame(&r, cap, &input);
    }
    Ok(())
}

/// What a message runs under (geth `NewEVMBlockContext`, `BlockOverrides.Apply`, `preCheck`), the
/// same for either engine.
struct MsgSetup {
    r: XdcRules,
    /// The header with the block overrides applied.
    header: Header,
    block: XdcBlock,
    owner: Option<Address>,
    price: U256,
    header_fee: bool,
    /// The price of an access list XDC charges where revm does not (held out of the gas).
    list_gas: u64,
    given_gas: u64,
    acl: bool,
    /// The message, its gas lowered by `list_gas`.
    m: CallMsg,
}

fn msg_setup<V: StateRead>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    m: &CallMsg,
) -> Result<MsgSetup, CallError> {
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
    let header = Header {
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
    let list_gas = if berlin && r.spec_id < xone_evm::backend::primitives::hardfork::SpecId::BERLIN
    {
        m.access_list
            .iter()
            .map(|(_, k)| u64::try_from(k.len()).map_or(u64::MAX, |n| n.saturating_mul(1900)))
            .fold(0u64, |t, k| t.saturating_add(2400).saturating_add(k))
    } else {
        0
    };
    let given_gas = m.gas;
    let m = if list_gas > 0 {
        CallMsg {
            gas: m.gas.saturating_sub(list_gas),
            access_list: vec![],
            ..m.clone()
        }
    } else {
        m.clone()
    };
    Ok(MsgSetup {
        r,
        header,
        block,
        owner,
        price,
        header_fee,
        list_gas,
        given_gas,
        acl: berlin,
        m,
    })
}

/// The PQ intrinsic gas of message `m` as a type `0x50` ([`PqCall`]) under the rules `r` of its
/// block, with the sender's nonce of `view`, the gas limit `gas` and the registry of `view`.
#[cfg(feature = "pq-devnet")]
fn pq_call_gas<V: StateRead>(
    spec: &ChainSpec,
    view: &V,
    r: &XdcRules,
    m: &CallMsg,
    pq: PqCall,
    gas: u64,
) -> Result<(u64, u64), CallError> {
    use xone_primitives::pq_tx::{PqAccessItem, PqTx, PQ_REGISTRY_ADDRESS};
    let t = PqTx {
        chain_id: spec.chain_id,
        nonce: view.account(m.from).map_or(0, |a| a.nonce),
        max_priority_fee: m.max_priority_fee.unwrap_or(U256::ZERO),
        max_fee: m.max_fee.or(m.gas_price).unwrap_or(U256::ZERO),
        gas,
        to: m.to.map_or(TxKind::Create, TxKind::Call),
        value: m.value,
        data: m.data.clone(),
        access_list: m
            .access_list
            .iter()
            .map(|(address, keys)| PqAccessItem {
                address: *address,
                keys: keys.clone(),
            })
            .collect(),
        mode: pq.mode,
        pq_alg: pq.pq_alg,
        pq_public_key: Bytes::new(),
        auth: Bytes::new(),
    };
    crate::pq_devnet::message_gas(t, m.from, r, |s| view.storage(PQ_REGISTRY_ADDRESS, s))
        .map(|g| (g.regular, g.state))
        .map_err(CallError::Invalid)
}

/// Without the `pq-devnet` feature a type `0x50` message is refused, as its transaction is.
#[cfg(not(feature = "pq-devnet"))]
fn pq_call_gas<V: StateRead>(
    _: &ChainSpec,
    _: &V,
    _: &XdcRules,
    _: &CallMsg,
    _: PqCall,
    _: u64,
) -> Result<(u64, u64), CallError> {
    Err(CallError::Invalid(
        "transaction type not supported: type 0x50 is not built into this node".to_owned(),
    ))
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
    let MsgSetup {
        r,
        header,
        block,
        owner,
        price,
        header_fee,
        list_gas,
        given_gas,
        acl,
        m,
    } = msg_setup(spec, view, header, m)?;
    let header = &header;
    let m = &m;
    let mut overlay = Overlay::new(view, env);
    overlay.hash_limit = given.number;
    overlay.pre_prague = !r
        .spec_id
        .is_enabled_in(xone_evm::backend::primitives::hardfork::SpecId::PRAGUE);
    m.overrides.apply(&mut overlay)?;
    // regular and state part, as the block splits them (from Amsterdam the registry words are
    // state gas)
    let (pq_gas, pq_state_gas) = match m.pq {
        Some(pq) => pq_call_gas(spec, view, &r, m, pq, given_gas)?,
        None => (0, 0),
    };
    let mut evm = build_evm_inspected(overlay, spec, r, &block, owner, insp);
    evm.ctx.chain.pq_gas = pq_gas;
    evm.ctx.chain.pq_state_gas = pq_state_gas;
    // geth `StateOverride.Apply` on the precompile set: an overridden precompile address stops
    // being a precompile, `movePrecompileToAddress` moves it (Ethereum rules; XDC keeps only explicit moves)
    let moves = crate::simulate::sim_precompile_moves(spec.ethereum_rules, &m.overrides);
    if !moves.is_empty() {
        evm.precompiles.apply_moves(&moves);
    }
    let mem_cap = CALL_MEMORY_LIMIT.load(Ordering::Relaxed);
    if mem_cap > 0 {
        evm.ctx.cfg.memory_limit = mem_cap;
    }
    // geth `SkipNonceChecks`, `SkipTransactionChecks`, the caller's gas pool instead of the
    // block's, `SkipExecutionGasCapCheck` (EIP-7825 only: from EIP-8037 the cap splits the gas).
    evm.ctx.cfg.disable_nonce_check = true;
    evm.ctx.cfg.disable_eip3607 = true;
    evm.ctx.cfg.disable_block_gas_limit = true;
    if !xone_evm::backend::context_interface::Cfg::is_amsterdam_eip8037_enabled(&evm.ctx.cfg) {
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
        caller_nonce(view, m),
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
                let hooks = xone_evm::hooks::Hooked::new(LastStep::default());
                let (_, e) = run_msg(spec, view, given, env, m, hooks, true, true)?;
                e.inspector.0 .0
            } else {
                None
            };
            CallResult {
                output: Bytes::new(),
                gas_used: gas.tx_gas_used() + list_gas,
                max_used: gas.total_gas_spent() + list_gas,
                status: CallStatus::Halt(halt_status_text(&reason, step, m)),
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

/// The estimator's first upper bound (geth `gasestimator.Estimate`, XDPoSChain #3136): the
/// caller's gas, else the block's; EIP-7825's cap on Osaka-only heads, none from Amsterdam.
fn estimate_upper_bound(spec: &ChainSpec, header: &Header, m: &CallMsg) -> u64 {
    let hi = if m.gas >= TX_GAS {
        m.gas
    } else {
        header.gas_limit
    };
    if spec.is_osaka_at(header.number, header.timestamp)
        && !spec.is_amsterdam_at(header.number, header.timestamp)
    {
        return hi.min(1 << 24);
    }
    hi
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

/// The most the PQ verify gas of a type `0x50` message changes with its gas limit: the RLP of a
/// `u64` is 1 to 9 bytes, so `M'` changes by at most 8 bytes, one 32-byte word at 6 gas
/// (`xone_evm::precompiles::pq_devnet_verify_gas`).
const PQ_GAS_FIELD_SLACK: u64 = 6;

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
    let mut hi = estimate_upper_bound(spec, header, m);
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
                .is_none_or(|a| a.code_hash == xone_evm::backend::primitives::KECCAK_EMPTY);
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
    // the verify gas of a type 0x50 message grows with the length of its own gas field: the gas
    // used at the upper bound can be one 32-byte word of `M'` (6 gas) above the answer
    let pq_slack = if m.pq.is_some() {
        PQ_GAS_FIELD_SLACK
    } else {
        0
    };
    let mut lo = res.gas_used.saturating_sub(1 + pq_slack);
    let optimistic = (res.max_used + CALL_STIPEND) * 64 / 63;
    if optimistic > lo && optimistic < hi {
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

    /// XDPoSChain #3136 `TestEstimateGasCapAcrossAmsterdam`: the first bound is EIP-7825's 2^24 on
    /// an Osaka-only head and the caller's own gas from Amsterdam.
    #[test]
    fn estimate_upper_bound_drops_the_7825_cap_from_amsterdam() {
        let mut spec = xone_chainspec::apothem();
        spec.osaka = xone_chainspec::ForkBlock::At(5);
        spec.amsterdam = xone_chainspec::ForkBlock::At(10);
        let m = CallMsg {
            gas: (1 << 24) + 100_000,
            ..CallMsg::default()
        };
        let at = |number| Header {
            number,
            ..Header::default()
        };
        assert_eq!(estimate_upper_bound(&spec, &at(5), &m), 1 << 24);
        assert_eq!(estimate_upper_bound(&spec, &at(10), &m), m.gas);
    }

    /// The live tracer's `intrinsic_gas` of a call counts the calldata, not a flat 21,000.
    #[test]
    fn live_tracer_intrinsic_gas_counts_calldata() {
        let spec = xone_chainspec::apothem();
        let h = Header::default();
        let m = CallMsg {
            to: Some(Address::with_last_byte(2)),
            data: vec![1u8, 0].into(),
            ..CallMsg::default()
        };
        let res = CallResult {
            output: Bytes::new(),
            gas_used: 0,
            max_used: 0,
            status: CallStatus::Success,
            logs: vec![],
        };
        let of = |m: &CallMsg| live_outcome(&spec, m, &h, &res, Address::ZERO).intrinsic_gas;
        assert!(of(&m) > 21_000);
        let empty = CallMsg {
            data: Bytes::new(),
            ..m
        };
        assert_eq!(of(&empty), 21_000);
    }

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
    use xone_primitives::WideBalance;
    use xone_state::Account;

    const STORE: Address = address!("00000000000000000000000000000000000000aa");
    const REVERT: Address = address!("00000000000000000000000000000000000000bb");
    const RICH: Address = address!("00000000000000000000000000000000000000cc");

    use crate::test_env::MemEnv as Mem;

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
    fn a_modexp_past_the_length_limit_is_out_of_gas_unless_it_is_paid_for() {
        let head = |b: u64, e: u64, m: u64| {
            let mut v = vec![0u8; 96];
            v[24..32].copy_from_slice(&b.to_be_bytes());
            v[56..64].copy_from_slice(&e.to_be_bytes());
            v[88..96].copy_from_slice(&m.to_be_bytes());
            v
        };
        let mut huge = vec![0u8; 96];
        huge[32..64].fill(0xff);
        assert_eq!(modexp_text(&huge, 2_000_000), "out of gas");
        assert_eq!(
            modexp_text(&head(0, 4_294_967_296, 1), 2_000_000),
            "out of gas"
        );
        // 1025-byte base, 1-byte zero exponent: 2 * 129^2 = 33,282 gas
        let limit = "one or more of base/exponent/modulus length exceeded 1024 bytes";
        assert_eq!(modexp_text(&head(1025, 1, 1), 33_282), limit);
        assert_eq!(modexp_text(&head(1025, 1, 1), 33_281), "out of gas");
    }

    #[test]
    fn a_short_stack_is_the_error_before_a_write_in_a_static_call() {
        let h = HaltReason::StateChangeDuringStaticCall;
        assert_eq!(
            halt_text_at(&h, Some((0x5d, 1, 2))),
            "stack underflow (1 <=> 2)"
        );
        assert_eq!(halt_text_at(&h, Some((0x5d, 2, 2))), "write protection");
        // DUPN with immediate 0 needs 145 items (EIP-8024 decodeSingle)
        let h = HaltReason::StackOverflow;
        assert_eq!(
            halt_text_at(&h, Some((0xe6, 16, 145))),
            "stack underflow (16 <=> 145)"
        );
    }

    #[test]
    fn a_halt_names_the_opcode_and_stack_depth_as_geth() {
        let (spec, mut m, h) = setup();
        let mut overflow = vec![0x30u8; 1025]; // ADDRESS 1025 times
        overflow.push(0x00);
        let cases: [(&[u8], &str); 6] = [
            (&[0xfe], "invalid opcode: INVALID"),
            (&[0xef], "invalid opcode: opcode 0xef not defined"),
            (&[0x60, 0x01, 0x01], "stack underflow (1 <=> 2)"),
            (&overflow, "stack limit reached 1024 (1023)"),
            // DUP9 and SWAP3 that find too few items (revm halts both as an overflow)
            (&[0x60, 0x01, 0x88], "stack underflow (1 <=> 9)"),
            (&[0x60, 0x01, 0x60, 0x01, 0x92], "stack underflow (2 <=> 4)"),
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

    /// A halted child reports gasUsed equal to the gas given to that frame
    /// (execution-apis callTracer, as Hive checks), not the leftover gas.
    #[test]
    fn call_tracer_halted_child_uses_all_its_gas() {
        let (spec, mut m, h) = setup();
        let child = Address::with_last_byte(0xe1);
        let parent = Address::with_last_byte(0xe0);
        // INVALID: an exceptional halt, not a REVERT
        m.contract(child, &[0xfe]);
        // CALL(0x4000, child, 0, 0, 0, 0, 0); STOP
        let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        code.extend_from_slice(child.as_slice());
        code.extend_from_slice(&[0x61, 0x40, 0x00, 0xf1, 0x00]);
        m.contract(parent, &code);
        let kind = TraceKind::Call {
            only_top_call: false,
            with_log: false,
        };
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
        let TxTrace::Call(f) = t else {
            panic!("not a call trace")
        };
        assert_eq!(f.calls.len(), 1, "one child CALL");
        let c = &f.calls[0];
        assert_eq!(c.kind, "CALL");
        assert_eq!(c.to, Some(child));
        assert_eq!(c.error.as_deref(), Some("invalid opcode: INVALID"));
        assert_eq!(
            c.gas_used, c.gas,
            "halted child gasUsed must be the gas given to the frame, not leftover"
        );
        assert!(c.gas > 0);
    }

    /// A value CALL the caller cannot fund fails before any code runs; geth
    /// reports gasUsed 0 for that frame, so the halt override must not apply.
    #[test]
    fn call_tracer_unfunded_child_uses_no_gas() {
        let (spec, mut m, h) = setup();
        let child = Address::with_last_byte(0xe3);
        let parent = Address::with_last_byte(0xe2);
        m.contract(child, &[0x00]);
        // CALL(0x4000, child, value 1, 0, 0, 0, 0); STOP (parent has no balance)
        let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 1, 0x73];
        code.extend_from_slice(child.as_slice());
        code.extend_from_slice(&[0x61, 0x40, 0x00, 0xf1, 0x00]);
        m.contract(parent, &code);
        let kind = TraceKind::Call {
            only_top_call: false,
            with_log: false,
        };
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
        let TxTrace::Call(f) = t else {
            panic!("not a call trace")
        };
        let c = &f.calls[0];
        assert_eq!(
            c.error.as_deref(),
            Some("insufficient balance for transfer")
        );
        assert_eq!(c.gas_used, 0);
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

    /// The step that halts a child frame is the frame's last one: it carries the error, a
    /// `gasCost` of 0 and no `storage`; the steps before it and the parent's call step keep
    /// their cost and have no error (execution-apis `debug_traceCall` halt fixtures). This is the
    /// Ethereum rules, the default config; the XDC rules are pinned below.
    #[test]
    fn struct_logger_halting_step_has_error_zero_cost_no_storage() {
        let (spec, mut m, h) = setup();
        let parent = Address::with_last_byte(0xf0);
        let cases: [(&[u8], &str); 4] = [
            // PUSH1 1; PUSH1 0; SSTORE with less gas than a fresh slot costs
            (&[0x60, 1, 0x60, 0, 0x55], "out of gas"),
            // PUSH1 1; JUMP to a byte that is not a JUMPDEST
            (&[0x60, 1, 0x56], "invalid jump destination"),
            // 0xfe
            (&[0xfe], "invalid opcode: INVALID"),
            // ADD on an empty stack
            (&[0x01], "stack underflow (0 <=> 2)"),
        ];
        for ((code, want), b) in cases.into_iter().zip(0xe0u8..) {
            let child = Address::with_last_byte(b);
            m.contract(child, code);
            // CALL(0x4000, child, 0, 0, 0, 0, 0); POP; STOP
            let mut caller = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
            caller.extend_from_slice(child.as_slice());
            caller.extend_from_slice(&[0x61, 0x40, 0x00, 0xf1, 0x50, 0x00]);
            m.contract(parent, &caller);
            let kind = TraceKind::Struct(crate::trace::StructConfig::default());
            let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
            let TxTrace::Struct(r) = t else {
                panic!("not a struct trace")
            };
            let child_steps: Vec<_> = r.logs.iter().filter(|l| l.depth == 2).collect();
            let (last, before) = child_steps.split_last().unwrap();
            assert_eq!(last.error.as_deref(), Some(want), "code {code:02x?}");
            assert_eq!(last.gas_cost, 0, "code {code:02x?}");
            // vmTrace cost: the static cost for an invalid jump (JUMP = 8); a fresh slot's cost
            // (SSTORE_SET, no cold charge before Berlin) for the SSTORE; 0 for the other halts
            let req = match code.last() {
                Some(0x56) => 8,
                Some(0x55) => 20_000,
                _ => 0,
            };
            assert_eq!(last.required_cost, req, "code {code:02x?}");
            assert!(last.storage.is_none(), "code {code:02x?}");
            assert!(before
                .iter()
                .all(|l| l.error.is_none() && l.gas_cost == 3 && l.storage.is_none()));
            // the parent's CALL step is not the failing step
            let call = r.logs.iter().find(|l| l.op == 0xf1).unwrap();
            assert!(call.error.is_none() && call.depth == 1);
        }
    }

    /// XDC rules (XDPoSChain `core/vm/logger.go`): of the halts of a child frame only a stack
    /// underflow, a stack overflow or out of gas mark the step; it keeps its `gasCost` (the cost
    /// the op needed for out of gas) and its `storage`. An invalid or undefined opcode, an
    /// invalid jump and a write in a static call leave the step as logged: no error.
    #[test]
    fn struct_logger_xdc_marks_only_pre_step_faults_and_keeps_gas_cost() {
        let (spec, mut m, h) = setup();
        let parent = Address::with_last_byte(0xf0);
        // code, the error of the halting step, its gasCost
        let cases: [(&[u8], Option<&str>, u64); 6] = [
            // 0xfe: INVALID is logged, then fails: no error, cost 0
            (&[0xfe], None, 0),
            // 0x0c is not an opcode
            (&[0x0c], None, 0),
            // PUSH1 1; JUMP to a byte that is not a JUMPDEST: the logged JUMP keeps its cost 8
            (&[0x60, 1, 0x56], None, 8),
            // PUSH1 1; ADD with one item: the cost of ADD stays 3
            (&[0x60, 1, 0x01], Some("stack underflow (1 <=> 2)"), 3),
            // ADD on an empty stack
            (&[0x01], Some("stack underflow (0 <=> 2)"), 3),
            // PUSH1 1; PUSH1 0; SSTORE with less gas than a fresh slot costs: the attempted cost
            (&[0x60, 1, 0x60, 0, 0x55], Some("out of gas"), 20_000),
        ];
        for ((code, want, cost), b) in cases.into_iter().zip(0xe0u8..) {
            let child = Address::with_last_byte(b);
            m.contract(child, code);
            // CALL(0x4000, child, 0, 0, 0, 0, 0); POP; STOP
            let mut caller = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
            caller.extend_from_slice(child.as_slice());
            caller.extend_from_slice(&[0x61, 0x40, 0x00, 0xf1, 0x50, 0x00]);
            m.contract(parent, &caller);
            let kind = TraceKind::Struct(crate::trace::StructConfig {
                xdc_fault_marking: true,
                ..crate::trace::StructConfig::default()
            });
            let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
            let TxTrace::Struct(r) = t else {
                panic!("not a struct trace")
            };
            let child_steps: Vec<_> = r.logs.iter().filter(|l| l.depth == 2).collect();
            let (last, before) = child_steps.split_last().unwrap();
            assert_eq!(last.error.as_deref(), want, "code {code:02x?}");
            assert_eq!(last.gas_cost, cost, "code {code:02x?}");
            if code.last() == Some(&0x55) {
                let slot = BTreeMap::from([(B256::ZERO, B256::from(U256::from(1u64)))]);
                assert_eq!(last.storage.as_ref(), Some(&slot), "code {code:02x?}");
            }
            assert!(before
                .iter()
                .all(|l| l.error.is_none() && l.gas_cost == 3 && l.storage.is_none()));
        }
    }

    /// vmTrace `cost` of an op that ran out of gas is the gas the op needed, static and dynamic
    /// (memory expansion, EXP bytes, cold access, SSTORE, hash and log words, call and create
    /// costs), while `gasCost` stays 0.
    #[test]
    fn struct_logger_out_of_gas_step_reports_the_needed_cost() {
        let (spec, mut m, mut h) = setup();
        // Berlin rules: cold access costs apply
        if let xone_chainspec::ForkBlock::At(n) = spec.eip1559 {
            h.number = n;
        }
        let parent = Address::with_last_byte(0xf0);
        let who = [0xaau8; 20];
        let push = |v: &[u8]| {
            let mut c = vec![0x5f + u8::try_from(v.len()).unwrap()];
            c.extend_from_slice(v);
            c
        };
        let cat = |parts: &[Vec<u8>]| parts.concat();
        // MSTORE at 0x100000: 3 + 3 per word + words^2 / 512 over 32769 words
        let w = 0x10_0020u64 / 32;
        let mstore = 3 + 3 * w + w * w / 512;
        // (what it tests, code, gas the child has, cost the last op needs)
        let cases: Vec<(&str, Vec<u8>, u16, u64)> = vec![
            ("static", cat(&[push(&[1]), push(&[1]), vec![0x01]]), 7, 3),
            (
                "memory",
                cat(&[push(&[1]), push(&[0x10, 0, 0]), vec![0x52]]),
                5000,
                mstore,
            ),
            (
                "exp",
                cat(&[push(&[0xff; 32]), push(&[2]), vec![0x0a]]),
                100,
                10 + 50 * 32,
            ),
            ("cold sload", cat(&[push(&[0]), vec![0x54]]), 50, 2100),
            (
                "sstore",
                cat(&[push(&[1]), push(&[0]), vec![0x55]]),
                16_000,
                22_100,
            ),
            ("cold balance", cat(&[push(&who), vec![0x31]]), 50, 2600),
            (
                "keccak",
                cat(&[push(&[0x10, 0]), push(&[0]), vec![0x20]]),
                100,
                // 30 + 6 per word of 128, + memory for 128 words
                30 + 6 * 128 + 3 * 128 + 128 * 128 / 512,
            ),
            (
                "log",
                cat(&[push(&[0x40]), push(&[0]), vec![0xa0]]),
                100,
                // 375 + 8 per byte of 64, + memory for 2 words
                375 + 8 * 64 + 6,
            ),
            (
                "call",
                cat(&[
                    push(&[0]),
                    push(&[0]),
                    push(&[0]),
                    push(&[0]),
                    push(&[0]),
                    push(&who),
                    push(&[0xff, 0xff]),
                    vec![0xf1],
                ]),
                1000,
                // 2600 cold (warm 100 + 2500) + the 0xffff gas asked for (nothing is left to cap it)
                2600 + 0xffff,
            ),
            (
                "create",
                cat(&[push(&[0]), push(&[0]), push(&[0]), vec![0xf0]]),
                100,
                32_000,
            ),
            (
                "selfdestruct",
                cat(&[push(&who), vec![0xff]]),
                100,
                5000 + 2600,
            ),
        ];
        for ((name, code, gas, want), b) in cases.into_iter().zip(0xe0u8..) {
            let child = Address::with_last_byte(b);
            m.contract(child, &code);
            // CALL(gas, child, 0, 0, 0, 0, 0); POP; STOP
            let mut caller = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
            caller.extend_from_slice(child.as_slice());
            caller.extend_from_slice(&[0x61]);
            caller.extend_from_slice(&gas.to_be_bytes());
            caller.extend_from_slice(&[0xf1, 0x50, 0x00]);
            m.contract(parent, &caller);
            let kind = TraceKind::Struct(crate::trace::StructConfig::default());
            let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
            let TxTrace::Struct(r) = t else {
                panic!("not a struct trace")
            };
            let last = r.logs.iter().rfind(|l| l.depth == 2).unwrap();
            assert_eq!(last.error.as_deref(), Some("out of gas"), "{name}");
            assert_eq!(last.gas_cost, 0, "{name}");
            assert_eq!(last.required_cost, want, "{name}");
        }
    }

    /// an out-of-gas op's cost counts what the journal has not loaded: precompile and
    /// access-list targets are warm, an SSTORE over a live database slot is priced from that
    /// value, and a value CALL to an account not in the state pays the new-account cost.
    #[test]
    fn struct_logger_out_of_gas_cost_reads_warm_set_and_database() {
        let (spec, mut m, mut h) = setup();
        if let xone_chainspec::ForkBlock::At(n) = spec.eip1559 {
            h.number = n;
        }
        let parent = Address::with_last_byte(0xf0);
        let who = [0xaau8; 20];
        let fresh = [0xbbu8; 20];
        let push = |v: &[u8]| {
            let mut c = vec![0x5f + u8::try_from(v.len()).unwrap()];
            c.extend_from_slice(v);
            c
        };
        let z = push(&[0]);
        let sc = |to: &[u8], value: &[u8], op: u8| {
            [
                z.clone(),
                z.clone(),
                z.clone(),
                z.clone(),
                push(value),
                push(to),
                push(&[0xff, 0xff]),
                vec![op],
            ]
            .concat()
        };
        let sstore = [push(&[1]), z.clone(), vec![0x55]].concat();
        let sload = [z.clone(), vec![0x54]].concat();
        let balance = [push(&who), vec![0x31]].concat();
        let staticcall = [
            z.clone(),
            z.clone(),
            z.clone(),
            z.clone(),
            push(&[1]),
            push(&[0xff, 0xff]),
            vec![0xfa],
        ]
        .concat();
        let call = sc(&fresh, &[1], 0xf1);
        // (what it tests, code, gas the child has, access list, cost the last op needs)
        let cases: Vec<(&str, Vec<u8>, u16, bool, u64)> = vec![
            ("precompile", staticcall, 50, false, 100 + 0xffff),
            ("access-list address", balance, 50, true, 100),
            ("access-list slot", sload, 50, true, 100),
            ("sstore over a live slot", sstore, 3000, false, 5000),
            (
                "value call to a new account",
                call,
                1000,
                false,
                2600 + 9000 + 25_000 + 0xffff,
            ),
        ];
        for ((name, code, gas, acl, want), b) in cases.into_iter().zip(0xd0u8..) {
            let child = Address::with_last_byte(b);
            m.contract(child, &code);
            m.slots.insert((child, B256::ZERO), U256::from(7));
            let mut caller = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
            caller.extend_from_slice(child.as_slice());
            caller.extend_from_slice(&[0x61]);
            caller.extend_from_slice(&gas.to_be_bytes());
            caller.extend_from_slice(&[0xf1, 0x50, 0x00]);
            m.contract(parent, &caller);
            let access_list = if acl {
                vec![(Address::from(who), vec![]), (child, vec![B256::ZERO])]
            } else {
                vec![]
            };
            let msg = CallMsg {
                access_list,
                ..msg(parent)
            };
            let kind = TraceKind::Struct(crate::trace::StructConfig::default());
            let (_, t) = call_traced(&spec, &m, &h, &m, &msg, kind).unwrap();
            let TxTrace::Struct(r) = t else {
                panic!("not a struct trace")
            };
            let last = r.logs.iter().rfind(|l| l.depth == 2).unwrap();
            assert_eq!(last.error.as_deref(), Some("out of gas"), "{name}");
            assert_eq!(last.required_cost, want, "{name}");
        }
    }

    /// An out-of-gas op's required cost is not saturated, and an op stopped
    /// before it is priced (EIP-2200 sentry) is not given the full SSTORE cost.
    #[test]
    fn oog_required_cost_not_saturated_nor_priced_past_sentry() {
        let (spec, mut m, mut h) = setup();
        if let xone_chainspec::ForkBlock::At(n) = spec.eip1559 {
            h.number = n;
        }
        let parent = Address::with_last_byte(0xf0);
        let cases: Vec<(&str, Vec<u8>, u16, u64)> = vec![
            (
                "mstore 2^40",
                vec![0x60, 1, 0x65, 1, 0, 0, 0, 0, 0, 0x52],
                5000,
                2_305_843_112_427_126_790,
            ),
            ("sstore sentry", vec![0x60, 1, 0x60, 0, 0x55], 2000, 0),
        ];
        for ((name, code, gas, want), b) in cases.into_iter().zip(0xe0u8..) {
            let child = Address::with_last_byte(b);
            m.contract(child, &code);
            let mut caller = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
            caller.extend_from_slice(child.as_slice());
            caller.push(0x61);
            caller.extend_from_slice(&gas.to_be_bytes());
            caller.extend_from_slice(&[0xf1, 0x50, 0x00]);
            m.contract(parent, &caller);
            let kind = TraceKind::Struct(crate::trace::StructConfig::default());
            let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
            let TxTrace::Struct(r) = t else {
                panic!("not a struct trace")
            };
            let last = r.logs.iter().rfind(|l| l.depth == 2).unwrap();
            assert_eq!(last.error.as_deref(), Some("out of gas"), "{name}");
            assert_eq!(last.required_cost, want, "{name}");
        }
    }

    /// A halted SLOAD leaves no slot in the logger's running storage.
    #[test]
    fn struct_logger_halted_sload_is_dropped_from_later_storage() {
        let (spec, mut m, h) = setup();
        let (parent, child) = (Address::with_last_byte(0xf3), Address::with_last_byte(0xea));
        m.contract(child, &[0x60, 7, 0x54]);
        let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        code.extend_from_slice(child.as_slice());
        code.extend_from_slice(&[0x61, 0x00, 0x10, 0xf4, 0x50, 0x60, 1, 0x60, 1, 0x55, 0x00]);
        m.contract(parent, &code);
        let logs = struct_trace(&m, &h, &spec, parent);
        let halted = logs
            .iter()
            .find(|l| l.depth == 2 && l.op == 0x54)
            .expect("child SLOAD step");
        let later = logs
            .iter()
            .find(|l| l.depth == 1 && l.op == 0x55)
            .expect("parent SSTORE step");
        let slots: Vec<_> = later.storage.as_ref().unwrap().iter().collect();
        assert_eq!(halted.error.as_deref(), Some("out of gas"));
        assert_eq!(
            slots.len(),
            1,
            "a halted SLOAD left a slot in the running storage: {slots:?}"
        );
    }

    /// XDC logger (no `err` guard): the halted SLOAD keeps its slot in the running storage,
    /// valued from state (zero here), so the parent's SSTORE later shows both slots.
    #[test]
    fn struct_logger_xdc_halted_sload_keeps_its_slot() {
        let (spec, mut m, h) = setup();
        let (parent, child) = (Address::with_last_byte(0xf3), Address::with_last_byte(0xea));
        m.contract(child, &[0x60, 7, 0x54]);
        let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        code.extend_from_slice(child.as_slice());
        code.extend_from_slice(&[0x61, 0x00, 0x10, 0xf4, 0x50, 0x60, 1, 0x60, 1, 0x55, 0x00]);
        m.contract(parent, &code);
        let kind = TraceKind::Struct(crate::trace::StructConfig {
            xdc_fault_marking: true,
            ..crate::trace::StructConfig::default()
        });
        let msg = CallMsg {
            gas: 1_000_000,
            ..msg(parent)
        };
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg, kind).unwrap();
        let TxTrace::Struct(r) = t else {
            panic!("not a struct trace")
        };
        let halted = r
            .logs
            .iter()
            .find(|l| l.depth == 2 && l.op == 0x54)
            .unwrap();
        let slot7 = B256::from(U256::from(7u64));
        assert_eq!(halted.error.as_deref(), Some("out of gas"));
        assert_eq!(
            halted.storage.as_ref().map(|s| s.len()),
            Some(1),
            "{halted:?}"
        );
        let later = r
            .logs
            .iter()
            .find(|l| l.depth == 1 && l.op == 0x55)
            .unwrap();
        assert!(
            later.storage.as_ref().unwrap().contains_key(&slot7),
            "{later:?}"
        );
    }

    fn struct_trace(
        m: &Mem,
        h: &Header,
        spec: &ChainSpec,
        a: Address,
    ) -> Vec<crate::trace::StructLog> {
        let kind = TraceKind::Struct(crate::trace::StructConfig::default());
        let msg = CallMsg {
            gas: 1_000_000,
            ..msg(a)
        };
        let (_, t) = call_traced(spec, m, h, m, &msg, kind).unwrap();
        let TxTrace::Struct(r) = t else {
            panic!("not a struct trace")
        };
        r.logs
    }

    /// a CREATE whose init code returns too much for the code deposit fails after the init
    /// code's RETURN ran (geth `initNewContract`): that step keeps its cost and has no error.
    #[test]
    fn struct_logger_create_deposit_oog_keeps_return_step() {
        let (spec, mut m, h) = setup();
        let a = Address::with_last_byte(0xf1);
        // init = PUSH2 0x2000; PUSH1 0; RETURN; MSTORE it; CREATE(0, 26, 6); STOP
        m.contract(
            a,
            &[
                0x65, 0x61, 0x20, 0x00, 0x60, 0x00, 0xf3, 0x60, 0, 0x52, 0x60, 6, 0x60, 26, 0x60,
                0, 0xf0, 0x00,
            ],
        );
        let logs = struct_trace(&m, &h, &spec, a);
        let ret = logs.iter().find(|l| l.depth == 2 && l.op == 0xf3).unwrap();
        assert!(ret.error.is_none() && ret.gas_cost > 0, "{ret:?}");
        let create = logs.iter().find(|l| l.op == 0xf0).unwrap();
        assert!(create.error.is_none());
    }

    /// a halted SSTORE leaves no slot in the logger's running storage: a later step on the
    /// same contract does not show it.
    #[test]
    fn struct_logger_halted_sstore_is_dropped_from_later_storage() {
        let (spec, mut m, h) = setup();
        let (parent, child) = (Address::with_last_byte(0xf2), Address::with_last_byte(0xe9));
        // child: SSTORE(0, 1) with too little gas
        m.contract(child, &[0x60, 1, 0x60, 0, 0x55]);
        // DELEGATECALL(0x4000, child, 0, 0, 0, 0); POP; SSTORE(1, 1); STOP
        let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        code.extend_from_slice(child.as_slice());
        code.extend_from_slice(&[0x61, 0x40, 0x00, 0xf4, 0x50, 0x60, 1, 0x60, 1, 0x55, 0x00]);
        m.contract(parent, &code);
        let logs = struct_trace(&m, &h, &spec, parent);
        let halted = logs.iter().find(|l| l.depth == 2 && l.op == 0x55).unwrap();
        assert_eq!(halted.error.as_deref(), Some("out of gas"));
        let later = logs.iter().find(|l| l.depth == 1 && l.op == 0x55).unwrap();
        let slots: Vec<_> = later.storage.as_ref().unwrap().keys().collect();
        assert_eq!(slots, [&B256::with_last_byte(1)]);
    }

    /// The `gasCost` of a CREATE or CREATE2 step is the opcode's own cost, without the gas
    /// handed to the child; a CALL step keeps the call gas in its cost (execution-apis
    /// `debug_traceCall` create fixtures).
    #[test]
    fn struct_logger_create_step_gas_cost_excludes_child_gas() {
        let (spec, mut m, h) = setup();
        // CREATE2 is active
        let h = Header {
            number: 50_000_000,
            ..h
        };
        let parent = Address::with_last_byte(0xf0);
        let callee = Address::with_last_byte(0xe0);
        m.contract(callee, &[0x00]);
        let mut call = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        call.extend_from_slice(callee.as_slice());
        call.extend_from_slice(&[0x61, 0x40, 0x00, 0xf1, 0x50, 0x00]);
        let cases: [(&str, u8, Vec<u8>); 3] = [
            // CREATE(0, 0, 0): empty initcode
            (
                "CREATE",
                0xf0,
                vec![0x60, 0, 0x60, 0, 0x60, 0, 0xf0, 0x50, 0x00],
            ),
            // CREATE2(0, 0, 0, 0)
            (
                "CREATE2",
                0xf5,
                vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0xf5, 0x50, 0x00],
            ),
            ("CALL", 0xf1, call),
        ];
        for (name, op, code) in cases {
            m.contract(parent, &code);
            let kind = TraceKind::Struct(crate::trace::StructConfig::default());
            let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
            let TxTrace::Struct(r) = t else {
                panic!("not a struct trace")
            };
            let step = r.logs.iter().find(|l| l.op == op).unwrap();
            if op == 0xf1 {
                // CALL: the 0x4000 call gas is part of the cost
                assert!(step.gas_cost > 0x4000, "{name}: {}", step.gas_cost);
            } else {
                assert_eq!(step.gas_cost, 32000, "{name}");
            }
            assert!(step.error.is_none(), "{name}");
        }

        // Non-empty CREATE2: one word (32 bytes) of initcode. MSTORE already
        // expands memory to 32 bytes, so the CREATE2 step is only 32000 + 6
        // keccak word cost (fork-constantinople-create2-at wants 32006).
        m.contract(
            parent,
            &[
                0x60, 0, 0x60, 0, 0x52, // MSTORE(0, 0)
                0x60, 0, 0x60, 32, 0x60, 0, 0x60, 0, 0xf5, 0x50, 0x00,
            ],
        );
        let kind = TraceKind::Struct(crate::trace::StructConfig::default());
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
        let TxTrace::Struct(r) = t else {
            panic!("not a struct trace")
        };
        let step = r.logs.iter().find(|l| l.op == 0xf5).unwrap();
        assert_eq!(step.gas_cost, 32006, "CREATE2 one word");
        assert!(step.error.is_none());

        // fork-shanghai-initcode-limit-pre (execution-apis 32fae20): CREATE
        // with 49153 (0xc001) bytes of initcode at a block before Shanghai.
        // EIP-3860's 2 gas per initcode word is not charged; 49153 would also
        // exceed the 49152 cap if Shanghai were on (the -at fixture). This
        // header is below Apothem shanghai (76_321_000), same idea as the
        // fixture's last pre-Shanghai block.
        //   words  = ceil(49153 / 32) = 1537
        //   memory = 3 * 1537 + 1537^2 / 512 = 4611 + 4614 = 9225
        //   gasCost = 32000 + 9225 = 41225
        m.contract(
            parent,
            &[0x61, 0xc0, 0x01, 0x60, 0, 0x60, 0, 0xf0, 0x50, 0x00],
        );
        let kind = TraceKind::Struct(crate::trace::StructConfig::default());
        let (_, t) = call_traced(&spec, &m, &h, &m, &msg(parent), kind).unwrap();
        let TxTrace::Struct(r) = t else {
            panic!("not a struct trace")
        };
        let step = r.logs.iter().find(|l| l.op == 0xf0).unwrap();
        assert_eq!(step.gas_cost, 41225, "CREATE 49153-byte initcode");
        assert!(step.error.is_none());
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

    /// a loop of KECCAK256 over 100 distinct 1 MiB windows keeps preimages only up to the byte
    /// limit, and the root frame carries the error `trace limit`.
    #[test]
    fn the_erc7562_tracer_caps_keccak_preimages_at_the_byte_limit() {
        let (spec, mut m, h) = setup();
        let a = Address::with_last_byte(0x7d);
        // c = 0; loop: MSTORE8(c, c); POP(KECCAK256(c, 1 MiB)); c += 1; while c < 100
        m.contract(
            a,
            &[
                0x60, 0, 0x5b, 0x80, 0x80, 0x53, 0x62, 0x10, 0, 0, 0x81, 0x20, 0x50, 0x60, 1, 0x01,
                0x80, 0x60, 100, 0x11, 0x60, 2, 0x57, 0x00,
            ],
        );
        let msg = CallMsg {
            gas: 30_000_000,
            ..msg(a)
        };
        let kind = TraceKind::Erc7562(Default::default());
        let (r, t) = call_traced(&spec, &m, &h, &m, &msg, kind).unwrap();
        assert_eq!(r.status, CallStatus::Success, "{r:?}");
        let TxTrace::Erc7562(e) = t else {
            panic!("not an erc7562 trace")
        };
        let kept: usize = e.keccak.iter().map(|p| p.len()).sum();
        assert!(kept <= crate::trace::MAX_TRACE_BYTES + (1 << 20), "{kept}");
        assert!(kept >= crate::trace::MAX_TRACE_BYTES, "{kept}");
        assert_eq!(e.call.error.as_deref(), Some("trace limit"));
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

    /// `PUSH3 v`.
    fn push3(code: &mut Vec<u8>, v: usize) {
        code.push(0x62);
        code.extend_from_slice(&u32::try_from(v).unwrap().to_be_bytes()[1..]);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(8))]

        /// A loop over a stack of `depth` words and, with memory
        /// recording on, `mem` bytes of memory, run with gas for about 100 MiB of struct log.
        /// The kept steps stay within [`crate::trace::MAX_TRACE_BYTES`] plus one step, and the
        /// last kept entry is the one `trace step limit` error.
        #[test]
        fn the_struct_logger_keeps_any_step_shape_within_the_byte_limit(
            depth in 64usize..1_000,
            mem in proptest::prop_oneof![proptest::strategy::Just(0usize), 1usize..65_536],
            enable_memory in proptest::prelude::any::<bool>(),
        ) {
            let (spec, mut m, h) = setup();
            let a = Address::with_last_byte(0x79);
            let mut code = vec![];
            if mem > 0 {
                // MSTORE8(mem - 1, 1)
                code.extend_from_slice(&[0x60, 1]);
                push3(&mut code, mem - 1);
                code.push(0x53);
            }
            code.extend_from_slice(&[0x60, 0].repeat(depth));
            let top = code.len();
            code.push(0x5b);
            code.push(0x61);
            code.extend_from_slice(&u16::try_from(top).unwrap().to_be_bytes());
            code.push(0x56);
            m.contract(a, &code);
            let step = 64 + 32 * (depth + 1) + if enable_memory { mem.div_ceil(32) * 32 } else { 0 };
            // a loop turn (JUMPDEST, PUSH2, JUMP) is three steps for 12 gas
            let steps = (100usize << 20) / step + 1;
            let words = mem.div_ceil(32);
            let gas = u64::try_from(21_000 + 3 * words + words * words / 512 + 3 * depth + 4 * steps + 1_000).unwrap();
            let kind = TraceKind::Struct(crate::trace::StructConfig {
                enable_memory,
                ..Default::default()
            });
            let (_, t) = call_traced(&spec, &m, &h, &m, &CallMsg { gas, ..msg(a) }, kind).unwrap();
            let TxTrace::Struct(r) = t else {
                panic!("not a struct trace")
            };
            let kept: usize = r
                .logs
                .iter()
                .map(|l| {
                    64 + l.stack.as_ref().map_or(0, |s| s.len() * 32)
                        + l.memory.as_ref().map_or(0, |m| m.len())
                })
                .sum();
            proptest::prop_assert!(
                kept <= crate::trace::MAX_TRACE_BYTES + 2 * step,
                "{} bytes kept, step {}", kept, step
            );
            proptest::prop_assert_eq!(r.logs.last().unwrap().error.as_deref(), Some("trace step limit"));
            proptest::prop_assert_eq!(r.logs.iter().filter(|l| l.error.is_some()).count(), 1);
        }

        /// A loop of `CALL`s, each with `size` bytes of input, run with
        /// gas for about 100 MiB of inputs, under `callTracer` or the erc7562 tracer. The kept
        /// inputs stay within [`crate::trace::MAX_TRACE_BYTES`], and the last kept frame is the
        /// one `trace limit` frame, with no input.
        #[test]
        fn the_call_tracers_keep_any_input_size_within_the_byte_limit(
            size in 0x20000usize..0x80000,
            erc7562 in proptest::prelude::any::<bool>(),
        ) {
            let (spec, mut m, h) = setup();
            let a = Address::with_last_byte(0x7b);
            // MSTORE8(size - 1, 1); loop: POP(CALL(GAS, 0xdead, 0, 0, size, 0, 0))
            let mut code = vec![0x60, 1];
            push3(&mut code, size - 1);
            code.push(0x53);
            let top = code.len();
            code.extend_from_slice(&[0x5b, 0x60, 0, 0x60, 0]);
            push3(&mut code, size);
            code.extend_from_slice(&[0x60, 0, 0x60, 0, 0x61, 0xde, 0xad, 0x5a, 0xf1, 0x50, 0x60]);
            code.push(u8::try_from(top).unwrap());
            code.push(0x56);
            m.contract(a, &code);
            let words = u64::try_from(size.div_ceil(32)).unwrap();
            let calls = u64::try_from((100usize << 20) / size + 1).unwrap();
            // a CALL to an empty account (700 gas before Berlin) and the loop around it cost
            // under 1,000 gas
            let gas = 21_000 + 2_600 + calls * 1_000 + 3 * words + words * words / 512;
            let msg = CallMsg { gas, ..msg(a) };
            let kind = if erc7562 {
                TraceKind::Erc7562(Default::default())
            } else {
                TraceKind::Call { only_top_call: false, with_log: false }
            };
            let (_, t) = call_traced(&spec, &m, &h, &m, &msg, kind).unwrap();
            let frames: Vec<crate::trace::Frame> = match t {
                TxTrace::Call(root) => root.calls,
                TxTrace::Erc7562(e) => e.calls.into_iter().map(|f| f.call).collect(),
                _ => panic!("not a call trace"),
            };
            let kept: usize = frames.iter().map(|f| f.input.len()).sum();
            proptest::prop_assert!(kept <= crate::trace::MAX_TRACE_BYTES, "{} bytes kept", kept);
            let last = frames.last().unwrap();
            proptest::prop_assert_eq!(last.error.as_deref(), Some("trace limit"), "{} frames, {} bytes kept, gas {}", frames.len(), kept, gas);
            proptest::prop_assert!(last.input.is_empty());
            let errors: Vec<_> = frames.iter().enumerate().filter_map(|(i, f)| f.error.as_ref().map(|e| (i, e.clone()))).collect();
            proptest::prop_assert_eq!(errors.len(), 1, "{:?} of {} frames", &errors[..errors.len().min(5)], frames.len());
        }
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

    // An eth_call to 0x1e or 0x28 on any anchor block around TIPXDCXMinerDisable, with or without a
    // block-number override on either side of it. The precompile runs only when both the anchor and the
    // overridden number are below the fork; otherwise the call is a plain 21,000-gas transfer.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn a_block_number_override_never_turns_xdcx_precompiles_back_on(
            anchor in -300i64..300,
            over in proptest::option::of(-300i64..300),
            bulletproof in proptest::prelude::any::<bool>(),
        ) {
            let (_, m, mut h) = setup();
            let spec = xone_chainspec::mainnet();
            let xone_chainspec::ForkBlock::At(disable) = spec.effective.tip_xdcx_miner_disable else {
                panic!("mainnet must disable XDCx miner")
            };
            h.number = disable.checked_add_signed(anchor).unwrap();
            let mut msg = msg(Address::with_last_byte(if bulletproof { 0x28 } else { 0x1e }));
            msg.gas = 500_000;
            msg.overrides.block.number = over.map(|o| disable.checked_add_signed(o).unwrap());
            let r = call(&spec, &m, &h, &m, &msg).unwrap();
            let runs = anchor < 0 && over.is_none_or(|o| o < 0);
            if runs {
                proptest::prop_assert!(
                    matches!(r.status, CallStatus::Halt(_)) || r.gas_used >= 100_000,
                    "{:?}", r
                );
            } else {
                proptest::prop_assert_eq!(&r.status, &CallStatus::Success, "{:?}", r);
                proptest::prop_assert_eq!(r.gas_used, 21_000);
            }
        }
    }
}
