//! The engine-neutral API of this crate: what a caller hands the EVM and what it gets back.
//!
//! A caller that uses only these items (and [`crate::spec`] for rules and block) does not name
//! revm. The state it runs on is a [`State`] (plain accounts, code, slots and block hashes), not a
//! revm `Database`. revm is the only implementation; a second engine implements [`run_tx`] and
//! [`Tracer`] over the same [`State`]. Zero behaviour change: [`run_tx`] is the code the
//! conformance sweep ran inline before.

use crate::{
    handler::{build_evm_inspected, build_evm_with_rules, XdcHandler, XdcTxError},
    journal::StorageProbe,
    spec::{XdcBlock, XdcRules},
};
use alloy_primitives::{Address, Bytes, Log, B256, U256};
use revm::{
    context::{
        either::Either,
        result::EVMError,
        transaction::{Authorization, RecoveredAuthority, RecoveredAuthorization},
        ContextSetters, TxEnv,
    },
    context_interface::{
        result::{ExecutionResult, Output},
        JournalTr,
    },
    database_interface::DBErrorMarker,
    handler::Handler,
    inspector::InspectorHandler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    Database,
};
use std::collections::BTreeMap;
use xone_chainspec::ChainSpec;

/// One EIP-7702 authorization with its signer already recovered.
#[derive(Debug, Clone)]
pub struct Auth {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    /// The recovered signer; `None` when the signature does not recover, which skips only this
    /// authorization (EIP-7702), not the transaction.
    pub authority: Option<Address>,
}

/// An account as a [`State`] holds it. The balance is the low 256 bits; a wide balance (above
/// 2^256) is passed to [`run_tx`] as its side table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountView {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
    /// The code, when the state has it at hand. `None` makes the engine ask [`State::code`].
    pub code: Option<Bytes>,
}

/// The state a transaction runs on, in engine-neutral terms. An engine reads through this and never
/// writes: the state a transaction changed comes back as a [`StateDiff`].
pub trait State {
    /// The failure of the backing store. It ends the transaction as [`ExecError::Database`].
    type Error: std::error::Error + Send + Sync + 'static;

    /// The account at `a`, or `None` when it does not exist.
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Self::Error>;
    /// The code with hash `h`; empty when the state has none.
    fn code(&mut self, h: B256) -> Result<Bytes, Self::Error>;
    /// The slot `k` of `a`; zero when unset.
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Self::Error>;
    /// The hash of block `n`.
    fn block_hash(&mut self, n: u64) -> Result<B256, Self::Error>;
    /// Whether `a` has any storage (the EIP-7610 collision check). States that cannot tell answer
    /// `false`, as [`StorageProbe`] does by default.
    fn has_storage(&mut self, _a: Address) -> bool {
        false
    }
}

/// The revm view of a [`State`]: the adapter that keeps revm out of every caller.
/// A [`State`] as revm's database; `.1`: the fork runs before Prague (a designator is plain code,
/// [`crate::code::Code::before_prague`]).
struct RevmState<S>(S, bool);

/// A [`State`] failure in the shape revm's `Database` wants.
#[derive(Debug)]
struct Fault<E>(E);

impl<E: std::fmt::Display> std::fmt::Display for Fault<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<E: std::error::Error + 'static> std::error::Error for Fault<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl<E: std::error::Error + Send + Sync + 'static> DBErrorMarker for Fault<E> {}

impl<S: State> StorageProbe for RevmState<S> {
    fn has_storage(&mut self, a: Address) -> bool {
        self.0.has_storage(a)
    }
}

/// Code read from state, as the block executor analyses it ([`crate::code::Code::analyse`]),
/// before Prague with a designator as plain code.
fn stored_code(b: Bytes, pre_prague: bool) -> Bytecode {
    let b = crate::code::Code::analyse(b).into_revm();
    if pre_prague {
        crate::code::Code::before_prague(b)
    } else {
        b
    }
}

impl<S: State> Database for RevmState<S> {
    type Error = Fault<S::Error>;

    fn basic(&mut self, a: Address) -> Result<Option<AccountInfo>, Self::Error> {
        Ok(self.0.account(a).map_err(Fault)?.map(|v| AccountInfo {
            balance: v.balance,
            nonce: v.nonce,
            code_hash: v.code_hash,
            code: v.code.map(|c| stored_code(c, self.1)),
            ..Default::default()
        }))
    }

    fn code_by_hash(&mut self, h: B256) -> Result<Bytecode, Self::Error> {
        let code = self.0.code(h).map_err(Fault)?;
        Ok(if code.is_empty() {
            Bytecode::default()
        } else {
            stored_code(code, self.1)
        })
    }

    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Self::Error> {
        self.0.storage(a, k).map_err(Fault)
    }

    fn block_hash(&mut self, n: u64) -> Result<B256, Self::Error> {
        self.0.block_hash(n).map_err(Fault)
    }
}

fn unwrap_fault<E>(e: ExecError<Fault<E>>) -> ExecError<E> {
    match e {
        ExecError::Database(Fault(e)) => ExecError::Database(e),
        ExecError::Unsupported(m) => ExecError::Unsupported(m),
        ExecError::Rejected(m) => ExecError::Rejected(m),
    }
}

/// The transaction environment.
#[derive(Debug, Clone, Default)]
pub struct TxInput {
    pub ty: u8,
    pub caller: Address,
    /// `None` creates a contract.
    pub to: Option<Address>,
    pub value: U256,
    pub data: Bytes,
    pub nonce: u64,
    pub gas_limit: u64,
    pub gas_price: u128,
    pub priority_fee: Option<u128>,
    pub chain_id: Option<u64>,
    pub access_list: Vec<(Address, Vec<B256>)>,
    pub authorizations: Vec<Auth>,
    /// Fee capacity of the TRC21 token the transaction is sent to, if any.
    pub token_fee: Option<U256>,
    /// Type 3 (EIP-4844): the versioned hashes of the blobs.
    pub blob_hashes: Vec<B256>,
    /// Type 3: the fee cap per blob gas.
    pub max_fee_per_blob_gas: u128,
}

/// The result of one transaction.
#[derive(Debug)]
pub struct ExecResult {
    pub gas_used: u64,
    /// EIP-8037 execution-gas. Equal to `gas_used` before Amsterdam.
    pub execution_gas: u64,
    /// EIP-8037 state-gas. Zero when 8037 is off.
    pub state_gas: u64,
    pub success: bool,
    pub created: Option<Address>,
    /// Empty unless the transaction succeeded.
    pub logs: Vec<Log>,
}

/// Final state of one account a transaction touched (an account it only read is not listed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDiff {
    pub deleted: bool,
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
    /// Storage slots whose value differs from the prestate.
    pub slots: BTreeMap<U256, U256>,
    /// The code when the transaction may have changed it (a create, an EIP-7702 delegation);
    /// `None` when it kept the code it had.
    pub code: Option<Bytes>,
    /// The true balance when it is 2^256 or more (`balance` is then its low 256 bits). Only
    /// revm carries one: evm2 keeps a result only when no balance can reach 2^256.
    pub wide: Option<xone_primitives::WideBalance>,
}

pub type StateDiff = BTreeMap<Address, AccountDiff>;

#[derive(Debug)]
pub enum ExecError<E> {
    /// The database failed.
    Database(E),
    /// The engine does not implement what the transaction needs.
    Unsupported(String),
    /// The transaction is invalid.
    Rejected(String),
}

use crate::hooks::Hooked;
pub use crate::hooks::Tracer;

fn tx_env(t: &TxInput) -> TxEnv {
    TxEnv {
        tx_type: t.ty,
        caller: t.caller,
        gas_limit: t.gas_limit,
        gas_price: t.gas_price,
        gas_priority_fee: t.priority_fee,
        kind: t.to.map_or(TxKind::Create, TxKind::Call),
        value: t.value,
        data: t.data.clone(),
        nonce: t.nonce,
        chain_id: t.chain_id,
        access_list: t
            .access_list
            .iter()
            .map(|(a, k)| revm::context::transaction::AccessListItem {
                address: *a,
                storage_keys: k.clone(),
            })
            .collect::<Vec<_>>()
            .into(),
        authorization_list: t
            .authorizations
            .iter()
            .map(|a| {
                Either::Right(RecoveredAuthorization::new_unchecked(
                    Authorization {
                        chain_id: a.chain_id,
                        address: a.address,
                        nonce: a.nonce,
                    },
                    a.authority
                        .map_or(RecoveredAuthority::Invalid, RecoveredAuthority::Valid),
                ))
            })
            .collect(),
        blob_hashes: t.blob_hashes.clone(),
        max_fee_per_blob_gas: t.max_fee_per_blob_gas,
    }
}

type Evm<DB, I> = crate::handler::XdcEvm<DB, I>;

fn setup<DB: Database + StorageProbe, I>(
    evm: &mut Evm<DB, I>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
) {
    for (a, w) in wide {
        evm.ctx.journaled_state.side.insert(a, w);
    }
    evm.ctx.set_tx(tx_env(tx));
    if let Some(cap) = tx.token_fee {
        evm.ctx.chain.token_fee = Some(cap);
    }
}

fn finish<DB: Database + StorageProbe, I>(
    evm: &mut Evm<DB, I>,
    result: Result<ExecutionResult, EVMError<DB::Error, XdcTxError>>,
) -> Result<(ExecResult, StateDiff), ExecError<DB::Error>> {
    let result = result.map_err(|e| match e {
        EVMError::Database(e) => ExecError::Database(e),
        EVMError::Custom(m) if m.contains("not implemented") => ExecError::Unsupported(m),
        other => ExecError::Rejected(format!("{other}")),
    })?;
    let (gas, success, logs, created) = match result {
        ExecutionResult::Success {
            gas, logs, output, ..
        } => (
            gas,
            true,
            logs,
            match output {
                Output::Create(_, a) => a,
                Output::Call(_) => None,
            },
        ),
        ExecutionResult::Revert { gas, .. } | ExecutionResult::Halt { gas, .. } => {
            (gas, false, vec![], None)
        }
    };
    let res = ExecResult {
        gas_used: gas.tx_gas_used(),
        execution_gas: gas.block_regular_gas_used(),
        state_gas: gas.block_state_gas_used(),
        success,
        created,
        logs,
    };
    // EIP-161 (Spurious Dragon) deletes a touched empty account; before it, the account stays,
    // as revm's own commit and the block executor do.
    let eip161 = evm
        .ctx
        .cfg
        .spec
        .is_enabled_in(crate::spec::SpecId::SPURIOUS_DRAGON);
    let state = evm.ctx.journaled_state.finalize();
    let side = &evm.ctx.journaled_state.side;
    let diff = state
        .into_iter()
        // an account the transaction only read is not part of what it changed; a self-destructed
        // one changed even untouched (a writable STATICCALL does not touch its callee)
        .filter(|(_, acct)| acct.is_touched() || acct.is_selfdestructed())
        .map(|(a, acct)| {
            let deleted = acct.is_selfdestructed()
                || (eip161 && (acct.is_touched() || acct.is_created()) && acct.is_empty());
            let slots = acct
                .storage
                .iter()
                .filter(|(_, s)| s.is_changed())
                .map(|(k, s)| (*k, s.present_value))
                .collect();
            let true_balance = crate::journal::account_true_balance(&acct, side.get(&a));
            let wide = true_balance.is_wide().then_some(true_balance);
            let code = acct
                .info
                .code
                .as_ref()
                .filter(|_| {
                    acct.is_created() || acct.info.code_hash != acct.original_info().code_hash
                })
                .map(|c| c.original_bytes());
            let d = AccountDiff {
                deleted,
                balance: acct.info.balance,
                nonce: acct.info.nonce,
                code_hash: acct.info.code_hash,
                slots,
                code,
                wide,
            };
            (a, d)
        })
        .collect();
    Ok((res, diff))
}

fn run_db<DB: Database + StorageProbe>(
    db: DB,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
) -> Result<(ExecResult, StateDiff), ExecError<DB::Error>> {
    let mut evm = build_evm_with_rules(db, spec, rules, block, fee_owner);
    setup(&mut evm, wide, tx);
    let r = XdcHandler::<DB>::default().run(&mut evm);
    finish(&mut evm, r)
}

#[allow(clippy::too_many_arguments)]
fn run_db_traced<DB: Database + StorageProbe, T: Tracer>(
    db: DB,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
    tracer: &mut T,
) -> Result<(ExecResult, StateDiff), ExecError<DB::Error>> {
    let top = T::FRAMES.then(|| rules.clone());
    let mut evm = build_evm_inspected(db, spec, rules, block, fee_owner, Hooked::new(tracer));
    setup(&mut evm, wide, tx);
    let r = XdcHandler::<DB, Hooked<&mut T>>::default().inspect_run(&mut evm);
    if let Some(rules) = top.filter(|_| !evm.inspector.1.entered) {
        if let Ok(ExecutionResult::Halt { .. }) = &r {
            use revm::context_interface::Cfg;
            let cap = evm.ctx.cfg.tx_gas_limit_cap();
            halt_top_frame(&mut *evm.inspector.0, &rules, cap, tx);
        }
    }
    finish(&mut evm, r)
}

/// geth `haltTopFrame`: a transaction whose Amsterdam runtime charges (EIP-2780 recipient or
/// create target, EIP-7702 authorizations) run out of gas still reports a top frame, entered with
/// the gas left after the intrinsic gas and halted out of gas. revm enters no frame there.
pub fn halt_top_frame<T: Tracer>(t: &mut T, rules: &XdcRules, cap: u64, tx: &TxInput) {
    let create = tx.to.is_none();
    let info = crate::gas::eip2780(rules, tx.value, tx.to == Some(tx.caller));
    let storages = tx.access_list.iter().map(|(_, k)| k.len()).sum::<usize>();
    let initial = crate::gas::gas_params(rules).initial_tx_gas(
        &tx.data,
        create,
        u64::try_from(tx.access_list.len()).unwrap_or(u64::MAX),
        u64::try_from(storages).unwrap_or(u64::MAX),
        u64::try_from(tx.authorizations.len()).unwrap_or(u64::MAX),
        info,
    );
    let (gas, _) = initial.initial_gas_and_reservoir(tx.gas_limit, cap);
    let kind = if create {
        crate::hooks::CallKind::Create
    } else {
        crate::hooks::CallKind::Call
    };
    t.enter(&crate::hooks::Enter {
        kind,
        from: tx.caller,
        to: tx.to.unwrap_or(Address::ZERO),
        value: tx.value,
        gas,
        input: &tx.data,
        reservoir: None,
        parent_regular: None,
    });
    t.exit(&crate::hooks::Exit {
        kind,
        result: revm::interpreter::InstructionResult::OutOfGas,
        output: &Bytes::new(),
        gas_left: 0,
        created: None,
    });
}

/// The engine behind [`run_tx_on`] and of the block executor's plain EVM transactions
/// (`--exec.backend`). revm is the default; evm2 needs the cargo feature `evm2-backend` (off by
/// default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Engine {
    #[default]
    Revm,
    Evm2,
}

impl Engine {
    /// The spellings of `--exec.backend`.
    pub const NAMES: [&'static str; 2] = ["revm", "evm2"];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Revm => "revm",
            Self::Evm2 => "evm2",
        }
    }

    /// Whether this build carries the engine.
    pub const fn built(self) -> bool {
        match self {
            Self::Revm => true,
            Self::Evm2 => cfg!(feature = "evm2-backend"),
        }
    }

    /// The engine named `s`, refused when this build does not carry it.
    pub fn select(s: &str) -> Result<Self, String> {
        let e: Self = s.parse()?;
        if !e.built() {
            return Err(format!(
                "--exec.backend {s}: this build has no {s} backend; rebuild with `--features evm2-backend`"
            ));
        }
        Ok(e)
    }
}

impl std::str::FromStr for Engine {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "revm" => Ok(Self::Revm),
            "evm2" => Ok(Self::Evm2),
            other => Err(format!(
                "--exec.backend {other}: unknown backend (one of: {})",
                Self::NAMES.join(", ")
            )),
        }
    }
}

impl std::fmt::Display for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What one transaction returned, and whether the wide-balance guard sent it from evm2 to revm.
#[derive(Debug)]
pub struct Routed<E> {
    pub result: Result<(ExecResult, StateDiff), ExecError<E>>,
    /// `Some` when evm2's result was dropped and `result` is revm's (option D):
    /// [`crate::wide_guard`] did not accept every account the transaction loaded.
    pub fallback: Option<crate::wide_guard::WideTrigger>,
}

/// [`run_tx`] on `engine`.
#[allow(clippy::too_many_arguments)]
pub fn run_tx_on<S: State>(
    engine: Engine,
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
) -> Result<(ExecResult, StateDiff), ExecError<S::Error>> {
    run_tx_routed(engine, state, spec, rules, block, fee_owner, wide, tx).result
}

/// [`run_tx_on`], telling whether evm2 handed the transaction to revm. On evm2 a transaction the
/// wide-balance guard flags is run again on revm on the same state: an engine never writes the
/// state, so the second run starts from what the first one read.
#[allow(clippy::too_many_arguments)]
pub fn run_tx_routed<S: State>(
    engine: Engine,
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
) -> Routed<S::Error> {
    routed(
        engine,
        state,
        spec,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        None::<&mut NoTrace>,
    )
}

/// [`run_tx_routed`] with `tracer`. The tracer sees the hooks of the run whose result is kept:
/// evm2's, or revm's when the wide-balance guard handed the transaction over (`fallback`).
#[allow(clippy::too_many_arguments)]
pub fn run_tx_routed_traced<S: State, T: Tracer>(
    engine: Engine,
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
    tracer: &mut T,
) -> Routed<S::Error> {
    routed(
        engine,
        state,
        spec,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        Some(tracer),
    )
}

/// [`run_tx_traced`] on `engine`.
#[allow(clippy::too_many_arguments)]
pub fn run_tx_traced_on<S: State, T: Tracer>(
    engine: Engine,
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
    tracer: &mut T,
) -> Result<(ExecResult, StateDiff), ExecError<S::Error>> {
    routed(
        engine,
        state,
        spec,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        Some(tracer),
    )
    .result
}

#[allow(clippy::too_many_arguments)]
fn routed<S: State, T: Tracer>(
    engine: Engine,
    mut state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
    tracer: Option<&mut T>,
) -> Routed<S::Error> {
    let done = |result| Routed {
        result,
        fallback: None,
    };
    if engine == Engine::Revm {
        return done(match tracer {
            None => run_tx(state, spec, rules, block, fee_owner, wide, tx),
            Some(t) => run_tx_traced(state, spec, rules, block, fee_owner, wide, tx, t),
        });
    }
    let wide: Vec<_> = wide.into_iter().collect();
    // evm2's hooks reach the tracer only if evm2's result is kept. A tracer that can be put back
    // runs once and returns to where it was when the result is dropped; for any other,
    // the guard decides on an untraced run, then a kept transaction runs again with the tracer
    // (same state, same result)
    let tracer = match tracer {
        Some(t) => match T::checkpoint(t) {
            Some(saved) => {
                return match evm2_run(
                    &mut state,
                    spec,
                    rules.clone(),
                    block,
                    fee_owner,
                    wide.iter().cloned(),
                    tx,
                    Some(&mut *t),
                ) {
                    Evm2Run::Done(Ok(r)) => done(Ok(r)),
                    Evm2Run::Done(Err(e)) => {
                        *t = saved;
                        done(Err(e))
                    }
                    Evm2Run::Fallback(trigger) => {
                        *t = saved;
                        Routed {
                            result: run_tx_traced(
                                state, spec, rules, block, fee_owner, wide, tx, t,
                            ),
                            fallback: Some(trigger),
                        }
                    }
                };
            }
            None => Some(t),
        },
        None => None,
    };
    let on_evm2 = evm2_run(
        &mut state,
        spec,
        rules.clone(),
        block,
        fee_owner,
        wide.iter().cloned(),
        tx,
        None::<&mut NoTrace>,
    );
    match on_evm2 {
        Evm2Run::Done(result) => done(match (tracer, result) {
            (Some(t), Ok(_)) => match evm2_run(
                &mut state,
                spec,
                rules,
                block,
                fee_owner,
                wide.iter().cloned(),
                tx,
                Some(t),
            ) {
                Evm2Run::Done(r) => r,
                Evm2Run::Fallback(_) => Err(ExecError::Unsupported(
                    "evm2: the traced run left the guard the untraced run passed".into(),
                )),
            },
            (_, r) => r,
        }),
        Evm2Run::Fallback(trigger) => Routed {
            result: match tracer {
                None => run_tx(state, spec, rules, block, fee_owner, wide, tx),
                Some(t) => run_tx_traced(state, spec, rules, block, fee_owner, wide, tx, t),
            },
            fallback: Some(trigger),
        },
    }
}

/// A [`Tracer`] that is never called: the untraced evm2 run.
pub(crate) struct NoTrace;

impl Tracer for NoTrace {
    const FRAMES: bool = false;
}

#[cfg(feature = "evm2-backend")]
use crate::evm2_engine::{run as evm2_run, Evm2Run};

/// What the evm2 engine did with a transaction (the stand-in of a build without it).
#[cfg(not(feature = "evm2-backend"))]
enum Evm2Run<E> {
    Done(Result<(ExecResult, StateDiff), ExecError<E>>),
    #[allow(dead_code)]
    Fallback(crate::wide_guard::WideTrigger),
}

#[cfg(not(feature = "evm2-backend"))]
#[allow(clippy::too_many_arguments)]
fn evm2_run<S: State, T: Tracer>(
    _: &mut S,
    _: &ChainSpec,
    _: XdcRules,
    _: &XdcBlock,
    _: Option<Address>,
    _: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    _: &TxInput,
    _: Option<&mut T>,
) -> Evm2Run<S::Error> {
    Evm2Run::Done(Err(ExecError::Unsupported(
        "evm2: this build has no evm2 backend (cargo feature evm2-backend)".into(),
    )))
}

/// One Ethereum system call of a block run on evm2 for the block executor ([`evm2_system_call`]).
#[derive(Debug)]
pub struct SystemRun {
    pub outcome: crate::engine::SystemOutcome,
    /// Every account the call loaded, for [`crate::engine::CommitState`] (a failed call: its
    /// reads only).
    pub changes: Vec<(Address, crate::engine::ChangedAccount)>,
}

/// An Ethereum system call (EIP-4788, EIP-2935, the EIP-7002/7251 and EIP-8282 queues) from the
/// system address to `to` with `data`, on evm2 on the block's state so far (`state`, read only),
/// as revm's `BlockEvm::system_call`: the caller commits [`SystemRun::changes`].
/// [`ExecError::Unsupported`] outside Ethereum rules and from Bogota (the caller runs it on revm).
#[cfg(feature = "evm2-backend")]
pub fn evm2_system_call<S: State>(
    mut state: S,
    spec: &ChainSpec,
    rules: &XdcRules,
    block: &XdcBlock,
    to: Address,
    data: Bytes,
) -> Result<SystemRun, ExecError<S::Error>> {
    crate::evm2_engine::run_system_call(&mut state, spec, rules, block, to, data)
}

/// One transaction of a block run on evm2 for the block executor ([`evm2_block_tx`]).
#[derive(Debug)]
pub struct BlockTxRun {
    pub result: ExecResult,
    /// Return or revert data.
    pub output: Bytes,
    /// The halt reason as evm2 names it; `None` on success or `REVERT`.
    pub halt: Option<String>,
    /// Gas spent before the refund (`eth_simulateV1` `MaxUsedGas`).
    pub total_gas_spent: u64,
    /// Every account the transaction touched or changed, for [`crate::engine::CommitState`].
    pub changes: Vec<(Address, crate::engine::ChangedAccount)>,
    /// What the transaction changed, as [`run_tx`] reports it; empty for an untraced run.
    pub diff: StateDiff,
    /// The fee recipient's credit [`evm2_spec_tx`] held back (who receives what); `None` when it
    /// was paid, or there was none.
    pub deferred_fee: Option<(Address, U256)>,
}

/// One transaction of a block on evm2, on the block's state so far (`state`, read only): what the
/// block executor needs to write its receipt and commit the changes. `wide` holds the accounts
/// whose true balance is above 2^256. `Ok(Err(trigger))`: the wide-balance guard (option D,
/// [`crate::wide_guard`]) refuses evm2's result or a wide sender never ran on evm2; nothing
/// changed, so the caller runs the transaction on revm from the same state.
///
/// `tracer` sees the hooks only of a run whose result is kept, so a transaction handed to revm
/// reaches the tracer once, there. As in [`run_tx_routed_traced`], a tracer with a
/// [`Tracer::checkpoint`] sees one traced run and is put back when the result is dropped (or evm2
/// refuses the transaction); for any other, the guard decides on an untraced run, then a kept
/// transaction runs again with the tracer (same state, same result).
#[cfg(feature = "evm2-backend")]
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub fn evm2_block_tx<S: State, T: Tracer>(
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &std::collections::BTreeSet<Address>,
    tx: &TxInput,
    tracer: Option<&mut T>,
) -> Result<Result<BlockTxRun, crate::wide_guard::WideTrigger>, ExecError<S::Error>> {
    block_tx(
        state,
        spec,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        crate::evm2_engine::Mode::Block,
        tracer,
    )
}

/// [`evm2_block_tx`] for the parallel path's speculation: the fee recipient is not credited; its
/// credit is in [`BlockTxRun::deferred_fee`], for the caller to pay in block order (revm's
/// `defer_fee`). The guard counts the held-back credit as burned.
#[cfg(feature = "evm2-backend")]
#[allow(clippy::type_complexity)]
pub fn evm2_spec_tx<S: State>(
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &std::collections::BTreeSet<Address>,
    tx: &TxInput,
) -> Result<Result<BlockTxRun, crate::wide_guard::WideTrigger>, ExecError<S::Error>> {
    block_tx(
        state,
        spec,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        crate::evm2_engine::Mode::DeferFee,
        None::<&mut NoTrace>,
    )
}

/// [`evm2_block_tx`] for a message (`eth_call`, `debug_traceCall`): no nonce check, a sender
/// with code may send, no block gas limit and no EIP-7825 cap before EIP-8037, as the revm call
/// path runs it. Nothing is committed; the caller drops the result's changes.
#[cfg(feature = "evm2-backend")]
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub fn evm2_call_tx<S: State, T: Tracer>(
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &std::collections::BTreeSet<Address>,
    tx: &TxInput,
    tracer: Option<&mut T>,
) -> Result<Result<BlockTxRun, crate::wide_guard::WideTrigger>, ExecError<S::Error>> {
    block_tx(
        state,
        spec,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        crate::evm2_engine::Mode::Message,
        tracer,
    )
}

#[cfg(feature = "evm2-backend")]
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn block_tx<S: State, T: Tracer>(
    mut state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &std::collections::BTreeSet<Address>,
    tx: &TxInput,
    mode: crate::evm2_engine::Mode,
    tracer: Option<&mut T>,
) -> Result<Result<BlockTxRun, crate::wide_guard::WideTrigger>, ExecError<S::Error>> {
    use crate::evm2_engine::run_block_tx;
    // a tracer that can be put back runs once: on a dropped result it returns to where it was,
    // and the caller traces the transaction on revm
    let tracer = match tracer {
        Some(t) => match T::checkpoint(t) {
            Some(saved) => {
                let r = run_block_tx(
                    &mut state,
                    spec,
                    rules,
                    block,
                    fee_owner,
                    wide,
                    tx,
                    mode,
                    Some(&mut *t),
                );
                if !matches!(r, Ok(Ok(_))) {
                    *t = saved;
                }
                return r;
            }
            None => Some(t),
        },
        None => None,
    };
    let untraced = run_block_tx(
        &mut state,
        spec,
        rules.clone(),
        block,
        fee_owner,
        wide,
        tx,
        mode,
        None::<&mut NoTrace>,
    );
    match (tracer, untraced) {
        (Some(t), Ok(Ok(_))) => {
            match run_block_tx(
                &mut state,
                spec,
                rules,
                block,
                fee_owner,
                wide,
                tx,
                mode,
                Some(t),
            )? {
                Ok(r) => Ok(Ok(r)),
                Err(_) => Err(ExecError::Unsupported(
                    "evm2: the traced run left the guard the untraced run passed".into(),
                )),
            }
        }
        (_, r) => r,
    }
}

/// A revm [`Database`] (the block executor's overlay) read as a [`State`], so evm2 runs on the same
/// state revm does. The balance is the low 256 bits, as revm sees it.
pub struct DbState<'a, D>(pub &'a mut D);

impl<D> State for DbState<'_, D>
where
    D: Database + StorageProbe,
    D::Error: std::error::Error + Send + Sync + 'static,
{
    type Error = D::Error;

    fn account(&mut self, a: Address) -> Result<Option<AccountView>, D::Error> {
        Ok(self.0.basic(a)?.map(|i| AccountView {
            balance: i.balance,
            nonce: i.nonce,
            code_hash: i.code_hash,
            code: i.code.map(|c| c.original_bytes()),
        }))
    }

    fn code(&mut self, h: B256) -> Result<Bytes, D::Error> {
        Ok(self.0.code_by_hash(h)?.original_bytes())
    }

    fn storage(&mut self, a: Address, k: U256) -> Result<U256, D::Error> {
        self.0.storage(a, k)
    }

    fn block_hash(&mut self, n: u64) -> Result<B256, D::Error> {
        self.0.block_hash(n)
    }

    fn has_storage(&mut self, a: Address) -> bool {
        self.0.has_storage(a)
    }
}

/// The state after a run, for a tracer's reads ([`PeekDb`]): `diff` (what the run changed, as
/// [`run_tx`] reports it) over the state it ran on.
pub struct DiffPeek<'a, S> {
    pub state: S,
    pub diff: &'a StateDiff,
}

impl<S: State> DiffPeek<'_, S> {
    fn info(&mut self, a: Address) -> Option<(U256, u64, B256)> {
        match self.diff.get(&a) {
            Some(d) if d.deleted => None,
            Some(d) => Some((d.balance, d.nonce, d.code_hash)),
            None => self
                .state
                .account(a)
                .ok()
                .flatten()
                .map(|v| (v.balance, v.nonce, v.code_hash)),
        }
    }
}

impl<S: State> crate::hooks::PeekDb for DiffPeek<'_, S> {
    fn balance(&mut self, a: Address) -> U256 {
        self.info(a).map_or(U256::ZERO, |i| i.0)
    }

    fn nonce(&mut self, a: Address) -> u64 {
        self.info(a).map_or(0, |i| i.1)
    }

    fn code(&mut self, a: Address) -> Bytes {
        if let Some(d) = self.diff.get(&a) {
            if d.deleted {
                return Bytes::new();
            }
            if let Some(c) = &d.code {
                return c.clone();
            }
        }
        match self.state.account(a).ok().flatten() {
            Some(AccountView { code: Some(c), .. }) => c,
            Some(v) if v.code_hash != revm::primitives::KECCAK_EMPTY && !v.code_hash.is_zero() => {
                self.state
                    .code(v.code_hash)
                    .unwrap_or_else(|_| Bytes::new())
            }
            _ => Bytes::new(),
        }
    }

    fn storage(&mut self, a: Address, k: U256) -> U256 {
        match self.diff.get(&a) {
            Some(d) if d.deleted => U256::ZERO,
            Some(d) => match d.slots.get(&k) {
                Some(v) => *v,
                None => self.state.storage(a, k).unwrap_or(U256::ZERO),
            },
            None => self.state.storage(a, k).unwrap_or(U256::ZERO),
        }
    }

    fn exists(&mut self, a: Address) -> bool {
        self.info(a).is_some_and(|(b, n, h)| {
            !b.is_zero() || n != 0 || (h != revm::primitives::KECCAK_EMPTY && !h.is_zero())
        })
    }
}

/// Run one transaction on `state` under `rules`; return its result and the state it changed.
/// `wide` is the wide-balance side table of the prestate.
pub fn run_tx<S: State>(
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
) -> Result<(ExecResult, StateDiff), ExecError<S::Error>> {
    let pre = !rules
        .spec_id
        .is_enabled_in(revm::primitives::hardfork::SpecId::PRAGUE);
    run_db(
        RevmState(state, pre),
        spec,
        rules,
        block,
        fee_owner,
        wide,
        tx,
    )
    .map_err(unwrap_fault)
}

/// As [`run_tx`], calling `tracer` before each opcode.
#[allow(clippy::too_many_arguments)]
pub fn run_tx_traced<S: State, T: Tracer>(
    state: S,
    spec: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
    tracer: &mut T,
) -> Result<(ExecResult, StateDiff), ExecError<S::Error>> {
    let pre = !rules
        .spec_id
        .is_enabled_in(revm::primitives::hardfork::SpecId::PRAGUE);
    run_db_traced(
        RevmState(state, pre),
        spec,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        tracer,
    )
    .map_err(unwrap_fault)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashMap, convert::Infallible};
    use xone_chainspec::Network;

    /// Accounts with code and no storage.
    #[derive(Default)]
    struct Mem {
        accounts: HashMap<Address, AccountView>,
        code: HashMap<B256, Bytes>,
        asked_code: usize,
        slots: HashMap<(Address, U256), U256>,
    }

    impl State for &mut Mem {
        type Error = Infallible;
        fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
            Ok(self.accounts.get(&a).cloned())
        }
        fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
            self.asked_code += 1;
            Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
        }
        fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
            Ok(self.slots.get(&(a, k)).copied().unwrap_or(U256::ZERO))
        }
        fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
            Ok(B256::ZERO)
        }
    }

    struct Count(Vec<u8>);
    impl Tracer for Count {
        fn step(&mut self, s: &crate::hooks::Step<'_>) {
            self.0.push(s.op());
        }
    }

    fn block_and_tx() -> (ChainSpec, u64, XdcBlock, TxInput, Address) {
        let spec = Network::Apothem.spec();
        let n = 90_000_000;
        let block = XdcBlock {
            number: n,
            gas_limit: 30_000_000,
            ..Default::default()
        };
        let (from, to) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let tx = TxInput {
            caller: from,
            to: Some(to),
            gas_limit: 100_000,
            ..Default::default()
        };
        (spec, n, block, tx, to)
    }

    /// `to` holds PUSH1 0, PUSH1 0, SSTORE, and is told to the engine by hash only.
    fn mem(to: Address, inline_code: bool) -> Mem {
        let code = Bytes::from_static(&[0x60, 0, 0x60, 0, 0x55]);
        let hash = alloy_primitives::keccak256(&code);
        let mut m = Mem::default();
        m.accounts.insert(
            to,
            AccountView {
                code_hash: hash,
                code: inline_code.then(|| code.clone()),
                ..Default::default()
            },
        );
        m.code.insert(hash, code);
        m
    }

    #[test]
    fn traced_run_sees_each_opcode_and_matches_untraced() {
        let (spec, n, block, tx, to) = block_and_tx();
        let rules = || crate::spec::rules(&spec, n).unwrap();
        let (a, _) = run_tx(&mut mem(to, true), &spec, rules(), &block, None, [], &tx).unwrap();
        let mut t = Count(vec![]);
        let (b, _) = run_tx_traced(
            &mut mem(to, true),
            &spec,
            rules(),
            &block,
            None,
            [],
            &tx,
            &mut t,
        )
        .unwrap();
        assert_eq!(t.0, [0x60, 0x60, 0x55, 0x00]); // the last is the implicit STOP
        assert!(a.success && b.success);
        assert_eq!(a.gas_used, b.gas_used);
    }

    #[test]
    fn engine_selection_refuses_what_the_build_lacks() {
        assert_eq!(Engine::select("revm"), Ok(Engine::Revm));
        assert_eq!(Engine::default(), Engine::Revm);
        assert!(Engine::select("geth").is_err());
        let evm2 = Engine::select("evm2");
        if cfg!(feature = "evm2-backend") {
            assert_eq!(evm2, Ok(Engine::Evm2));
        } else {
            assert!(evm2.unwrap_err().contains("--features evm2-backend"));
        }
    }

    #[cfg(not(feature = "evm2-backend"))]
    #[test]
    fn evm2_without_the_feature_is_unsupported_not_revm() {
        let (spec, n, block, tx, to) = block_and_tx();
        let rules = crate::spec::rules(&spec, n).unwrap();
        match run_tx_on(
            Engine::Evm2,
            &mut mem(to, true),
            &spec,
            rules,
            &block,
            None,
            [],
            &tx,
        ) {
            Err(ExecError::Unsupported(m)) => assert!(m.contains("evm2-backend")),
            other => panic!("{other:?}"),
        }
    }

    /// The same block and transaction under Ethereum rules, which evm2 carries.
    #[cfg(feature = "evm2-backend")]
    fn eth_block_and_tx() -> (ChainSpec, u64, XdcBlock, TxInput, Address) {
        let (spec, n, mut block, mut tx, to) = block_and_tx();
        tx.gas_price = 0;
        block.prevrandao = Some(B256::ZERO);
        (spec.with_ethereum_rules(), n, block, tx, to)
    }

    #[cfg(feature = "evm2-backend")]
    #[test]
    fn evm2_and_revm_agree_on_result_diff_and_steps() {
        let (spec, n, block, tx, to) = eth_block_and_tx();
        let rules = || crate::spec::rules(&spec, n).unwrap();
        let run = |e: Engine| {
            let mut t = Count(vec![]);
            let (r, d) = run_tx_traced_on(
                e,
                &mut mem(to, true),
                &spec,
                rules(),
                &block,
                None,
                [],
                &tx,
                &mut t,
            )
            .unwrap();
            (r, d, t.0)
        };
        let (a, da, sa) = run(Engine::Revm);
        let (b, db, sb) = run(Engine::Evm2);
        assert!(a.success && b.success);
        assert_eq!(
            (a.gas_used, a.execution_gas, a.state_gas, a.created),
            (b.gas_used, b.execution_gas, b.state_gas, b.created)
        );
        assert_eq!(sa, sb);
        assert_eq!(sa, [0x60, 0x60, 0x55, 0x00]);
        for who in [to, tx.caller] {
            assert_eq!(da.get(&who), db.get(&who), "{who}");
        }
        let untraced = run_tx_on(
            Engine::Evm2,
            &mut mem(to, false),
            &spec,
            rules(),
            &block,
            None,
            [],
            &tx,
        )
        .unwrap();
        assert_eq!(untraced.0.gas_used, b.gas_used);
        assert_eq!(untraced.1.get(&to), db.get(&to));
    }

    /// Every hook a tracer gets, as text.
    #[cfg(feature = "evm2-backend")]
    #[derive(Default)]
    struct Events(Vec<String>);
    #[cfg(feature = "evm2-backend")]
    impl Tracer for Events {
        fn step(&mut self, s: &crate::hooks::Step<'_>) {
            self.0.push(format!(
                "step {} {:#x} {} {} {:?} {}",
                s.pc(),
                s.op(),
                s.gas_left(),
                s.stack_len(),
                s.peek(0),
                s.target()
            ));
        }
        fn enter(&mut self, f: &crate::hooks::Enter<'_>) {
            // the gas facts only evm2 knows at entry are not part of what both engines report
            let f = crate::hooks::Enter {
                reservoir: None,
                parent_regular: None,
                ..*f
            };
            self.0.push(format!("enter {f:?}"));
        }
        fn exit(&mut self, f: &crate::hooks::Exit<'_>) {
            self.0.push(format!("exit {f:?}"));
        }
        fn log(&mut self, l: &Log) {
            self.0.push(format!("log {l:?}"));
        }
        fn selfdestruct(&mut self, c: Address, t: Address, v: U256) {
            self.0.push(format!("selfdestruct {c} {t} {v}"));
        }
    }

    #[cfg(feature = "evm2-backend")]
    #[test]
    fn a_contract_that_names_itself_beneficiary_is_traced_with_its_balance() {
        // geth reports every SELFDESTRUCT that runs; revm's own hook skips this one (Cancun:
        // no destruction, no transfer)
        #[derive(Default)]
        struct Sd(Vec<(Address, Address, U256)>);
        impl Tracer for Sd {
            fn selfdestruct(&mut self, c: Address, t: Address, v: U256) {
                self.0.push((c, t, v));
            }
        }
        let (spec, n, block, mut tx, to) = eth_block_and_tx();
        tx.gas_limit = 1_000_000;
        let code = Bytes::from(vec![0x30, 0xff]);
        let hash = alloy_primitives::keccak256(&code);
        let mut m = Mem::default();
        m.accounts.insert(
            to,
            AccountView {
                balance: U256::from(7),
                code_hash: hash,
                code: Some(code.clone()),
                ..Default::default()
            },
        );
        m.code.insert(hash, code);
        let mut t = Sd::default();
        let r = run_tx_routed_traced(
            Engine::Revm,
            &mut m,
            &spec,
            crate::spec::rules(&spec, n).unwrap(),
            &block,
            None,
            [],
            &tx,
            &mut t,
        );
        assert!(r.result.unwrap().0.success);
        assert_eq!(t.0, vec![(to, to, U256::from(7))]);
    }

    #[cfg(feature = "evm2-backend")]
    #[test]
    fn evm2_and_revm_give_a_tracer_the_same_hooks() {
        let (spec, n, block, mut tx, to) = eth_block_and_tx();
        tx.gas_limit = 1_000_000;
        let (b, c) = (Address::repeat_byte(0xb0), Address::repeat_byte(0xc0));
        let p20 = |a: Address| [&[0x73][..], a.as_slice()].concat();
        // A: LOG0; CALL B; STATICCALL C; CREATE(init 0x00); SELFDESTRUCT to C.
        // B: LOG0; REVERT (its log is dropped). C: STOP.
        let mut a_code = vec![0x60, 0, 0x60, 0, 0xa0];
        a_code.extend([0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]);
        a_code.extend(p20(b));
        a_code.extend([0x5a, 0xf1, 0x50]);
        a_code.extend([0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]);
        a_code.extend(p20(c));
        a_code.extend([0x5a, 0xfa, 0x50]);
        a_code.extend([
            0x60, 0, 0x60, 0, 0x53, 0x60, 1, 0x60, 0, 0x60, 0, 0xf0, 0x50,
        ]);
        a_code.extend(p20(c));
        a_code.push(0xff);
        let codes = [
            (to, a_code),
            (b, vec![0x60, 0, 0x60, 0, 0xa0, 0x60, 0, 0x60, 0, 0xfd]),
            (c, vec![0x00]),
        ];
        let state = || {
            let mut m = Mem::default();
            for (at, code) in &codes {
                let code = Bytes::from(code.clone());
                let hash = alloy_primitives::keccak256(&code);
                m.accounts.insert(
                    *at,
                    AccountView {
                        balance: U256::from(7),
                        code_hash: hash,
                        code: Some(code.clone()),
                        ..Default::default()
                    },
                );
                m.code.insert(hash, code);
            }
            m
        };
        let rules = || crate::spec::rules(&spec, n).unwrap();
        let run = |e: Engine| {
            let mut t = Events::default();
            let r = run_tx_routed_traced(
                e,
                &mut state(),
                &spec,
                rules(),
                &block,
                None,
                [],
                &tx,
                &mut t,
            );
            assert_eq!(r.fallback, None);
            let (r, _) = r.result.unwrap();
            (r.gas_used, r.success, t.0)
        };
        let (on_revm, on_evm2) = (run(Engine::Revm), run(Engine::Evm2));
        assert!(on_revm.1, "{:#?}", on_revm.2);
        for kind in ["Call", "StaticCall", "Create", "selfdestruct", "log Log"] {
            assert!(
                on_revm.2.iter().any(|e| e.contains(kind)),
                "{kind}: {:#?}",
                on_revm.2
            );
        }
        if on_revm != on_evm2 {
            let first = on_revm.2.iter().zip(&on_evm2.2).position(|(x, y)| x != y);
            panic!(
                "first difference at {first:?}: revm {:?} evm2 {:?}; gas {} {}",
                first.map(|i| &on_revm.2[i]),
                first.map(|i| &on_evm2.2[i]),
                on_revm.0,
                on_evm2.0
            );
        }
    }

    /// ERC-7562 reads the code size of the account an op names and the value an SLOAD reads at
    /// the step, before the op runs; both engines give the same values and the reads are free
    /// (a read that warmed the slot or account would make the op cheaper).
    #[cfg(feature = "evm2-backend")]
    #[test]
    fn evm2_and_revm_give_a_tracer_the_same_state_reads_and_the_same_gas() {
        #[derive(Default)]
        struct Reads(Vec<(u8, crate::hooks::Peeked)>);
        impl Tracer for Reads {
            fn reads_state(&self) -> bool {
                true
            }
            fn step(&mut self, s: &crate::hooks::Step<'_>) {
                if s.peeked() != crate::hooks::Peeked::default() {
                    self.0.push((s.op(), s.peeked()));
                }
            }
        }
        let (spec, n, block, mut tx, to) = eth_block_and_tx();
        tx.gas_limit = 1_000_000;
        let (b, absent) = (Address::repeat_byte(0xb0), Address::repeat_byte(0xd0));
        let p20 = |a: Address| [&[0x73][..], a.as_slice()].concat();
        // SLOAD 1 (5 in the database); SSTORE 2 := 9; SLOAD 2 (9, written); SLOAD 3 (unset);
        // EXTCODESIZE B; EXTCODEHASH of an absent account; CALL B; STOP
        let mut a_code = vec![0x60, 1, 0x54, 0x50, 0x60, 9, 0x60, 2, 0x55];
        a_code.extend([0x60, 2, 0x54, 0x50, 0x60, 3, 0x54, 0x50]);
        a_code.extend(p20(b));
        a_code.extend([0x3b, 0x50]);
        a_code.extend(p20(absent));
        a_code.extend([0x3f, 0x50]);
        a_code.extend([0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]);
        a_code.extend(p20(b));
        a_code.extend([0x5a, 0xf1, 0x50, 0x00]);
        let b_code = vec![0x60, 1, 0x54, 0x50, 0x00];
        let state = || {
            let mut m = Mem::default();
            for (at, code) in [(to, &a_code), (b, &b_code)] {
                let code = Bytes::from(code.clone());
                let hash = alloy_primitives::keccak256(&code);
                m.accounts.insert(
                    at,
                    AccountView {
                        code_hash: hash,
                        code: Some(code.clone()),
                        ..Default::default()
                    },
                );
                m.code.insert(hash, code);
            }
            m.slots.insert((to, U256::from(1)), U256::from(5));
            m.slots.insert((b, U256::from(1)), U256::from(6));
            m
        };
        let rules = || crate::spec::rules(&spec, n).unwrap();
        let traced = |e: Engine| {
            let mut t = Reads::default();
            let r = run_tx_routed_traced(
                e,
                &mut state(),
                &spec,
                rules(),
                &block,
                None,
                [],
                &tx,
                &mut t,
            );
            assert_eq!(r.fallback, None);
            let (r, _) = r.result.unwrap();
            assert!(r.success);
            (r.gas_used, t.0)
        };
        let untraced = |e: Engine| {
            run_tx_on(e, &mut state(), &spec, rules(), &block, None, [], &tx)
                .unwrap()
                .0
                .gas_used
        };
        let (on_revm, on_evm2) = (traced(Engine::Revm), traced(Engine::Evm2));
        let some = |v: u64| Some(U256::from(v));
        let code = |a: Address, l: usize| crate::hooks::Peeked {
            code: Some((a, l)),
            slot: None,
        };
        let slot = |v| crate::hooks::Peeked {
            code: None,
            slot: some(v),
        };
        assert_eq!(
            on_revm.1,
            vec![
                (0x54, slot(5)),
                (0x54, slot(9)),
                (0x54, slot(0)),
                (0x3b, code(b, b_code.len())),
                (0x3f, code(absent, 0)),
                (0xf1, code(b, b_code.len())),
                (0x54, slot(6)),
            ]
        );
        assert_eq!(on_revm, on_evm2);
        assert_eq!(on_revm.0, untraced(Engine::Revm));
        assert_eq!(on_evm2.0, untraced(Engine::Evm2));
    }

    /// A tracer that reads the state after each step and frame (geth's JS `db`) sees the same
    /// values on both engines, the writes of the step just run included, and the reads are free.
    #[cfg(feature = "evm2-backend")]
    #[test]
    fn evm2_and_revm_lend_a_tracer_the_same_state_after_each_hook_and_the_same_gas() {
        use crate::hooks::{Enter, Exit, PeekDb, Step};
        #[derive(Debug, Clone, PartialEq, Eq)]
        enum Ev {
            Step(u8),
            End,
            Enter(Address),
            Exit,
            Db(U256, U256, usize, bool, bool, u64),
        }
        struct Reads {
            to: Address,
            b: Address,
            absent: Address,
            ev: Vec<Ev>,
        }
        impl Tracer for Reads {
            fn reads_db(&self) -> bool {
                true
            }
            fn with_db(&mut self, db: &mut dyn PeekDb) {
                let d = Ev::Db(
                    db.storage(self.to, U256::from(2)),
                    db.storage(self.b, U256::from(1)),
                    db.code(self.b).len(),
                    db.exists(self.absent),
                    db.exists(self.b),
                    db.nonce(self.to),
                );
                self.ev.push(d);
            }
            fn step(&mut self, s: &Step<'_>) {
                self.ev.push(Ev::Step(s.op()));
            }
            fn step_end(&mut self, _: &Step<'_>) {
                self.ev.push(Ev::End);
            }
            fn enter(&mut self, e: &Enter<'_>) {
                self.ev.push(Ev::Enter(e.to));
            }
            fn exit(&mut self, _: &Exit<'_>) {
                self.ev.push(Ev::Exit);
            }
        }
        let (spec, n, block, mut tx, to) = eth_block_and_tx();
        tx.gas_limit = 1_000_000;
        let (b, absent) = (Address::repeat_byte(0xb0), Address::repeat_byte(0xd0));
        let p20 = |a: Address| [&[0x73][..], a.as_slice()].concat();
        // SSTORE 2 := 9; BALANCE of an absent account; CALL B (B: SSTORE 1 := 4); STOP
        let mut a_code = vec![0x60, 9, 0x60, 2, 0x55];
        a_code.extend(p20(absent));
        a_code.extend([0x31, 0x50]);
        a_code.extend([0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]);
        a_code.extend(p20(b));
        a_code.extend([0x5a, 0xf1, 0x50, 0x00]);
        let b_code = vec![0x60, 4, 0x60, 1, 0x55, 0x00];
        let state = || {
            let mut m = Mem::default();
            for (at, code) in [(to, &a_code), (b, &b_code)] {
                let code = Bytes::from(code.clone());
                let hash = alloy_primitives::keccak256(&code);
                m.accounts.insert(
                    at,
                    AccountView {
                        code_hash: hash,
                        code: Some(code.clone()),
                        nonce: 1,
                        ..Default::default()
                    },
                );
                m.code.insert(hash, code);
            }
            m.slots.insert((b, U256::from(1)), U256::from(6));
            m
        };
        let rules = || crate::spec::rules(&spec, n).unwrap();
        let traced = |e: Engine| {
            let mut t = Reads {
                to,
                b,
                absent,
                ev: Vec::new(),
            };
            let r = run_tx_routed_traced(
                e,
                &mut state(),
                &spec,
                rules(),
                &block,
                None,
                [],
                &tx,
                &mut t,
            );
            assert_eq!(r.fallback, None);
            let (r, _) = r.result.unwrap();
            assert!(r.success);
            (r.gas_used, t.ev)
        };
        let untraced = |e: Engine| {
            run_tx_on(e, &mut state(), &spec, rules(), &block, None, [], &tx)
                .unwrap()
                .0
                .gas_used
        };
        let (on_revm, on_evm2) = (traced(Engine::Revm), traced(Engine::Evm2));
        let db =
            |a2: u64, b1: u64| Ev::Db(U256::from(a2), U256::from(b1), b_code.len(), false, true, 1);
        // an SSTORE shows at its own step's end; the top frame's entry comes first
        assert_eq!(on_revm.1.first(), Some(&Ev::Enter(to)));
        assert!(on_revm.1.contains(&Ev::Step(0x55)));
        let after = |op: u8, nth: usize, ev: &[Ev]| {
            let i = ev
                .iter()
                .enumerate()
                .filter(|(_, e)| **e == Ev::Step(op))
                .nth(nth)
                .map(|(i, _)| i)
                .unwrap();
            assert_eq!(ev[i + 1], Ev::End);
            ev[i + 2].clone()
        };
        assert_eq!(after(0x55, 0, &on_revm.1), db(9, 6));
        assert_eq!(after(0x55, 1, &on_revm.1), db(9, 4));
        assert_eq!(on_revm.1.last(), Some(&db(9, 4)));
        // Each read labelled by the hook it follows. evm2 ends a CALL step once the child returned
        // (`Step::settles_calls`), revm before the child runs, so that one read differs in place
        // and in what it sees; every other read is the same, in the same order.
        let labelled = |ev: &[Ev]| {
            let (mut ops, mut out, mut last) = (vec![0u8], Vec::new(), None);
            for e in ev {
                match e {
                    Ev::Step(op) => {
                        if let Some(t) = ops.last_mut() {
                            *t = *op;
                        }
                    }
                    Ev::Enter(_) => {
                        last = Some(e.clone());
                        ops.push(0);
                        continue;
                    }
                    Ev::Exit => {
                        ops.pop();
                        last = Some(Ev::Exit);
                        continue;
                    }
                    Ev::End => last = ops.last().map(|op| Ev::Step(*op)),
                    Ev::Db(..) => {
                        if let Some(l) = last.take().filter(|l| *l != Ev::Step(0xf1)) {
                            out.push((l, e.clone()));
                        }
                    }
                }
            }
            out
        };
        let (r, e) = (labelled(&on_revm.1), labelled(&on_evm2.1));
        assert_eq!(
            r.len(),
            on_revm.1.iter().filter(|e| matches!(e, Ev::Db(..))).count() - 1
        );
        if r != e {
            let first = r.iter().zip(&e).position(|(a, b)| a != b);
            panic!("first difference at {first:?}: revm {r:?}\nevm2 {e:?}");
        }
        assert_eq!(on_revm.0, untraced(Engine::Revm));
        assert_eq!(on_evm2.0, untraced(Engine::Evm2));
    }

    /// A tracer that says stop (geth `evm.Cancel`) halts the run at the next step on both
    /// engines: an endless loop and the frame it calls end, the transaction fails with all its
    /// gas, after the same steps.
    #[cfg(feature = "evm2-backend")]
    #[test]
    fn a_tracer_that_says_stop_halts_the_run_on_both_engines() {
        struct Stop {
            after: usize,
            ops: Vec<u8>,
        }
        impl Tracer for Stop {
            fn stops(&self) -> bool {
                self.ops.len() >= self.after
            }
            fn step(&mut self, s: &crate::hooks::Step<'_>) {
                self.ops.push(s.op());
            }
        }
        let (spec, n, block, mut tx, to) = eth_block_and_tx();
        tx.gas_limit = 1_000_000;
        let b = Address::repeat_byte(0xb0);
        // A: CALL B with all the gas, then loop forever. B: loop forever.
        let mut a_code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        a_code.extend(b.as_slice());
        a_code.extend([0x5a, 0xf1, 0x50, 0x5b, 0x60, 34, 0x56]);
        let b_code = vec![0x5b, 0x60, 0, 0x56];
        assert_eq!(a_code[34], 0x5b);
        let state = || {
            let mut m = Mem::default();
            for (at, code) in [(to, &a_code), (b, &b_code)] {
                let code = Bytes::from(code.clone());
                let hash = alloy_primitives::keccak256(&code);
                m.accounts.insert(
                    at,
                    AccountView {
                        code_hash: hash,
                        code: Some(code.clone()),
                        ..Default::default()
                    },
                );
                m.code.insert(hash, code);
            }
            m
        };
        let rules = || crate::spec::rules(&spec, n).unwrap();
        // stop inside B's loop (A then halts at its next step too), and at the first step
        for after in [20, 0] {
            let run = |e: Engine| {
                let mut t = Stop {
                    after,
                    ops: Vec::new(),
                };
                let r = run_tx_routed_traced(
                    e,
                    &mut state(),
                    &spec,
                    rules(),
                    &block,
                    None,
                    [],
                    &tx,
                    &mut t,
                );
                assert_eq!(r.fallback, None);
                let (r, _) = r.result.unwrap();
                (r.success, r.gas_used, t.ops)
            };
            let (on_revm, on_evm2) = (run(Engine::Revm), run(Engine::Evm2));
            assert!(!on_revm.0, "{on_revm:?}");
            assert_eq!(on_revm.1, tx.gas_limit);
            assert_eq!(on_revm.2.len(), after);
            assert_eq!(on_revm, on_evm2);
        }
    }

    /// Before Prague an EIP-7702 designator is plain code: a call to it runs 0xef and halts (geth
    /// resolves designators only under `IsPrague`; Hive rpc-compat
    /// `calltracer-fork-prague-delegation-pre`). From Prague the call runs the delegate's code.
    /// Both engines.
    #[cfg(feature = "evm2-backend")]
    #[test]
    fn a_designator_is_plain_code_before_prague_and_a_delegation_from_it_on_both_engines() {
        use revm::{interpreter::InstructionResult, primitives::hardfork::SpecId};
        #[derive(Default, Debug, PartialEq)]
        struct Frames(Vec<(usize, u8)>, Vec<InstructionResult>, usize);
        impl Tracer for Frames {
            fn step(&mut self, s: &crate::hooks::Step<'_>) {
                self.0.push((self.2, s.op()));
            }
            fn enter(&mut self, _: &crate::hooks::Enter<'_>) {
                self.2 += 1;
            }
            fn exit(&mut self, x: &crate::hooks::Exit<'_>) {
                self.2 -= 1;
                self.1.push(x.result);
            }
        }
        let (spec, n, block, mut tx, to) = eth_block_and_tx();
        tx.gas_limit = 1_000_000;
        let (e7, c3) = (Address::repeat_byte(0xe7), Address::repeat_byte(0xc3));
        // to: CALL e7 with 0x10000 gas; e7: designator to c3; c3: PUSH1 1, STOP
        let mut a_code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        a_code.extend(e7.as_slice());
        a_code.extend([0x62, 1, 0, 0, 0xf1, 0x50, 0x00]);
        let designator = [&[0xef, 0x01, 0x00][..], c3.as_slice()].concat();
        let state = || {
            let mut m = Mem::default();
            for (at, code) in [
                (to, a_code.clone()),
                (e7, designator.clone()),
                (c3, vec![0x60, 1, 0x00]),
            ] {
                let code = Bytes::from(code);
                let hash = alloy_primitives::keccak256(&code);
                m.accounts.insert(
                    at,
                    AccountView {
                        code_hash: hash,
                        code: Some(code.clone()),
                        ..Default::default()
                    },
                );
                m.code.insert(hash, code);
            }
            m
        };
        for (fork, child) in [
            (SpecId::CANCUN, vec![(2, 0xef)]),
            (SpecId::PRAGUE, vec![(2, 0x60), (2, 0x00)]),
        ] {
            let rules = || {
                let mut r = crate::spec::rules(&spec, n).unwrap();
                r.spec_id = fork;
                r
            };
            let run = |e: Engine| {
                let mut t = Frames::default();
                let r = run_tx_routed_traced(
                    e,
                    &mut state(),
                    &spec,
                    rules(),
                    &block,
                    None,
                    [],
                    &tx,
                    &mut t,
                );
                assert_eq!(r.fallback, None);
                let (r, _) = r.result.unwrap();
                (r.gas_used, t)
            };
            let (on_revm, on_evm2) = (run(Engine::Revm), run(Engine::Evm2));
            let got: Vec<_> = on_revm.1 .0.iter().filter(|s| s.0 == 2).copied().collect();
            assert_eq!(got, child, "{fork:?}");
            let halted = on_revm.1 .1.first().is_some_and(|r| r.is_halt());
            assert_eq!(
                halted,
                fork == SpecId::CANCUN,
                "{fork:?} {:?}",
                on_revm.1 .1
            );
            assert_eq!(on_revm, on_evm2, "{fork:?}");
        }
    }

    /// geth names the contract that runs a DELEGATECALL as the frame's `from` (Hive rpc-compat
    /// `calltracer-nested`); both engines' messages carry the msg.sender it passes on.
    #[cfg(feature = "evm2-backend")]
    #[test]
    fn a_delegatecall_frame_comes_from_the_contract_that_ran_it_on_both_engines() {
        #[derive(Default)]
        struct Froms(Vec<(crate::hooks::CallKind, Address, Address)>);
        impl Tracer for Froms {
            fn enter(&mut self, f: &crate::hooks::Enter<'_>) {
                self.0.push((f.kind, f.from, f.to));
            }
        }
        let (spec, n, block, mut tx, to) = eth_block_and_tx();
        tx.gas_limit = 1_000_000;
        let b = Address::repeat_byte(0xb0);
        // A: DELEGATECALL(GAS, B, 0, 0, 0, 0); STOP. B: STOP
        let mut a_code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        a_code.extend(b.as_slice());
        a_code.extend([0x5a, 0xf4, 0x50, 0x00]);
        let state = || {
            let mut m = Mem::default();
            for (at, code) in [(to, a_code.clone()), (b, vec![0x00])] {
                let code = Bytes::from(code);
                let hash = alloy_primitives::keccak256(&code);
                m.accounts.insert(
                    at,
                    AccountView {
                        code_hash: hash,
                        code: Some(code.clone()),
                        ..Default::default()
                    },
                );
                m.code.insert(hash, code);
            }
            m
        };
        for e in [Engine::Revm, Engine::Evm2] {
            let mut t = Froms::default();
            let r = run_tx_routed_traced(
                e,
                &mut state(),
                &spec,
                crate::spec::rules(&spec, n).unwrap(),
                &block,
                None,
                [],
                &tx,
                &mut t,
            );
            assert!(r.result.unwrap().0.success);
            assert_eq!(
                t.0,
                vec![
                    (crate::hooks::CallKind::Call, tx.caller, to),
                    (crate::hooks::CallKind::DelegateCall, to, b),
                ],
                "{e:?}"
            );
        }
    }

    #[cfg(feature = "evm2-backend")]
    #[test]
    fn evm2_refuses_what_it_does_not_carry_yet() {
        let (spec, n, block, tx, to) = block_and_tx();
        let xdc = |engine| {
            let rules = crate::spec::rules(&spec, n).unwrap();
            let mut state = mem(to, true);
            let r = run_tx_on(engine, &mut state, &spec, rules, &block, None, [], &tx);
            format!("{:?}", r.unwrap())
        };
        assert_eq!(
            xdc(Engine::Evm2),
            xdc(Engine::Revm),
            "XDC rules run on evm2"
        );
        let (spec, n, block, tx, to) = eth_block_and_tx();
        let rules = || crate::spec::rules(&spec, n).unwrap();
        // 2^256: a wide target sends the transaction from evm2 to revm
        let mut w = vec![0u8; 33];
        w[0] = 1;
        let wide = || [(to, xone_primitives::WideBalance::from_be_bytes(&w))];
        let routed = |e| {
            let r = run_tx_routed(
                e,
                &mut mem(to, true),
                &spec,
                rules(),
                &block,
                None,
                wide(),
                &tx,
            );
            (format!("{:?}", r.result), r.fallback)
        };
        let (on_revm, none) = routed(Engine::Revm);
        assert_eq!(none, None);
        assert_eq!(
            routed(Engine::Evm2),
            (
                on_revm,
                Some(crate::wide_guard::WideTrigger::WideAccount(to))
            )
        );
        // the tracer sees the steps of the run that is kept, once
        let steps = |e| {
            let mut t = Count(vec![]);
            run_tx_traced_on(
                e,
                &mut mem(to, true),
                &spec,
                rules(),
                &block,
                None,
                wide(),
                &tx,
                &mut t,
            )
            .unwrap();
            t.0
        };
        assert_eq!(steps(Engine::Evm2), steps(Engine::Revm));
        let trc21 = TxInput {
            token_fee: Some(U256::from(1)),
            ..tx.clone()
        };
        match run_tx_on(
            Engine::Evm2,
            &mut mem(to, true),
            &spec,
            rules(),
            &block,
            None,
            [],
            &trc21,
        ) {
            Err(ExecError::Unsupported(m)) => assert!(m.contains("TRC21"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    /// [`Count`] that can be put back ([`Tracer::checkpoint`]).
    #[cfg(feature = "evm2-backend")]
    #[derive(Clone, Default)]
    struct Once(Vec<u8>);
    #[cfg(feature = "evm2-backend")]
    impl Tracer for Once {
        fn checkpoint(&self) -> Option<Self> {
            Some(self.clone())
        }
        fn step(&mut self, s: &crate::hooks::Step<'_>) {
            self.0.push(s.op());
        }
    }

    /// [`Mem`] counting the reads of the sender's account: every evm2 run reads it afresh, so the
    /// count tells how many times a transaction ran.
    #[cfg(feature = "evm2-backend")]
    struct Runs<'a> {
        mem: &'a mut Mem,
        sender: Address,
        reads: usize,
    }
    #[cfg(feature = "evm2-backend")]
    impl State for &mut Runs<'_> {
        type Error = Infallible;
        fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
            if a == self.sender {
                self.reads += 1;
            }
            (&mut *self.mem).account(a)
        }
        fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
            (&mut *self.mem).code(h)
        }
        fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
            (&mut *self.mem).storage(a, k)
        }
        fn block_hash(&mut self, n: u64) -> Result<B256, Infallible> {
            (&mut *self.mem).block_hash(n)
        }
    }

    /// A traced transaction evm2 keeps runs once when its tracer can be put back, with the hooks
    /// and the result of the two-run path; when the guard drops evm2's result, the tracer is put
    /// back and sees only revm's run.
    #[cfg(feature = "evm2-backend")]
    #[test]
    fn a_traced_transaction_kept_on_evm2_runs_once() {
        use std::collections::BTreeSet;
        let (spec, n, block, tx, to) = eth_block_and_tx();
        let rules = || crate::spec::rules(&spec, n).unwrap();
        // the result as text, and how many times the sender was read
        #[allow(clippy::too_many_arguments)]
        fn on_evm2<T: Tracer>(
            spec: &ChainSpec,
            rules: XdcRules,
            block: &XdcBlock,
            tx: &TxInput,
            to: Address,
            wide: &BTreeSet<Address>,
            message: bool,
            tracer: Option<&mut T>,
        ) -> (String, usize) {
            let mut mem = mem(to, true);
            let mut runs = Runs {
                mem: &mut mem,
                sender: tx.caller,
                reads: 0,
            };
            let mut r = if message {
                evm2_call_tx(&mut runs, spec, rules, block, None, wide, tx, tracer)
            } else {
                evm2_block_tx(&mut runs, spec, rules, block, None, wide, tx, tracer)
            };
            // evm2 gives the loaded accounts in no set order
            if let Ok(Ok(run)) = r.as_mut() {
                run.changes.sort_by_key(|(a, _)| *a);
            }
            (format!("{r:?}"), runs.reads)
        }
        let none = BTreeSet::new();
        for message in [false, true] {
            let (untraced, one_run) = on_evm2(
                &spec,
                rules(),
                &block,
                &tx,
                to,
                &none,
                message,
                None::<&mut NoTrace>,
            );
            assert!(untraced.starts_with("Ok(Ok("), "{untraced}");
            assert!(one_run > 0);
            // a tracer that cannot be put back: an untraced run, then a traced one
            let mut two = Count(vec![]);
            let (before, reads) = on_evm2(
                &spec,
                rules(),
                &block,
                &tx,
                to,
                &none,
                message,
                Some(&mut two),
            );
            assert_eq!(reads, 2 * one_run, "message {message}");
            let mut once = Once::default();
            let (after, reads) = on_evm2(
                &spec,
                rules(),
                &block,
                &tx,
                to,
                &none,
                message,
                Some(&mut once),
            );
            assert_eq!(reads, one_run, "message {message}: ran more than once");
            assert_eq!(after, before);
            assert_eq!(once.0, two.0);
            assert_eq!(once.0, [0x60, 0x60, 0x55, 0x00]);
            // a wide target: the guard drops evm2's result and the tracer is put back
            let wide = BTreeSet::from([to]);
            let mut dropped = Once::default();
            let (r, _) = on_evm2(
                &spec,
                rules(),
                &block,
                &tx,
                to,
                &wide,
                message,
                Some(&mut dropped),
            );
            assert_eq!(r, format!("Ok(Err(WideAccount({to:?})))"));
            assert!(dropped.0.is_empty(), "{:?}", dropped.0);
        }
        // the routed path: once when kept; revm's steps alone when handed to revm
        let routed = |wide: bool, t: &mut Once| {
            let mut mem = mem(to, true);
            let mut runs = Runs {
                mem: &mut mem,
                sender: tx.caller,
                reads: 0,
            };
            let mut w = vec![0u8; 33];
            w[0] = 1;
            let wide = wide.then(|| (to, xone_primitives::WideBalance::from_be_bytes(&w)));
            let r = run_tx_routed_traced(
                Engine::Evm2,
                &mut runs,
                &spec,
                rules(),
                &block,
                None,
                wide,
                &tx,
                t,
            );
            (format!("{:?}", r.result), r.fallback, runs.reads)
        };
        let mut untraced = Runs {
            mem: &mut mem(to, true),
            sender: tx.caller,
            reads: 0,
        };
        run_tx_on(
            Engine::Evm2,
            &mut untraced,
            &spec,
            rules(),
            &block,
            None,
            [],
            &tx,
        )
        .unwrap();
        let mut kept = Once::default();
        let (r, fallback, reads) = routed(false, &mut kept);
        assert_eq!((fallback, reads), (None, untraced.reads));
        assert!(r.starts_with("Ok("), "{r}");
        assert_eq!(kept.0, [0x60, 0x60, 0x55, 0x00]);
        let mut handed = Once::default();
        let (_, fallback, _) = routed(true, &mut handed);
        assert_eq!(
            fallback,
            Some(crate::wide_guard::WideTrigger::WideAccount(to))
        );
        let mut on_revm = Count(vec![]);
        run_tx_traced(
            &mut mem(to, true),
            &spec,
            rules(),
            &block,
            None,
            [],
            &tx,
            &mut on_revm,
        )
        .unwrap();
        assert_eq!(handed.0, on_revm.0);
    }

    #[cfg(feature = "evm2-backend")]
    #[test]
    fn evm2_hands_back_the_states_own_error() {
        #[derive(Debug, thiserror::Error)]
        #[error("store down")]
        struct Down;
        struct Broken;
        impl State for Broken {
            type Error = Down;
            fn account(&mut self, _: Address) -> Result<Option<AccountView>, Down> {
                Err(Down)
            }
            fn code(&mut self, _: B256) -> Result<Bytes, Down> {
                Err(Down)
            }
            fn storage(&mut self, _: Address, _: U256) -> Result<U256, Down> {
                Err(Down)
            }
            fn block_hash(&mut self, _: u64) -> Result<B256, Down> {
                Err(Down)
            }
        }
        let (spec, n, block, tx, _) = eth_block_and_tx();
        let rules = crate::spec::rules(&spec, n).unwrap();
        match run_tx_on(Engine::Evm2, Broken, &spec, rules, &block, None, [], &tx) {
            Err(ExecError::Database(Down)) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn code_the_state_does_not_hand_over_is_fetched_by_hash() {
        let (spec, n, block, tx, to) = block_and_tx();
        let rules = crate::spec::rules(&spec, n).unwrap();
        let mut m = mem(to, false);
        let (r, _) = run_tx(&mut m, &spec, rules, &block, None, [], &tx).unwrap();
        assert!(r.success);
        assert!(m.asked_code > 0, "the engine never asked for the code");
    }

    #[test]
    fn a_state_failure_comes_back_as_the_states_own_error() {
        #[derive(Debug, thiserror::Error)]
        #[error("store down")]
        struct Down;
        struct Broken;
        impl State for Broken {
            type Error = Down;
            fn account(&mut self, _: Address) -> Result<Option<AccountView>, Down> {
                Err(Down)
            }
            fn code(&mut self, _: B256) -> Result<Bytes, Down> {
                Err(Down)
            }
            fn storage(&mut self, _: Address, _: U256) -> Result<U256, Down> {
                Err(Down)
            }
            fn block_hash(&mut self, _: u64) -> Result<B256, Down> {
                Err(Down)
            }
        }
        let (spec, n, block, tx, _) = block_and_tx();
        let rules = crate::spec::rules(&spec, n).unwrap();
        match run_tx(Broken, &spec, rules, &block, None, [], &tx) {
            Err(ExecError::Database(Down)) => {}
            other => panic!("{other:?}"),
        }
    }
}
