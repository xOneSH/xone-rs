//! The evm2 1.0.0 engine behind [`crate::api::run_tx_on`] (cargo feature `evm2-backend`).
//!
//! Ethereum rules, and the XDC rules that are data: the fork row, the calldata price, the refund
//! cap, the Amsterdam access-list price, the block environment (BASEFEE, PREVRANDAO, a BLOBBASEFEE
//! of 0) and the transaction gas caps ([`version`], [`block_env`]); the XDC marker opcodes and
//! STATICCALL rules are instruction tables ([`crate::evm2_xdc_ops`]); the fee recipient, special
//! transactions, TRC21 token fees and the calldata floor run through evm2's transaction hooks
//! ([`crate::evm2_xdc_tx`], [`xdc_tx`]). Bogota runs its own instruction table
//! ([`crate::evm2_bogota`]). What evm2 does not carry comes back as [`ExecError::Unsupported`]
//! ([`unsupported`]). The precompile set is the row revm runs, chain spec and block number
//! ([`crate::evm2_precompiles`]).
//!
//! Wide balances (option D of `docs/evm2/wide-balance-design.md`): evm2 keeps a
//! transaction only if [`crate::wide_guard`] accepts every account it loaded, reverted frames
//! included ([`guard`]); otherwise [`run`] returns [`Evm2Run::Fallback`] and the caller re-runs
//! the transaction on revm (`api::run_tx_routed`).

use crate::hooks::{CallKind, Enter, Evm2View, Exit, PeekDb, Peeked, Step as HookStep};
use crate::{
    api::{ExecError, ExecResult, State, StateDiff, Tracer, TxInput},
    evm2_xdc_tx::{xdc_tx_registry, FeeLedger, XdcExt, XdcTx, XdcTypes},
    spec::{XdcBlock, XdcRules},
    wide_guard::{self, Touched, WideTrigger},
};
use ::evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{LazyTxEip7702, TxEnvelope},
    evm::{AccountChanges, AccountInfo, Database, Db},
    interpreter::{InstrStop, Interpreter, Message, MessageKind, MessageResult, Word},
    version::GasId,
    Evm, EvmFeatures, EvmTypesHost, ExecutionConfig, Inspector, Version,
};
use alloy_consensus::{
    transaction::{Recovered, TxEip4844Variant},
    TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy,
};
use alloy_eips::{
    eip2930::{AccessList, AccessListItem},
    eip7702::{Authorization, SignedAuthorization},
};
use alloy_primitives::{Address, Bytes, Log, TxKind, B256, U256};
use revm::interpreter::InstructionResult;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};
use xone_chainspec::ChainSpec;

/// The evm2 fork with the instruction set and gas schedule of the revm `spec_id`.
pub(crate) fn spec_id(s: crate::spec::SpecId) -> ::evm2::SpecId {
    use crate::spec::SpecId as R;
    use ::evm2::SpecId as E;
    match s {
        R::FRONTIER => E::FRONTIER,
        R::HOMESTEAD => E::HOMESTEAD,
        R::TANGERINE => E::TANGERINE,
        R::SPURIOUS_DRAGON => E::SPURIOUS_DRAGON,
        R::BYZANTIUM => E::BYZANTIUM,
        R::PETERSBURG => E::PETERSBURG,
        R::ISTANBUL => E::ISTANBUL,
        R::BERLIN => E::BERLIN,
        R::LONDON => E::LONDON,
        R::MERGE => E::MERGE,
        R::SHANGHAI => E::SHANGHAI,
        R::CANCUN => E::CANCUN,
        R::PRAGUE => E::PRAGUE,
        R::OSAKA => E::OSAKA,
        R::AMSTERDAM => E::AMSTERDAM,
    }
}

/// A [`State`] failure, kept aside: evm2 boxes database errors, so the state's own error is parked
/// here and handed back as [`ExecError::Database`].
#[derive(Debug, thiserror::Error)]
#[error("the state failed")]
struct Fault;

/// The evm2 view of a [`State`].
struct Evm2State<'f, S: State> {
    state: &'f mut S,
    fault: &'f RefCell<Option<S::Error>>,
}

impl<S: State> Evm2State<'_, S> {
    fn park<T>(&self, r: Result<T, S::Error>) -> Result<T, Fault> {
        r.map_err(|e| {
            self.fault.borrow_mut().get_or_insert(e);
            Fault
        })
    }
}

impl<S: State> Database for Evm2State<'_, S> {
    type Error = Fault;

    fn get_account(&mut self, a: &Address) -> Result<Option<AccountInfo>, Fault> {
        let v = self.state.account(*a);
        Ok(self.park(v)?.map(|v| {
            AccountInfo::new(
                v.balance,
                v.nonce,
                v.code_hash,
                v.code.map(|c| crate::evm2_code::bytecode(v.code_hash, c)),
            )
        }))
    }

    fn get_code_by_hash(&mut self, h: &B256) -> Result<Bytecode, Fault> {
        let c = self.state.code(*h);
        let c = self.park(c)?;
        Ok(if c.is_empty() {
            Bytecode::default()
        } else {
            crate::evm2_code::bytecode(*h, c)
        })
    }

    fn get_storage(&mut self, a: &Address, k: &Word) -> Result<Word, Fault> {
        let v = self.state.storage(*a, *k);
        self.park(v)
    }

    fn get_block_hash(&mut self, n: &Word) -> Result<B256, Fault> {
        // BLOCKHASH asks only inside its 256-block window, so the number fits
        let v = self.state.block_hash(n.saturating_to());
        self.park(v)
    }
}

/// [`PeekDb`] on evm2: the state's non-loading reads (`account_info_untracked`, `code_untracked`,
/// `storage_slot_untracked`: the overlay's value when the transaction loaded it, else the
/// database's, cached nowhere).
pub(crate) struct Evm2Peek<'s, 'a>(pub(crate) &'s mut ::evm2::evm::State<'a>);

impl PeekDb for Evm2Peek<'_, '_> {
    fn balance(&mut self, a: Address) -> U256 {
        self.0
            .account_info_untracked(&a)
            .ok()
            .flatten()
            .map_or(U256::ZERO, |i| i.balance)
    }

    fn nonce(&mut self, a: Address) -> u64 {
        self.0
            .account_info_untracked(&a)
            .ok()
            .flatten()
            .map_or(0, |i| i.nonce)
    }

    fn code(&mut self, a: Address) -> Bytes {
        self.0
            .code_untracked(&a)
            .map_or_else(|_| Bytes::new(), |c| c.original_bytes())
    }

    fn storage(&mut self, a: Address, k: U256) -> U256 {
        self.0.storage_slot_untracked(&a, &k).unwrap_or(U256::ZERO)
    }

    fn exists(&mut self, a: Address) -> bool {
        self.0
            .account_info_untracked(&a)
            .ok()
            .flatten()
            .is_some_and(|i| !i.is_empty())
    }
}

/// [`Peeked`] on evm2, through [`Evm2Peek`].
fn peek(interp: &mut Interpreter<'_, '_, XdcTypes>) -> Peeked {
    let op = interp.opcode();
    if !Peeked::names_state(op) {
        return Peeked::default();
    }
    let stack = [0, 1].map(|n| Interpreter::stack(interp).peek(n));
    let target = interp.message().destination;
    let db = std::cell::RefCell::new(Evm2Peek(interp.host().state_mut()));
    Peeked::of(
        op,
        |n| stack.get(n).copied().flatten(),
        target,
        |a| db.borrow_mut().code(a).len(),
        |a, k| db.borrow_mut().storage(a, k),
    )
}

/// A [`Tracer`] as an evm2 inspector.
struct Hooks<'t, T>(&'t mut T);

impl Evm2View for Interpreter<'_, '_, XdcTypes> {
    #[inline]
    fn op(&self) -> u8 {
        self.opcode()
    }
    #[inline]
    fn pc(&self) -> usize {
        Interpreter::pc(self)
    }
    #[inline]
    fn gas_left(&self) -> u64 {
        let g = self.gas();
        g.remaining().saturating_add(g.reservoir())
    }
    #[inline]
    fn regular_gas_left(&self) -> u64 {
        self.gas().remaining()
    }
    #[inline]
    fn stack_len(&self) -> usize {
        Interpreter::stack(self).len()
    }
    #[inline]
    fn peek(&self, n: usize) -> Option<U256> {
        Interpreter::stack(self).peek(n)
    }
    fn stack_vec(&self) -> Vec<U256> {
        Interpreter::stack(self).as_slice().to_vec()
    }
    #[inline]
    fn target(&self) -> Address {
        self.message().destination
    }
    fn imm(&self) -> u8 {
        let pc = Interpreter::pc(self) + 1;
        self.original_bytecode().get(pc).copied().unwrap_or(0)
    }
    fn memory(&self) -> &[u8] {
        Interpreter::memory(self).as_slice()
    }
    fn return_data(&self) -> Bytes {
        Interpreter::return_data(self).clone()
    }
    fn refund(&self) -> i64 {
        self.gas().refunded()
    }
    fn halted(&self) -> bool {
        self.result().is_err_and(|s| s.is_halt())
    }
}

fn call_kind(k: MessageKind) -> CallKind {
    match k {
        MessageKind::Call => CallKind::Call,
        MessageKind::CallCode => CallKind::CallCode,
        MessageKind::DelegateCall => CallKind::DelegateCall,
        MessageKind::StaticCall => CallKind::StaticCall,
        MessageKind::Create => CallKind::Create,
        MessageKind::Create2 => CallKind::Create2,
        // evm2 1.0.0 has no other kind; a later one would be a plain call to a tracer
        _ => CallKind::Call,
    }
}

/// evm2's stop as revm's instruction result (the two enums name the same cases).
fn stop(s: InstrStop) -> InstructionResult {
    use InstrStop as S;
    use InstructionResult as R;
    match s {
        S::Stop => R::Stop,
        S::Return => R::Return,
        S::SelfDestruct => R::SelfDestruct,
        S::Revert => R::Revert,
        S::CallTooDeep => R::CallTooDeep,
        S::OutOfFunds => R::OutOfFunds,
        S::NonceOverflow => R::NonceOverflow,
        S::OutOfGas => R::OutOfGas,
        S::MemoryOOG => R::MemoryOOG,
        S::MemoryLimitOOG => R::MemoryLimitOOG,
        S::PrecompileOOG => R::PrecompileOOG,
        S::InvalidOperandOOG => R::InvalidOperandOOG,
        S::ReentrancySentryOOG => R::ReentrancySentryOOG,
        S::CallNotAllowedInsideStatic => R::CallNotAllowedInsideStatic,
        S::StateChangeDuringStaticCall => R::StateChangeDuringStaticCall,
        S::OpcodeNotFound => R::OpcodeNotFound,
        S::InvalidFEOpcode => R::InvalidFEOpcode,
        S::InvalidJump => R::InvalidJump,
        S::NotActivated => R::NotActivated,
        S::StackUnderflow => R::StackUnderflow,
        S::StackOverflow => R::StackOverflow,
        S::OutOfOffset => R::OutOfOffset,
        S::CreateCollision => R::CreateCollision,
        S::PrecompileError => R::PrecompileError,
        S::CreateContractSizeLimit => R::CreateContractSizeLimit,
        S::CreateContractStartingWithEF => R::CreateContractStartingWithEF,
        S::CreateInitCodeSizeLimit => R::CreateInitCodeSizeLimit,
        S::InvalidImmediateEncoding => R::InvalidImmediateEncoding,
        _ => R::FatalExternalError,
    }
}

/// The kind of the frame `m` as the opcode that made it names it: an XDC STATICCALL row
/// (`evm2_xdc_ops`) runs its child as a DELEGATECALL or CALL kind, but geth traces a STATICCALL.
/// `interp` is the frame whose instruction produced `m` (for the top-level message, a frame
/// initialized with `m`, so its opcode says nothing).
fn frame_kind(interp: &Interpreter<'_, '_, XdcTypes>, m: &Message<XdcTypes>) -> CallKind {
    match m.kind {
        MessageKind::Call | MessageKind::DelegateCall
            if m.depth > 0 && interp.opcode() == ::evm2::interpreter::op::STATICCALL =>
        {
            CallKind::StaticCall
        }
        k => call_kind(k),
    }
}

impl<T: Tracer> Hooks<'_, T> {
    fn enter(&mut self, interp: &Interpreter<'_, '_, XdcTypes>, m: &Message<XdcTypes>) {
        if T::FRAMES {
            let kind = frame_kind(interp, m);
            let input = m.input.to_bytes(interp.memory());
            self.0.enter(&Enter {
                kind,
                // geth `OnEnter(DELEGATECALL, caller.Address(), …)`: the contract that runs the op
                // (the message's destination), where the message carries the frame's msg.sender.
                // An XDC STATICCALL run as a DELEGATECALL message (see `frame_kind`) names its
                // callee as destination and the running contract as caller.
                from: if kind == CallKind::DelegateCall {
                    m.destination
                } else {
                    m.caller
                },
                // a create's message names the address it creates at
                to: m.call_target,
                value: if kind == CallKind::StaticCall {
                    U256::ZERO
                } else {
                    m.value
                },
                gas: m.gas_limit,
                input: &input,
                reservoir: Some(m.reservoir),
                parent_regular: (m.depth > 0).then(|| Evm2View::regular_gas_left(interp)),
            });
        }
    }

    /// [`Tracer::with_db`] over the run's state, for a tracer that reads it.
    #[inline]
    fn lend_db(&mut self, interp: &mut Interpreter<'_, '_, XdcTypes>) {
        if self.0.reads_db() {
            self.0.with_db(&mut Evm2Peek(interp.host().state_mut()));
        }
    }

    fn exit(
        &mut self,
        interp: &Interpreter<'_, '_, XdcTypes>,
        m: &Message<XdcTypes>,
        r: &MessageResult<XdcTypes>,
    ) {
        if T::FRAMES {
            let kind = frame_kind(interp, m);
            self.0.exit(&Exit {
                kind,
                // revm ends a create that deployed its code with Return, whatever opcode stopped
                // the init code
                result: match stop(r.stop) {
                    InstructionResult::Stop if kind.is_create() => InstructionResult::Return,
                    x => x,
                },
                output: &r.output,
                gas_left: r.gas.remaining(),
                created: r
                    .created_address
                    .filter(|_| kind.is_create() && r.stop.is_success()),
            });
        }
    }
}

impl<T: Tracer> Inspector<XdcTypes> for Hooks<'_, T> {
    fn step(&mut self, interp: &mut Interpreter<'_, '_, XdcTypes>) {
        if self.0.stops() {
            // the op then fails its gas check (a zero-cost op still runs; the next one fails)
            let g = interp.gas_mut();
            g.set_remaining(0);
            g.set_reservoir(0);
            return;
        }
        let peeked = if self.0.reads_state() {
            peek(interp)
        } else {
            Peeked::default()
        };
        self.0
            .step(&HookStep::of_evm2(&*interp).with_peeked(peeked));
    }

    fn step_end(&mut self, interp: &mut Interpreter<'_, '_, XdcTypes>) {
        self.0.step_end(&HookStep::of_evm2(&*interp));
        self.lend_db(interp);
    }

    fn call(
        &mut self,
        interp: &mut Interpreter<'_, '_, XdcTypes>,
        m: &mut Message<XdcTypes>,
    ) -> Option<MessageResult<XdcTypes>> {
        self.enter(interp, m);
        self.lend_db(interp);
        None
    }

    fn call_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, XdcTypes>,
        m: &Message<XdcTypes>,
        r: &mut MessageResult<XdcTypes>,
    ) {
        self.exit(interp, m, r);
        self.lend_db(interp);
    }

    fn create(
        &mut self,
        interp: &mut Interpreter<'_, '_, XdcTypes>,
        m: &mut Message<XdcTypes>,
    ) -> Option<MessageResult<XdcTypes>> {
        self.enter(interp, m);
        self.lend_db(interp);
        None
    }

    fn create_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, XdcTypes>,
        m: &Message<XdcTypes>,
        r: &mut MessageResult<XdcTypes>,
    ) {
        self.exit(interp, m, r);
        self.lend_db(interp);
    }

    fn log(&mut self, log: &Log, _: &mut <XdcTypes as EvmTypesHost>::Host<'_>) {
        self.0.log(log);
    }

    fn selfdestruct(
        &mut self,
        contract: &Address,
        target: &Address,
        value: &U256,
        _: &mut <XdcTypes as EvmTypesHost>::Host<'_>,
    ) {
        self.0.selfdestruct(*contract, *target, *value);
    }
}

fn access_list(t: &TxInput) -> AccessList {
    AccessList(
        t.access_list
            .iter()
            .map(|(address, keys)| AccessListItem {
                address: *address,
                storage_keys: keys.clone(),
            })
            .collect(),
    )
}

/// The evm2 transaction of `t`, or why evm2 cannot take it.
fn envelope(t: &TxInput) -> Result<TxEnvelope, String> {
    let kind = t.to.map_or(TxKind::Create, TxKind::Call);
    let tip = t.priority_fee.unwrap_or(t.gas_price);
    // a typed transaction always signs its chain id (EIP-2718); only legacy may leave it out
    let chain_id = || {
        t.chain_id
            .ok_or_else(|| format!("type {} transaction without a chain id", t.ty))
    };
    Ok(match t.ty {
        0 => TxEnvelope::Legacy(TxLegacy {
            chain_id: t.chain_id,
            nonce: t.nonce,
            gas_price: t.gas_price,
            gas_limit: t.gas_limit,
            to: kind,
            value: t.value,
            input: t.data.clone(),
        }),
        1 => TxEnvelope::Eip2930(TxEip2930 {
            chain_id: chain_id()?,
            nonce: t.nonce,
            gas_price: t.gas_price,
            gas_limit: t.gas_limit,
            to: kind,
            value: t.value,
            access_list: access_list(t),
            input: t.data.clone(),
        }),
        2 => TxEnvelope::Eip1559(TxEip1559 {
            chain_id: chain_id()?,
            nonce: t.nonce,
            gas_limit: t.gas_limit,
            max_fee_per_gas: t.gas_price,
            max_priority_fee_per_gas: tip,
            to: kind,
            value: t.value,
            access_list: access_list(t),
            input: t.data.clone(),
        }),
        3 => TxEnvelope::Eip4844(TxEip4844Variant::TxEip4844(TxEip4844 {
            chain_id: chain_id()?,
            nonce: t.nonce,
            gas_limit: t.gas_limit,
            max_fee_per_gas: t.gas_price,
            max_priority_fee_per_gas: tip,
            to: t.to.ok_or("a blob transaction cannot create a contract")?,
            value: t.value,
            access_list: access_list(t),
            blob_versioned_hashes: t.blob_hashes.clone(),
            max_fee_per_blob_gas: t.max_fee_per_blob_gas,
            input: t.data.clone(),
        })),
        4 => {
            // the signers are already recovered; the signature fields are unused
            let list = t
                .authorizations
                .iter()
                .map(|a| {
                    SignedAuthorization::new_unchecked(
                        Authorization {
                            chain_id: a.chain_id,
                            address: a.address,
                            nonce: a.nonce,
                        },
                        0,
                        U256::ZERO,
                        U256::ZERO,
                    )
                })
                .collect();
            let who = t.authorizations.iter().map(|a| a.authority).collect();
            TxEnvelope::Eip7702(LazyTxEip7702::from_cached_recovered_authorizations(
                TxEip7702 {
                    chain_id: chain_id()?,
                    nonce: t.nonce,
                    gas_limit: t.gas_limit,
                    max_fee_per_gas: t.gas_price,
                    max_priority_fee_per_gas: tip,
                    to: t
                        .to
                        .ok_or("a set-code transaction cannot create a contract")?,
                    value: t.value,
                    access_list: access_list(t),
                    authorization_list: list,
                    input: t.data.clone(),
                },
                who,
            ))
        }
        ty => return Err(format!("transaction type {ty}")),
    })
}

/// The evm2 block environment: the one revm gets, field by field.
fn block_env(rules: &XdcRules, b: &XdcBlock) -> BlockEnv<XdcTypes> {
    let r = rules.block_env(b);
    BlockEnv::<XdcTypes> {
        number: r.number,
        beneficiary: r.beneficiary,
        timestamp: r.timestamp,
        gas_limit: U256::from(r.gas_limit),
        basefee: U256::from(r.basefee),
        difficulty: r.difficulty,
        prevrandao: r.prevrandao.map_or(U256::ZERO, Into::into),
        // geth-XDC `opBlobBaseFee` pushes 0: XDC runs no blob fee market and admits no blob
        // transaction, so the blob base fee is read by nothing else.
        blob_basefee: if rules.ethereum_rules {
            r.blob_excess_gas_and_price
                .map_or(U256::ONE, |x| U256::from(x.blob_gasprice))
        } else {
            U256::ZERO
        },
        slot_num: U256::from(r.slot_num),
        ..Default::default()
    }
}

/// The evm2 `Version` of `rules`: what [`crate::gas::gas_params`] and the revm config give revm.
fn version(rules: &XdcRules) -> Result<Version, &'static str> {
    let price = |v: u64| u32::try_from(v).map_err(|_| "a gas row above u32");
    let mut v = Version::new(spec_id(rules.spec_id));
    v.chain_id = rules.chain_id;
    let g = &mut v.gas_params;
    let token = g.get(GasId::TxTokenCost);
    g.set(
        GasId::TxTokenNonZeroByteMultiplier,
        price(rules.non_zero_calldata_gas / token)?,
    );
    g.set(GasId::MaxRefundQuotient, price(rules.max_refund_quotient)?);
    if rules.eip3298 {
        // as `crate::gas::gas_params`: no storage-clear refund, the cap is the quotient of 1
        g.set(GasId::SstoreClearingSlotRefund, 0);
    }
    if rules.amsterdam_port {
        g.set(
            GasId::TxAccessListAddressCost,
            price(crate::gas::XDC_AMSTERDAM_ACCESS_LIST_ADDRESS_GAS)?,
        );
        g.set(
            GasId::TxAccessListStorageKeyCost,
            price(crate::gas::XDC_AMSTERDAM_ACCESS_LIST_STORAGE_KEY_GAS)?,
        );
    }
    if !rules.ethereum_rules && !rules.header_has_basefee {
        // Between London and `Eip1559Block` geth checks the fee cap against no base fee; the
        // block's base fee there is only what BASEFEE reports (`XdcRules::block_env`).
        v.features.remove(EvmFeatures::BASE_FEE_CHECK);
    }
    if !rules.ethereum_rules && rules.marker_opcodes {
        // 0x44 reads PREVRANDAO on the Istanbul fork (the marker opcodes, evm2_xdc_ops)
        v.features.insert(EvmFeatures::EIP4399);
    }
    if !rules.ethereum_rules {
        // EIP-8037's cap on `tx.gas` itself is an Ethereum rule; XDC keeps only EIP-7825's.
        v.tx_total_gas_cap = u64::MAX;
    }
    Ok(v)
}

/// Why evm2 cannot run this transaction under these rules yet, if it cannot.
fn unsupported(rules: &XdcRules, tx: &TxInput) -> Option<&'static str> {
    // the fee rules, special transactions and TRC21 fees run on evm2 (evm2_xdc_tx)
    let xdc = !rules.ethereum_rules;
    if !xdc && tx.token_fee.is_some() {
        Some("a TRC21 token fee under Ethereum rules has no evm2 form")
    } else if rules.omit_balance_mask {
        Some("the omit-balance-mask mutant has no evm2 form")
    } else {
        None
    }
}

/// EIP-7851 on the XDC devnet row: whether the recipient of `tx` holds `0xef0101 || delegate`.
/// evm2 builds the first message of a transaction with no hook to resolve it (revm
/// `self_delegate::resolve_first_frame`), so such a transaction runs on revm.
fn retired_recipient<S: State>(
    state: &mut S,
    rules: &XdcRules,
    tx: &TxInput,
) -> Result<bool, ExecError<S::Error>> {
    let (true, Some(to)) = (rules.set_self_delegate, tx.to) else {
        return Ok(false);
    };
    let Some(a) = state.account(to).map_err(ExecError::Database)? else {
        return Ok(false);
    };
    let code = match a.code {
        Some(c) => c,
        None => state.code(a.code_hash).map_err(ExecError::Database)?,
    };
    Ok(crate::self_delegate::retired_delegate(&code).is_some())
}

const RETIRED_RECIPIENT: &str = "evm2: a recipient holding an EIP-7851 0xef0101 delegation";

/// EIP-8141 (`XdcRules::proof_frames`): whether the recipient of `tx`, or the account its
/// EIP-7702 designation names, is a claim-only protocol verifier. revm halts such a message in the
/// called context (`XdcPrecompiles::with_claim_only` and `self_delegate::hide_code_of`);
/// evm2 has no claim-only verifier, so the transaction runs on revm. A CALL opcode that reaches
/// one is caught by `evm2_self_delegate::call_resolving`.
fn verifier_recipient<S: State>(
    state: &mut S,
    rules: &XdcRules,
    tx: &TxInput,
) -> Result<bool, ExecError<S::Error>> {
    let (true, Some(to)) = (rules.proof_frames, tx.to) else {
        return Ok(false);
    };
    let profile = rules.frame_profile();
    if crate::frame_claim::is_protocol_verifier_on(profile, to) {
        return Ok(true);
    }
    let Some(a) = state.account(to).map_err(ExecError::Database)? else {
        return Ok(false);
    };
    let code = match a.code {
        Some(c) => c,
        None => state.code(a.code_hash).map_err(ExecError::Database)?,
    };
    Ok(crate::self_delegate::delegate_of(&code)
        .is_some_and(|d| crate::frame_claim::is_protocol_verifier_on(profile, d)))
}

const VERIFIER_CALL: &str = "evm2: a call to an EIP-8141 claim-only protocol verifier";

/// The XDC fee rules of `tx` for the hooks of [`crate::evm2_xdc_tx`], `None` under Ethereum
/// rules, and the version features that go with them: no base-fee check for a special
/// transaction or a TRC21 call (geth `core/state_transition.go:684` and `preCheck`, as revm's
/// `validate_env`), and no balance check or top-up for a TRC21 sender, whose gas the token pays
/// ([`token_fee_check`] stands in for geth `buyGas`).
fn xdc_tx(
    rules: &XdcRules,
    fee_owner: Option<Address>,
    tx: &TxInput,
    version: &mut Version,
) -> Option<XdcTx> {
    if rules.ethereum_rules {
        return None;
    }
    let token_fee = tx.token_fee.is_some();
    if token_fee || crate::route::is_special_tx(tx.to) {
        version.features.remove(EvmFeatures::BASE_FEE_CHECK);
    }
    if token_fee {
        version.features.remove(EvmFeatures::BALANCE_CHECK);
        version.features.remove(EvmFeatures::BALANCE_TOP_UP);
    }
    // EIP-7623: geth `FloorDataGas` prices 4 tokens a non-zero byte whatever the calldata price
    let floor_gas = (rules.spec_id >= crate::spec::SpecId::PRAGUE
        && rules.non_zero_calldata_gas != 16)
        .then(|| {
            // a count of a list in memory fits u64
            let n = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
            let storage_keys = tx.access_list.iter().map(|(_, k)| n(k.len())).sum();
            crate::gas::floor_params(rules)
                .initial_tx_gas(
                    &tx.data,
                    tx.to.is_none(),
                    n(tx.access_list.len()),
                    storage_keys,
                    0,
                    crate::gas::eip2780(rules, tx.value, tx.to == Some(tx.caller)),
                )
                .floor_gas()
        });
    Some(XdcTx {
        rules: rules.clone(),
        to: tx.to,
        fee_owner,
        token_fee,
        floor_gas,
    })
}

enum TokenFee<E> {
    State(E),
    Rejected(String),
}

/// geth `buyGas` for a TRC21 token call (`core/state_transition.go:503-510`), as revm's
/// `validate_against_state_and_deduct_caller`: the token's capacity covers `gasLimit * gasPrice`,
/// and the sender's own balance only the value (`CanTransfer`); the nonce and code checks stay
/// evm2's.
fn token_fee_check<S: State>(state: &mut S, tx: &TxInput) -> Result<(), TokenFee<S::Error>> {
    let Some(capacity) = tx.token_fee else {
        return Ok(());
    };
    let need = U256::from(tx.gas_limit) * U256::from(tx.gas_price);
    if capacity < need {
        return Err(TokenFee::Rejected(format!(
            "lack of funds ({capacity}) for max fee ({need}) from the TRC21 token capacity"
        )));
    }
    let balance = state
        .account(tx.caller)
        .map_err(TokenFee::State)?
        .map_or(U256::ZERO, |a| a.balance);
    if !tx.value.is_zero() && balance < tx.value {
        return Err(TokenFee::Rejected(format!(
            "lack of funds ({balance}) for the value ({})",
            tx.value
        )));
    }
    Ok(())
}

/// The XDC opcode rows of [`crate::evm2_xdc_ops`] these rules ask for.
fn opcode_rows(rules: &XdcRules) -> u32 {
    use crate::evm2_xdc_ops::{B7709, MARKERS, NO_TOUCH, SETSELF, WRITABLE};
    if rules.ethereum_rules {
        // EIP-7709 is the one opcode row of an Ethereum genesis (a devnet row)
        return if rules.eip7709 { B7709 } else { 0 };
    }
    // STATICCALL exists from Byzantium
    let staticcall = rules.spec_id >= crate::spec::SpecId::BYZANTIUM;
    let mut f = 0;
    if rules.marker_opcodes {
        f |= MARKERS;
    }
    if staticcall && !rules.static_call_touch {
        f |= NO_TOUCH;
    }
    if staticcall && !rules.static_call_read_only {
        f |= WRITABLE;
    }
    if rules.set_self_delegate {
        f |= SETSELF;
    }
    f
}

/// What [`run`] did with one transaction.
pub(crate) enum Evm2Run<E> {
    /// evm2's result, kept: the wide-balance guard accepted it, or the transaction never ran.
    Done(Result<(ExecResult, StateDiff), ExecError<E>>),
    /// evm2's result is dropped: re-run the transaction on revm.
    Fallback(WideTrigger),
}

/// The wide-balance guard over one executed transaction: every account evm2 loaded (its
/// `PendingState` keeps loads made in reverted frames) with its balance at the start and at the
/// end, and the fee value the hooks burned or minted. An account that is gone at the end holds
/// nothing; one that did not exist at the start held nothing. A block engine on evm2 calls this
/// per transaction and feeds [`wide_guard::BlockGuard`].
pub(crate) fn guard<'a>(
    changes: impl Iterator<Item = AccountChanges<'a>>,
    ledger: FeeLedger,
    self_burned: U256,
    is_wide: impl Fn(&Address) -> bool,
) -> Result<(), WideTrigger> {
    let balance = |a: Option<&AccountInfo>| a.map_or(U256::ZERO, |a| a.balance);
    let mut destroyed: Vec<Address> = Vec::new();
    let touched: Vec<Touched> = changes
        .map(|c| {
            if c.selfdestructed {
                destroyed.push(c.address);
            }
            Touched {
                address: c.address,
                start: balance(c.original),
                end: balance(c.current),
            }
        })
        .collect();
    let (burned, minted) = ledger.net();
    // the SELFDESTRUCT burn is added after the fee netting, never into it: it must not lower
    // `minted`, which bounds the headroom check
    let burned = burned.saturating_add(bounded_burn(&touched, &destroyed, self_burned)?);
    wide_guard::route_with_mint(&touched, is_wide, burned, minted)
}

/// The recorded SELFDESTRUCT burn ([`SelfBurns`]), as the guard may count it: no more than the
/// destroyed accounts held at the start plus what every other loaded account lost (the most they
/// can have received during the transaction). A record past that bound is evm2's number, not a
/// burn the state shows, so the guard flags it and the transaction goes to revm.
fn bounded_burn(
    touched: &[Touched],
    destroyed: &[Address],
    burned: U256,
) -> Result<U256, WideTrigger> {
    if burned.is_zero() {
        return Ok(burned);
    }
    let cap = touched.iter().fold(U256::ZERO, |s, t| {
        s.saturating_add(if destroyed.contains(&t.address) {
            t.start
        } else {
            t.start.saturating_sub(t.end)
        })
    });
    if burned > cap {
        return Err(WideTrigger::Conservation);
    }
    Ok(burned)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run<S: State, T: Tracer>(
    state: &mut S,
    chain: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: impl IntoIterator<Item = (Address, xone_primitives::WideBalance)>,
    tx: &TxInput,
    tracer: Option<&mut T>,
) -> Evm2Run<S::Error> {
    if let Some(why) = unsupported(&rules, tx) {
        return Evm2Run::Done(Err(ExecError::Unsupported(format!("evm2: {why}"))));
    }
    match retired_recipient(state, &rules, tx) {
        Ok(false) => {}
        Ok(true) => return Evm2Run::Done(Err(ExecError::Unsupported(RETIRED_RECIPIENT.into()))),
        Err(e) => return Evm2Run::Done(Err(e)),
    }
    let wide: BTreeSet<Address> = wide
        .into_iter()
        .filter(|(_, w)| w.is_wide())
        .map(|(a, _)| a)
        .collect();
    // the sender is always loaded, and its affordability is read before any frame: a wide
    // sender goes to revm before evm2 could refuse it on its low part
    if wide.contains(&tx.caller) {
        return Evm2Run::Fallback(WideTrigger::WideAccount(tx.caller));
    }
    match run_narrow(state, chain, rules, block, fee_owner, &wide, tx, tracer) {
        Ok(Ok(done)) => Evm2Run::Done(Ok(done)),
        Ok(Err(trigger)) => Evm2Run::Fallback(trigger),
        Err(e) => Evm2Run::Done(Err(e)),
    }
}

/// [`run`] once the wide sender is ruled out: `Ok(Err(_))` when the guard flags the result.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn run_narrow<S: State, T: Tracer>(
    state: &mut S,
    chain: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &BTreeSet<Address>,
    tx: &TxInput,
    tracer: Option<&mut T>,
) -> Result<Result<(ExecResult, StateDiff), WideTrigger>, ExecError<S::Error>> {
    transact(
        state,
        chain,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        Mode::Block,
        tracer,
        |done| (result_of(done), diff_of(done)),
    )
}

/// One transaction of a block on evm2 (`crate::api::evm2_block_tx`), behind the same wide-balance
/// guard as [`run`]: `Ok(Err(_))` when the transaction has to run on revm (a wide sender, or the
/// guard flags the result; nothing was committed). Otherwise the result, what the executor's
/// receipt and `eth_simulateV1` fields need, and every account it loaded in the form
/// [`crate::engine::CommitState`] takes.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub(crate) fn run_block_tx<S: State, T: Tracer>(
    state: &mut S,
    chain: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &BTreeSet<Address>,
    tx: &TxInput,
    mode: Mode,
    tracer: Option<&mut T>,
) -> Result<Result<crate::api::BlockTxRun, WideTrigger>, ExecError<S::Error>> {
    if let Some(why) = unsupported(&rules, tx) {
        return Err(ExecError::Unsupported(format!("evm2: {why}")));
    }
    if retired_recipient(state, &rules, tx)? {
        return Err(ExecError::Unsupported(RETIRED_RECIPIENT.into()));
    }
    // as in `run`: a wide sender goes to revm before evm2 could refuse it on its low part
    if wide.contains(&tx.caller) {
        return Ok(Err(WideTrigger::WideAccount(tx.caller)));
    }
    // only a traced run reports its diff (the prestateTracer's later values)
    let traced = tracer.is_some();
    let run = transact(
        state,
        chain,
        rules,
        block,
        fee_owner,
        wide,
        tx,
        mode,
        tracer,
        |done| {
            let r = done.result();
            crate::api::BlockTxRun {
                diff: if traced {
                    diff_of(done)
                } else {
                    StateDiff::new()
                },
                result: result_of(done),
                output: r.output.clone(),
                halt: (!r.status && !r.is_revert()).then(|| format!("{:?}", r.stop)),
                total_gas_spent: r.total_gas_spent,
                changes: changes_of(done),
                deferred_fee: r.ext.deferred,
            }
        },
    )?;
    Ok(run)
}

type Done<'e, 'h> = ::evm2::ExecutedTx<'e, 'h, XdcTypes>;

/// The instruction table of `rules` with the gas schedule `version`: Bogota's, the XDC marker
/// opcodes', or evm2's own.
fn execution_config<E>(
    rules: &XdcRules,
    spec: ::evm2::SpecId,
    version: Version,
) -> Result<ExecutionConfig<XdcTypes>, ExecError<E>> {
    let config = if rules.bogota {
        crate::evm2_bogota::execution_config(rules.eip7709).with_version(version)
    } else {
        match crate::evm2_xdc_ops::execution_config(spec, opcode_rows(rules))
            .map_err(|m| ExecError::Unsupported(format!("evm2: {m}")))?
        {
            Some(c) => c.with_version(version),
            None => ExecutionConfig::for_spec_and_version(spec, version),
        }
    };
    if config.base_spec_id() != spec {
        return Err(ExecError::Unsupported(format!(
            "evm2: an execution config of {:?} under {spec:?}",
            config.base_spec_id()
        )));
    }
    Ok(config)
}

/// An Ethereum system call (EIP-4788, EIP-2935, the EIP-7002/7251 and EIP-8282 queues) of a block
/// on evm2 (`crate::api::evm2_system_call`): from the system address to `to` with `data`, on the
/// block's state so far (`state`, read only). evm2's `Evm::system_call` runs what revm's
/// `XdcHandler` system call runs: 30M execution gas, plus the EIP-8037 state-gas reservoir from
/// Amsterdam; no fee, no nonce change, no value. A reverted or halted call returns its state too
/// (its reads only), for the caller to commit as revm does.
///
/// Bogota is [`ExecError::Unsupported`]: a system call does not run the transaction settlement
/// hook that writes the EIP-7851 pending delegates.
pub(crate) fn run_system_call<S: State>(
    state: &mut S,
    chain: &ChainSpec,
    rules: &XdcRules,
    block: &XdcBlock,
    to: Address,
    data: Bytes,
) -> Result<crate::api::SystemRun, ExecError<S::Error>> {
    use crate::engine::SystemOutcome;
    if rules.bogota || !rules.ethereum_rules {
        return Err(ExecError::Unsupported(
            "evm2: a system call outside Ethereum rules before Bogota".into(),
        ));
    }
    let precompiles = crate::evm2_precompiles::XdcEvm2Precompiles::new(&crate::precompiles::row(
        chain,
        rules,
        block.number,
    ))
    .map_err(|why| ExecError::Unsupported(format!("evm2: {why}")))?;
    let spec = spec_id(rules.spec_id);
    let version = version(rules).map_err(|m| ExecError::Unsupported(format!("evm2: {m}")))?;
    let config = execution_config(rules, spec, version)?;
    let fault = RefCell::new(None);
    let mut evm = Evm::<XdcTypes>::new_with_execution_config_and_ext(
        config,
        spec,
        block_env(rules, block),
        xdc_tx_registry(spec),
        Db::new(Evm2State {
            state,
            fault: &fault,
        }),
        precompiles,
        XdcExt {
            tx: None,
            ledger: FeeLedger::default(),
            defer_fee: false,
            claim_only: None,
            verifier_call: Default::default(),
            floor_extra: 0,
        },
    );
    let done = match evm.system_call(::evm2::evm::SystemTx::new(to, data)) {
        Ok(done) => done,
        Err(e) => {
            return Err(match fault.borrow_mut().take() {
                Some(f) => ExecError::Database(f),
                None => ExecError::Rejected(e.to_string()),
            })
        }
    };
    let r = done.result();
    let outcome = if r.is_success() {
        SystemOutcome::Success(r.output.clone())
    } else if r.is_revert() {
        SystemOutcome::Revert(r.output.clone())
    } else {
        SystemOutcome::Halt(format!("{:?}", r.stop))
    };
    let changes = changes_of(&done);
    drop(done);
    if let Some(f) = fault.borrow_mut().take() {
        return Err(ExecError::Database(f));
    }
    Ok(crate::api::SystemRun { outcome, changes })
}

/// A message (`eth_call`, `debug_traceCall`) rather than a block transaction, as the revm call
/// path sets it: geth `SkipNonceChecks` and `SkipTransactionChecks` (no nonce check, a sender with
/// code may send), the caller's gas pool instead of the block's, and no EIP-7825 cap before
/// EIP-8037 (from EIP-8037 the cap splits the gas, so it stays).
fn message_mode(v: &mut Version) {
    v.features.remove(EvmFeatures::NONCE_CHECK);
    v.features.remove(EvmFeatures::EIP3607);
    v.features.remove(EvmFeatures::BLOCK_GAS_LIMIT_CHECK);
    if !v.features.contains(EvmFeatures::EIP8037) {
        v.tx_gas_limit_cap = u64::MAX;
    }
}

fn result_of(done: &Done<'_, '_>) -> ExecResult {
    let r = done.result();
    let success = r.is_success();
    ExecResult {
        gas_used: r.tx_gas_used(),
        execution_gas: r.execution_gas_spent(),
        state_gas: r.state_gas_spent(),
        success,
        created: if success { r.created_address } else { None },
        logs: if success { r.logs.clone() } else { vec![] },
    }
}

fn diff_of(done: &Done<'_, '_>) -> StateDiff {
    done.account_changes()
        // an account the transaction only read is not part of what it changed
        .filter(|c| c.touched || c.created || c.selfdestructed || c.is_changed())
        .map(|c| {
            // EIP-8246 (Amsterdam): a selfdestructed account can stay with its balance, so
            // only an account that is gone is deleted. A wiped account was created in this
            // transaction (EIP-6780), so its slots were zero before and are zero again.
            let deleted = c.current.is_none();
            let now = c.current.cloned().unwrap_or_else(AccountInfo::empty);
            let slots = if deleted || c.storage.wiped {
                Default::default()
            } else {
                c.storage
                    .changed_slots()
                    .filter(|(_, v)| v.current != v.original)
                    .map(|(k, v)| (*k, v.current))
                    .collect()
            };
            (
                c.address,
                crate::api::AccountDiff {
                    deleted,
                    balance: now.balance,
                    nonce: now.nonce,
                    code_hash: now.code_hash,
                    slots,
                    code: c.code.as_ref().map(|(_, b)| b.original_bytes()),
                    wide: None,
                },
            )
        })
        .collect()
}

/// What the block executor commits, as revm hands it over: every account the transaction loaded,
/// [`crate::engine::ChangedAccount::touched`] when it touched, created, selfdestructed or changed
/// it, with its code when that changed and every slot it loaded or wrote (the overlay records the
/// reads for EIP-7928 and writes the changed ones). A storage wipe over an account that existed
/// before the transaction is [`crate::engine::ChangedAccount::wiped`]: the overlay drops the old
/// slots first.
fn changes_of(done: &Done<'_, '_>) -> Vec<(Address, crate::engine::ChangedAccount)> {
    use crate::engine::{ChangedAccount, Slot};
    done.account_changes()
        .map(|c| {
            let touched = c.touched || c.created || c.selfdestructed || c.is_changed();
            let wiped = c.storage.wiped;
            let slots = c
                .storage
                .slots
                .iter()
                .map(|(k, s)| {
                    let (original, present) = (s.value.original, s.value.current);
                    let original = if wiped { U256::ZERO } else { original };
                    (
                        B256::from(k.to_be_bytes::<32>()),
                        Slot {
                            original,
                            present,
                            changed: present != original,
                        },
                    )
                })
                .collect();
            let change = match c.current {
                None => ChangedAccount {
                    touched,
                    selfdestructed: true,
                    slots,
                    ..Default::default()
                },
                Some(now) => ChangedAccount {
                    touched,
                    selfdestructed: false,
                    wiped: wiped && c.original.is_some(),
                    nonce: now.nonce,
                    balance: now.balance.into(),
                    code_hash: now.code_hash,
                    code: c.code.map(|(_, b)| b.original_bytes()),
                    slots,
                },
            };
            (c.address, change)
        })
        .collect()
}

/// How [`transact`] runs a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// A block transaction.
    Block,
    /// A message (`eth_call`, `debug_traceCall`): [`message_mode`].
    Message,
    /// A block transaction whose fee recipient credit is held back in [`FeeLedger::deferred`]
    /// (the parallel path's speculation, as revm's `defer_fee`).
    DeferFee,
}

/// The evm2 run of `tx` behind the wide-balance guard: `finish` reads the finished transaction
/// before its state is dropped; `Ok(Err(_))` when the guard flags it.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn transact<S: State, T: Tracer, R>(
    state: &mut S,
    chain: &ChainSpec,
    rules: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &BTreeSet<Address>,
    tx: &TxInput,
    mode: Mode,
    tracer: Option<&mut T>,
    finish: impl Fn(&Done<'_, '_>) -> R,
) -> Result<Result<R, WideTrigger>, ExecError<S::Error>> {
    // a traced run counts the burns as it goes; an untraced one runs without hooks and, only if
    // the guard then flags a transaction in which an account self-destructed, runs again on evm2
    // with the burns counted
    let traced = tracer.is_some();
    let (out, destroyed) = attempt(
        state, chain, &rules, block, fee_owner, wide, tx, mode, tracer, traced, &finish,
    )?;
    if traced || !destroyed {
        return Ok(out);
    }
    let (out, _) = attempt::<S, crate::api::NoTrace, R>(
        state, chain, &rules, block, fee_owner, wide, tx, mode, None, true, &finish,
    )?;
    Ok(out)
}

/// The value SELFDESTRUCT burns, which evm2's account changes do not show. Before
/// EIP-8246, a destroyed contract that names itself as beneficiary loses its balance on the spot,
/// and whatever a destroyed contract holds when the transaction ends goes with the account. Counted
/// per frame, so that a reverted frame's self-destructs are dropped with it; the balances left are
/// read when the outermost frame ends, before the settlement credits the fees.
#[derive(Default)]
pub(crate) struct SelfBurns {
    frames: Vec<Vec<(Address, U256)>>,
    /// Each self-destruct of a frame that was kept: the contract, and what it burned on the spot.
    kept: Vec<(Address, U256)>,
    /// What each contract of `kept` held when the outermost frame ended.
    left: BTreeMap<Address, U256>,
    read_left: bool,
}

impl SelfBurns {
    /// The burns of a transaction that succeeded, for the contracts still marked destroyed at its
    /// end (under EIP-6780 a contract that was not created in the transaction survives and burns
    /// nothing). Under EIP-8246 nothing burns: a destroyed account keeps a balance it holds.
    fn burned<'a>(
        &self,
        success: bool,
        eip8246: bool,
        changes: impl Iterator<Item = AccountChanges<'a>>,
    ) -> U256 {
        if !success || eip8246 || self.kept.is_empty() {
            return U256::ZERO;
        }
        let destroyed: BTreeSet<Address> = changes
            .filter(|c| c.selfdestructed)
            .map(|c| c.address)
            .collect();
        let on_the_spot = self
            .kept
            .iter()
            .filter(|(a, _)| destroyed.contains(a))
            .fold(U256::ZERO, |sum, (_, v)| sum.saturating_add(*v));
        self.left
            .iter()
            .filter(|(a, _)| destroyed.contains(*a))
            .fold(on_the_spot, |sum, (_, v)| sum.saturating_add(*v))
    }
}

impl Tracer for SelfBurns {
    fn reads_db(&self) -> bool {
        self.read_left
    }

    fn with_db(&mut self, db: &mut dyn PeekDb) {
        self.read_left = false;
        for (a, _) in &self.kept {
            if !self.left.contains_key(a) {
                let balance = db.balance(*a);
                self.left.insert(*a, balance);
            }
        }
    }

    fn enter(&mut self, _f: &Enter<'_>) {
        self.frames.push(Vec::new());
    }

    fn exit(&mut self, f: &Exit<'_>) {
        // an exit with no frame open has nothing of its own to keep
        let Some(mine) = self.frames.pop() else {
            return;
        };
        if f.result.is_ok() {
            match self.frames.last_mut() {
                Some(parent) => parent.extend(mine),
                None => self.kept.extend(mine),
            }
        }
        self.read_left = self.frames.is_empty() && !self.kept.is_empty();
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        let burned = if contract == target {
            value
        } else {
            U256::ZERO
        };
        match self.frames.last_mut() {
            Some(frame) => frame.push((contract, burned)),
            None => self.kept.push((contract, burned)),
        }
    }
}

/// A tracer that also counts [`SelfBurns`]: a traced run sees the frames anyway.
struct WithBurns<'a, T> {
    tracer: &'a mut T,
    burns: &'a mut SelfBurns,
}

impl<T: Tracer> Tracer for WithBurns<'_, T> {
    #[inline]
    fn reads_state(&self) -> bool {
        self.tracer.reads_state()
    }
    #[inline]
    fn reads_db(&self) -> bool {
        self.tracer.reads_db() || self.burns.reads_db()
    }
    #[inline]
    fn stops(&self) -> bool {
        self.tracer.stops()
    }
    fn with_db(&mut self, db: &mut dyn PeekDb) {
        if self.burns.reads_db() {
            self.burns.with_db(db);
        }
        if self.tracer.reads_db() {
            self.tracer.with_db(db)
        }
    }
    fn step(&mut self, s: &HookStep<'_>) {
        self.tracer.step(s)
    }
    fn step_end(&mut self, s: &HookStep<'_>) {
        self.tracer.step_end(s)
    }
    fn enter(&mut self, f: &Enter<'_>) {
        self.burns.enter(f);
        if T::FRAMES {
            self.tracer.enter(f)
        }
    }
    fn exit(&mut self, f: &Exit<'_>) {
        self.burns.exit(f);
        if T::FRAMES {
            self.tracer.exit(f)
        }
    }
    fn log(&mut self, l: &Log) {
        self.tracer.log(l)
    }
    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        self.burns.selfdestruct(contract, target, value);
        self.tracer.selfdestruct(contract, target, value)
    }
}

/// One evm2 run for [`transact`]; also says whether the guard flagged conservation in a
/// transaction in which some account self-destructed. With `count_burns` (always when traced),
/// the SELFDESTRUCT burns join the fee burn in the guard.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn attempt<S: State, T: Tracer, R>(
    state: &mut S,
    chain: &ChainSpec,
    rules: &XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &BTreeSet<Address>,
    tx: &TxInput,
    mode: Mode,
    tracer: Option<&mut T>,
    count_burns: bool,
    finish: &impl Fn(&Done<'_, '_>) -> R,
) -> Result<(Result<R, WideTrigger>, bool), ExecError<S::Error>> {
    let envelope = envelope(tx).map_err(ExecError::Rejected)?;
    if verifier_recipient(state, rules, tx)? {
        return Err(ExecError::Unsupported(VERIFIER_CALL.into()));
    }
    let precompiles = crate::evm2_precompiles::XdcEvm2Precompiles::new(&crate::precompiles::row(
        chain,
        rules,
        block.number,
    ))
    .map_err(|why| ExecError::Unsupported(format!("evm2: {why}")))?;
    let spec = spec_id(rules.spec_id);
    let mut version = version(rules).map_err(|m| ExecError::Unsupported(format!("evm2: {m}")))?;
    if mode == Mode::Message {
        message_mode(&mut version);
    }
    let eip8246 = version.features.contains(EvmFeatures::EIP8246);
    let xdc = match xdc_tx(rules, fee_owner, tx, &mut version) {
        None => None,
        Some(x) => {
            if x.token_fee {
                token_fee_check(state, tx).map_err(|e| match e {
                    TokenFee::State(e) => ExecError::Database(e),
                    TokenFee::Rejected(m) => ExecError::Rejected(m),
                })?;
            }
            Some(x)
        }
    };
    let config = execution_config(rules, spec, version)?;
    let fault = RefCell::new(None);
    let verifier_call = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut evm = Evm::<XdcTypes>::new_with_execution_config_and_ext(
        config,
        spec,
        block_env(rules, block),
        xdc_tx_registry(spec),
        Db::new(Evm2State {
            state,
            fault: &fault,
        }),
        precompiles,
        XdcExt {
            tx: xdc,
            ledger: FeeLedger::default(),
            defer_fee: mode == Mode::DeferFee,
            claim_only: rules.proof_frames.then(|| rules.frame_profile()),
            verifier_call: verifier_call.clone(),
            floor_extra: crate::gas::eip8131_floor_extra(
                rules,
                u64::try_from(tx.authorizations.len()).unwrap_or(u64::MAX),
                u64::try_from(tx.blob_hashes.len()).unwrap_or(u64::MAX),
            ),
        },
    );
    let tx = Recovered::new_unchecked(envelope, tx.caller);
    let mut burns = SelfBurns::default();
    let ran = match tracer {
        Some(tracer) => evm.transact_with_inspector(
            &tx,
            &mut Hooks(&mut WithBurns {
                tracer,
                burns: &mut burns,
            }),
        ),
        None if count_burns => evm.transact_with_inspector(&tx, &mut Hooks(&mut burns)),
        None => evm.transact(&tx),
    };
    let done = match ran {
        Ok(done) => done,
        Err(e) => {
            return Err(match fault.borrow_mut().take() {
                Some(f) => ExecError::Database(f),
                None => ExecError::Rejected(e.to_string()),
            })
        }
    };
    let r = done.result();
    let self_burned = if count_burns {
        burns.burned(r.is_success(), eip8246, done.account_changes())
    } else {
        U256::ZERO
    };
    let flag = guard(done.account_changes(), r.ext, self_burned, |a| {
        wide.contains(a)
    });
    let destroyed =
        flag == Err(WideTrigger::Conservation) && done.account_changes().any(|c| c.selfdestructed);
    let out = finish(&done);
    drop(done);
    if let Some(f) = fault.borrow_mut().take() {
        return Err(ExecError::Database(f));
    }
    if verifier_call.get() {
        return Err(ExecError::Unsupported(VERIFIER_CALL.into()));
    }
    Ok((flag.map(|()| out), destroyed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(n: u8, start: u64, end: u64) -> Touched {
        Touched {
            address: Address::with_last_byte(n),
            start: U256::from(start),
            end: U256::from(end),
        }
    }

    /// A recorded burn counts only up to what the destroyed accounts held plus what the others
    /// lost; past that the guard flags it.
    #[test]
    fn self_burns_are_bounded() {
        // sender 1 sends 10 to contract 2, which burns its 15 (5 + 10)
        let touched = [t(1, 100, 90), t(2, 5, 0)];
        let c = Address::with_last_byte(2);
        assert_eq!(
            bounded_burn(&touched, &[c], U256::from(15)),
            Ok(U256::from(15))
        );
        assert_eq!(bounded_burn(&touched, &[c], U256::ZERO), Ok(U256::ZERO));
        // more than 5 + 10 could have reached it
        assert_eq!(
            bounded_burn(&touched, &[c], U256::from(16)),
            Err(WideTrigger::Conservation)
        );
        // no destroyed account: only what the loaded accounts lost (10 + 5)
        assert_eq!(
            bounded_burn(&touched, &[], U256::from(16)),
            Err(WideTrigger::Conservation)
        );
        assert_eq!(
            wide_guard::route(&touched, |_| false, U256::from(15)),
            Ok(())
        );
    }

    fn xdc_rules(port: bool) -> XdcRules {
        let spec = xone_chainspec::Network::Apothem.spec();
        let mut r = crate::spec::rules(&spec, 10).expect("rules");
        r.spec_id = crate::spec::SpecId::AMSTERDAM;
        r.amsterdam_port = port;
        r
    }

    /// The XDC rows reach evm2's gas table: calldata, refund cap, the Amsterdam access-list
    /// prices, and no EIP-8037 cap on `tx.gas` off Ethereum.
    #[test]
    fn version_carries_the_xdc_rows() {
        let stock = version(&xdc_rules(false)).expect("version");
        let port = version(&xdc_rules(true)).expect("version");
        let g = &port.gas_params;
        assert_eq!(
            g.get(GasId::TxAccessListAddressCost),
            crate::gas::XDC_AMSTERDAM_ACCESS_LIST_ADDRESS_GAS
        );
        assert_eq!(
            g.get(GasId::TxAccessListStorageKeyCost),
            crate::gas::XDC_AMSTERDAM_ACCESS_LIST_STORAGE_KEY_GAS
        );
        // the XDC address price is the EIP-8038 base the stock Amsterdam table has
        // too (`gas.rs`)
        assert_eq!(
            stock.gas_params.get(GasId::TxAccessListAddressCost),
            g.get(GasId::TxAccessListAddressCost)
        );
        let r = xdc_rules(false);
        assert_eq!(
            g.get(GasId::TxTokenNonZeroByteMultiplier) * g.get(GasId::TxTokenCost),
            r.non_zero_calldata_gas
        );
        assert_eq!(g.get(GasId::MaxRefundQuotient), r.max_refund_quotient);
        assert_eq!(port.tx_total_gas_cap, u64::MAX);
    }
}
