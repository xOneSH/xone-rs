//! The revm `Handler` and instruction overrides that carry the XDC couplings.
//!
//! Stock revm runs unchanged except where geth-XDC differs:
//!
//! * `validate_initial_tx_gas`: the EIP-7623 floor does not follow the calldata price;
//! * `validate_env`: a special transaction (to 0x89 or 0x90) is exempt from the fee-cap floor
//!   (`core/state_transition.go:684`);
//! * `validate_against_state_and_deduct_caller`: geth `buyGas` for a wide sender
//!   (`core/state_transition.go:497-557`);
//! * `run_exec_loop`: STATICCALL touches the callee only from the Istanbul rules
//!   (`core/vm/evm.go:513`);
//! * a TRC21 token-fee transaction ([`XdcChain::token_fee`]): the token's capacity must cover the
//!   gas, the sender is neither charged nor refunded (`core/state_transition.go:503-510`, `:1203`);
//! * `reimburse_caller`, `reward_beneficiary`: a credit above the legal balance bound is an error,
//!   and the fee goes to the coinbase or, after `TIPTRC21Fee`, to the coinbase owner
//!   (`core/state_transition.go:881-930`, [`fees::credit`]);
//! * the BASEFEE, PREVRANDAO and PUSH0 instructions while `spec_id` is below London
//!   (`core/vm/jump_table.go:81-132`).

use crate::journal::StorageProbe;
use crate::{
    fees, gas,
    journal::WideJournal,
    precompiles::XdcPrecompiles,
    route::is_special_tx,
    spec::{SpecError, XdcBlock, XdcRules},
};
use alloy_primitives::{Address, U256};
use revm::inspector::{Inspector, InspectorEvmTr, InspectorHandler};
use revm::{
    context::{
        result::{EVMError, HaltReason, InvalidTransaction},
        BlockEnv, CfgEnv, Context, Evm, TxEnv,
    },
    context_interface::{
        journaled_state::account::JournaledAccountTr, Block, Cfg, ContextTr, Database, JournalTr,
        Transaction,
    },
    handler::{
        instructions::EthInstructions, pre_execution, EthFrame, EvmTr, FrameResult, Handler,
        ItemOrResult,
    },
    interpreter::{
        interpreter::EthInterpreter, interpreter_action::FrameInit, CallInputs, CallScheme,
        CallValue, FrameInput, Host, InitialAndFloorGas, InstructionContext, InstructionExecResult,
        InstructionResult, InterpreterTypes,
    },
    primitives::hardfork::SpecId,
};
use std::marker::PhantomData;
use xone_chainspec::ChainSpec;
use xone_primitives::WideBalanceError;

/// The `CHAIN` of the revm `Context`: what the handler needs besides revm's own environment.
#[derive(Debug, Clone)]
pub struct XdcChain {
    pub rules: XdcRules,
    /// Coinbase owner of the block (geth `GetCandidateOwner`); used when `rules.fee_to_owner`.
    /// `None` credits nothing, as geth does with no registered owner. Derive it with
    /// [`fees::coinbase_owner`] from the state at the start of the block.
    pub fee_owner: Option<Address>,
    /// The fee capacity of the TRC21 token the transaction being executed is sent to (geth
    /// `Message.BalanceTokenFee`, `core/state_transition.go:314-319`), `None` for any other
    /// transaction. The executor sets it per transaction ([`fees::trc21_gas_price`] is the price).
    pub token_fee: Option<U256>,
    /// Set by the parallel executor: the fee credit is not applied but left in
    /// [`Self::fee_out`], so speculative transactions do not all write the block author.
    pub defer_fee: bool,
    /// The credit [`Self::defer_fee`] held back: who receives what.
    pub fee_out: Option<(Address, U256)>,
    /// pq-devnet type 0x50: the regular intrinsic gas of the hybrid signature and the 0x5050
    /// registry work, added to the execution intrinsic gas and the EIP-7623 floor. The executor
    /// sets it per transaction; 0 for every other transaction.
    pub pq_gas: u64,
    /// pq-devnet type 0x50 from Amsterdam: the EIP-8037 state gas of the registry words it
    /// creates, added to the intrinsic state gas (not to the floor, which binds regular gas only).
    /// 0 before Amsterdam and for every other transaction.
    pub pq_state_gas: u64,
}

pub type XdcCtx<DB> = Context<BlockEnv, TxEnv, CfgEnv, DB, WideJournal<DB>, XdcChain>;
/// The EVM of the executor. `I` is the revm inspector a trace runs with; `()` everywhere else.
pub type XdcEvm<DB, I = ()> = Evm<
    XdcCtx<DB>,
    I,
    EthInstructions<EthInterpreter, XdcCtx<DB>>,
    XdcPrecompiles,
    EthFrame<EthInterpreter>,
>;

/// Failures that are not stock revm transaction errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XdcTxError {
    #[error(transparent)]
    Invalid(#[from] InvalidTransaction),
    #[error("balance credit above the legal bound: {0}")]
    WideBalance(#[from] WideBalanceError),
}

pub type XdcError<DB> = EVMError<<DB as Database>::Error, XdcTxError>;

fn wide<DB: Database + StorageProbe>(e: WideBalanceError) -> XdcError<DB> {
    EVMError::Transaction(XdcTxError::WideBalance(e))
}

/// geth `core/vm/jump_table.go:94-130` and `core/vm/instructions.go:225`: PUSH0.
fn push0<IT: InterpreterTypes, H: Host + ?Sized>(
    cx: InstructionContext<'_, H, IT>,
) -> InstructionExecResult {
    use revm::interpreter::interpreter_types::StackTr;
    if !cx.interpreter.stack.push(U256::ZERO) {
        return Err(InstructionResult::StackOverflow);
    }
    Ok(())
}

/// BASEFEE: `BlockEnv::basefee` already holds what geth reports, see [`XdcRules::block_env`].
fn basefee<IT: InterpreterTypes, H: Host + ?Sized>(
    cx: InstructionContext<'_, H, IT>,
) -> InstructionExecResult {
    use revm::interpreter::interpreter_types::StackTr;
    if !cx.interpreter.stack.push(cx.host.basefee()) {
        return Err(InstructionResult::StackOverflow);
    }
    Ok(())
}

/// Opcode 0x4a on XDC rules: always 0 (geth-XDC `opBlobBaseFee`).
fn blob_base_fee_zero<IT: InterpreterTypes, H: Host + ?Sized>(
    cx: InstructionContext<'_, H, IT>,
) -> InstructionExecResult {
    use revm::interpreter::interpreter_types::StackTr;
    if !cx.interpreter.stack.push(U256::ZERO) {
        return Err(InstructionResult::StackOverflow);
    }
    Ok(())
}

/// Opcode 0x44 as PREVRANDAO: `keccak256(block number)`, set in `BlockEnv::prevrandao`.
fn prevrandao<IT: InterpreterTypes, H: Host + ?Sized>(
    cx: InstructionContext<'_, H, IT>,
) -> InstructionExecResult {
    use revm::interpreter::interpreter_types::StackTr;
    let v = cx
        .host
        .prevrandao()
        .ok_or(InstructionResult::FatalExternalError)?;
    if !cx.interpreter.stack.push(v) {
        return Err(InstructionResult::StackOverflow);
    }
    Ok(())
}

/// Mutant: leak the affordability view (`U256::MAX`) into BALANCE / SELFBALANCE
/// instead of the 256-bit mask that geth `GetBalance` returns.
fn balance_unmasked<IT: InterpreterTypes, H: Host + ?Sized>(
    cx: InstructionContext<'_, H, IT>,
) -> InstructionExecResult {
    use revm::interpreter::interpreter_types::StackTr;
    if !cx.interpreter.stack.push(alloy_primitives::U256::MAX) {
        return Err(InstructionResult::StackOverflow);
    }
    Ok(())
}

/// Instruction table of the revm fork with the marker opcodes added when the rules ask for them.
pub fn instructions<DB: Database + StorageProbe>(
    r: &XdcRules,
) -> EthInstructions<EthInterpreter, XdcCtx<DB>> {
    use revm::bytecode::opcode::{BALANCE, BASEFEE, DIFFICULTY, PUSH0, SELFBALANCE};
    let mut i = EthInstructions::new_mainnet_with_spec(r.spec_id);
    if r.marker_opcodes {
        i.insert_instruction(PUSH0, revm::interpreter::Instruction::new(push0), 2);
        i.insert_instruction(BASEFEE, revm::interpreter::Instruction::new(basefee), 2);
        i.insert_instruction(
            DIFFICULTY,
            revm::interpreter::Instruction::new(prevrandao),
            2,
        );
    }
    if !r.ethereum_rules && r.spec_id >= SpecId::CANCUN {
        // geth-XDC `enable7516` / `opBlobBaseFee` (`core/vm/eips.go`): XDC runs no blob fee market,
        // so BLOBBASEFEE pushes a constant 0, not the EIP-7516 price from the excess blob gas.
        i.insert_instruction(
            revm::bytecode::opcode::BLOBBASEFEE,
            revm::interpreter::Instruction::new(blob_base_fee_zero),
            2,
        );
    }
    if r.omit_balance_mask {
        i.insert_instruction(
            BALANCE,
            revm::interpreter::Instruction::new(balance_unmasked),
            400,
        );
        i.insert_instruction(
            SELFBALANCE,
            revm::interpreter::Instruction::new(balance_unmasked),
            5,
        );
    }
    if r.eip7709 {
        // EIP-7709 (devnet row): BLOCKHASH is an SLOAD of the EIP-2935 history contract
        i.insert_instruction(
            revm::bytecode::opcode::BLOCKHASH,
            revm::interpreter::Instruction::new(crate::eip7709::blockhash::<DB>),
            20,
        );
    }
    if r.set_self_delegate {
        // the XDC devnet row and Bogota: EIP-7851 `SETSELFDELEGATE`, and the CALL opcodes resolving an
        // `0xef0101` delegation; the wrappers keep the static gas of the opcode they wrap
        use crate::self_delegate as d;
        use revm::bytecode::opcode::{CALL, CALLCODE, DELEGATECALL, STATICCALL};
        use revm::interpreter::Instruction as In;
        i.insert_instruction(
            d::SETSELFDELEGATE,
            In::new(d::setselfdelegate::<DB>),
            d::ACCESS_GAS,
        );
        let t = i.instruction_table_mut();
        t[usize::from(CALL)] = In::new(d::call::<CALL, DB>);
        t[usize::from(CALLCODE)] = In::new(d::call::<CALLCODE, DB>);
        t[usize::from(DELEGATECALL)] = In::new(d::call::<DELEGATECALL, DB>);
        t[usize::from(STATICCALL)] = In::new(d::call::<STATICCALL, DB>);
    }
    if r.bogota {
        // 0xFF stays Amsterdam's SELFDESTRUCT: EELS 58942c65 dropped EIP-4758 SENDALL and EIP-8298
        // SETCODEFROM, so no Bogota opcode replaces it.
        // EIP-8141 frame opcodes, and the state-gas charging ones without spill in frames
        use crate::frame_ops as f;
        use revm::bytecode::opcode::{CREATE, CREATE2, SSTORE};
        use revm::interpreter::Instruction as In;
        // wrappers keep the static gas of the opcode they wrap
        let t = i.instruction_table_mut();
        t[usize::from(SSTORE)] = In::new(f::sstore::<DB>);
        // CALL: `self_delegate::call` runs `f::call` under Bogota
        t[usize::from(CREATE)] = In::new(f::create::<DB>);
        t[usize::from(CREATE2)] = In::new(f::create2::<DB>);
        i.insert_instruction(0xAA, In::new(f::approve::<DB>), 0);
        for (op, func) in frame_opcodes::<DB>() {
            i.insert_instruction(op, func.map_or_else(In::unknown, In::new), 0);
        }
    }
    i
}

/// An opcode function of the frame opcodes.
pub type FrameOp<DB> = fn(
    revm::interpreter::InstructionContext<'_, XdcCtx<DB>, EthInterpreter>,
) -> InstructionExecResult;

/// The frame opcodes 0xB0 to 0xB5 of a Bogota table: `TXPARAM`, `FRAMEDATALOAD`,
/// `FRAMEDATACOPY`, `FRAMEPARAM`, `HASCLAIM` and nothing (`None`, an undefined opcode) at 0xB5.
pub fn frame_opcodes<DB: Database + StorageProbe>() -> [(u8, Option<FrameOp<DB>>); 6] {
    use crate::frame_ops as f;
    [
        (0xB0, Some(f::txparam::<DB>)),
        (0xB1, Some(f::framedataload::<DB>)),
        (0xB2, Some(f::framedatacopy::<DB>)),
        (0xB3, Some(f::frameparam::<DB>)),
        (0xB4, Some(f::hasclaim::<DB>)),
        (0xB5, None),
    ]
}

/// An EVM for `block` of `spec` over `db`.
pub fn build_evm<DB: Database + StorageProbe>(
    db: DB,
    spec: &ChainSpec,
    block: &XdcBlock,
    fee_owner: Option<Address>,
) -> Result<XdcEvm<DB>, SpecError> {
    let r = crate::spec::rules_at(spec, block.number, block.timestamp, block.difficulty)?;
    Ok(build_evm_with_rules(db, spec, r, block, fee_owner))
}

/// As [`build_evm`] with the rules given. The conformance sweep uses it to run a transaction under
/// a deliberately wrong rule and check that its named regression then fails.
pub fn build_evm_with_rules<DB: Database + StorageProbe>(
    db: DB,
    spec: &ChainSpec,
    r: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
) -> XdcEvm<DB> {
    let mut ctx: Context<BlockEnv, TxEnv, CfgEnv, DB, WideJournal<DB>, ()> =
        Context::new(db, r.spec_id);
    ctx.cfg = r.cfg();
    ctx.block = r.block_env(block);
    ctx.journaled_state.eip7610 = r.ethereum_rules;
    ctx.journaled_state.wide_balance_fix = r.wide_balance_fix;
    let precompiles = XdcPrecompiles::new(&crate::precompiles::row(spec, &r, block.number))
        .with_claim_only(r.proof_frames)
        .with_claim_profile(r.frame_profile());
    let instr = instructions::<DB>(&r);
    let ctx = ctx.with_chain(XdcChain {
        rules: r,
        fee_owner,
        token_fee: None,
        defer_fee: false,
        fee_out: None,
        pq_gas: 0,
        pq_state_gas: 0,
    });
    Evm::new(ctx, instr, precompiles)
}

/// The handler of an [`XdcEvm`] with inspector `I`. `run` executes without calling `I`;
/// `inspect_run` ([`InspectorHandler`]) calls it, with the same XDC overrides.
pub struct XdcHandler<DB, I = ()>(PhantomData<(DB, I)>);

impl<DB, I> Default for XdcHandler<DB, I> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

/// `build_evm_with_rules` with inspector `insp` (a trace).
pub fn build_evm_inspected<DB: Database + StorageProbe, I>(
    db: DB,
    spec: &ChainSpec,
    r: XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    insp: I,
) -> XdcEvm<DB, I> {
    build_evm_with_rules(db, spec, r, block, fee_owner).with_inspector(insp)
}

impl<DB: Database + StorageProbe, I> InspectorHandler for XdcHandler<DB, I>
where
    I: Inspector<XdcCtx<DB>, EthInterpreter>,
{
    type IT = EthInterpreter;

    /// As [`Handler::run_exec_loop`] here: STATICCALL touches the callee only from Istanbul.
    fn inspect_run_exec_loop(
        &mut self,
        evm: &mut Self::Evm,
        first: FrameInit,
    ) -> Result<FrameResult, Self::Error> {
        let res = evm.inspect_frame_init(first)?;
        if let ItemOrResult::Result(r) = res {
            return Ok(r);
        }
        loop {
            let result = match evm.inspect_frame_run()? {
                ItemOrResult::Item(mut init) => {
                    if !evm.ctx().chain().rules.static_call_touch {
                        skip_static_call_touch(&mut init);
                    }
                    if !evm.ctx().chain().rules.static_call_read_only {
                        clear_static_flag(&mut init);
                    }
                    match evm.inspect_frame_init(init)? {
                        ItemOrResult::Item(_) => continue,
                        ItemOrResult::Result(r) => r,
                    }
                }
                ItemOrResult::Result(r) => r,
            };
            if let Some(r) = evm.frame_return_result(result)? {
                // EIP-7851: the transaction's frame ended; write its pending indicators
                crate::self_delegate::write_pending(evm.ctx().journal_mut(), &r)?;
                return Ok(r);
            }
        }
    }
}

impl<DB: Database + StorageProbe, I> Handler for XdcHandler<DB, I> {
    type Evm = XdcEvm<DB, I>;
    type Error = XdcError<DB>;
    type HaltReason = HaltReason;

    /// The stock first frame; on the XDC devnet row EIP-7851, a recipient whose own code is
    /// `0xef0101 || delegate` runs the delegate's code ([`crate::self_delegate::resolve_first_frame`]).
    fn first_frame_input(
        &mut self,
        evm: &mut Self::Evm,
        gas: &mut revm::interpreter::gas::GasTracker,
    ) -> Result<Option<FrameInit>, Self::Error> {
        let ctx = evm.ctx_mut();
        let mut memory = revm::interpreter::SharedMemory::new_with_buffer(
            revm::context_interface::LocalContextTr::shared_memory_buffer(ctx.local()).clone(),
        );
        memory.set_memory_limit(ctx.cfg().memory_limit());
        // a delegation stored at a protocol verifier is not followed (hegota-devnet-0)
        let hidden = match ctx.tx().kind() {
            revm::primitives::TxKind::Call(to) => crate::self_delegate::hide_code_of(ctx, to),
            _ => None,
        };
        let skip_delegate = hidden.is_some();
        let init = revm::handler::execution::create_init_frame(ctx, gas);
        crate::self_delegate::restore_code(ctx, hidden);
        let Some(mut frame_input) = init? else {
            return Ok(None);
        };
        if ctx.chain().rules.set_self_delegate
            && !skip_delegate
            && !crate::self_delegate::resolve_first_frame(ctx, &mut frame_input, gas)?
        {
            return Ok(None);
        }
        Ok(Some(FrameInit {
            depth: 0,
            memory,
            frame_input,
        }))
    }

    /// A special transaction (to 0x89 or 0x90) is exempt from the fee-cap floor: it is minted with
    /// a zero fee cap and geth skips `ErrFeeCapTooLow` for it (`core/state_transition.go:684`). revm's
    /// check compares against the block's base fee, so it runs against zero for such a transaction.
    ///
    /// Between London and `Eip1559Block` the header has no base fee and geth checks the fee cap
    /// against none (`core/state_transition.go:681-684`, `st.evm.Context.BaseFee != nil`); the BASEFEE
    /// opcode reports 12.5 gwei there ([`XdcRules::block_env`]), which must not reject a cheaper
    /// transaction.
    ///
    /// A TRC21 token call ([`XdcChain::token_fee`] set) carries the token price in place of its fee
    /// cap and tip. geth compares only the transaction's own fee cap and tip with the base fee
    /// (`preCheck`; the executor runs that check before it sets the token price) and never the
    /// token price, so the base-fee comparison runs against zero here too.
    fn validate_env(&self, evm: &mut Self::Evm) -> Result<(), Self::Error> {
        let priced = evm.ctx_ref().chain().rules.header_has_basefee;
        let token_call = evm.ctx_ref().chain().token_fee.is_some();
        if priced && !token_call && !is_special_tx(evm.ctx_ref().tx().kind().to().copied()) {
            return revm::handler::validation::validate_env(evm.ctx());
        }
        let basefee = std::mem::take(&mut evm.ctx().block.basefee);
        let r = revm::handler::validation::validate_env(evm.ctx());
        evm.ctx().block.basefee = basefee;
        r
    }

    /// EIP-8037 system calls (geth `systemCallGasBudget`, `core/state_processor.go:538-550`): 30M
    /// regular gas plus a separate state reservoir. revm's system-call tx carries both in one gas
    /// limit and its zero intrinsic gas lifts the cap, so GAS would report the reservoir too.
    fn tx_gas(
        &self,
        evm: &mut Self::Evm,
        init_and_floor_gas: &InitialAndFloorGas,
    ) -> revm::interpreter::GasTracker {
        let ctx = evm.ctx_ref();
        let limit = ctx.tx().gas_limit();
        let system =
            init_and_floor_gas.initial_total_gas() == 0 && ctx.chain().rules.ethereum_rules;
        if system {
            const SYSTEM_REGULAR_GAS: u64 = 30_000_000;
            let regular = limit.min(SYSTEM_REGULAR_GAS);
            // EELS: Cancun..Osaka system calls get exactly 30M; only Amsterdam adds the reservoir.
            let reservoir = if Cfg::is_amsterdam_eip8037_enabled(ctx.cfg()) {
                limit - regular
            } else {
                0
            };
            return revm::interpreter::GasTracker::new(limit, regular, reservoir);
        }
        let (remaining, reservoir) =
            init_and_floor_gas.initial_gas_and_reservoir(limit, ctx.cfg().tx_gas_limit_cap());
        revm::interpreter::GasTracker::new(limit, remaining, reservoir)
    }

    fn validate_initial_tx_gas(
        &self,
        evm: &mut Self::Evm,
    ) -> Result<InitialAndFloorGas, Self::Error> {
        let ctx = evm.ctx_ref();
        let (tx, r) = (ctx.tx(), &ctx.chain().rules);
        let info = gas::eip2780(r, tx.value(), tx.kind().to() == Some(&tx.caller()));
        let mut g = ctx.cfg().gas_params().initial_tx_gas_for_tx(tx, info);
        g.set_floor_gas(
            gas::floor_params(r)
                .initial_tx_gas_for_tx(tx, info)
                .floor_gas(),
        );
        // EIP-8131 (devnet row): the authorizations and blob versioned hashes join the floor
        let extra = gas::eip8131_floor_extra(
            r,
            u64::try_from(tx.authorization_list_len()).unwrap_or(u64::MAX),
            u64::try_from(tx.blob_versioned_hashes().len()).unwrap_or(u64::MAX),
        );
        if extra != 0 {
            g.set_floor_gas(g.floor_gas().saturating_add(extra));
        }
        // pq-devnet type 0x50: the regular part on both sides, so the EIP-7623 floor never drops
        // it; the state part is intrinsic state gas, as the floor binds regular gas only
        let (pq_gas, pq_state_gas) = (ctx.chain().pq_gas, ctx.chain().pq_state_gas);
        if pq_gas != 0 {
            g.set_initial_regular_gas(g.initial_regular_gas().saturating_add(pq_gas));
            g.set_floor_gas(g.floor_gas().saturating_add(pq_gas));
        }
        if pq_state_gas != 0 {
            g.set_initial_state_gas(g.initial_state_gas_final().saturating_add(pq_state_gas));
        }
        // EIP-8037: `tx.gas` itself is capped at 2^32-1 on both rule sets (XDPoSChain #3136
        // `CheckGasLimitCap`). From Amsterdam max(execution intrinsic, calldata floor) must also
        // fit the EIP-7825 cap on both rule sets, as canonical XDPoSChain and XDC geth check it
        // on XDC too; state gas is not part of that cap.
        let eip8037 = revm::context_interface::Cfg::is_amsterdam_eip8037_enabled(ctx.cfg());
        if eip8037 && tx.gas_limit() > gas::TX_MAX_TOTAL_GAS_LIMIT {
            return Err(InvalidTransaction::TxGasLimitGreaterThanCap {
                gas_limit: tx.gas_limit(),
                cap: gas::TX_MAX_TOTAL_GAS_LIMIT,
            }
            .into());
        }
        if g.initial_total_gas() > tx.gas_limit() {
            return Err(InvalidTransaction::CallGasCostMoreThanGasLimit {
                gas_limit: tx.gas_limit(),
                initial_gas: g.initial_total_gas(),
            }
            .into());
        }
        if r.spec_id >= SpecId::PRAGUE && g.floor_gas() > tx.gas_limit() {
            return Err(InvalidTransaction::GasFloorMoreThanGasLimit {
                gas_floor: g.floor_gas(),
                gas_limit: tx.gas_limit(),
            }
            .into());
        }
        if eip8037 {
            let cap = ctx.cfg().tx_gas_limit_cap();
            let min_regular = g.initial_regular_gas().max(g.floor_gas());
            if min_regular > cap {
                return Err(InvalidTransaction::GasFloorMoreThanGasLimit {
                    gas_floor: min_regular,
                    gas_limit: cap,
                }
                .into());
            }
        }
        Ok(g)
    }

    fn validate_against_state_and_deduct_caller(
        &self,
        evm: &mut Self::Evm,
        _: &mut InitialAndFloorGas,
    ) -> Result<(), Self::Error> {
        let (block, tx, cfg, journal, chain, _) = evm.ctx().all_mut();
        let caller = tx.caller();
        // TRC21 token fee, geth `buyGas` (`core/state_transition.go:503-510`): the capacity must
        // cover `gasLimit * gasPrice`; the sender's balance is not charged, only checked against the
        // value. The nonce and sender checks are those of `preCheck` (`:593-615`).
        if let Some(capacity) = chain.token_fee {
            let need = U256::from(tx.gas_limit()) * U256::from(tx.gas_price());
            if capacity < need {
                return Err(InvalidTransaction::LackOfFundForMaxFee {
                    fee: Box::new(need),
                    balance: Box::new(capacity),
                }
                .into());
            }
            // geth `execute` clause 6 (`CanTransfer`): the sender's balance must cover the value,
            // else `ErrInsufficientFundsForTransfer` rejects the transaction (not a failed call).
            let balance = journal.true_balance(caller)?;
            let value = tx.value();
            let mut acc = journal.load_account_with_code_mut(caller)?.data;
            pre_execution::validate_account_nonce_and_code_with_components(
                &acc.account().info,
                tx,
                cfg,
            )?;
            if let Some(b) = balance.to_u256() {
                if !value.is_zero() && b < value {
                    return Err(InvalidTransaction::LackOfFundForMaxFee {
                        fee: Box::new(value),
                        balance: Box::new(b),
                    }
                    .into());
                }
            }
            if tx.kind().is_call() {
                acc.bump_nonce();
            }
            return Ok(());
        }
        // Narrow sender: stock revm, with a fast path in the journal.
        if !journal.true_balance(caller)?.is_wide() {
            return pre_execution::validate_against_state_and_deduct_caller(evm.ctx());
        }
        // Wide sender: geth `buyGas` skips the wrapped pre-check and subtracts the gas cost from
        // the true balance; value affordability is `CanTransfer` later (wide: always true).
        let mut acc = journal.load_account_with_code_mut(caller)?.data;
        pre_execution::validate_account_nonce_and_code_with_components(
            &acc.account().info,
            tx,
            cfg,
        )?;
        if !cfg.is_fee_charge_disabled() {
            // a transaction without blobs has no blob gas price: zero, as in revm
            #[allow(clippy::disallowed_methods)]
            let blob_price = block.blob_gasprice().unwrap_or_default();
            let spend = tx.effective_balance_spending(u128::from(block.basefee()), blob_price)?
                - tx.value();
            acc.decr_balance(spend);
        }
        if tx.kind().is_call() {
            acc.bump_nonce();
        }
        Ok(())
    }

    fn run_exec_loop(
        &mut self,
        evm: &mut Self::Evm,
        first: FrameInit,
    ) -> Result<FrameResult, Self::Error> {
        let res = evm.frame_init(first)?;
        if let ItemOrResult::Result(r) = res {
            return Ok(r);
        }
        loop {
            let result = match evm.frame_run()? {
                ItemOrResult::Item(mut init) => {
                    if !evm.ctx().chain().rules.static_call_touch {
                        skip_static_call_touch(&mut init);
                    }
                    if !evm.ctx().chain().rules.static_call_read_only {
                        clear_static_flag(&mut init);
                    }
                    match evm.frame_init(init)? {
                        ItemOrResult::Item(_) => continue,
                        ItemOrResult::Result(r) => r,
                    }
                }
                ItemOrResult::Result(r) => r,
            };
            if let Some(r) = evm.frame_return_result(result)? {
                // EIP-7851: the transaction's frame ended; write its pending indicators
                crate::self_delegate::write_pending(evm.ctx().journal_mut(), &r)?;
                return Ok(r);
            }
        }
    }

    fn reimburse_caller(
        &self,
        evm: &mut Self::Evm,
        exec: &mut FrameResult,
    ) -> Result<(), Self::Error> {
        let ctx = evm.ctx();
        // A token-fee sender paid nothing, so nothing returns (`core/state_transition.go:1203`).
        if ctx.cfg().is_fee_charge_disabled() || ctx.chain().token_fee.is_some() {
            return Ok(());
        }
        let g = exec.gas();
        let caller = ctx.tx().caller();
        let price = ctx
            .tx()
            .effective_gas_price(u128::from(ctx.block().basefee()));
        // `refunded()` is an i64 counter; the cast keeps revm's reimbursement arithmetic bit for bit
        #[allow(clippy::as_conversions)]
        let refunded = g.refunded() as u64;
        let unused = g.remaining() + g.reservoir() + refunded;
        let amount = U256::from(price.saturating_mul(u128::from(unused)));
        if !ctx
            .journal_mut()
            .load_account_mut(caller)?
            .data
            .incr_balance(amount)
        {
            return Err(wide::<DB>(WideBalanceError::AboveBound));
        }
        Ok(())
    }

    fn reward_beneficiary(
        &self,
        evm: &mut Self::Evm,
        exec: &mut FrameResult,
    ) -> Result<(), Self::Error> {
        let (block, tx, cfg, journal, chain, _) = evm.ctx().all_mut();
        if cfg.is_fee_charge_disabled() {
            return Ok(());
        }
        let g = exec.gas();
        let used = g.used().saturating_sub(g.reservoir());
        let basefee = u128::from(block.basefee());
        let to = tx.kind().to().copied();
        // geth `core/state_transition.go:881-930`, see [`fees::credit`].
        if let Some((who, amount)) = fees::credit(
            &chain.rules,
            to,
            block.beneficiary(),
            chain.fee_owner,
            tx.effective_gas_price(basefee),
            basefee,
            used,
        ) {
            if chain.defer_fee {
                chain.fee_out = Some((who, amount));
            } else if !journal.load_account_mut(who)?.data.incr_balance(amount) {
                return Err(wide::<DB>(WideBalanceError::AboveBound));
            }
        }
        // A credit above the bound inside the frames (SELFDESTRUCT, transfers) was recorded.
        match journal.fault.take() {
            Some(e) => Err(wide::<DB>(e)),
            None => Ok(()),
        }
    }
}

/// A STATICCALL frame without the zero-value transfer: revm touches the callee in the transfer,
/// geth only from the Istanbul rules. `CallValue::Apparent(0)` skips the transfer and still hands
/// the callee a call value of zero.
fn skip_static_call_touch(init: &mut FrameInit) {
    if let FrameInput::Call(inputs) = &mut init.frame_input {
        let inputs: &mut CallInputs = inputs;
        if inputs.scheme == CallScheme::StaticCall {
            inputs.value = CallValue::Apparent(U256::ZERO);
        }
    }
}

/// Canonical XDPoSChain before `TIPXDCXCancellationFee` runs a STATICCALL frame with
/// `readOnly = false`, so nothing is ever read-only: its callee may write state.
fn clear_static_flag(init: &mut FrameInit) {
    if let FrameInput::Call(inputs) = &mut init.frame_input {
        inputs.is_static = false;
    }
}
