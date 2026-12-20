//! EIP-7851 (EIP master `3e077bf4`) under XDC rules, on revm: the devnet row
//! [`XdcRules::set_self_delegate`].
//!
//! - `SETSELFDELEGATE` (0xA7, [`setselfdelegate`]) records the pending indicator
//!   `0xef0101 || delegate` for the running account; the journal keeps it in
//!   [`WideJournal::pending_delegations`], which a reverted frame truncates, and
//!   [`write_pending`] writes the last indicator of each account when the transaction's frame
//!   ends without failing.
//! - An `0xef0101` indicator delegates as an `0xef0100` one does. revm 43 builds no EIP-7702
//!   bytecode for it (the code stays legacy and halts at its first byte), so the CALL opcodes
//!   ([`call`]) and the transaction's first frame ([`resolve_first_frame`]) run the delegate's
//!   code at the EIP-7702 price after the stock opcode or frame built the call.
//!
//! The evm2 twin is `crate::evm2_self_delegate`.
//!
//! [`XdcRules::set_self_delegate`]: crate::spec::XdcRules::set_self_delegate

use crate::handler::XdcCtx;
use crate::journal::{StorageProbe, WideJournal};
use alloy_primitives::{keccak256, Address, Bytes};
use revm::{
    context::journaled_state::JournalLoadError,
    context_interface::{Cfg, ContextTr, Database, JournalTr},
    handler::FrameResult,
    interpreter::{
        gas::GasTracker,
        interpreter::EthInterpreter,
        interpreter_types::{InputsTr, LoopControl, RuntimeFlag},
        CallValue, FrameInput, Host, InstructionContext, InstructionExecResult, InstructionResult,
        InterpreterAction,
    },
};

type Cx<'a, DB> = InstructionContext<'a, XdcCtx<DB>, EthInterpreter>;

/// `SETSELFDELEGATE`.
pub const SETSELFDELEGATE: u8 = 0xA7;
/// The static price of `SETSELFDELEGATE` (`WARM_STORAGE_READ_COST`).
pub const ACCESS_GAS: u16 = 100;
/// What a write of a new indicator adds.
pub const WRITE_GAS: u64 = 9_000;

const DELEGATED: [u8; 3] = [0xef, 0x01, 0x00];
const RETIRED: [u8; 3] = [0xef, 0x01, 0x01];

/// The delegate of an EIP-7851 indicator `0xef0101 || delegate` (an ECDSA-retired account).
pub fn retired_delegate(code: &[u8]) -> Option<Address> {
    (code.len() == 23 && code[..3] == RETIRED).then(|| Address::from_slice(&code[3..]))
}

/// The delegate of either indicator, `0xef0100 || delegate` or `0xef0101 || delegate`.
pub fn delegate_of(code: &[u8]) -> Option<Address> {
    (code.len() == 23 && (code[..3] == DELEGATED || code[..3] == RETIRED))
        .then(|| Address::from_slice(&code[3..]))
}

/// `0xef0101 || delegate`.
pub fn indicator(delegate: Address) -> Bytes {
    let mut v = Vec::with_capacity(23);
    v.extend_from_slice(&RETIRED);
    v.extend_from_slice(delegate.as_slice());
    v.into()
}

/// The code of an account loaded with its code, as revm reads it: `None` is the empty code.
#[expect(clippy::disallowed_methods)] // revm `create_init_frame` and `load_account_delegated` read it so
fn code_of(c: &Option<revm::bytecode::Bytecode>) -> revm::bytecode::Bytecode {
    c.clone().unwrap_or_default()
}

/// The indicator `SETSELFDELEGATE` would replace for `a`: its pending one, else its code.
fn current<DB: Database + StorageProbe>(j: &WideJournal<DB>, a: Address, raw: &[u8]) -> Bytes {
    j.pending_delegations
        .iter()
        .rev()
        .find(|(x, _)| *x == a)
        .map_or_else(|| Bytes::copy_from_slice(raw), |(_, d)| indicator(*d))
}

/// `SETSELFDELEGATE`: pop `delegate` (its low 20 bytes); halt in a static frame, unless the
/// running account's own code is a 23-byte `0xef0100` or `0xef0101` indicator, or on the zero
/// address; charge [`WRITE_GAS`] above the static [`ACCESS_GAS`] when `0xef0101 || delegate`
/// differs from the account's pending indicator (its code when none is pending); record it as
/// pending and end the frame as `RETURN(0, 0)`.
pub fn setselfdelegate<DB: Database + StorageProbe>(cx: Cx<'_, DB>) -> InstructionExecResult {
    if cx.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }
    let Some([word]) = cx.interpreter.stack.popn::<1>() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let delegate = Address::from_word(word.into());
    let me = cx.interpreter.input.target_address();
    let j = cx.host.journal_mut();
    let raw = match j.load_account_with_code(me) {
        Ok(a) => code_of(&a.data.info.code).original_bytes(),
        Err(_) => return Err(InstructionResult::FatalExternalError),
    };
    // a not-delegated account, or a delegated one running another account's frame code: the
    // check is on the running account's raw code
    if delegate_of(&raw).is_none() || delegate.is_zero() {
        return Err(InstructionResult::InvalidFEOpcode);
    }
    if current(j, me, &raw) != indicator(delegate)
        && !cx.interpreter.gas.record_regular_cost(WRITE_GAS)
    {
        return Err(InstructionResult::OutOfGas);
    }
    j.pending_delegations.push((me, delegate));
    cx.interpreter
        .bytecode
        .set_action(InterpreterAction::new_return(
            InstructionResult::Return,
            Bytes::new(),
            cx.interpreter.gas,
        ));
    Err(InstructionResult::Return)
}

/// Write the pending indicators of a transaction whose frame ended with `r`, the last one of
/// each account; a failed frame already dropped them with its checkpoint.
pub fn write_pending<DB: Database + StorageProbe>(
    j: &mut WideJournal<DB>,
    r: &FrameResult,
) -> Result<(), DB::Error> {
    let pending = std::mem::take(&mut j.pending_delegations);
    if !r.instruction_result().is_ok() {
        return Ok(());
    }
    let mut last: Vec<(Address, Address)> = Vec::new();
    for (a, d) in pending {
        match last.iter_mut().find(|(x, _)| *x == a) {
            Some(e) => e.1 = d,
            None => last.push((a, d)),
        }
    }
    for (a, d) in last {
        let code = indicator(d);
        let hash = keccak256(&code);
        if j.load_account(a)?.data.info.code_hash != hash {
            counters::wrote();
        }
        j.set_code_with_hash(a, crate::code::Code::analyse(code).into_revm(), hash);
    }
    Ok(())
}

/// EIP-7851 indicators written at the end of a successful transaction
/// (`xone_evm_setselfdelegate_writes_total`), on either engine: one per account whose code changes to
/// a new `0xef0101 || delegate`, whatever the transaction ran for (block execution, payload build,
/// call). The same indicator again, or a reverted transaction, counts none.
pub mod counters {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    static WRITES: AtomicU64 = AtomicU64::new(0);

    pub(crate) fn wrote() {
        WRITES.fetch_add(1, Relaxed);
    }

    /// Indicators written so far.
    pub fn writes() -> u64 {
        WRITES.load(Relaxed)
    }
}

/// The CALL opcodes on the row: the stock opcode, then, when the callee's own code is
/// `0xef0101 || delegate`, the delegate's code at the EIP-7702 price (revm
/// `load_account_delegated`: 100 for the delegate, plus the cold surcharge, before the 63/64
/// split of the gas left).
pub fn call<const KIND: u8, DB: Database + StorageProbe>(cx: Cx<'_, DB>) -> InstructionExecResult {
    // EELS `resolve_delegated_code_address`: a delegation stored at a protocol verifier is not
    // followed and its delegate is not charged. revm would resolve it, so the verifier's code is
    // hidden from the stock opcode and put back after.
    let hidden = hide_verifier_code(&mut *cx.interpreter, &mut *cx.host);
    let inner = InstructionContext {
        interpreter: &mut *cx.interpreter,
        host: &mut *cx.host,
    };
    // Bogota's CALL is the frame rules' (no state-gas spill in a frame transaction)
    let r = if KIND == revm::bytecode::opcode::CALL && inner.host.chain().rules.bogota {
        crate::frame_ops::call::<DB>(inner)
    } else {
        revm::interpreter::instructions::contract::call::<KIND, EthInterpreter, XdcCtx<DB>>(inner)
    };
    let hid = hidden.is_some();
    restore_code(&mut *cx.host, hidden);
    // a protocol verifier's `0xef0101` is not followed either
    if hid {
        return r;
    }
    if r != Err(InstructionResult::Suspend) {
        return r;
    }
    let Some(InterpreterAction::NewFrame(FrameInput::Call(mut inputs))) =
        cx.interpreter.bytecode.action.take()
    else {
        unreachable!("a suspended CALL has a call frame");
    };
    let own = cx
        .host
        .journal_mut()
        .inner
        .state
        .get(&inputs.bytecode_address)
        .and_then(|a| a.info.code.as_ref())
        .and_then(|c| retired_delegate(c.original_byte_slice()));
    let Some(delegate) = own else {
        cx.interpreter.bytecode.action =
            Some(InterpreterAction::NewFrame(FrameInput::Call(inputs)));
        return r;
    };
    let p = cx.host.gas_params();
    let (warm, cold_extra, call_stipend) = (
        p.warm_storage_read_cost(),
        p.cold_account_additional_cost(),
        p.call_stipend(),
    );
    let stipend = match inputs.value {
        CallValue::Transfer(v) if !v.is_zero() => call_stipend,
        _ => 0,
    };
    let forwarded = inputs.gas_limit - stipend;
    let g = &mut cx.interpreter.gas;
    g.erase_cost(forwarded);
    let left = g.remaining();
    if left < warm {
        return oog(cx);
    }
    let skip = left < warm.saturating_add(cold_extra);
    let (cold, known) = match cx
        .host
        .journal_mut()
        .load_account_info_skip_cold_load(delegate, true, skip)
    {
        Ok(a) => (a.is_cold, (a.code_hash(), code_of(&a.code))),
        Err(JournalLoadError::ColdLoadSkipped) => return oog(cx),
        Err(JournalLoadError::DBError(_)) => return Err(InstructionResult::FatalExternalError),
    };
    let cost = warm + if cold { cold_extra } else { 0 };
    if !cx.interpreter.gas.record_regular_cost(cost) {
        return oog(cx);
    }
    // the stock limit is min(63/64 of the gas left, the stack's limit); with less gas left
    // it is min(63/64 of the new gas left, the stock limit)
    let limit = cx
        .host
        .gas_params()
        .call_stipend_reduction(cx.interpreter.gas.remaining())
        .min(forwarded);
    if !cx.interpreter.gas.record_regular_cost(limit) {
        return oog(cx);
    }
    inputs.gas_limit = limit + stipend;
    inputs.known_bytecode = known;
    cx.interpreter.bytecode.action = Some(InterpreterAction::NewFrame(FrameInput::Call(inputs)));
    r
}

/// Under Bogota, when the callee on the stack is a protocol verifier holding code, empty its
/// code in the journal (keeping its access temperature) and return what to put back.
fn hide_verifier_code<DB: Database + StorageProbe>(
    interp: &mut revm::interpreter::Interpreter<EthInterpreter>,
    host: &mut XdcCtx<DB>,
) -> Option<Hidden> {
    let to = Address::from_word(alloy_primitives::B256::from(
        interp.stack.peek(1).ok()?.to_be_bytes::<32>(),
    ));
    hide_code_of(host, to)
}

/// What [`hide_code_of`] took out of an account: its address, code and code hash.
pub(crate) type Hidden = (
    Address,
    (Option<revm::bytecode::Bytecode>, alloy_primitives::B256),
);

/// EELS `resolve_delegated_code_address`: a delegation stored at a protocol verifier is not
/// followed. When `to` is one under hegota-devnet-0 rules and holds code, empty that code in the
/// journal (keeping its access temperature) so revm resolves nothing, and return what to put back
/// with [`restore_code`].
pub(crate) fn hide_code_of<DB: Database + StorageProbe>(
    host: &mut XdcCtx<DB>,
    to: Address,
) -> Option<Hidden> {
    let rules = &host.chain().rules;
    if !rules.bogota || !rules.hegota0 {
        return None;
    }
    if !crate::frame_claim::is_protocol_verifier_on(crate::frame::Profile::Hegota0, to) {
        return None;
    }
    let j = host.journal_mut();
    let tid = j.inner.transaction_id;
    let cold = j
        .inner
        .state
        .get(&to)
        .is_none_or(|a| a.is_cold_transaction_id(tid));
    j.load_account_with_code(to).ok()?;
    let acc = j.inner.state.get_mut(&to)?;
    let held = (acc.info.code.take(), acc.info.code_hash);
    acc.info.code_hash = revm::primitives::KECCAK_EMPTY;
    if cold {
        acc.mark_cold();
    }
    held.0.as_ref()?;
    Some((to, held))
}

/// Put back what [`hide_code_of`] took.
pub(crate) fn restore_code<DB: Database + StorageProbe>(
    host: &mut XdcCtx<DB>,
    hidden: Option<Hidden>,
) {
    if let Some((to, info)) = hidden {
        if let Some(acc) = host.journal_mut().inner.state.get_mut(&to) {
            acc.info.code = info.0;
            acc.info.code_hash = info.1;
        }
    }
}

/// A CALL out of gas after the stock opcode built its frame: no frame.
fn oog<DB: Database + StorageProbe>(cx: Cx<'_, DB>) -> InstructionExecResult {
    cx.interpreter.bytecode.reset_action();
    Err(InstructionResult::OutOfGas)
}

/// The transaction's first frame when its recipient's own code is `0xef0101 || delegate`: the
/// delegate's code, at revm's price for an EIP-7702 recipient (free, or under EIP-2780 100 plus
/// the cold surcharge from `gas`). `Ok(false)` is out of gas.
pub fn resolve_first_frame<DB: Database + StorageProbe>(
    ctx: &mut XdcCtx<DB>,
    input: &mut FrameInput,
    gas: &mut GasTracker,
) -> Result<bool, DB::Error> {
    let FrameInput::Call(inputs) = input else {
        return Ok(true);
    };
    // the recipient's own code: `known_bytecode` is already its 0xef0100 delegate's, which is not
    // followed again
    let own = ctx
        .journal_mut()
        .inner
        .state
        .get(&inputs.bytecode_address)
        .and_then(|a| a.info.code.as_ref())
        .and_then(|c| retired_delegate(c.original_byte_slice()));
    let Some(delegate) = own else {
        return Ok(true);
    };
    let eip2780 = ctx.cfg().is_amsterdam_eip2780_enabled();
    let p = ctx.cfg().gas_params().clone();
    let j = ctx.journal_mut();
    if eip2780 {
        if !gas.record_regular_cost(p.warm_storage_read_cost()) {
            return Ok(false);
        }
        let skip = gas.remaining() < p.cold_account_additional_cost();
        let a = match j.load_account_info_skip_cold_load(delegate, true, skip) {
            Ok(a) => a,
            Err(JournalLoadError::ColdLoadSkipped) => return Ok(false),
            Err(JournalLoadError::DBError(e)) => return Err(e),
        };
        let (cold, known) = (a.is_cold, (a.code_hash(), code_of(&a.code)));
        if cold && !gas.record_regular_cost(p.cold_account_additional_cost()) {
            return Ok(false);
        }
        inputs.known_bytecode = known;
        inputs.gas_limit = gas.remaining();
    } else {
        let a = &j.load_account_with_code(delegate)?.data.info;
        inputs.known_bytecode = (a.code_hash(), code_of(&a.code));
    }
    Ok(true)
}
