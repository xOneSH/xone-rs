//! EIP-7851 (EIP master `3e077bf4`) under XDC rules on evm2 (cargo feature `evm2-backend`): the
//! evm2 twin of [`crate::self_delegate`], in the XDC Prague, Osaka and Amsterdam tables
//! (`evm2_xdc_ops::SETSELF`).
//!
//! - `SETSELFDELEGATE` (0xA7) records the pending delegate of the running account in transient
//!   storage under [`PENDING_MARK`] (key the account, value the delegate), which a reverted
//!   message rolls back; [`write_pending`] writes `0xef0101 || delegate` at the settlement of a
//!   transaction that did not fail.
//! - The CALL opcodes run the delegate's code of a callee whose own code is `0xef0101 ||
//!   delegate`, at the EIP-7702 price (a before-hook of `call_with` that redoes the charge).
//!
//! A transaction whose recipient holds `0xef0101` has no evm2 hook for its first message: evm2
//! leaves it to revm (`evm2_engine::retired_recipient`).
//!
//! Under EIP-8141 (`XdcRules::proof_frames`) a CALL opcode whose target or code address is a
//! claim-only protocol verifier marks the transaction for revm (`XdcExt::verifier_call`).

use crate::evm2_xdc_tx::XdcTypes;
use crate::self_delegate::{delegate_of, indicator, retired_delegate};
use ::evm2::{
    bytecode::Bytecode,
    interpreter::{instructions as instr, Host as _, InstrStop, MessageKind, Word},
    version::GasId,
    OpcodeConfig,
};
use alloy_primitives::{address, keccak256, Address, B256};
use evm2_macros::instruction;

type Host<'a> = ::evm2::Evm<'a, XdcTypes>;

/// Transient storage of the pending delegates: an address no key or create reaches.
pub(crate) const PENDING_MARK: Address = address!("508a1333c11edea9bfa20432c39235334357b4cb");

fn key(a: &Address) -> Word {
    Word::from_be_slice(a.as_slice())
}

/// revm `self_delegate::setselfdelegate`.
#[instruction(no_stack_preamble, dynamic_gas, EvmTypes = XdcTypes)]
fn setselfdelegate(cx: _) -> Result {
    if cx.state.is_static() {
        return Err(InstrStop::StateChangeDuringStaticCall);
    }
    let [word] = stack.popn::<1>()?;
    let delegate = Address::from_word(B256::from(word));
    let me = cx.state.message().destination;
    let raw = match cx
        .state
        .host()
        .state_mut()
        .account(&me)
        .and_then(|mut a| a.load_code())
    {
        Ok(c) => c.original_byte_slice().to_vec(),
        Err(e) => return Err(cx.state.fail(e)),
    };
    if delegate_of(&raw).is_none() || delegate.is_zero() {
        return Err(InstrStop::InvalidFEOpcode);
    }
    let host = cx.state.host();
    let pending = host.tload(&PENDING_MARK, &key(&me));
    let current = if pending.is_zero() {
        raw
    } else {
        indicator(Address::from_word(B256::from(pending))).to_vec()
    };
    if current != indicator(delegate).as_ref() {
        cx.gas.spend(crate::self_delegate::WRITE_GAS)?;
    }
    host.tstore(&PENDING_MARK, &key(&me), &key(&delegate));
    cx.state.set_output(0..0);
    Err(InstrStop::Return)
}

/// Write `0xef0101 || delegate` for each pending delegate of a transaction; nothing when it
/// `succeeded` not. Clears the marks.
pub(crate) fn write_pending(
    host: &mut Host<'_>,
    succeeded: bool,
) -> Result<(), ::evm2::DatabaseError> {
    let pending = host.state_mut().take_transient_storage(&PENDING_MARK);
    if !succeeded {
        return Ok(());
    }
    for (a, d) in pending {
        if d.is_zero() {
            continue;
        }
        let a = Address::from_word(B256::from(a));
        let code = indicator(Address::from_word(B256::from(d)));
        let hash = keccak256(&code);
        let mut account = host.state_mut().account(&a)?;
        if account.code_hash() != hash {
            crate::self_delegate::counters::wrote();
        }
        account.set_code(hash, Bytecode::from_stored(code));
    }
    Ok(())
}

/// A CALL opcode resolving an `0xef0101` callee: the stock charge left the callee's own code in
/// the message; take back the forwarded gas, charge the delegate as evm2 charges an `0xef0100`
/// one (100, plus the cold surcharge), and forward 63/64 of what is left, at most the stock
/// limit.
#[inline(always)]
fn call_resolving(
    stack: ::evm2::interpreter::StackMut<'_>,
    gas: &mut ::evm2::interpreter::Gas,
    state: &mut ::evm2::interpreter::InterpreterState<'_, '_, XdcTypes>,
    kind: MessageKind,
) -> ::evm2::interpreter::Result {
    instr::call_with(
        stack,
        gas,
        state,
        kind,
        |gas, state, m| {
            // EIP-8141: a claim-only protocol verifier has no evm2 form; the transaction runs on
            // revm (`XdcExt::verifier_call`, read by `evm2_engine` after the run)
            if let Some(profile) = state.host().ext().claim_only {
                if crate::frame_claim::is_protocol_verifier_on(profile, m.call_target)
                    || crate::frame_claim::is_protocol_verifier_on(profile, m.code_address)
                {
                    state.host().ext().verifier_call.set(true);
                    return Err(InstrStop::InvalidFEOpcode);
                }
            }
            if m.code_address != m.call_target {
                return Ok(());
            }
            let Some(delegate) = retired_delegate(m.code.original_byte_slice()) else {
                return Ok(());
            };
            let p = state.gas_params();
            let (warm, cold_extra, call_stipend) = (
                p.get(GasId::WarmStorageReadCost),
                p.cold_account_additional_cost(),
                p.get(GasId::CallStipend),
            );
            let transfers =
                matches!(kind, MessageKind::Call | MessageKind::CallCode) && !m.value.is_zero();
            let stipend = if transfers { call_stipend } else { 0 };
            let forwarded = m.gas_limit - stipend;
            gas.erase_cost(forwarded);
            let left = gas.remaining();
            if left < warm {
                return Err(InstrStop::OutOfGas);
            }
            let skip = left < warm.saturating_add(cold_extra);
            let d = match state.host().load_account(&delegate, true, skip) {
                Ok(d) => d,
                Err(e) => return Err(state.fail(e)),
            };
            gas.spend(warm + if d.is_cold { cold_extra } else { 0 })?;
            let limit = state
                .gas_params()
                .call_stipend_reduction(gas.remaining())
                .min(forwarded);
            gas.spend(limit)?;
            m.gas_limit = limit + stipend;
            m.reservoir = gas.reservoir();
            m.code = d.code;
            m.code_address = delegate;
            Ok(())
        },
        |_, _, _, _| Ok(()),
    )
}

#[instruction(no_stack_preamble, hooked, EvmTypes = XdcTypes)]
fn call(cx: _) -> Result {
    call_resolving(stack, cx.gas, cx.state, MessageKind::Call)
}

#[instruction(no_stack_preamble, hooked, EvmTypes = XdcTypes)]
fn callcode(cx: _) -> Result {
    call_resolving(stack, cx.gas, cx.state, MessageKind::CallCode)
}

#[instruction(no_stack_preamble, hooked, EvmTypes = XdcTypes)]
fn delegatecall(cx: _) -> Result {
    call_resolving(stack, cx.gas, cx.state, MessageKind::DelegateCall)
}

#[instruction(no_stack_preamble, hooked, EvmTypes = XdcTypes)]
fn staticcall(cx: _) -> Result {
    call_resolving(stack, cx.gas, cx.state, MessageKind::StaticCall)
}

/// `table` with `SETSELFDELEGATE` and the resolving CALL opcodes, which keep their static gas.
pub(crate) const fn with_self_delegate(mut c: OpcodeConfig<XdcTypes>) -> OpcodeConfig<XdcTypes> {
    use ::evm2::interpreter::op;
    c.set_instruction::<setselfdelegate>(
        crate::self_delegate::SETSELFDELEGATE,
        crate::self_delegate::ACCESS_GAS,
    );
    let g = c.static_gas(op::CALL);
    c.set_instruction::<call>(op::CALL, g);
    let g = c.static_gas(op::CALLCODE);
    c.set_instruction::<callcode>(op::CALLCODE, g);
    let g = c.static_gas(op::DELEGATECALL);
    c.set_instruction::<delegatecall>(op::DELEGATECALL, g);
    let g = c.static_gas(op::STATICCALL);
    c.set_instruction::<staticcall>(op::STATICCALL, g);
    c
}
