//! The XDC opcode rows on evm2: the marker opcodes and the STATICCALL rules, as evm2
//! instruction tables built at compile time, one per fork and row set ([`execution_config`]).
//!
//! - Marker opcodes ([`XdcRules::marker_opcodes`]): geth-XDC drives the London, Merge and
//!   Shanghai opcodes from `londonBlock`, so PUSH0, BASEFEE and PREVRANDAO (0x44) are live on the
//!   Istanbul fork. PUSH0 and BASEFEE go into the Istanbul table at 2 gas; 0x44 reads PREVRANDAO
//!   through evm2's EIP-4399 feature ([`crate::evm2_engine`] sets it in the version).
//! - STATICCALL without the touch ([`XdcRules::static_call_touch`] off, before Istanbul): evm2
//!   touches the callee in a STATICCALL's zero-value transfer; the child message runs as a
//!   DELEGATECALL kind, which has no transfer, with the caller, destination and value the
//!   STATICCALL already set.
//! - Writable STATICCALL ([`XdcRules::static_call_read_only`] off, before
//!   `TIPXDCXCancellationFee`): the child runs as a CALL kind of value zero (the touch kept) or as
//!   a DELEGATECALL kind (no touch), not static either way, as revm's `clear_static_flag`.
//!
//! Only the message kind changes, after the STATICCALL charged its gas; the step stream of a
//! traced run is the same.
//!
//! [`XdcRules::marker_opcodes`]: crate::spec::XdcRules::marker_opcodes
//! [`XdcRules::static_call_touch`]: crate::spec::XdcRules::static_call_touch
//! [`XdcRules::static_call_read_only`]: crate::spec::XdcRules::static_call_read_only

use crate::evm2_xdc_tx::XdcTypes;
use ::evm2::{
    interpreter::{instructions as instr, op, MessageKind},
    EvmConfig, ExecutionConfig, OpcodeConfig, SpecId,
};
use evm2_macros::instruction;

/// PUSH0, BASEFEE and PREVRANDAO on the Istanbul fork.
pub(crate) const MARKERS: u32 = 1;
/// STATICCALL does not touch its callee.
pub(crate) const NO_TOUCH: u32 = 2;
/// STATICCALL's frame is not read-only.
pub(crate) const WRITABLE: u32 = 4;
/// EIP-7851 `SETSELFDELEGATE` and `0xef0101` delegation on the XDC devnet row
/// ([`crate::evm2_self_delegate::with_self_delegate`]).
pub(crate) const SETSELF: u32 = 8;
/// EIP-7709 `BLOCKHASH` from the EIP-2935 history contract on the Ethereum devnet row
/// ([`XdcRules::eip7709`](crate::spec::XdcRules::eip7709))
pub(crate) const B7709: u32 = 16;

/// STATICCALL whose child message has `kind` and the given static flag.
#[inline(always)]
fn staticcall_as<T: ::evm2::EvmTypesHost>(
    stack: ::evm2::interpreter::StackMut<'_>,
    gas: &mut ::evm2::interpreter::Gas,
    state: &mut ::evm2::interpreter::InterpreterState<'_, '_, T>,
    kind: MessageKind,
    is_static: bool,
) -> ::evm2::interpreter::Result {
    instr::call_with(
        stack,
        gas,
        state,
        MessageKind::StaticCall,
        |_, _, m| {
            m.kind = kind;
            m.caller_is_static = is_static;
            Ok(())
        },
        |_, _, _, _| Ok(()),
    )
}

/// STATICCALL, read-only, without the touch.
#[instruction(no_stack_preamble, hooked)]
fn staticcall_untouched(cx: _) -> Result {
    staticcall_as(stack, cx.gas, cx.state, MessageKind::DelegateCall, true)
}

/// STATICCALL, writable, without the touch.
#[instruction(no_stack_preamble, hooked)]
fn staticcall_writable_untouched(cx: _) -> Result {
    staticcall_as(stack, cx.gas, cx.state, MessageKind::DelegateCall, false)
}

/// STATICCALL, writable, with the touch (a CALL of value zero).
#[instruction(no_stack_preamble, hooked)]
fn staticcall_writable(cx: _) -> Result {
    staticcall_as(stack, cx.gas, cx.state, MessageKind::Call, false)
}

/// The instruction table of fork `SPEC` with the XDC rows in `FLAGS`.
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub(crate) struct XdcConfig<const SPEC: u32, const FLAGS: u32>(());

impl<const SPEC: u32, const FLAGS: u32> EvmConfig<XdcTypes> for XdcConfig<SPEC, FLAGS> {
    const BASE_SPEC_ID: SpecId = match SpecId::try_from_u32(SPEC) {
        Some(s) => s,
        None => panic!("invalid spec id"),
    };
    const OPCODE_CONFIG: &'static OpcodeConfig<XdcTypes> = &opcodes::<SPEC, FLAGS>();
}

const fn opcodes<const SPEC: u32, const FLAGS: u32>() -> OpcodeConfig<XdcTypes> {
    let mut c = OpcodeConfig::<XdcTypes>::base::<XdcConfig<SPEC, FLAGS>>();
    if FLAGS & MARKERS != 0 {
        c.set_instruction::<instr::push<XdcTypes, 0>>(op::PUSH0, 2);
        c.set_instruction::<instr::basefee<XdcTypes>>(op::BASEFEE, 2);
    }
    let gas = c.static_gas(op::STATICCALL);
    match (FLAGS & NO_TOUCH != 0, FLAGS & WRITABLE != 0) {
        (true, false) => {
            c.set_instruction::<staticcall_untouched<XdcTypes>>(op::STATICCALL, gas);
        }
        (true, true) => {
            c.set_instruction::<staticcall_writable_untouched<XdcTypes>>(op::STATICCALL, gas);
        }
        (false, true) => c.set_instruction::<staticcall_writable<XdcTypes>>(op::STATICCALL, gas),
        (false, false) => {}
    }
    if FLAGS & SETSELF != 0 {
        c = crate::evm2_self_delegate::with_self_delegate(c);
    }
    if FLAGS & B7709 != 0 {
        c = crate::evm2_eip7709::with_eip7709(c);
    }
    c
}

/// The execution config of `spec` with the XDC rows in `flags`: `Ok(None)` for none (evm2's own
/// table), `Err` for a combination no XDC network reaches and that has no table here.
pub(crate) fn execution_config(
    spec: SpecId,
    flags: u32,
) -> Result<Option<ExecutionConfig<XdcTypes>>, String> {
    macro_rules! table {
        ($($s:ident => [$($f:expr),*];)*) => {
            match (spec, flags) {
                (_, 0) => Ok(None),
                $($((SpecId::$s, f) if f == $f => Ok(Some(
                    ExecutionConfig::for_config::<XdcConfig<{ SpecId::$s as u32 }, { $f }>>(),
                )),)*)*
                _ => Err(format!(
                    "the XDC opcode rows {flags:#b} on {spec:?} have no evm2 table"
                )),
            }
        };
    }
    table! {
        BYZANTIUM => [NO_TOUCH, NO_TOUCH | WRITABLE];
        PETERSBURG => [NO_TOUCH, NO_TOUCH | WRITABLE];
        ISTANBUL => [
            MARKERS,
            NO_TOUCH,
            WRITABLE,
            NO_TOUCH | WRITABLE,
            MARKERS | NO_TOUCH,
            MARKERS | WRITABLE,
            MARKERS | NO_TOUCH | WRITABLE
        ];
        // the row is at or after `pragueBlock`
        PRAGUE => [SETSELF, B7709];
        OSAKA => [SETSELF, B7709];
        AMSTERDAM => [SETSELF, B7709];
    }
}
