//! EIP-7709 (devnet row `eip7709Time`, [`XdcRules::eip7709`]): `BLOCKHASH` reads the EIP-2935 history
//! contract's storage. Inside the last 256 blocks it is an `SLOAD` of slot `arg % 8191` of
//! [`HISTORY_STORAGE_ADDRESS`], with the `SLOAD` gas (warm, plus the cold surcharge for a cold slot) on
//! top of the opcode's own 20, and the slot is warmed. Outside the window it pushes 0 and touches
//! nothing. Only the `SLOAD`'s effects apply: the history contract's account is not warmed, so a
//! later CALL or BALANCE of it in the same transaction still pays a cold account access.
//!
//! evm2 loads an account's storage without warming the account; revm's journal warms an account
//! when it loads it, so [`blockhash`] marks the account cold again when it was cold before.
//!
//! [`XdcRules::eip7709`]: crate::spec::XdcRules::eip7709

use crate::handler::XdcCtx;
use crate::journal::StorageProbe;
use alloy_primitives::{address, Address, U256};
use revm::{
    context::journaled_state::JournalLoadError,
    context_interface::{Block, ContextTr, Database, JournalTr},
    interpreter::{
        interpreter::EthInterpreter, Host, InstructionContext, InstructionExecResult,
        InstructionResult,
    },
};

type Cx<'a, DB> = InstructionContext<'a, XdcCtx<DB>, EthInterpreter>;

/// EIP-2935 `HISTORY_STORAGE_ADDRESS`.
pub const HISTORY_STORAGE_ADDRESS: Address = address!("0000F90827F1C53a10cb7A02335B175320002935");
/// EIP-7709 `BLOCKHASH_SERVE_WINDOW`.
pub const BLOCKHASH_SERVE_WINDOW: u64 = 256;
/// EIP-2935 `HISTORY_SERVE_WINDOW`: the ring buffer the slot is taken modulo.
pub const HISTORY_SERVE_WINDOW: u64 = 8191;

/// The history slot `BLOCKHASH(arg)` reads in block `number`: `arg % HISTORY_SERVE_WINDOW` when
/// `arg < number` and `arg + BLOCKHASH_SERVE_WINDOW >= number`, else `None` (the opcode pushes 0).
pub fn slot(number: U256, arg: U256) -> Option<U256> {
    if arg >= number || arg.saturating_add(U256::from(BLOCKHASH_SERVE_WINDOW)) < number {
        return None;
    }
    Some(arg % U256::from(HISTORY_SERVE_WINDOW))
}

/// `BLOCKHASH` under EIP-7709 on revm. The table charges the opcode's static 20.
pub fn blockhash<DB: Database + StorageProbe>(cx: Cx<'_, DB>) -> InstructionExecResult {
    let Some([arg]) = cx.interpreter.stack.popn::<1>() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let number = cx.host.block().number();
    let value = match slot(number, arg) {
        None => U256::ZERO,
        Some(key) => {
            let (warm, cold) = {
                let g = cx.host.gas_params();
                (g.warm_storage_read_cost(), g.cold_storage_additional_cost())
            };
            if !cx.interpreter.gas.record_regular_cost(warm) {
                return Err(InstructionResult::OutOfGas);
            }
            let skip = cx.interpreter.gas.remaining() < cold;
            let j = cx.host.journal_mut();
            // the account is loaded so that its slot can be read; whether it was cold before
            let was_cold = match j.load_account_mut_skip_cold_load(HISTORY_STORAGE_ADDRESS, false) {
                Ok(a) => a.is_cold,
                Err(_) => return Err(InstructionResult::FatalExternalError),
            };
            let read = j.sload_skip_cold_load(HISTORY_STORAGE_ADDRESS, key, skip);
            if was_cold {
                // EIP-7709 applies only the SLOAD's effects: the account stays cold. The journal
                // entry of the load only marks it cold again on a revert.
                if let Some(a) = j.inner.inner.state.get_mut(&HISTORY_STORAGE_ADDRESS) {
                    a.mark_cold();
                }
            }
            let s = match read {
                Ok(s) => s,
                Err(JournalLoadError::ColdLoadSkipped) => return Err(InstructionResult::OutOfGas),
                Err(_) => return Err(InstructionResult::FatalExternalError),
            };
            if s.is_cold && !cx.interpreter.gas.record_regular_cost(cold) {
                return Err(InstructionResult::OutOfGas);
            }
            s.data
        }
    };
    if !cx.interpreter.stack.push(value) {
        return Err(InstructionResult::StackOverflow);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_is_the_last_256_blocks_and_the_slot_wraps_at_8191() {
        let s = |n: u64, a: u64| slot(U256::from(n), U256::from(a));
        assert_eq!(s(10, 10), None);
        assert_eq!(s(10, 11), None);
        assert_eq!(s(10, 9), Some(U256::from(9)));
        assert_eq!(s(300, 44), Some(U256::from(44)));
        assert_eq!(s(300, 43), None);
        assert_eq!(s(10_000, 9_800), Some(U256::from(9_800 - 8_191)));
        assert_eq!(slot(U256::from(10), U256::MAX), None);
    }
}
