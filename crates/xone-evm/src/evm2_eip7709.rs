//! EIP-7709 `BLOCKHASH` on evm2 (cargo feature `evm2-backend`): the twin of [`crate::eip7709`]. evm2's
//! host reads an account's storage without touching or warming the account, so only the slot is
//! warmed, as the EIP has it.

use crate::eip7709::{slot, HISTORY_STORAGE_ADDRESS};
use crate::evm2_xdc_tx::XdcTypes;
use ::evm2::{
    interpreter::{Host as _, Word},
    version::GasId,
    OpcodeConfig,
};
use evm2_macros::instruction;

/// revm `eip7709::blockhash`: 20 static, then the SLOAD gas of the history slot.
#[instruction(no_stack_preamble, dynamic_gas, EvmTypes = XdcTypes)]
fn blockhash(cx: _) -> Result {
    let [number] = stack.popn::<1>()?;
    let head = cx.state.host().block_env().number;
    let value = match slot(head, number) {
        None => Word::ZERO,
        Some(key) => {
            cx.gas
                .spend(cx.state.gas_params().get(GasId::WarmStorageReadCost))?;
            let cold = cx.state.gas_params().get(GasId::ColdStorageAdditionalCost);
            let skip = cx.gas.remaining() < cold;
            let load = cx
                .state
                .host()
                .sload(&HISTORY_STORAGE_ADDRESS, &key, skip)
                .map_err(|error| cx.state.fail(error))?;
            if load.is_cold {
                cx.gas.spend(cold)?;
            }
            load.value
        }
    };
    stack.push(value)
}

/// `c` with the EIP-7709 `BLOCKHASH` (its static gas kept).
pub(crate) const fn with_eip7709(mut c: OpcodeConfig<XdcTypes>) -> OpcodeConfig<XdcTypes> {
    use ::evm2::interpreter::op;
    let g = c.static_gas(op::BLOCKHASH);
    c.set_instruction::<blockhash>(op::BLOCKHASH, g);
    c
}
