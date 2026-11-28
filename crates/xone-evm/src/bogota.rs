//! Bogota opcodes outside frame transactions, as EELS `devnets/bogota/2`
//! (`forks/bogota/vm/instructions/system.py`): EIP-4758 `SENDALL` (0xFF, in place of
//! `SELFDESTRUCT`) and EIP-8298 `SETCODEFROM` (0xA7).

use crate::handler::XdcCtx;
use crate::journal::StorageProbe;
use alloy_primitives::{address, Address, U256};
use revm::{
    context_interface::{journaled_state::JournalLoadError, ContextTr, Database, JournalTr},
    interpreter::{
        instructions::utility::IntoAddress,
        interpreter::EthInterpreter,
        interpreter_types::{InputsTr, RuntimeFlag},
        Host, InstructionContext, InstructionExecResult, InstructionResult,
    },
    primitives::KECCAK_EMPTY,
};

/// `GasCosts` of the Bogota fork.
const WARM_ACCESS: u64 = 100;
const COLD_ACCOUNT_ACCESS: u64 = 3_000;
const ACCOUNT_WRITE: u64 = 9_000;
const SENDALL_BASE: u64 = 5_000;

/// `SYSTEM_CONTRACTS` (`forks/bogota/system_contracts.py`): their code can never be replaced.
const SYSTEM_CONTRACTS: [Address; 6] = [
    address!("000F3df6D732807Ef1319fB7B8bB8522d0Beac02"),
    address!("0000F90827F1C53a10cb7A02335B175320002935"),
    address!("00000961Ef480Eb55e80D19ad83579A64c007002"),
    address!("0000BBdDc7CE488642fb579F8B00f3a590007251"),
    address!("0000BFF46984E3725691fa540a8c7589300D8282"),
    address!("000064D678505AD48F8CCB093BC65613800E8282"),
];

type Cx<'a, 'b, DB> = InstructionContext<'a, XdcCtx<DB>, EthInterpreter>;

fn charge<DB: Database + StorageProbe>(cx: &mut Cx<'_, '_, DB>, gas: u64) -> InstructionExecResult {
    if cx.interpreter.gas.record_regular_cost(gas) {
        Ok(())
    } else {
        Err(InstructionResult::OutOfGas)
    }
}

/// Warm `a` when `price(cold)` fits the gas left; otherwise leave it untouched. Returns whether
/// the access was cold, or `None` when the price does not fit (the caller halts out of gas).
fn access<DB: Database + StorageProbe>(
    cx: &mut Cx<'_, '_, DB>,
    a: Address,
    price: impl Fn(bool) -> u64,
) -> Result<Option<bool>, InstructionResult> {
    let left = cx.interpreter.gas.remaining();
    if left < price(false) {
        return Ok(None);
    }
    let cold = match cx
        .host
        .journal_mut()
        .load_account_mut_skip_cold_load(a, left < price(true))
    {
        Ok(x) => x.is_cold,
        Err(JournalLoadError::ColdLoadSkipped) => return Ok(None),
        Err(_) => return Err(InstructionResult::FatalExternalError),
    };
    Ok((left >= price(cold)).then_some(cold))
}

/// EIP-4758 `SENDALL`: move the whole balance to the beneficiary and halt. The account is never
/// destroyed, even when created in this transaction.
pub fn sendall<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    if cx.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }
    let Some([to]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let to = to.into_address();
    let price = |cold: bool| SENDALL_BASE + if cold { COLD_ACCOUNT_ACCESS } else { 0 };
    let Some(cold) = access(&mut cx, to, price)? else {
        return Err(InstructionResult::OutOfGas);
    };
    let me = cx.interpreter.input.target_address();
    let j = cx.host.journal_mut();
    let alive = j
        .load_account(to)
        .map_err(|_| InstructionResult::FatalExternalError)?
        .data
        .info
        .is_empty();
    let alive = !alive;
    let balance = j
        .true_balance(me)
        .map_err(|_| InstructionResult::FatalExternalError)?
        .low();
    let creates = !alive && !balance.is_zero();
    charge(
        &mut cx,
        price(cold) + if creates { ACCOUNT_WRITE } else { 0 },
    )?;
    if creates {
        let g = cx.host.gas_params().new_account_state_gas();
        if !cx.interpreter.gas.record_state_cost(g) {
            return Err(InstructionResult::OutOfGas);
        }
    }
    match cx.host.journal_mut().transfer(me, to, balance) {
        Ok(None) => Err(InstructionResult::Stop),
        Ok(Some(_)) | Err(_) => Err(InstructionResult::FatalExternalError),
    }
}

/// EIP-8298 `SETCODEFROM`: adopt the code hash of `source` when it exists, holds code that does
/// not start with 0xEF and was not created in this transaction; push 1, else push 0.
pub fn setcodefrom<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    if cx.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }
    let me = cx.interpreter.input.target_address();
    if SYSTEM_CONTRACTS.contains(&me) {
        // `CodeChangeInSystemContract`: an exceptional halt
        return Err(InstructionResult::InvalidFEOpcode);
    }
    let Some([source]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let source = source.into_address();
    let price = |cold: bool| if cold { COLD_ACCOUNT_ACCESS } else { WARM_ACCESS } + WARM_ACCESS;
    let Some(cold) = access(&mut cx, source, price)? else {
        return Err(InstructionResult::OutOfGas);
    };
    charge(&mut cx, price(cold))?;
    let j = cx.host.journal_mut();
    let src = j
        .load_account_with_code(source)
        .map_err(|_| InstructionResult::FatalExternalError)?
        .data;
    let hash = src.info.code_hash;
    // loaded with its code above
    let code = src
        .info
        .code
        .clone()
        .ok_or(InstructionResult::FatalExternalError)?;
    let valid = hash != KECCAK_EMPTY
        && code.original_byte_slice().first() != Some(&0xEF)
        && !src.is_created();
    if valid {
        charge(&mut cx, WARM_ACCESS)?;
        let j = cx.host.journal_mut();
        let mine = j
            .load_account(me)
            .map_err(|_| InstructionResult::FatalExternalError)?
            .data
            .info
            .code_hash;
        if mine != hash {
            charge(&mut cx, ACCOUNT_WRITE)?;
            let j = cx.host.journal_mut();
            let in_initcode =
                mine == KECCAK_EMPTY && j.inner.state.get(&me).is_some_and(|x| x.is_created());
            if in_initcode && !j.initcode_adopted.contains(&me) {
                j.initcode_adopted.push(me);
            }
            j.inner.set_code_with_hash(me, code, hash);
            j.adopted.push(me);
        }
    }
    if !cx.interpreter.stack.push(U256::from(valid)) {
        return Err(InstructionResult::StackOverflow);
    }
    Ok(())
}

/// `RETURN` under Bogota: a create frame whose account adopted code during its initcode returns
/// nothing, so the create neither validates nor deposits (or pays for) the returned bytes.
pub fn ret<DB: Database + StorageProbe>(cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let r = revm::interpreter::instructions::control::ret(InstructionContext {
        interpreter: &mut *cx.interpreter,
        host: &mut *cx.host,
    });
    let me = cx.interpreter.input.target_address();
    if cx.interpreter.input.bytecode_address().is_none()
        && cx.host.journal_mut().initcode_adopted.contains(&me)
    {
        if let Some(revm::interpreter::InterpreterAction::Return(res)) =
            cx.interpreter.bytecode.action.as_mut()
        {
            res.output = alloy_primitives::Bytes::new();
        }
    }
    r
}
