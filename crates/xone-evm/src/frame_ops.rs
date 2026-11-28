//! EIP-8141 frame opcodes, as EELS `devnets/bogota/2` (`vm/instructions/frame.py`): `APPROVE`
//! (0xAA), `TXPARAM` (0xB0), `FRAMEDATALOAD` (0xB1), `FRAMEDATACOPY` (0xB2), `FRAMEPARAM`
//! (0xB3), `SIGPARAM` (0xB4) and `SIGDATACOPY` (0xB5). Outside a frame transaction each one
//! halts exceptionally.
//!
//! In a frame transaction state gas comes only from the frame's pool (EELS
//! `charge_frame_state_gas`): the opcodes that charge it are wrapped so that a charge spilling
//! into execution gas halts out of gas instead.

use crate::frame::{Mode, Scheme, APPROVE_SCOPE, ATOMIC_BATCH};
use crate::frame_exec::{attempt_approval, Approval, FrameCx};
use crate::handler::XdcCtx;
use crate::journal::StorageProbe;
use alloy_primitives::{Address, Bytes, Log, B256, U256};
use revm::{
    context_interface::Database,
    interpreter::{
        interpreter::EthInterpreter,
        interpreter_types::{InputsTr, LoopControl},
        Host, InstructionContext, InstructionExecResult, InstructionResult, InterpreterAction,
    },
};

type Cx<'a, 'b, DB> = InstructionContext<'a, XdcCtx<DB>, EthInterpreter>;

const BASE: u64 = 2;
const WARM_ACCESS: u64 = 100;
const VERY_LOW: u64 = 3;
const COPY_PER_WORD: u64 = 3;

/// `InvalidParameter`, an exceptional halt.
const INVALID: InstructionResult = InstructionResult::InvalidFEOpcode;

fn charge<DB: Database + StorageProbe>(cx: &mut Cx<'_, '_, DB>, gas: u64) -> InstructionExecResult {
    if cx.interpreter.gas.record_regular_cost(gas) {
        Ok(())
    } else {
        Err(InstructionResult::OutOfGas)
    }
}

fn push<DB: Database + StorageProbe>(cx: &mut Cx<'_, '_, DB>, v: U256) -> InstructionExecResult {
    if cx.interpreter.stack.push(v) {
        Ok(())
    } else {
        Err(InstructionResult::StackOverflow)
    }
}

fn cx_frame<'a, DB: Database + StorageProbe>(
    cx: &'a Cx<'_, '_, DB>,
) -> Result<&'a FrameCx, InstructionResult> {
    cx.host.journaled_state.frame.as_deref().ok_or(INVALID)
}

fn index(v: U256, len: usize) -> Result<usize, InstructionResult> {
    usize::try_from(v).ok().filter(|i| *i < len).ok_or(INVALID)
}

fn n(x: usize) -> u64 {
    u64::try_from(x).unwrap_or(u64::MAX)
}

/// Charge `3 + 3 * words + memory` and expand memory for a copy of `len` bytes to `offset`.
fn copy_charge<DB: Database + StorageProbe>(
    cx: &mut Cx<'_, '_, DB>,
    offset: U256,
    len: U256,
) -> Result<Option<(usize, usize)>, InstructionResult> {
    let len = usize::try_from(len).map_err(|_| InstructionResult::InvalidOperandOOG)?;
    let words = n(len.div_ceil(32));
    charge(
        cx,
        VERY_LOW.saturating_add(COPY_PER_WORD.saturating_mul(words)),
    )?;
    if len == 0 {
        return Ok(None);
    }
    let offset = usize::try_from(offset).map_err(|_| InstructionResult::InvalidOperandOOG)?;
    let params = cx.host.gas_params().clone();
    cx.interpreter.resize_memory(&params, offset, len)?;
    Ok(Some((offset, len)))
}

fn read32(data: &[u8], offset: U256) -> U256 {
    let mut b = [0u8; 32];
    if let Ok(o) = usize::try_from(offset) {
        if o < data.len() {
            let end = data.len().min(o.saturating_add(32));
            b[..end - o].copy_from_slice(&data[o..end]);
        }
    }
    U256::from_be_bytes(b)
}

/// `APPROVE`: approve `scope` for the frame's target and return like `RETURN`.
pub fn approve<DB: Database + StorageProbe>(cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([offset, len, scope]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let len = usize::try_from(len).map_err(|_| InstructionResult::InvalidOperandOOG)?;
    let mut off = 0;
    if len != 0 {
        off = usize::try_from(offset).map_err(|_| InstructionResult::InvalidOperandOOG)?;
        let params = cx.host.gas_params().clone();
        cx.interpreter.resize_memory(&params, off, len)?;
    }
    let f = cx_frame(&cx)?;
    let frame = f.frame();
    if frame.mode == Mode::Assert {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }
    if cx.interpreter.input.target_address() != f.tx.target(frame) {
        return Err(InstructionResult::Revert);
    }
    let Ok(scope) = u8::try_from(scope) else {
        return Err(InstructionResult::Revert);
    };
    if scope & !APPROVE_SCOPE != 0 {
        return Err(InstructionResult::Revert);
    }
    let j = &mut cx.host.journaled_state;
    match attempt_approval(j, scope, &mut cx.interpreter.gas) {
        Ok(Approval::Granted) => {}
        Ok(Approval::Refused) => return Err(InstructionResult::Revert),
        Ok(Approval::Halt) => return Err(InstructionResult::OutOfGas),
        Err(_) => return Err(InstructionResult::FatalExternalError),
    }
    let output: Bytes = if len == 0 {
        Bytes::new()
    } else {
        cx.interpreter.memory.slice_len(off, len).to_vec().into()
    };
    cx.interpreter
        .bytecode
        .set_action(InterpreterAction::new_return(
            InstructionResult::Return,
            output,
            cx.interpreter.gas,
        ));
    Err(InstructionResult::Return)
}

/// `TXPARAM`.
pub fn txparam<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([param]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    charge(&mut cx, BASE)?;
    let pool = cx.interpreter.gas.reservoir();
    let f = cx_frame(&cx)?;
    let t = &f.tx;
    let v = match u64::try_from(param).unwrap_or(u64::MAX) {
        0 => U256::from(6),
        1 => U256::from(t.nonce_seq),
        2 => U256::from_be_slice(t.sender.as_slice()),
        3 => t.max_priority_fee(),
        4 => t.max_fee(),
        7 => U256::from(t.blob_hashes.len()),
        8 => U256::from_be_bytes(f.signature_hash.0),
        9 => U256::from(t.frames.len()),
        10 => U256::from(f.current),
        11 => U256::from(t.signatures.len()),
        12 => U256::from(pool),
        13 => U256::from(f.legacy_nonce),
        14 => U256::from(t.nonce_keys.len()),
        15 => U256::from_be_bytes(t.nonce_keys_hash().0),
        16 => t.nonce_keys.first().copied().unwrap_or(U256::ZERO),
        _ => return Err(INVALID),
    };
    push(&mut cx, v)
}

/// `FRAMEDATALOAD`.
pub fn framedataload<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([offset, i]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    charge(&mut cx, VERY_LOW)?;
    let f = cx_frame(&cx)?;
    let i = index(i, f.tx.frames.len())?;
    let v = read32(&f.tx.frames[i].data, offset);
    push(&mut cx, v)
}

/// `FRAMEDATACOPY`.
pub fn framedatacopy<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([mem, data_offset, len, i]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let at = copy_charge(&mut cx, mem, len)?;
    let f = cx_frame(&cx)?;
    let i = index(i, f.tx.frames.len())?;
    if let Some((mem, len)) = at {
        let data = f.tx.frames[i].data.clone();
        let from = usize::try_from(data_offset).unwrap_or(usize::MAX);
        cx.interpreter.memory.set_data(mem, from, len, &data);
    }
    Ok(())
}

/// `FRAMEPARAM`.
pub fn frameparam<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([i, param]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    charge(&mut cx, BASE)?;
    let f = cx_frame(&cx)?;
    let i = index(i, f.tx.frames.len())?;
    let frame = &f.tx.frames[i];
    let done = || f.receipts.get(i).filter(|_| i < f.current).ok_or(INVALID);
    let v = match u64::try_from(param).unwrap_or(u64::MAX) {
        0 => U256::from_be_slice(f.tx.target(frame).as_slice()),
        1 => U256::from(frame.execution_gas),
        2 => U256::from(frame.mode.byte()),
        3 => U256::from(frame.flags),
        4 => U256::from(frame.data.len()),
        5 => U256::from(done()?.status),
        6 => U256::from(frame.flags & APPROVE_SCOPE),
        7 => U256::from(u8::from(frame.flags & ATOMIC_BATCH != 0)),
        8 => frame.value,
        9 => U256::from(frame.state_gas),
        10 => U256::from(done()?.gas_used.execution),
        11 => U256::from(done()?.gas_used.state),
        _ => return Err(INVALID),
    };
    push(&mut cx, v)
}

/// `SIGPARAM`.
pub fn sigparam<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([i, param]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    charge(&mut cx, BASE)?;
    let f = cx_frame(&cx)?;
    let i = index(i, f.tx.signatures.len())?;
    let s = &f.tx.signatures[i];
    let v = match u64::try_from(param).unwrap_or(u64::MAX) {
        0 => {
            let a = f.signers.get(i).copied().flatten().ok_or(INVALID)?;
            U256::from_be_slice(a.as_slice())
        }
        1 => U256::from(s.scheme.byte()),
        2 => U256::from_be_slice(&s.message),
        3 if s.scheme == Scheme::Arbitrary => U256::from(s.signature.len()),
        _ => return Err(INVALID),
    };
    push(&mut cx, v)
}

/// `SIGDATACOPY`.
pub fn sigdatacopy<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([mem, data_offset, len, i]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let at = copy_charge(&mut cx, mem, len)?;
    let f = cx_frame(&cx)?;
    let i = index(i, f.tx.signatures.len())?;
    let s = &f.tx.signatures[i];
    if s.scheme != Scheme::Arbitrary {
        return Err(INVALID);
    }
    if let Some((mem, len)) = at {
        let data = s.signature.clone();
        let from = usize::try_from(data_offset).unwrap_or(usize::MAX);
        cx.interpreter.memory.set_data(mem, from, len, &data);
    }
    Ok(())
}

/// Run `$inner`; in a frame transaction a state charge that spilled into execution gas halts the
/// call out of gas.
macro_rules! no_spill {
    ($(#[$m:meta])* $name:ident, $inner:expr) => {
        $(#[$m])*
        pub fn $name<DB: Database + StorageProbe>(cx: Cx<'_, '_, DB>) -> InstructionExecResult {
            let before = cx.interpreter.gas.state_gas_spilled();
            let r = $inner(InstructionContext {
                interpreter: &mut *cx.interpreter,
                host: &mut *cx.host,
            });
            if cx.host.journaled_state.frame.is_some()
                && cx.interpreter.gas.state_gas_spilled() > before
            {
                cx.interpreter.halt(InstructionResult::OutOfGas);
                return Err(InstructionResult::OutOfGas);
            }
            r
        }
    };
}

no_spill!(
    /// `SSTORE` without the refill attribution.
    sstore_inner,
    revm::interpreter::instructions::host::sstore::<EthInterpreter, XdcCtx<DB>>
);

/// `SSTORE`. In a frame transaction a slot creation records the paying frame, and restoring the
/// slot refills that frame: its receipt when it is an earlier frame (EELS
/// `credit_frame_state_gas_refund`), the pool otherwise.
pub fn sstore<DB: Database + StorageProbe>(cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    if cx.host.journaled_state.frame.is_none() {
        return sstore_inner(cx);
    }
    let key = cx.interpreter.stack.data().last().copied();
    let me = cx.interpreter.input.target_address();
    let spent = cx.interpreter.gas.state_gas_spent();
    sstore_inner(InstructionContext {
        interpreter: &mut *cx.interpreter,
        host: &mut *cx.host,
    })?;
    let (Some(key), Some(f)) = (key, cx.host.journaled_state.frame.as_deref_mut()) else {
        return Ok(());
    };
    let delta = cx.interpreter.gas.state_gas_spent() - spent;
    if delta > 0 {
        f.owners.insert((me, key), f.current);
    } else if delta < 0 {
        let refill = delta.unsigned_abs();
        if let Some(owner) = f.owners.remove(&(me, key)) {
            if owner != f.current {
                let g = &mut cx.interpreter.gas;
                g.set_reservoir(g.reservoir().saturating_sub(refill));
                g.set_state_gas_spent(g.state_gas_spent().saturating_add_unsigned(refill));
                if let Some(rc) = f.receipts.get_mut(owner) {
                    rc.gas_used.state = rc.gas_used.state.saturating_sub(refill);
                }
            }
        }
    }
    Ok(())
}
no_spill!(
    /// `CALL`.
    call,
    revm::interpreter::instructions::contract::call::<
        { revm::bytecode::opcode::CALL },
        EthInterpreter,
        XdcCtx<DB>,
    >
);
no_spill!(
    /// `CREATE`.
    create,
    revm::interpreter::instructions::contract::create::<false, EthInterpreter, XdcCtx<DB>>
);
no_spill!(
    /// `CREATE2`.
    create2,
    revm::interpreter::instructions::contract::create::<true, EthInterpreter, XdcCtx<DB>>
);
no_spill!(
    /// EIP-4758 `SENDALL`.
    sendall,
    crate::bogota::sendall::<DB>
);

/// EIP-7906 `transaction_diff`: what the transaction changed so far, against its pre-state,
/// ordered by address and slot key.
#[derive(Default)]
struct Diff {
    balances: Vec<(Address, U256, U256)>,
    slots: Vec<(Address, U256, U256, U256)>,
    codes: Vec<(Address, B256, B256)>,
    nonces: Vec<(Address, u64, u64)>,
}

fn diff<DB: Database + StorageProbe>(cx: &Cx<'_, '_, DB>) -> Diff {
    let state = &cx.host.journaled_state.inner.inner.state;
    let mut addrs: Vec<&Address> = state.keys().collect();
    addrs.sort();
    let mut d = Diff::default();
    for a in addrs {
        let acc = &state[a];
        let o = acc.original_info();
        let i = &acc.info;
        if o.balance != i.balance {
            d.balances.push((*a, o.balance, i.balance));
        }
        if o.code_hash != i.code_hash {
            d.codes.push((*a, o.code_hash, i.code_hash));
        }
        if o.nonce != i.nonce {
            d.nonces.push((*a, o.nonce, i.nonce));
        }
        let mut slots: Vec<(U256, U256, U256)> = acc
            .storage
            .iter()
            .filter(|(_, s)| s.original_value != s.present_value)
            .map(|(k, s)| (*k, s.original_value, s.present_value))
            .collect();
        slots.sort();
        d.slots
            .extend(slots.into_iter().map(|(k, b, x)| (*a, k, b, x)));
    }
    d
}

fn assert_frame<'a, DB: Database + StorageProbe>(
    cx: &'a Cx<'_, '_, DB>,
) -> Result<&'a FrameCx, InstructionResult> {
    let f = cx_frame(cx)?;
    if f.frame().mode != Mode::Assert {
        return Err(INVALID);
    }
    Ok(f)
}

fn events(f: &FrameCx) -> Vec<&Log> {
    f.receipts.iter().flat_map(|r| r.logs.iter()).collect()
}

fn word(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

/// EIP-7906 `TXTRACE` (0xB6).
pub fn txtrace<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([param, i]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    charge(&mut cx, WARM_ACCESS)?;
    let f = assert_frame(&cx)?;
    let d = diff(&cx);
    let ev = events(f);
    let zero = |i: U256| if i.is_zero() { Ok(()) } else { Err(INVALID) };
    fn at<T>(t: &[T], i: U256) -> Result<&T, InstructionResult> {
        usize::try_from(i)
            .ok()
            .and_then(|i| t.get(i))
            .ok_or(INVALID)
    }
    let topic = |i: U256, n: usize| -> Result<U256, InstructionResult> {
        let e = at(&ev, i)?;
        let t = e.data.topics().get(n).ok_or(INVALID)?;
        Ok(U256::from_be_bytes(t.0))
    };
    let v = match u64::try_from(param).unwrap_or(u64::MAX) {
        0 => zero(i).map(|_| U256::from(d.balances.len()))?,
        1 => zero(i).map(|_| U256::from(d.slots.len()))?,
        2 => zero(i).map(|_| U256::from(d.codes.len()))?,
        3 => zero(i).map(|_| U256::from(d.nonces.len()))?,
        4 => word(at(&d.balances, i)?.0),
        5 => at(&d.balances, i)?.1,
        6 => at(&d.balances, i)?.2,
        7 => word(at(&d.slots, i)?.0),
        8 => at(&d.slots, i)?.2,
        9 => at(&d.slots, i)?.3,
        10 => at(&d.slots, i)?.1,
        11 => word(at(&d.codes, i)?.0),
        12 => U256::from_be_bytes(at(&d.codes, i)?.1 .0),
        13 => U256::from_be_bytes(at(&d.codes, i)?.2 .0),
        14 => word(at(&d.nonces, i)?.0),
        15 => U256::from(at(&d.nonces, i)?.1),
        16 => U256::from(at(&d.nonces, i)?.2),
        17 => zero(i).map(|_| U256::from(ev.len()))?,
        18 => word(at(&ev, i)?.address),
        19 => U256::from(at(&ev, i)?.data.topics().len()),
        20 => topic(i, 0)?,
        21 => topic(i, 1)?,
        22 => topic(i, 2)?,
        23 => topic(i, 3)?,
        24 => U256::from(at(&ev, i)?.data.data.len()),
        25 => zero(i).map(|_| f.max_cost)?,
        26 => zero(i).map(|_| f.payer.map_or(U256::ZERO, word))?,
        _ => return Err(INVALID),
    };
    push(&mut cx, v)
}

/// EIP-7906 `EVENTDATACOPY` (0xB7).
pub fn eventdatacopy<DB: Database + StorageProbe>(mut cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let Some([i, mem, from, len]) = cx.interpreter.stack.popn() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let at = copy_charge(&mut cx, mem, len)?;
    let f = assert_frame(&cx)?;
    let ev = events(f);
    let e = usize::try_from(i)
        .ok()
        .and_then(|i| ev.get(i))
        .ok_or(INVALID)?;
    let data = &e.data.data;
    let end = from.checked_add(len).ok_or(INVALID)?;
    if end > U256::from(data.len()) {
        return Err(INVALID);
    }
    if let Some((mem, len)) = at {
        let from = usize::try_from(from).map_err(|_| INVALID)?;
        let data = data[from..from + len].to_vec();
        cx.interpreter.memory.set(mem, &data);
    }
    Ok(())
}
