//! EIP-8141 proof frames (hegota-devnet-0): how a `PROOF` frame of a
//! [`crate::frame::Profile::Hegota0`] transaction runs.
//!
//! A proof frame evaluates its verifier on `key || msg || proof` (a zero `msg` is the canonical
//! signature hash). A protocol verifier ([`crate::frame_claim`]) is evaluated natively and its
//! entry access is warm. A contract verifier runs as a static call in the pure context: an
//! instruction table in which every opcode that reads the call context, other accounts, the
//! chain, the block or the transaction halts, `CALL`, `CALLCODE` and `DELEGATECALL` halt, and
//! `STATICCALL` reaches only an active precompile that reads no state. Its entry access is cold,
//! since the frame's own access sets hold only the precompiles and the protocol verifiers. The
//! frame keeps nothing: its journal is rolled back, so it warms no account for later frames.
//! The frame is charged its full `limits.execution`. A claim that does not hold makes the
//! transaction invalid; the caller turns `false` into that error.

use crate::frame::{Mode, Profile, FRAME_ENTRY_POINT};
use crate::frame_claim::{protocol_gas_on, protocol_verify_on, resolve_claim};
use crate::frame_exec::{ExecLoop, COLD_ACCOUNT_ACCESS, WARM_ACCESS};
use crate::handler::{XdcCtx, XdcError, XdcEvm, XdcHandler};
use crate::journal::StorageProbe;
use alloy_primitives::{Address, B256, U256};
use revm::{
    bytecode::opcode as op,
    context_interface::{Cfg, ContextTr, Database, JournalTr},
    handler::{execution::create_init_frame, instructions::EthInstructions, Handler},
    interpreter::{
        interpreter::EthInterpreter, interpreter_action::FrameInit, CallValue, FrameInput, Gas,
        Instruction, InstructionContext, InstructionExecResult, InstructionResult,
    },
    primitives::TxKind,
};

/// The opcodes the pure context halts on, besides `STATICCALL` to anything but a stateless
/// precompile. `CALLVALUE` (0x34) stays: it is always zero. The frame opcodes of this tree that
/// the pinned text does not permit in the pure context (0xa7, 0xb5 to 0xb7) halt as well.
pub const PURE_HALTS: &[u8] = &[
    op::ADDRESS,
    op::BALANCE,
    op::ORIGIN,
    op::CALLER,
    op::GASPRICE,
    op::EXTCODESIZE,
    op::EXTCODECOPY,
    op::EXTCODEHASH,
    0x40,
    0x41,
    0x42,
    0x43,
    0x44,
    0x45,
    0x46,
    0x47,
    0x48,
    0x49,
    0x4a,
    0x4b,
    op::SLOAD,
    op::TLOAD,
    op::CALL,
    op::CALLCODE,
    op::DELEGATECALL,
    0xa7,
    0xaa,
    0xb0,
    0xb1,
    0xb2,
    0xb3,
    0xb4,
    0xb5,
    0xb6,
    0xb7,
];

/// ECRECOVER reads the recovered account under EIP-8151, which the proof profile always has.
const ECRECOVER: Address = Address::with_last_byte(1);

type Cx<'a, 'b, DB> = InstructionContext<'a, XdcCtx<DB>, EthInterpreter>;

fn pure_halt<DB: Database + StorageProbe>(_: Cx<'_, '_, DB>) -> InstructionExecResult {
    Err(InstructionResult::InvalidFEOpcode)
}

/// `STATICCALL` in the pure context: only to an active precompile other than ECRECOVER.
fn pure_staticcall<DB: Database + StorageProbe>(cx: Cx<'_, '_, DB>) -> InstructionExecResult {
    let to = cx.interpreter.stack.peek(1)?;
    let to = Address::from_word(B256::from(to.to_be_bytes::<32>()));
    if to == ECRECOVER || !cx.host.journaled_state.precompile_addresses().contains(&to) {
        return Err(InstructionResult::InvalidFEOpcode);
    }
    revm::interpreter::instructions::contract::call::<{ op::STATICCALL }, EthInterpreter, XdcCtx<DB>>(
        cx,
    )
}

/// The pure-context table: `base` with [`PURE_HALTS`] halting and `STATICCALL` restricted.
pub fn pure_instructions<DB: Database + StorageProbe>(
    base: &EthInstructions<EthInterpreter, XdcCtx<DB>>,
) -> EthInstructions<EthInterpreter, XdcCtx<DB>> {
    let mut i = base.clone();
    let t = i.instruction_table_mut();
    for o in PURE_HALTS {
        t[usize::from(*o)] = Instruction::new(pure_halt::<DB>);
    }
    t[usize::from(op::STATICCALL)] = Instruction::new(pure_staticcall::<DB>);
    i
}

/// Whether a proof frame's claim holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proven {
    Holds,
    Fails,
    /// The leanSPHINCS verifier, which this tree does not evaluate (post-quantum, held).
    Unsupported,
}

/// Run the executing proof frame.
pub(crate) fn exec_proof_frame<DB: Database + StorageProbe, I>(
    evm: &mut XdcEvm<DB, I>,
    run_loop: ExecLoop<DB, I>,
) -> Result<Proven, XdcError<DB>> {
    Ok(match run_proof(evm, run_loop)? {
        Some(true) => Proven::Holds,
        Some(false) => Proven::Fails,
        None => Proven::Unsupported,
    })
}

/// The verifier input `key || msg || proof`, `msg` already resolved.
fn claim_input(key: B256, msg: B256, proof: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(64 + proof.len());
    input.extend_from_slice(key.as_slice());
    input.extend_from_slice(msg.as_slice());
    input.extend_from_slice(proof);
    input
}

/// A proof frame on a protocol verifier evaluated directly: whether the claim holds within
/// `budget`, the frame's `limits.execution`, after the warm entry access and the verifier's gas.
/// `None` when `target` is not a protocol verifier evaluated natively (a contract verifier, or
/// leanSPHINCS).
pub(crate) fn protocol_proof(
    profile: Profile,
    target: Address,
    input: &[u8],
    budget: u64,
) -> Option<bool> {
    let cost = protocol_gas_on(profile, target)?;
    let left = budget.checked_sub(WARM_ACCESS);
    if !left.is_some_and(|l| l >= cost) {
        counters::record(target, counters::OUT_OF_GAS, 0);
        return Some(false);
    }
    let holds = protocol_verify_on(profile, target, input) == Some(true);
    let outcome = if holds {
        counters::VALID
    } else if counters::input_len(profile, target).is_some_and(|n| n != input.len()) {
        counters::MALFORMED
    } else {
        counters::INVALID
    };
    counters::record(target, outcome, cost);
    Some(holds)
}

/// Proof frames evaluated natively on a protocol verifier, by verifier and outcome, and the gas
/// they charged (`xone_evm_frame_verify_total`, `xone_evm_frame_verify_gas_total`). Every evaluation counts:
/// block execution, payload builds, calls and the public mempool's direct evaluation. Counting
/// changes no result and no gas. A contract verifier is not counted here.
pub mod counters {
    use crate::frame_claim::{LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER};
    use alloy_primitives::Address;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// Label values of `verifier`: `0x81a1` (secp256k1) and `0x81a3` (leanSPHINCS).
    pub const VERIFIERS: [&str; 2] = ["0x81a1", "0x81a3"];
    /// Label values of `outcome`, the set of `xone_evm_pq_verify_total`: `malformed` is an input
    /// whose length is not the verifier's fixed length, `out_of_gas` a frame budget below the
    /// warm access plus the verifier's gas (nothing is verified).
    pub const OUTCOMES: [&str; 4] = crate::precompiles::PQ_VERIFY_OUTCOMES;
    pub(crate) const VALID: usize = 0;
    pub(crate) const INVALID: usize = 1;
    pub(crate) const MALFORMED: usize = 2;
    pub(crate) const OUT_OF_GAS: usize = 3;

    static CALLS: [[AtomicU64; OUTCOMES.len()]; VERIFIERS.len()] =
        [const { [const { AtomicU64::new(0) }; OUTCOMES.len()] }; VERIFIERS.len()];
    static GAS: [AtomicU64; VERIFIERS.len()] = [const { AtomicU64::new(0) }; VERIFIERS.len()];

    fn index(verifier: Address) -> Option<usize> {
        match verifier {
            SECP256K1_VERIFIER => Some(0),
            LEANSPHINCS_VERIFIER => Some(1),
            _ => None,
        }
    }

    /// The fixed `key || msg || proof` length of a verifier under `profile`.
    pub(crate) fn input_len(profile: crate::frame::Profile, verifier: Address) -> Option<usize> {
        match verifier {
            SECP256K1_VERIFIER => Some(129),
            LEANSPHINCS_VERIFIER => Some(crate::frame_claim::leansphincs_input_len(profile)),
            _ => None,
        }
    }

    pub(crate) fn record(verifier: Address, outcome: usize, gas: u64) {
        let Some(v) = index(verifier) else { return };
        if let Some(c) = CALLS[v].get(outcome) {
            c.fetch_add(1, Relaxed);
        }
        GAS[v].fetch_add(gas, Relaxed);
    }

    /// Evaluations of `VERIFIERS[v]` that ended as `OUTCOMES[o]`; 0 for an index out of range.
    pub fn calls(v: usize, o: usize) -> u64 {
        CALLS
            .get(v)
            .and_then(|r| r.get(o))
            .map_or(0, |c| c.load(Relaxed))
    }

    /// Gas charged by `VERIFIERS[v]`; 0 for an index out of range.
    pub fn gas(v: usize) -> u64 {
        GAS.get(v).map_or(0, |c| c.load(Relaxed))
    }
}

/// [`protocol_proof`] on a proof frame's data, for a client that evaluates the frame without the
/// EVM (the public mempool's direct evaluation). `None` when the verifier needs execution or is
/// not supported here; `Some(false)` when the claim does not hold.
pub fn protocol_proof_holds(
    profile: Profile,
    target: Address,
    data: &[u8],
    budget: u64,
    sig_hash: B256,
    sig_hash_40: [u8; 40],
) -> Option<bool> {
    protocol_gas_on(profile, target)?;
    let Some((key, msg, proof)) = resolve_claim(data, sig_hash) else {
        return Some(false);
    };
    protocol_proof(
        profile,
        target,
        &claim_input_on(profile, target, key, msg, proof, sig_hash_40),
        budget,
    )
}

/// The protocol verifier input `key || msg || proof`. On the 160-bit leanSPHINCS profile a claim
/// over the canonical signature hash carries the full 40-byte `SHAKE256` digest as its message,
/// so the set signs it directly instead of the 32-byte hash with eight zero bytes.
fn claim_input_on(
    profile: crate::frame::Profile,
    target: Address,
    key: B256,
    msg: B256,
    proof: &[u8],
    sig_hash_40: [u8; 40],
) -> Vec<u8> {
    if profile == crate::frame::Profile::Hegota0Lean160
        && target == crate::frame_claim::LEANSPHINCS_VERIFIER
        && msg.as_slice() == &sig_hash_40[..32]
    {
        let mut input = Vec::with_capacity(72 + proof.len());
        input.extend_from_slice(key.as_slice());
        input.extend_from_slice(&sig_hash_40);
        input.extend_from_slice(proof);
        return input;
    }
    claim_input(key, msg, proof)
}

fn run_proof<DB: Database + StorageProbe, I>(
    evm: &mut XdcEvm<DB, I>,
    run_loop: ExecLoop<DB, I>,
) -> Result<Option<bool>, XdcError<DB>> {
    let Some(f) = evm.ctx.journaled_state.frame.as_ref() else {
        return Ok(Some(false));
    };
    let frame = f.frame().clone();
    let profile = f.tx.profile;
    debug_assert_eq!(frame.mode, Mode::Proof);
    let target = f.tx.target(&frame);
    let Some((key, msg, proof)) = resolve_claim(&frame.data, f.signature_hash) else {
        return Ok(Some(false));
    };
    let input = claim_input_on(profile, target, key, msg, proof, f.signature_hash_40);
    let budget = frame.execution_gas;

    if let Some(holds) = protocol_proof(profile, target, &input, budget) {
        return Ok(Some(holds));
    }

    // A contract verifier: cold entry access against the frame's own access sets.
    let Some(left) = budget.checked_sub(COLD_ACCOUNT_ACCESS) else {
        return Ok(Some(false));
    };
    let j = &mut evm.ctx.journaled_state;
    if j.precompile_addresses().contains(&target) {
        return Ok(Some(false));
    }
    let cp = j.checkpoint();
    let code = j.load_account_with_code(target)?.data.info.code.clone();
    let runnable = code
        .as_ref()
        .is_some_and(|c| !c.is_empty() && !c.is_eip7702());
    if !runnable {
        // Empty code reverts (an account without code is not a verifier); a delegation halts.
        j.checkpoint_revert(cp);
        return Ok(Some(false));
    }
    let ctx = &mut evm.ctx;
    ctx.tx.caller = FRAME_ENTRY_POINT;
    ctx.tx.kind = TxKind::Call(target);
    ctx.tx.value = U256::ZERO;
    ctx.tx.data = input.into();
    let mut gas = Gas::new(left);
    let limit = ctx.cfg().memory_limit();
    let memory = crate::frame_exec::frame_memory(ctx.local_mut(), limit);
    let Some(mut first) = create_init_frame(ctx, gas.tracker_mut())? else {
        ctx.journaled_state.checkpoint_revert(cp);
        return Ok(Some(false));
    };
    if let FrameInput::Call(c) = &mut first {
        c.is_static = true;
        c.value = CallValue::Apparent(U256::ZERO);
    }
    let pure = pure_instructions::<DB>(&evm.instruction);
    let base = std::mem::replace(&mut evm.instruction, pure);
    let mut h = XdcHandler::<DB, I>::default();
    let run = run_loop(
        &mut h,
        evm,
        FrameInit {
            depth: 0,
            memory,
            frame_input: first,
        },
    );
    evm.instruction = base;
    let mut result = run?;
    h.last_frame_result(evm, &mut result, gas.tracker_mut())?;
    evm.ctx.journaled_state.checkpoint_revert(cp);
    Ok(Some(result.instruction_result().is_ok()))
}
