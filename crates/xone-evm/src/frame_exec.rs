//! EIP-8141 frame execution, as EELS `devnets/bogota/2` (`vm/frame_interpreter.py`,
//! `frame_processing.py`, `keyed_nonces.py`): the frames run in order as top-level calls on one
//! journal, `APPROVE` consumes the nonce and collects the payment, and the gas settles from the
//! frame receipts. The frame opcodes are in [`crate::frame_ops`].
//!
//! Not yet modelled: a later frame's refill of an earlier frame's storage charge (the EELS
//! outstanding-charge owners) and the EIP-7906 assertion opcodes.

use crate::frame::{
    gas as fg, Checked, FrameError, FrameTx, Mode, Scheme, APPROVE_EXECUTION, APPROVE_PAYMENT,
    APPROVE_SCOPE, ATOMIC_BATCH, FRAME_ENTRY_POINT, MAX_NONCE_SEQ, NONCE_MANAGER,
};
use crate::handler::{XdcCtx, XdcError, XdcEvm, XdcHandler};
use crate::journal::{StorageProbe, WideJournal};
use crate::special::{FrameGasUsed, FrameReceipt};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use revm::{
    context::TxEnv,
    context_interface::{
        journaled_state::{account::JournaledAccountTr, JournalCheckpoint, JournalLoadError},
        Block, Cfg, ContextTr, Database, JournalTr, LocalContextTr,
    },
    handler::{execution::create_init_frame, pre_execution, FrameResult, Handler},
    inspector::{Inspector, InspectorHandler},
    interpreter::{
        interpreter::EthInterpreter, interpreter_action::FrameInit, CallValue, FrameInput, Gas,
        SharedMemory,
    },
    primitives::{TxKind, KECCAK_EMPTY},
};
use std::collections::HashMap;

const WARM_ACCESS: u64 = 100;
const COLD_ACCOUNT_ACCESS: u64 = 3_000;

/// `FrameStatus`.
pub const FAILURE: u8 = 0;
pub const SUCCESS: u8 = 1;
pub const SKIPPED: u8 = 2;

/// EELS `FrameContext`: what the frame opcodes see. The journal holds it while the frames run;
/// `payer` and `sender_approved` roll back with the journal's checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameCx {
    pub tx: FrameTx,
    pub signature_hash: B256,
    pub signers: Vec<Option<Address>>,
    /// The sender's account nonce before any frame ran.
    pub legacy_nonce: u64,
    pub max_cost: U256,
    pub current: usize,
    /// Receipts of the completed frames.
    pub receipts: Vec<FrameReceipt>,
    pub payer: Option<Address>,
    pub sender_approved: bool,
    /// EELS `outstanding_charge_owners`: the frame that paid each outstanding slot creation.
    pub owners: HashMap<(Address, U256), usize>,
}

/// What a journal checkpoint keeps of the [`FrameCx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMark {
    payer: Option<Address>,
    sender_approved: bool,
    owners: HashMap<(Address, U256), usize>,
    states: Vec<u64>,
}

impl FrameCx {
    pub fn frame(&self) -> &crate::frame::Frame {
        &self.tx.frames[self.current]
    }

    pub fn mark(&self) -> FrameMark {
        FrameMark {
            payer: self.payer,
            sender_approved: self.sender_approved,
            owners: self.owners.clone(),
            states: self.receipts.iter().map(|r| r.gas_used.state).collect(),
        }
    }

    pub fn restore(&mut self, m: FrameMark) {
        self.payer = m.payer;
        self.sender_approved = m.sender_approved;
        self.owners = m.owners;
        for (r, s) in self.receipts.iter_mut().zip(m.states) {
            r.gas_used.state = s;
        }
    }
}

/// A frame transaction that ran: what the executor settles into the block.
#[derive(Debug, Clone)]
pub struct FrameRun {
    pub payer: Address,
    pub receipts: Vec<FrameReceipt>,
    /// Gas the payer paid for; `cumulativeGasUsed` grows by it.
    pub gas_used: u64,
    /// Block accounting: execution and state dimensions.
    pub block_exec: u64,
    pub block_state: u64,
}

/// Why a frame transaction did not run.
#[derive(Debug)]
pub enum RunError<E> {
    /// The transaction is invalid, and so is the block.
    Invalid(FrameError),
    Evm(E),
}

impl<E> From<FrameError> for RunError<E> {
    fn from(e: FrameError) -> Self {
        Self::Invalid(e)
    }
}

/// Outcome of an approval attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    Granted,
    /// The requesting call reverts.
    Refused,
    /// The requesting call halts exceptionally (state gas or nonce overflow).
    Halt,
}

/// `nonce_slot`: keccak(pad32(sender) || key) in the nonce manager.
pub fn nonce_slot(sender: Address, key: U256) -> U256 {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(sender.as_slice());
    b[32..].copy_from_slice(&key.to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(b).0)
}

/// Keyed nonce reads and writes warm nothing for later access (EELS `keyed_nonces.py`): run `f`
/// and put back the cold flags of the nonce manager and of `slots`.
fn nonce_io<DB: Database + StorageProbe, T>(
    j: &mut WideJournal<DB>,
    slots: &[U256],
    f: impl FnOnce(&mut WideJournal<DB>) -> Result<T, DB::Error>,
) -> Result<T, DB::Error> {
    let tid = j.inner.transaction_id;
    let acct = j.inner.state.get(&NONCE_MANAGER);
    let cold = acct.is_none_or(|a| a.is_cold_transaction_id(tid));
    let slot_cold: Vec<bool> = slots
        .iter()
        .map(|s| {
            acct.and_then(|a| a.storage.get(s))
                .is_none_or(|x| x.is_cold_transaction_id(tid))
        })
        .collect();
    let r = f(j);
    if let Some(a) = j.inner.state.get_mut(&NONCE_MANAGER) {
        if cold {
            a.mark_cold();
        }
        for (s, c) in slots.iter().zip(slot_cold) {
            if let (true, Some(x)) = (c, a.storage.get_mut(s)) {
                x.mark_cold();
            }
        }
    }
    r
}

fn low(v: U256) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

/// EELS `attempt_approval`: approve `scope` for the executing frame's target. State gas comes from
/// `gas`'s reservoir and never spills into execution gas.
pub fn attempt_approval<DB: Database + StorageProbe>(
    j: &mut WideJournal<DB>,
    scope: u8,
    gas: &mut Gas,
) -> Result<Approval, DB::Error> {
    let Some(f) = j.frame.as_ref() else {
        return Ok(Approval::Refused);
    };
    let frame = f.frame();
    let target = f.tx.target(frame);
    let sender = f.tx.sender;
    let allowed = frame.flags & APPROVE_SCOPE;
    if scope == 0 || scope & !allowed != 0 {
        return Ok(Approval::Refused);
    }
    let exe = scope & APPROVE_EXECUTION != 0;
    let pay = scope & APPROVE_PAYMENT != 0;
    if exe && (f.sender_approved || target != sender) {
        return Ok(Approval::Refused);
    }
    let (max_cost, keys, seq) = (f.max_cost, f.tx.nonce_keys.clone(), f.tx.nonce_seq);
    if pay {
        if f.payer.is_some() || !(f.sender_approved || exe) {
            return Ok(Approval::Refused);
        }
        if j.load_account(target)?.data.info.balance < max_cost {
            return Ok(Approval::Refused);
        }
    }
    if exe {
        if let Some(f) = j.frame.as_mut() {
            f.sender_approved = true;
        }
    }
    if pay {
        let state = if keys.is_empty() {
            let a = &j.load_account(sender)?.data.info;
            if a.nonce == MAX_NONCE_SEQ {
                return Ok(Approval::Halt);
            }
            if a.is_empty() {
                fg::NEW_ACCOUNT
            } else {
                0
            }
        } else {
            let slots: Vec<U256> = keys.iter().map(|k| nonce_slot(sender, *k)).collect();
            let first = nonce_io(j, &slots, |j| {
                j.load_account(NONCE_MANAGER)?;
                let mut first = 0;
                for s in &slots {
                    if j.sload(NONCE_MANAGER, *s)?.data.is_zero() {
                        first += 1;
                    }
                }
                Ok(first)
            })?;
            first * fg::KEYED_NONCE_FIRST_USE
        };
        if gas.reservoir() < state || !gas.record_state_cost(state) {
            return Ok(Approval::Halt);
        }
        if keys.is_empty() {
            j.load_account_mut(sender)?.data.bump_nonce();
        } else {
            let v = if seq == MAX_NONCE_SEQ {
                U256::from(MAX_NONCE_SEQ)
            } else {
                U256::from(seq) + U256::from(1)
            };
            let slots: Vec<U256> = keys.iter().map(|k| nonce_slot(sender, *k)).collect();
            nonce_io(j, &slots, |j| {
                j.load_account(NONCE_MANAGER)?;
                for s in &slots {
                    j.sstore(NONCE_MANAGER, *s, v)?;
                }
                Ok(())
            })?;
        }
        if !j.load_account_mut(target)?.data.decr_balance(max_cost) {
            return Ok(Approval::Halt);
        }
        if let Some(f) = j.frame.as_mut() {
            f.payer = Some(target);
        }
    }
    Ok(Approval::Granted)
}

/// EELS `execute_default_verify_code`: a VERIFY frame whose target has no code approves the
/// frame's allowed scope on a secp256k1 signature over the signature hash by the target.
fn default_verify<DB: Database + StorageProbe>(
    j: &mut WideJournal<DB>,
    gas: &mut Gas,
) -> Result<Approval, DB::Error> {
    let Some(f) = j.frame.as_ref() else {
        return Ok(Approval::Refused);
    };
    let frame = f.frame();
    let target = f.tx.target(frame);
    let allowed = frame.flags & APPROVE_SCOPE;
    if allowed == 0 {
        return Ok(Approval::Refused);
    }
    let i = usize::from(allowed & APPROVE_EXECUTION == 0);
    let Some(sig) = f.tx.signatures.get(i) else {
        return Ok(Approval::Refused);
    };
    if sig.scheme != Scheme::Secp256k1
        || !sig.message.is_empty()
        || f.signers.get(i).copied().flatten() != Some(target)
    {
        return Ok(Approval::Refused);
    }
    attempt_approval(j, allowed, gas)
}

fn failed(execution: u64) -> FrameReceipt {
    FrameReceipt {
        status: FAILURE,
        gas_used: FrameGasUsed {
            execution,
            state: 0,
        },
        logs: vec![],
    }
}

fn skipped() -> FrameReceipt {
    FrameReceipt {
        status: SKIPPED,
        gas_used: FrameGasUsed::default(),
        logs: vec![],
    }
}

/// The loop a frame's call runs in: plain, or with the inspector's hooks.
type ExecLoop<DB, I> =
    fn(&mut XdcHandler<DB, I>, &mut XdcEvm<DB, I>, FrameInit) -> Result<FrameResult, XdcError<DB>>;

fn plain_loop<DB: Database + StorageProbe, I>(
    h: &mut XdcHandler<DB, I>,
    evm: &mut XdcEvm<DB, I>,
    first: FrameInit,
) -> Result<FrameResult, XdcError<DB>> {
    h.run_exec_loop(evm, first)
}

fn inspected_loop<DB: Database + StorageProbe, I: Inspector<XdcCtx<DB>, EthInterpreter>>(
    h: &mut XdcHandler<DB, I>,
    evm: &mut XdcEvm<DB, I>,
    first: FrameInit,
) -> Result<FrameResult, XdcError<DB>> {
    h.inspect_run_exec_loop(evm, first)
}

/// The memory of a frame's entry call. Every frame starts empty: the shared buffer still holds the
/// length of the frame before it, and growing that memory writes zeros only past that length, so a
/// frame would otherwise read the bytes the earlier frame left (EIP-8141: each frame is its own call).
fn frame_memory(local: &mut impl LocalContextTr, limit: u64) -> SharedMemory {
    local.clear();
    let mut memory = SharedMemory::new_with_buffer(local.shared_memory_buffer().clone());
    memory.set_memory_limit(limit);
    memory
}

/// EELS `execute_frame`: the frame's receipt and the refund it accrued.
fn exec_frame<DB: Database + StorageProbe, I>(
    evm: &mut XdcEvm<DB, I>,
    origin: Address,
    run_loop: ExecLoop<DB, I>,
) -> Result<(FrameReceipt, i64), XdcError<DB>> {
    let (frame, target) = match evm.ctx.journaled_state.frame.as_ref() {
        Some(f) => (f.frame().clone(), f.tx.target(f.frame())),
        None => return Ok((failed(0), 0)),
    };
    let (budget, state_budget) = (frame.execution_gas, frame.state_gas);
    let mut gas = Gas::new_with_regular_gas_and_reservoir(budget, state_budget);
    let j = &mut evm.ctx.journaled_state;
    let cp = j.checkpoint();
    let log_start = j.logs().len();
    let bail = |j: &mut WideJournal<DB>, cp: JournalCheckpoint, r: FrameReceipt| {
        j.checkpoint_revert(cp);
        Ok((r, 0))
    };

    // the target's access, before anything else
    if gas.remaining() < WARM_ACCESS {
        return bail(j, cp, failed(budget));
    }
    let skip = gas.remaining() < COLD_ACCOUNT_ACCESS;
    let (cold, code_hash) = match j.load_account_info_skip_cold_load(target, false, skip) {
        Ok(a) => (a.is_cold, a.account.code_hash),
        Err(JournalLoadError::ColdLoadSkipped) => return bail(j, cp, failed(budget)),
        Err(JournalLoadError::DBError(e)) => return Err(e.into()),
    };
    if !gas.record_regular_cost(if cold {
        COLD_ACCOUNT_ACCESS
    } else {
        WARM_ACCESS
    }) {
        return bail(j, cp, failed(budget));
    }

    let precompile = j.precompile_addresses().contains(&target);
    if frame.mode == Mode::Verify && !precompile && code_hash == KECCAK_EMPTY {
        return match default_verify(j, &mut gas)? {
            Approval::Halt => bail(j, cp, failed(budget)),
            Approval::Refused => bail(j, cp, failed(budget - gas.remaining())),
            Approval::Granted => {
                j.checkpoint_commit();
                let r = FrameReceipt {
                    status: SUCCESS,
                    gas_used: FrameGasUsed {
                        execution: budget - gas.remaining(),
                        state: state_budget.saturating_sub(gas.reservoir()),
                    },
                    logs: vec![],
                };
                Ok((r, 0))
            }
        };
    }

    if !frame.value.is_zero() && j.load_account(origin)?.data.info.balance < frame.value {
        return bail(j, cp, failed(budget - gas.remaining()));
    }

    let ctx = &mut evm.ctx;
    ctx.tx.caller = origin;
    ctx.tx.kind = TxKind::Call(target);
    ctx.tx.value = frame.value;
    ctx.tx.data = frame.data.clone();
    let limit = ctx.cfg().memory_limit();
    let memory = frame_memory(ctx.local_mut(), limit);
    let input = create_init_frame(ctx, gas.tracker_mut())?;
    let Some(mut input) = input.filter(|_| gas.state_gas_spilled() == 0) else {
        return bail(&mut ctx.journaled_state, cp, failed(budget));
    };
    if let FrameInput::Call(c) = &mut input {
        c.is_static = matches!(frame.mode, Mode::Verify | Mode::Assert);
        // no transfer without value: the entry point caller is never loaded
        if frame.value.is_zero() {
            c.value = CallValue::Apparent(U256::ZERO);
        }
    }
    let mut h = XdcHandler::<DB, I>::default();
    let mut result = run_loop(
        &mut h,
        evm,
        FrameInit {
            depth: 0,
            memory,
            frame_input: input,
        },
    )?;
    h.last_frame_result(evm, &mut result, gas.tracker_mut())?;
    let j = &mut evm.ctx.journaled_state;
    // a state charge the frame's pool could not cover is an exceptional halt
    let spilled = gas.state_gas_spilled() > 0;
    if !result.instruction_result().is_ok() || spilled {
        let used = if spilled || result.instruction_result().is_halt() {
            budget
        } else {
            budget - gas.remaining()
        };
        return bail(j, cp, failed(used));
    }
    let logs = j.logs()[log_start..].to_vec();
    j.checkpoint_commit();
    let r = FrameReceipt {
        status: SUCCESS,
        gas_used: FrameGasUsed {
            execution: budget - gas.remaining(),
            state: state_budget.saturating_sub(gas.reservoir()),
        },
        logs,
    };
    Ok((r, gas.refunded()))
}

/// A rollback point: the journal checkpoint, the first frame it covers, the refunds so far.
struct Mark {
    cp: JournalCheckpoint,
    first: usize,
    refund: i64,
}

/// Unrolled frames keep their status and execution gas, lose their logs and state gas.
fn unroll(receipts: &mut [FrameReceipt]) {
    for r in receipts {
        r.gas_used.state = 0;
        r.logs.clear();
    }
}

fn check_sequence(current: u64, seq: u64) -> Result<(), FrameError> {
    match current.cmp(&seq) {
        std::cmp::Ordering::Greater => Err(FrameError::NonceLow {
            want: current,
            got: seq,
        }),
        std::cmp::Ordering::Less => Err(FrameError::NonceHigh {
            want: current,
            got: seq,
        }),
        std::cmp::Ordering::Equal => Ok(()),
    }
}

/// EELS `check_frame_transaction` from the fees on, `process_frames`,
/// `settle_frame_transaction_gas` and `disburse_frame_gas_fees`. The caller has checked the
/// static validity and the block's gas capacity, and commits the journal afterwards.
pub fn run<DB: Database + StorageProbe, I>(
    evm: &mut XdcEvm<DB, I>,
    tx: &FrameTx,
    c: &Checked,
) -> Result<FrameRun, RunError<XdcError<DB>>> {
    let r = run_inner(evm, tx, c, None, plain_loop::<DB, I>);
    let j = &mut evm.ctx.journaled_state;
    j.frame = None;
    match &r {
        Ok(_) => j.commit_tx(),
        Err(_) => j.discard_tx(),
    }
    evm.ctx.local_mut().clear();
    r
}

/// The validation prefix of `tx` (its first `len` frames) run under the inspector's hooks, as a
/// public mempool simulates it: from the fee check to the frame that approves payment, where it
/// stops. Nothing is settled and nothing is kept. The run is an error when a frame fails, when
/// payment is approved before the sender or not by the end of the prefix.
pub fn run_prefix<DB: Database + StorageProbe, I: Inspector<XdcCtx<DB>, EthInterpreter>>(
    evm: &mut XdcEvm<DB, I>,
    tx: &FrameTx,
    c: &Checked,
    len: usize,
) -> Result<FrameRun, RunError<XdcError<DB>>> {
    let r = run_inner(evm, tx, c, Some(len), inspected_loop::<DB, I>);
    let j = &mut evm.ctx.journaled_state;
    j.frame = None;
    j.discard_tx();
    evm.ctx.local_mut().clear();
    r
}

/// `stop`: the length of a validation prefix to stop after (see [`run_prefix`]); `None` runs all
/// the frames and settles.
fn run_inner<DB: Database + StorageProbe, I>(
    evm: &mut XdcEvm<DB, I>,
    tx: &FrameTx,
    c: &Checked,
    stop: Option<usize>,
    run_loop: ExecLoop<DB, I>,
) -> Result<FrameRun, RunError<XdcError<DB>>> {
    let ev = RunError::Evm;
    // `calculate_frame_transaction_fees`
    let basefee = U256::from(evm.ctx.block.basefee());
    let blob_price = U256::from(evm.ctx.block.blob_gasprice().unwrap_or(0));
    let blob_fee = U256::from(tx.blob_gas()) * blob_price;
    let max_gas = U256::from(c.max_gas.max(1));
    let required = max_gas * basefee + blob_fee;
    let max_fee = tx.max_fee();
    if max_fee < required {
        return Err(FrameError::MaxFee.into());
    }
    let tip_total = tx
        .max_priority_fee()
        .saturating_mul(max_gas)
        .min(max_fee - required);
    let max_cost = required + tip_total;
    let price = basefee + tip_total / max_gas;

    evm.ctx.tx = TxEnv {
        // type 3 so BLOBHASH reads the hashes; no priority fee, so GASPRICE is `price`
        tx_type: 3,
        gas_priority_fee: None,
        caller: tx.sender,
        gas_limit: c.max_gas,
        gas_price: u128::try_from(price).unwrap_or(u128::MAX),
        kind: TxKind::Call(tx.sender),
        value: U256::ZERO,
        data: Bytes::new(),
        nonce: tx.nonce_seq,
        chain_id: Some(tx.chain_id),
        blob_hashes: tx.blob_hashes.clone(),
        ..TxEnv::default()
    };
    pre_execution::load_accounts::<_, XdcError<DB>>(evm).map_err(ev)?;

    // `check_nonce_set`
    let j = &mut evm.ctx.journaled_state;
    let db = |e: DB::Error| RunError::Evm(XdcError::<DB>::Database(e));
    let legacy_nonce = j.load_account(tx.sender).map_err(db)?.data.info.nonce;
    if tx.nonce_keys.is_empty() {
        check_sequence(legacy_nonce, tx.nonce_seq)?;
    } else {
        let slots: Vec<U256> = tx
            .nonce_keys
            .iter()
            .map(|k| nonce_slot(tx.sender, *k))
            .collect();
        let current = nonce_io(j, &slots, |j| {
            j.load_account(NONCE_MANAGER)?;
            slots
                .iter()
                .map(|s| j.sload(NONCE_MANAGER, *s).map(|v| low(v.data)))
                .collect::<Result<Vec<u64>, _>>()
        })
        .map_err(db)?;
        for cur in current {
            if tx.nonce_seq == MAX_NONCE_SEQ {
                if cur != 0 {
                    return Err(FrameError::NonceLow {
                        want: cur,
                        got: tx.nonce_seq,
                    }
                    .into());
                }
            } else {
                check_sequence(cur, tx.nonce_seq)?;
            }
        }
    }
    j.frame = Some(Box::new(FrameCx {
        tx: tx.clone(),
        signature_hash: c.signature_hash,
        signers: c.signers.clone(),
        legacy_nonce,
        max_cost,
        current: 0,
        receipts: Vec::with_capacity(tx.frames.len()),
        payer: None,
        sender_approved: false,
        owners: HashMap::new(),
    }));

    // `process_frames`
    let mut refund: i64 = 0;
    let mut batch: Option<Mark> = None;
    let mut skip = false;
    let mut prefix: Option<Mark> = None;
    let n = tx.frames.len();
    let mut index = 0;
    while index < n {
        let frame = &tx.frames[index];
        let has_batch = frame.flags & ATOMIC_BATCH != 0;
        let j = &mut evm.ctx.journaled_state;
        let f = j.frame.as_mut().ok_or(FrameError::Unsupported)?;
        f.current = index;
        if skip {
            f.receipts.push(skipped());
            if !has_batch {
                skip = false;
            }
            index += 1;
            continue;
        }
        if frame.mode == Mode::Sender && !f.sender_approved {
            return Err(FrameError::Execution("SENDER frame before execution approval").into());
        }
        if has_batch && batch.is_none() {
            batch = Some(Mark {
                cp: j.checkpoint(),
                first: index,
                refund,
            });
        }
        j.inner.transient_storage.clear();
        let origin = if frame.mode == Mode::Sender {
            tx.sender
        } else {
            FRAME_ENTRY_POINT
        };
        let (receipt, r) = exec_frame(evm, origin, run_loop).map_err(ev)?;
        let fail = receipt.status == FAILURE;
        if frame.mode == Mode::Verify && fail {
            return Err(FrameError::Execution("VERIFY frame failed").into());
        }
        refund += r;
        let j = &mut evm.ctx.journaled_state;
        let f = j.frame.as_mut().ok_or(FrameError::Unsupported)?;
        f.receipts.push(receipt);

        if frame.mode == Mode::Assert && fail {
            if let Some(p) = prefix.take() {
                if let Some(b) = batch.take() {
                    j.checkpoint_revert(b.cp);
                }
                j.checkpoint_revert(p.cp);
                let f = j.frame.as_mut().ok_or(FrameError::Unsupported)?;
                unroll(&mut f.receipts[p.first..]);
                refund = p.refund;
            }
            let f = j.frame.as_mut().ok_or(FrameError::Unsupported)?;
            for _ in index + 1..n {
                f.receipts.push(skipped());
            }
            break;
        }

        let terminates = batch.is_some() && !has_batch;
        if fail {
            if let Some(b) = batch.take() {
                j.checkpoint_revert(b.cp);
                let f = j.frame.as_mut().ok_or(FrameError::Unsupported)?;
                unroll(&mut f.receipts[b.first..]);
                refund = b.refund;
                skip = !terminates;
            }
        } else if terminates {
            batch = None;
            j.checkpoint_commit();
        }
        let paid = j.frame.as_ref().is_some_and(|f| f.payer.is_some());
        if prefix.is_none() && paid {
            prefix = Some(Mark {
                cp: j.checkpoint(),
                first: index + 1,
                refund,
            });
        }
        if let Some(len) = stop {
            let f = j.frame.as_ref().ok_or(FrameError::Unsupported)?;
            if let Some(payer) = f.payer {
                if !f.sender_approved {
                    return Err(FrameError::Execution("payment approved before the sender").into());
                }
                return Ok(FrameRun {
                    payer,
                    receipts: f.receipts.clone(),
                    gas_used: 0,
                    block_exec: 0,
                    block_state: 0,
                });
            }
            if index + 1 >= len {
                return Err(
                    FrameError::Execution("validation prefix did not approve payment").into(),
                );
            }
        }
        index += 1;
    }
    let j = &mut evm.ctx.journaled_state;
    if batch.take().is_some() {
        j.checkpoint_commit();
    }
    if prefix.take().is_some() {
        j.checkpoint_commit();
    }
    let f = j.frame.take().ok_or(FrameError::Unsupported)?;
    let payer = f
        .payer
        .ok_or(FrameError::Execution("no frame approved gas payment"))?;

    // `settle_frame_transaction_gas`
    let (mut unused, mut state_used) = (0u64, 0u64);
    for (fr, r) in tx.frames.iter().zip(&f.receipts) {
        unused += fr.execution_gas.saturating_sub(r.gas_used.execution);
        unused += fr.state_gas.saturating_sub(r.gas_used.state);
        state_used += r.gas_used.state;
    }
    let floor = c.intrinsic.calldata_floor;
    let before = c.standard_gas_limit.saturating_sub(unused);
    let applied = u64::try_from(refund.max(0)).unwrap_or(0).min(before / 5);
    let after = before - applied;
    let payer_exec = after.saturating_sub(state_used).max(floor);
    let block_exec = before.saturating_sub(state_used).max(floor);
    let gas_used = payer_exec + state_used;

    // `disburse_frame_gas_fees`
    let used = U256::from(gas_used);
    let base_paid = used * basefee + blob_fee;
    let tip = tx
        .max_priority_fee()
        .saturating_mul(used)
        .min(max_cost.saturating_sub(base_paid));
    let back = max_cost.saturating_sub(base_paid).saturating_sub(tip);
    let coinbase = evm.ctx.block.beneficiary();
    let j = &mut evm.ctx.journaled_state;
    j.load_account_mut(payer)
        .map_err(db)?
        .data
        .incr_balance(back);
    j.load_account_mut(coinbase)
        .map_err(db)?
        .data
        .incr_balance(tip);
    j.take_logs();

    Ok(FrameRun {
        payer,
        receipts: f.receipts,
        gas_used,
        block_exec,
        block_state: state_used,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm::context::LocalContext;

    /// A frame after another one sees zeros in the memory it grows, not the earlier frame's bytes.
    #[test]
    fn a_frame_starts_with_empty_zeroed_memory() {
        let mut local = LocalContext::default();
        // the earlier frame wrote 64 bytes and left the buffer length at 64
        local
            .shared_memory_buffer()
            .borrow_mut()
            .extend_from_slice(&[0xaa; 64]);
        let mut memory = frame_memory(&mut local, u64::MAX);
        assert_eq!(memory.len(), 0);
        memory.resize(64);
        assert_eq!(&*memory.slice_len(0, 64), &[0u8; 64][..]);
    }
}
