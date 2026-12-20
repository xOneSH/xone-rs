//! The native tracers of `debug_trace*` (geth `eth/tracers/native/call.go` and `prestate.go`),
//! run by [`crate::trace_block`] on a re-execution of a block and by [`crate::call::call_traced`]
//! on one message.
//!
//! * [`CallTracer`] is a revm inspector that builds the `callTracer` frame tree from the `call`,
//!   `create`, `log` and `selfdestruct` hooks;
//! * the `prestateTracer` needs no hook: [`prestate`] reads the accounts and slots the
//!   transaction touched from the revm journal before it is committed, and their earlier values
//!   from the state under it.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::rc::Rc;

use alloy_primitives::{Address, Bytes, Log, B256, U256};
use xone_evm::backend::{
    context_interface::{result::HaltReason, ContextTr, JournalTr},
    inspector::Inspector,
    interpreter::{
        interpreter::EthInterpreter, CallInputs, CallOutcome, CreateInputs, CreateOutcome,
        InstructionResult, SuccessOrHalt,
    },
    state::EvmState,
    Database,
};

use crate::call::revert_reason;
use crate::live::{LiveHooks, LiveTracer, LiveTxOutcome};
use xone_evm::hooks::{
    CallKind, Enter, Exit, HookState, Hooked, ReadState, RevmPeek, Step, Tracer,
};

/// geth `logger.AccessListTracer`: every address and slot the message touches, except the
/// excluded addresses (sender, recipient, precompiles), which appear only with a slot read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessListTracer {
    excl: BTreeSet<Address>,
    list: BTreeMap<Address, BTreeSet<B256>>,
}

impl AccessListTracer {
    /// Seeded with `acl` (geth `NewAccessListTracer`).
    pub fn new(excl: BTreeSet<Address>, acl: &[(Address, Vec<B256>)]) -> Self {
        let mut t = Self {
            excl,
            list: BTreeMap::new(),
        };
        for (a, keys) in acl {
            t.address(*a);
            for k in keys {
                t.list.entry(*a).or_default().insert(*k);
            }
        }
        t
    }

    fn address(&mut self, a: Address) {
        if !self.excl.contains(&a) {
            self.list.entry(a).or_default();
        }
    }

    /// The list, addresses and slots in ascending order.
    pub fn list(&self) -> Vec<(Address, Vec<B256>)> {
        self.list
            .iter()
            .map(|(a, k)| (*a, k.iter().copied().collect()))
            .collect()
    }
}

impl Tracer for AccessListTracer {
    const FRAMES: bool = false;

    /// geth `AccessListTracer.OnOpcode`.
    fn step(&mut self, s: &Step<'_>) {
        use xone_evm::backend::bytecode::opcode;
        let addr = |v: U256| Address::from_word(B256::from(v));
        match s.op() {
            opcode::SLOAD | opcode::SSTORE => {
                if let Some(k) = s.peek(0) {
                    let a = s.target();
                    self.list.entry(a).or_default().insert(B256::from(k));
                }
            }
            opcode::EXTCODECOPY
            | opcode::EXTCODEHASH
            | opcode::EXTCODESIZE
            | opcode::BALANCE
            | opcode::SELFDESTRUCT => {
                if let Some(v) = s.peek(0) {
                    self.address(addr(v));
                }
            }
            opcode::DELEGATECALL | opcode::CALL | opcode::STATICCALL | opcode::CALLCODE => {
                if let Some(v) = s.peek(1) {
                    self.address(addr(v));
                }
            }
            _ => {}
        }
    }
}

/// Which tracer runs, and its config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceKind {
    Call {
        only_top_call: bool,
        with_log: bool,
    },
    Prestate(PrestateConfig),
    /// The struct (opcode) logger, geth's default tracer (`logger.Config`).
    Struct(StructConfig),
    /// Per-opcode step counts and gas, in fixed-size counters: the output and the memory
    /// do not grow with the number of steps.
    Opcodes,
    /// The Solidity console messages: read-only, bounded, for local development.
    Console,
    /// geth `keccak256PreimageTracer`: each KECCAK256 input, keyed by its hash.
    Keccak,
    /// geth `erc7562Tracer` (ERC-4337 validation rules).
    Erc7562(crate::erc7562::Erc7562Config),
}

/// geth `logger.Config` (the output `limit` is applied by the RPC layer on the encoded entries).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StructConfig {
    pub enable_memory: bool,
    pub disable_stack: bool,
    pub disable_storage: bool,
    pub enable_return_data: bool,
    /// XDC rules (XDPoSChain `core/vm/logger.go`): only a step that fails before it is logged
    /// (stack underflow or overflow, out of gas) carries an error, and it keeps its `gasCost`
    /// (the cost the op needed) and its `storage`. A halt inside the op (invalid or undefined
    /// opcode, invalid jump, a write in a static call, return data out of bounds) leaves the
    /// step as logged. Default false: the Ethereum rules (geth `OnFault`).
    pub xdc_fault_marking: bool,
}

/// One step of the struct logger (geth `StructLog`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructLog {
    pub pc: u64,
    pub op: u8,
    pub gas: u64,
    pub gas_cost: u64,
    /// From 1 at the top call.
    pub depth: u64,
    /// Bottom first; `None` with `disableStack`.
    pub stack: Option<Vec<U256>>,
    /// With `enableMemory`.
    pub memory: Option<Bytes>,
    /// With `enableReturnData`.
    pub return_data: Option<Bytes>,
    /// The slots of the contract seen so far by SLOAD/SSTORE, on those steps only.
    pub storage: Option<BTreeMap<B256, B256>>,
    pub refund: u64,
    /// geth `StructLog.Err`: the step that ran out of gas or hit a stack limit.
    pub error: Option<String>,
    /// On a step that failed with a static cost (invalid jump), that cost; 0 for out of gas and the
    /// other halts, where the op's needed cost is not known (Parity `vmTrace` shows it).
    pub required_cost: u64,
}

/// Stack items an opcode needs and leaves (revm `inputs`, `outputs`); `(0, 0)` for an unknown byte.
pub fn op_stack_io(op: u8) -> (u8, u8) {
    xone_evm::backend::bytecode::OpCode::new(op).map_or((0, 0), |o| (o.inputs(), o.outputs()))
}

/// geth `vm.OpCode.String`: the mnemonic, `opcode 0x.. not defined` for an unknown byte.
pub fn op_name(op: u8) -> String {
    xone_evm::backend::bytecode::OpCode::new(op).map_or_else(
        || format!("opcode {op:#x} not defined"),
        |o| o.as_str().to_owned(),
    )
}

/// geth `logger.ExecutionResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructResult {
    /// The gas the transaction used (the receipt's).
    pub gas: u64,
    pub failed: bool,
    /// The output when successful, the revert data when reverted, else empty.
    pub return_value: Bytes,
    pub logs: Vec<StructLog>,
}

/// One opcode of an [`OpcodeSummary`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpcodeStat {
    pub op: u8,
    /// Steps that ran it, every call depth included.
    pub count: u64,
    /// The sum of its step costs as the struct logger reports them (`gasCost`): for the CALL and
    /// CREATE families that includes the gas handed to the child frame, so the sum over all
    /// opcodes counts nested gas twice; refunds are not subtracted.
    pub gas: u64,
}

/// The `opcodeSummaryTracer` result. Counters saturate at `u64::MAX`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpcodeSummary {
    /// The gas the transaction used (the receipt's).
    pub gas: u64,
    pub failed: bool,
    /// Every step of every frame.
    pub steps: u64,
    /// The opcodes run, by opcode byte; at most 256 entries.
    pub ops: Vec<OpcodeStat>,
}

/// Counts steps and their gas per opcode in two fixed arrays.
#[derive(Debug, Clone)]
pub struct OpCounter {
    count: Box<[u64; 256]>,
    gas: Box<[u64; 256]>,
    steps: u64,
    /// Per open frame (by depth): the opcode and the gas before its step in progress. One per
    /// frame because evm2 ends a call or create step after the child ran
    /// ([`Step::settles_calls`]).
    at: Vec<Option<(u8, u64)>>,
    settle: Settle,
    depth: usize,
}

impl Default for OpCounter {
    fn default() -> Self {
        Self {
            count: Box::new([0; 256]),
            gas: Box::new([0; 256]),
            steps: 0,
            at: Vec::new(),
            settle: Settle::default(),
            depth: 0,
        }
    }
}

impl OpCounter {
    /// Adds one step of `op` that cost `gas`.
    pub fn record(&mut self, op: u8, gas: u64) {
        let i = usize::from(op);
        self.steps = self.steps.saturating_add(1);
        if let (Some(c), Some(g)) = (self.count.get_mut(i), self.gas.get_mut(i)) {
            *c = c.saturating_add(1);
            *g = g.saturating_add(gas);
        }
    }

    #[cfg(test)]
    fn preset(&mut self, op: u8, count: u64, gas: u64) {
        self.count[usize::from(op)] = count;
        self.gas[usize::from(op)] = gas;
    }

    /// The summary of the run just made; resets the counters.
    pub fn finish(&mut self, gas: u64, failed: bool) -> OpcodeSummary {
        let ops = (0..=u8::MAX)
            .filter_map(|op| {
                let i = usize::from(op);
                let count = self.count.get(i).copied().unwrap_or(0);
                (count > 0).then(|| OpcodeStat {
                    op,
                    count,
                    gas: self.gas.get(i).copied().unwrap_or(0),
                })
            })
            .collect();
        let steps = self.steps;
        *self = Self::default();
        OpcodeSummary {
            gas,
            failed,
            steps,
            ops,
        }
    }
}

impl Tracer for OpCounter {
    fn step(&mut self, s: &Step<'_>) {
        if !s.runs_code() {
            return;
        }
        self.settle.step(self.depth, 0, s);
        if self.at.len() <= self.depth {
            self.at.resize(self.depth.saturating_add(1), None);
        }
        if let Some(a) = self.at.get_mut(self.depth) {
            *a = Some((s.op(), s.gas_left()));
        }
    }

    fn step_end(&mut self, s: &Step<'_>) {
        if !s.runs_code() {
            return;
        }
        let Some((op, before)) = self.at.get_mut(self.depth).and_then(Option::take) else {
            return;
        };
        let spent = before.saturating_sub(s.gas_left());
        let settled = (s.settles_calls() && !s.halted())
            .then(|| self.settle.get(self.depth))
            .flatten()
            .and_then(|o| settled_cost(op, o, s));
        self.record(op, settled.unwrap_or(spent));
    }

    fn enter(&mut self, e: &Enter<'_>) {
        self.settle.enter(self.depth, e);
        self.depth = self.depth.saturating_add(1);
    }

    fn exit(&mut self, x: &Exit<'_>) {
        self.depth = self.depth.saturating_sub(1);
        self.settle.exit(self.depth, x.gas_left);
    }
}

/// The most steps one struct-logger run records. A step is at least 60 bytes of JSON, so a trace
/// of this many steps is more than the default RPC response limit (20 MiB) allows; without the
/// bound a loop at the gas cap held several GiB (each step carries a stack copy, and its JSON a
/// map) and the process was killed for memory. The step after the last one kept
/// carries the error `trace step limit`.
pub const MAX_STRUCT_LOG_STEPS: usize = 1 << 19;

/// The most raw bytes of stack, memory, storage and return data one tracer run keeps (a stack
/// word counts 32 even when its JSON is shorter). Memory and return data render as at least twice
/// this in hex, more than the default RPC response limit (20 MiB) allows; without
/// it a loop under a deep stack, a large memory or many slots held tens of GiB in far fewer steps
/// than [`MAX_STRUCT_LOG_STEPS`]. ponytail: fixed, not tied to the configured response limit.
pub const MAX_TRACE_BYTES: usize = 64 << 20;

/// geth `StateDB.GetRefund` (the refund counter of the transaction) from revm's counters, which
/// are per frame: a child frame starts at zero and its refund joins the parent only on success.
#[derive(Debug, Clone, Default)]
pub(crate) struct TxRefund {
    /// The refund of the open parent frames.
    base: i64,
    /// `base` and `frame` of each open parent, restored when its child returns.
    saved: Vec<(i64, i64)>,
    /// The current frame's counter at its latest step.
    frame: i64,
}

impl TxRefund {
    /// The transaction's counter at a step whose frame counter is `frame`.
    pub(crate) fn at(&mut self, frame: i64) -> u64 {
        self.frame = frame;
        u64::try_from(self.base.saturating_add(frame)).unwrap_or(0)
    }

    /// The transaction's counter at the latest step.
    pub(crate) fn current(&self) -> u64 {
        u64::try_from(self.base.saturating_add(self.frame)).unwrap_or(0)
    }

    pub(crate) fn enter(&mut self) {
        self.saved.push((self.base, self.frame));
        self.base = self.base.saturating_add(self.frame);
        self.frame = 0;
    }

    pub(crate) fn exit(&mut self) {
        if let Some(s) = self.saved.pop() {
            (self.base, self.frame) = s;
        }
    }
}

/// geth `logger.StructLogger`: a revm inspector that records every step.
#[derive(Debug, Clone, Default)]
pub struct StructLogger {
    cfg: StructConfig,
    logs: Vec<StructLog>,
    depth: u64,
    /// geth `StructLogger.storage`: per contract, every slot seen so far.
    storage: BTreeMap<Address, BTreeMap<B256, B256>>,
    /// The contract of the step in progress, for an SLOAD whose value is read at `step_end`.
    current: Option<Address>,
    /// Opcode and stack length of the latest step, for the text of a stack error.
    last_step: Option<crate::call::HaltStep>,
    /// Bytes of stack, memory, storage and return data kept so far (see [`MAX_TRACE_BYTES`]).
    bytes: usize,
    /// The step or byte limit was reached: nothing more is recorded.
    full: bool,
    refund: TxRefund,
    /// The latest step ran to its end (`step_end` was reached): a later halt is not its fault.
    done: bool,
    /// The slot the latest SSTORE step wrote and its earlier value, to undo a halted write.
    undo: Option<(Address, B256, Option<B256>)>,
    /// revm's static gas per opcode for the spec of the run, built at the first step.
    table: Option<[u16; 256]>,
    /// What the latest step's op needs in all (static and dynamic gas); see [`needed_cost`].
    need: u64,
    /// Per open frame, its step in progress, for the cost of a call or create on evm2.
    settle: Settle,
    /// The engine calls `step_end` of a call or create op once it settled (see
    /// [`Step::settles_calls`]).
    settles: bool,
}

/// Per open frame (by depth), its step in progress: what geth's `gasCost` of a call or create
/// needs when the engine reports the step's end once the op settled, after the child
/// ([`Step::settles_calls`], evm2).
#[derive(Debug, Clone, Default)]
pub(crate) struct Settle {
    open: Vec<OpenStep>,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct OpenStep {
    /// Where the step was recorded (the struct log index); `usize::MAX` when it was not.
    at: usize,
    /// The gas the op asked to forward (CALL family: the stack top).
    requested: U256,
    /// The regular gas and the EIP-8037 state-gas reservoir before the step.
    regular: u64,
    reservoir: u64,
    child: Option<Child>,
}

/// The child frame of a call or create step.
#[derive(Debug, Clone, Copy)]
struct Child {
    /// The gas it was given and the regular gas it gave back.
    given: u64,
    back: u64,
    /// The reservoir it started with (its first step): what the op's own state gas left.
    reservoir: Option<u64>,
    /// The parent's regular gas left at entry, when the engine reported it (evm2).
    parent_regular: Option<u64>,
}

fn reservoir(s: &Step<'_>) -> u64 {
    s.gas_left().saturating_sub(s.regular_gas_left())
}

impl Settle {
    /// A step of the frame at `depth` starts, recorded at `at`.
    pub(crate) fn step(&mut self, depth: usize, at: usize, s: &Step<'_>) {
        let res = reservoir(s);
        if let Some(Some(c)) = depth
            .checked_sub(1)
            .and_then(|d| self.open.get_mut(d))
            .map(|o| o.child.as_mut())
        {
            c.reservoir.get_or_insert(res);
        }
        if self.open.len() <= depth {
            self.open
                .resize(depth.saturating_add(1), OpenStep::default());
        }
        if let Some(o) = self.open.get_mut(depth) {
            *o = OpenStep {
                at,
                requested: s.peek(0).unwrap_or(U256::ZERO),
                regular: s.regular_gas_left(),
                reservoir: res,
                child: None,
            };
        }
    }

    /// The step of the frame at `depth` starts a child frame with `gas` (and the reservoir it
    /// starts with, when the engine says so at entry).
    pub(crate) fn enter(&mut self, depth: usize, e: &Enter<'_>) {
        if let Some(o) = self.open.get_mut(depth) {
            o.child = Some(Child {
                given: e.gas,
                back: 0,
                reservoir: e.reservoir,
                parent_regular: e.parent_regular,
            });
        }
    }

    /// [`Settle::enter`] for revm's inspector hooks, which know only the gas given.
    fn enter_gas(&mut self, depth: usize, gas: u64) {
        if let Some(o) = self.open.get_mut(depth) {
            o.child = Some(Child {
                given: gas,
                back: 0,
                reservoir: None,
                parent_regular: None,
            });
        }
    }

    /// The child of the frame at `depth` returned `back` regular gas.
    pub(crate) fn exit(&mut self, depth: usize, back: u64) {
        if let Some(Some(c)) = self.open.get_mut(depth).map(|o| o.child.as_mut()) {
            c.back = back;
        }
    }

    pub(crate) fn get(&self, depth: usize) -> Option<OpenStep> {
        self.open.get(depth).copied()
    }

    pub(crate) fn clear(&mut self) {
        self.open.clear();
    }
}

/// geth's `gasCost` of a call or create step at its child's entry, when the engine reports the
/// parent's regular gas and reservoir then (evm2, [`Enter::parent_regular`]): what
/// [`settled_cost`] gives once the op settles. `None` for any other op or engine.
pub(crate) fn entry_cost(op: u8, o: OpenStep) -> Option<u64> {
    let c = o.child?;
    let own = o
        .regular
        .saturating_sub(c.parent_regular?)
        .saturating_add(o.reservoir.saturating_sub(c.reservoir?));
    match op {
        0xf1 | 0xf2 | 0xf4 | 0xfa => Some(own),
        0xf0 | 0xf5 => Some(own.saturating_sub(c.given)),
        _ => None,
    }
}

/// geth's `gasCost` of a call or create op whose end the engine reported once it settled (`s`,
/// what the child gave back already returned). A call costs its own gas and all it forwards (geth
/// `callGasTemp`), also when it was refused without a frame (no funds, too deep), whose forwarded
/// gas came straight back; a create costs only its own. The regular gas spent counts what the
/// child gave back; the op's own EIP-8037 state gas is what it took from the reservoir before the
/// child started (a child's state gas and refunds move the reservoir after that). `None` for any
/// other op, whose cost is the plain difference.
pub(crate) fn settled_cost(op: u8, o: OpenStep, s: &Step<'_>) -> Option<u64> {
    let spent = o.regular.saturating_sub(s.regular_gas_left());
    let own_state = |start: Option<u64>| {
        o.reservoir
            .saturating_sub(start.unwrap_or_else(|| reservoir(s)))
    };
    Some(match (op, o.child) {
        // evm2 says what the op took at entry: its own regular gas (with any state gas spilled
        // into it) and, for a call, the gas it forwards; a refusal or failure it settles inside
        // the op cannot hide it
        (
            0xf1 | 0xf2 | 0xf4 | 0xfa,
            Some(
                c @ Child {
                    parent_regular: Some(p),
                    ..
                },
            ),
        ) => o
            .regular
            .saturating_sub(p)
            .saturating_add(own_state(c.reservoir)),
        (
            0xf0 | 0xf5,
            Some(
                c @ Child {
                    parent_regular: Some(p),
                    ..
                },
            ),
        ) => o
            .regular
            .saturating_sub(p)
            .saturating_sub(c.given)
            .saturating_add(own_state(c.reservoir)),
        (0xf1 | 0xf2 | 0xf4 | 0xfa, Some(c)) => spent
            .saturating_add(c.back)
            .saturating_add(own_state(c.reservoir)),
        (0xf1 | 0xf2 | 0xf4 | 0xfa, None) => {
            // EIP-150: all but one 64th of what is left, at most what was asked for
            let left = o.regular.saturating_sub(spent);
            let all_but = left.saturating_sub(left / 64);
            let forwarded = u64::try_from(o.requested).map_or(all_but, |r| r.min(all_but));
            spent
                .saturating_add(forwarded)
                .saturating_add(own_state(None))
        }
        (0xf0 | 0xf5, Some(c)) => spent
            .saturating_add(c.back)
            .saturating_sub(c.given)
            .saturating_add(own_state(c.reservoir)),
        _ => return None,
    })
}

impl StructLogger {
    pub fn new(cfg: StructConfig) -> Self {
        Self {
            cfg,
            ..Self::default()
        }
    }

    /// geth logs an error on the step that fails before it runs: out of gas, a stack limit, an
    /// invalid jump or opcode, a write in a static call, return data out of bounds, an initcode
    /// that is too large. The failing step is the frame's last one; it carries the error, a
    /// `gasCost` of 0 and no `storage` (execution-apis `debug_trace*` fixtures).
    fn fault(&mut self, r: InstructionResult) {
        use crate::call::halt_text_at;
        let h = match SuccessOrHalt::<HaltReason>::from(r) {
            SuccessOrHalt::Halt(h) => h,
            _ => return,
        };
        // Halts that stop the frame at one of its own steps. Not these: the frame never ran
        // (call too deep, no funds, collision, nonce, precompile) or ended after its last step
        // (deployed code too large or starting with 0xef).
        if !matches!(
            h,
            HaltReason::OutOfGas(_)
                | HaltReason::OpcodeNotFound
                | HaltReason::InvalidFEOpcode
                | HaltReason::InvalidJump
                | HaltReason::NotActivated
                | HaltReason::StackUnderflow
                | HaltReason::StackOverflow
                | HaltReason::OutOfOffset
                | HaltReason::CreateInitCodeSizeLimit
                | HaltReason::StateChangeDuringStaticCall
                | HaltReason::CallNotAllowedInsideStatic
        ) {
            return;
        }
        // XDC: the steps the interpreter logs before they run, with an error, are the only ones
        // marked; a halt inside the op is not reported on its step.
        let xdc = self.cfg.xdc_fault_marking;
        if xdc
            && !matches!(
                h,
                HaltReason::OutOfGas(_) | HaltReason::StackUnderflow | HaltReason::StackOverflow
            )
        {
            return;
        }
        // A step that finished did not halt the frame: a code-deposit out-of-gas on CREATE is
        // charged after the init code's RETURN ran (geth `initNewContract`), so that step stays.
        if self.done {
            return;
        }
        if let Some(l) = self
            .logs
            .last_mut()
            .filter(|l| l.depth == self.depth && l.error.is_none())
        {
            if let (false, 0x55, Some((a, k, old))) = (xdc, l.op, self.undo.take()) {
                let m = self.storage.entry(a).or_default();
                match old {
                    Some(v) => m.insert(k, v),
                    None => m.remove(&k),
                };
            }
            l.error = Some(halt_text_at(&h, self.last_step));
            // On out of gas revm spends all the gas left, so `gas_cost` is the gas left, not the
            // cost the op needed (Parity shows the latter): the cost worked out at the step.
            l.required_cost = match h {
                HaltReason::InvalidJump => l.gas_cost,
                HaltReason::OutOfGas(_) => self.need,
                _ => 0,
            };
            if !xdc {
                l.gas_cost = 0;
                l.storage = None;
            } else if let HaltReason::OutOfGas(e) = &h {
                // the interpreter logs the cost it was charging: the static cost when that
                // alone is not covered (or the dynamic part failed to compute), else all of it
                let base = self.table.map_or(0, |t| u64::from(t[usize::from(l.op)]));
                l.gas_cost = if l.gas < base
                    || matches!(
                        e,
                        xone_evm::backend::context_interface::result::OutOfGasError::InvalidOperand
                            | xone_evm::backend::context_interface::result::OutOfGasError::ReentrancySentry
                    ) {
                    base
                } else if self.need > Self::XDC_MEM_COST_CAP {
                    // memory end past 0x1FFFFFFFE0: the reference fails with a gas uint overflow
                    base
                } else {
                    self.need
                };
            }
        }
    }

    /// Memory cost (3 per word + words^2/512) of an end of 0x1FFFFFFFE0 bytes, the most the
    /// reference prices before its gas arithmetic overflows.
    const XDC_MEM_COST_CAP: u64 = 3 * 0xFFFF_FFFF + 0xFFFF_FFFF_u64 * 0xFFFF_FFFF / 512;

    /// Whether the neutral hooks give this logger's geth `structLogs` exactly: not for the XDC
    /// logger, whose fault marking reads static costs and the state.
    pub fn neutral_exact(&self) -> bool {
        !self.cfg.xdc_fault_marking
    }

    /// The steps of the transaction just run; resets the logger.
    pub fn finish(&mut self) -> Vec<StructLog> {
        self.depth = 0;
        self.storage.clear();
        self.current = None;
        self.bytes = 0;
        self.full = false;
        self.refund = TxRefund::default();
        self.done = false;
        self.undo = None;
        self.table = None;
        self.settle.clear();
        std::mem::take(&mut self.logs)
    }
}

/// The gas the op at the head of `interp` needs in all: revm's static gas plus the dynamic part
/// (memory expansion, copy and hash words, EXP bytes, cold account and slot access, SSTORE, the
/// value, new-account and forwarded gas of a call), each from revm's own `GasParams`. This is
/// the cost OpenEthereum and Erigon report for an op that ran out of gas. It reads the journal
/// without loading. An account or slot not in the journal is cold unless it is a precompile,
/// the coinbase (Shanghai on) or in the access list; its value (SSTORE) and emptiness
/// (new-account cost) come from the database. Not counted: EIP-7702 delegation and EIP-8037.
fn needed_cost<CTX: ContextTr<Journal: JournalTr<State = EvmState>>>(
    op: u8,
    interp: &xone_evm::backend::interpreter::Interpreter<EthInterpreter>,
    ctx: &mut CTX,
    table: &[u16; 256],
) -> u64 {
    use xone_evm::backend::bytecode::opcode::*;
    use xone_evm::backend::context_interface::cfg::gas_params::num_words;
    use xone_evm::backend::context_interface::transaction::AccessListItemTr;
    use xone_evm::backend::context_interface::{Block, Cfg, Transaction};
    use xone_evm::backend::database_interface::Database;
    use xone_evm::backend::interpreter::interpreter_types::{InputsTr, StackTr};
    use xone_evm::backend::primitives::hardfork::SpecId;
    let stack = StackTr::data(&interp.stack);
    let at = |n: usize| {
        stack
            .len()
            .checked_sub(n + 1)
            .and_then(|i| stack.get(i))
            .copied()
            .unwrap_or(U256::ZERO)
    };
    let us = |v: U256| usize::try_from(v).unwrap_or(usize::MAX);
    let me = interp.input.target_address();
    let word_addr = |a: U256| Address::from_word(B256::from(a));
    // what the journal has not loaded: the slot an SSTORE writes and the account a CALL or
    // SELFDESTRUCT pays, read from the database
    let (db_slot, db_empty) = {
        let state = ctx.journal().evm_state();
        let slot_missing = op == SSTORE
            && !state
                .get(&me)
                .is_some_and(|a| a.storage.contains_key(&at(0)));
        let to = word_addr(at(if op == SELFDESTRUCT { 0 } else { 1 }));
        let acct_missing = matches!(op, CALL | SELFDESTRUCT) && !state.contains_key(&to);
        let slot = slot_missing.then(|| ctx.db_mut().storage(me, at(0)).unwrap_or(U256::ZERO));
        let empty = acct_missing.then(|| {
            ctx.db_mut()
                .basic(to)
                .ok()
                .flatten()
                .is_none_or(|i| i.is_empty())
        });
        (slot, empty)
    };
    let ctx = &*ctx;
    let g = ctx.cfg().gas_params();
    let spec: SpecId = ctx.cfg().spec().into();
    // the cost to grow memory to `end` bytes
    let mem_to = |end: usize| {
        // An end past the address space cannot be priced: only the static cost shows.
        if end == usize::MAX {
            return 0;
        }
        let w = num_words(end);
        let have = interp.gas.memory();
        if w > have.words_num {
            // 3w + w^2/512 in u128: revm's `memory_cost` saturates `w*w` in u64
            let w = u128::from(u64::try_from(w).unwrap_or(u64::MAX));
            let cost = (3 * w + w * w / 512).saturating_sub(u128::from(have.expansion_cost));
            u64::try_from(cost).unwrap_or(u64::MAX)
        } else {
            0
        }
    };
    let mem = |off: U256, len: U256| {
        if len.is_zero() {
            0
        } else {
            mem_to(us(off).saturating_add(us(len)))
        }
    };
    // warm without being in the journal yet (revm keeps these apart until first touch)
    let warm_addr = |a: Address| {
        ctx.journal().precompile_addresses().contains(&a)
            || (spec.is_enabled_in(SpecId::SHANGHAI) && ctx.block().beneficiary() == a)
            || ctx
                .tx()
                .access_list()
                .is_some_and(|mut l| l.any(|i| *i.address() == a))
    };
    let warm_slot = |k: U256| {
        let k = B256::from(k);
        ctx.tx().access_list().is_some_and(|mut l| {
            l.any(|i| *i.address() == me && i.storage_slots().any(|s| *s == k))
        })
    };
    let state = ctx.journal().evm_state();
    // the id of this transaction: the sender's account was loaded by it
    let tid = state.get(&ctx.tx().caller()).map(|a| a.transaction_id);
    let acct = |a: U256| state.get(&word_addr(a));
    let acct_cold = |a: U256| match (acct(a), tid) {
        (Some(acc), Some(t)) => acc.is_cold_transaction_id(t),
        _ => !warm_addr(word_addr(a)),
    };
    let berlin = spec.is_enabled_in(SpecId::BERLIN);
    let cold_acct = |a: U256| {
        if berlin && acct_cold(a) {
            g.cold_account_additional_cost()
        } else {
            0
        }
    };
    let slot_of = |k: U256| state.get(&me).and_then(|a| a.storage.get(&k));
    let slot_cold = |s: Option<&xone_evm::backend::state::EvmStorageSlot>, k: U256| match (s, tid) {
        (Some(s), Some(t)) => s.is_cold_transaction_id(t),
        _ => !warm_slot(k),
    };
    let base = u64::from(table[usize::from(op)]);
    base.saturating_add(match op {
        EXP => g.exp_cost(at(1)),
        KECCAK256 => mem(at(0), at(1)).saturating_add(g.keccak256_cost(us(at(1)))),
        CALLDATACOPY | CODECOPY | RETURNDATACOPY => {
            mem(at(0), at(2)).saturating_add(g.copy_cost(us(at(2))))
        }
        EXTCODECOPY => cold_acct(at(0))
            .saturating_add(mem(at(1), at(3)))
            .saturating_add(g.extcodecopy(us(at(3)))),
        MCOPY => {
            let len = at(2);
            let end = us(at(0)).max(us(at(1))).saturating_add(us(len));
            let m = if len.is_zero() { 0 } else { mem_to(end) };
            m.saturating_add(g.mcopy_cost(us(len)))
        }
        MLOAD | MSTORE => mem(at(0), U256::from(32)),
        MSTORE8 => mem(at(0), U256::from(1)),
        LOG0..=LOG4 => {
            mem(at(0), at(1)).saturating_add(g.log_cost(op - LOG0, at(1).saturating_to()))
        }
        RETURN | REVERT => mem(at(0), at(1)),
        CREATE | CREATE2 => {
            let len = us(at(2));
            let init = if len != 0 && spec.is_enabled_in(SpecId::SHANGHAI) {
                g.initcode_cost(len)
            } else {
                0
            };
            let create = if op == CREATE2 {
                g.create2_cost(len)
            } else {
                g.create_cost()
            };
            mem(at(1), at(2))
                .saturating_add(init)
                .saturating_add(create)
        }
        CALL | CALLCODE | DELEGATECALL | STATICCALL => {
            let pay = matches!(op, CALL | CALLCODE);
            let o = usize::from(pay);
            let value = if pay { at(2) } else { U256::ZERO };
            let (inp, out) = ((at(2 + o), at(3 + o)), (at(4 + o), at(5 + o)));
            let end = |(off, len): (U256, U256)| {
                if len.is_zero() {
                    0
                } else {
                    us(off).saturating_add(us(len))
                }
            };
            let to = at(1);
            let empty_new =
                op == CALL && acct(to).map_or(db_empty.unwrap_or(false), |a| a.info.is_empty());
            let mut extra = mem_to(end(inp).max(end(out))).saturating_add(cold_acct(to));
            if !value.is_zero() {
                extra = extra.saturating_add(g.transfer_value_cost());
            }
            if empty_new {
                extra = extra.saturating_add(g.new_account_cost(
                    spec.is_enabled_in(SpecId::SPURIOUS_DRAGON),
                    !value.is_zero(),
                ));
            }
            // EIP-150: the gas passed on is at most 63/64 of what is left after the rest
            let want = at(0).saturating_to::<u64>();
            let left = interp
                .gas
                .remaining()
                .checked_sub(base)
                .and_then(|l| l.checked_sub(extra));
            let passed = match left {
                Some(l) if spec.is_enabled_in(SpecId::TANGERINE) => {
                    want.min(g.call_stipend_reduction(l))
                }
                _ => want,
            };
            extra.saturating_add(passed)
        }
        SLOAD => {
            if berlin && slot_cold(slot_of(at(0)), at(0)) {
                g.cold_storage_additional_cost()
            } else {
                0
            }
        }
        // EIP-2200 sentry: the op stops before any cost is charged
        SSTORE if spec.is_enabled_in(SpecId::ISTANBUL) && interp.gas.remaining() <= 2300 => 0,
        SSTORE => {
            let slot = slot_of(at(0));
            let vals = xone_evm::backend::context_interface::context::SStoreResult {
                original_value: slot.map_or(db_slot.unwrap_or(U256::ZERO), |s| s.original_value),
                present_value: slot.map_or(db_slot.unwrap_or(U256::ZERO), |s| s.present_value),
                new_value: at(1),
            };
            g.sstore_static_gas().saturating_add(g.sstore_dynamic_gas(
                spec.is_enabled_in(SpecId::ISTANBUL),
                &vals,
                berlin && slot_cold(slot, at(0)),
            ))
        }
        BALANCE | EXTCODESIZE | EXTCODEHASH => cold_acct(at(0)),
        SELFDESTRUCT => {
            let had_value = state.get(&me).is_some_and(|a| !a.info.balance.is_zero());
            let gone = acct(at(0)).map_or(db_empty.unwrap_or(false), |a| a.info.is_empty());
            let topup = if spec.is_enabled_in(SpecId::SPURIOUS_DRAGON) {
                had_value && gone
            } else {
                gone
            };
            g.selfdestruct_cost(topup, berlin && acct_cold(at(0)))
        }
        _ => 0,
    })
}

impl StructLogger {
    /// A step about to run, on either engine. `need` is what the op needs in all (see
    /// [`needed_cost`]; 0 where the engine cannot say).
    fn on_step(&mut self, s: &Step<'_>, need: u64) {
        use xone_evm::backend::bytecode::opcode;
        if !s.runs_code() {
            return;
        }
        self.settles = s.settles_calls();
        if self.full || self.logs.len() >= MAX_STRUCT_LOG_STEPS || self.bytes >= MAX_TRACE_BYTES {
            self.current = None;
            // the step is not logged: its end (after the child, on evm2) must not land on the
            // frame's last logged step
            let depth = usize::try_from(self.depth).unwrap_or(usize::MAX);
            self.settle.step(depth, usize::MAX, s);
            if !self.full {
                self.full = true;
                self.logs.push(StructLog {
                    depth: self.depth,
                    error: Some("trace step limit".to_owned()),
                    ..StructLog::default()
                });
            }
            return;
        }
        let op = s.op();
        let addr = s.target();
        let mut storage = None;
        self.current = None;
        self.done = false;
        self.need = need;
        self.undo = None;
        if !self.cfg.disable_storage {
            match op {
                // the value is on the stack after the step: `step_end` fills it in
                opcode::SLOAD if s.peek(0).is_some() => self.current = Some(addr),
                opcode::SSTORE => {
                    if let (Some(k), Some(v)) = (s.peek(0), s.peek(1)) {
                        let m = self.storage.entry(addr).or_default();
                        let k = B256::from(k);
                        self.undo = Some((addr, k, m.insert(k, B256::from(v))));
                        storage = Some(m.clone());
                    }
                }
                _ => {}
            }
        }
        let memory = self
            .cfg
            .enable_memory
            .then(|| s.with_memory(Bytes::copy_from_slice));
        self.last_step = Some(crate::call::halt_step(s));
        let depth = usize::try_from(self.depth).unwrap_or(usize::MAX);
        self.settle.step(depth, self.logs.len(), s);
        self.logs.push(StructLog {
            pc: u64::try_from(s.pc()).unwrap_or(u64::MAX),
            op,
            // EIP-8037 splits the gas: geth's tracer shows both parts
            gas: s.gas_left(),
            depth: self.depth,
            stack: (!self.cfg.disable_stack).then(|| s.stack_vec()),
            memory,
            return_data: self.cfg.enable_return_data.then(|| s.return_data()),
            storage,
            refund: self.refund.at(s.refund()),
            ..StructLog::default()
        });
        if let Some(l) = self.logs.last() {
            self.bytes = self.bytes.saturating_add(
                64 + l.stack.as_ref().map_or(0, |s| s.len() * 32)
                    + l.memory.as_ref().map_or(0, |m| m.len())
                    + l.return_data.as_ref().map_or(0, |r| r.len())
                    + l.storage.as_ref().map_or(0, |m| m.len() * 64),
            );
        }
        // an SLOAD key, kept until `step_end`
        if let (Some(_), Some(k)) = (self.current, s.peek(0)) {
            if let Some(l) = self.logs.last_mut() {
                l.storage = Some(BTreeMap::from([(B256::from(k), B256::ZERO)]));
            }
        }
    }

    /// The step ran (or halted). `state_slot` reads a slot from the state, for the XDC logger's
    /// halted SLOAD.
    fn on_step_end(
        &mut self,
        s: &Step<'_>,
        state_slot: impl FnOnce(Address, U256) -> Option<U256>,
    ) {
        if !s.runs_code() {
            return;
        }
        // a halt is set by the step itself; a clean RETURN/STOP is not one
        self.done = !s.halted();
        let open = usize::try_from(self.depth)
            .ok()
            .and_then(|d| self.settle.get(d));
        // evm2: the step this frame logged last (none when the logger was full or the frame
        // started after that); revm: the step just logged
        let at = if s.settles_calls() {
            open.map_or(usize::MAX, |o| o.at)
        } else {
            self.logs.len().saturating_sub(1)
        };
        let Some(l) = self.logs.get_mut(at) else {
            return;
        };
        l.gas_cost = l.gas.saturating_sub(s.gas_left());
        if let (true, Some(o)) = (s.settles_calls() && self.done, open) {
            if let Some(cost) = settled_cost(l.op, o, s) {
                l.gas_cost = cost;
            }
        }
        // geth master drops the slot of a halted SLOAD; the XDC logger keeps it, valued from state
        let xdc_halt = !self.done && self.cfg.xdc_fault_marking;
        if let Some(a) = self.current.take().filter(|_| self.done || xdc_halt) {
            let key = l.storage.as_ref().and_then(|m| m.keys().next().copied());
            let value = if xdc_halt {
                // a failed state read leaves the slot out rather than inventing a value
                key.and_then(|k| state_slot(a, U256::from_be_bytes(k.0)))
            } else {
                s.peek(0)
            };
            if let (Some(k), Some(v)) = (key, value) {
                let m = self.storage.entry(a).or_default();
                m.insert(k, B256::from(v));
                self.bytes = self.bytes.saturating_add(m.len() * 64);
                l.storage = Some(m.clone());
            }
        }
    }

    /// A frame starts with `gas`; `create_gas` is the gas handed to a created frame.
    fn on_enter(&mut self, gas: u64, create_gas: Option<u64>, e: Option<&Enter<'_>>) {
        let depth = usize::try_from(self.depth).unwrap_or(usize::MAX);
        match e {
            Some(e) => self.settle.enter(depth, e),
            None => self.settle.enter_gas(depth, gas),
        }
        let create_gas = create_gas.filter(|_| !self.settles);
        // The parent's CREATE/CREATE2 step has already left `step_end`, with the gas handed to
        // the child taken from its remaining gas. geth's `gasCost` of that step is the
        // opcode's own cost, without the child's gas. A CALL step keeps the call gas.
        if let Some(g) = create_gas {
            let depth = self.depth;
            if let Some(l) = self
                .logs
                .last_mut()
                .filter(|l| depth > 0 && l.depth == depth && matches!(l.op, 0xf0 | 0xf5))
            {
                l.gas_cost = l.gas_cost.saturating_sub(g);
            }
        }
        self.depth += 1;
        self.refund.enter();
    }

    fn on_exit(&mut self, r: InstructionResult, gas_left: u64) {
        self.fault(r);
        self.depth = self.depth.saturating_sub(1);
        self.refund.exit();
        self.settle
            .exit(usize::try_from(self.depth).unwrap_or(usize::MAX), gas_left);
    }
}

/// The struct logger on the neutral hooks (evm2, or revm through [`Hooked`]). What these hooks
/// cannot tell is left out: the full cost an out-of-gas op needed (`required_cost`, which only the
/// Parity `vmTrace` shows) and the XDC logger's state read and static costs on a fault
/// ([`StructLogger::neutral_exact`]).
impl Tracer for StructLogger {
    fn step(&mut self, s: &Step<'_>) {
        self.on_step(s, 0);
    }

    fn step_end(&mut self, s: &Step<'_>) {
        self.on_step_end(s, |_, _| None);
    }

    fn enter(&mut self, e: &xone_evm::hooks::Enter<'_>) {
        self.on_enter(e.gas, e.kind.is_create().then_some(e.gas), Some(e));
    }

    fn exit(&mut self, x: &xone_evm::hooks::Exit<'_>) {
        self.on_exit(x.result, x.gas_left);
    }
}

impl<CTX: ContextTr<Journal: JournalTr<State = EvmState>>> Inspector<CTX, EthInterpreter>
    for StructLogger
{
    fn step(
        &mut self,
        interp: &mut xone_evm::backend::interpreter::Interpreter<EthInterpreter>,
        ctx: &mut CTX,
    ) {
        if self.full || self.logs.len() >= MAX_STRUCT_LOG_STEPS || self.bytes >= MAX_TRACE_BYTES {
            self.on_step(&Step::of(interp), 0);
            return;
        }
        let op = Step::of(interp).op();
        let table = *self.table.get_or_insert_with(|| {
            use xone_evm::backend::context_interface::Cfg;
            xone_evm::backend::interpreter::instructions::gas_table_spec(ctx.cfg().spec().into())
        });
        let need = needed_cost(op, interp, ctx, &table);
        self.on_step(&Step::of(interp), need);
    }

    fn step_end(
        &mut self,
        interp: &mut xone_evm::backend::interpreter::Interpreter<EthInterpreter>,
        ctx: &mut CTX,
    ) {
        self.on_step_end(&Step::of(interp), |a, k| ctx.db_mut().storage(a, k).ok());
    }

    fn call(&mut self, _: &mut CTX, i: &mut CallInputs) -> Option<CallOutcome> {
        self.on_enter(i.gas_limit, None, None);
        None
    }

    fn call_end(&mut self, _: &mut CTX, _: &CallInputs, o: &mut CallOutcome) {
        self.on_exit(o.result.result, o.result.gas.remaining());
    }

    fn create(&mut self, _: &mut CTX, i: &mut CreateInputs) -> Option<CreateOutcome> {
        self.on_enter(i.gas_limit(), Some(i.gas_limit()), None);
        None
    }

    fn create_end(&mut self, _: &mut CTX, _: &CreateInputs, o: &mut CreateOutcome) {
        self.on_exit(o.result.result, o.result.gas.remaining());
    }
}

/// One `callTracer` frame (geth `callFrame`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frame {
    /// `CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`, `CREATE`, `CREATE2`, `SELFDESTRUCT`.
    pub kind: &'static str,
    pub from: Address,
    pub to: Option<Address>,
    pub value: Option<U256>,
    pub gas: u64,
    pub gas_used: u64,
    pub input: Bytes,
    pub output: Option<Bytes>,
    pub error: Option<String>,
    pub revert_reason: Option<String>,
    pub calls: Vec<Frame>,
    pub logs: Vec<FrameLog>,
}

/// One `callTracer` log (geth `callLog`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
    /// The number of child calls the frame made before the log.
    pub position: u64,
    /// The receipt log index: logs of earlier transactions in the block, then earlier logs here.
    pub index: u64,
}

/// geth `prestateTracerConfig`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrestateConfig {
    pub diff_mode: bool,
    pub disable_code: bool,
    pub disable_storage: bool,
    pub include_empty: bool,
}

/// One account of the `prestateTracer` (geth `account`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreAccount {
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code: Option<Bytes>,
    /// geth `account.CodeHash`: set when the account has code.
    pub code_hash: Option<B256>,
    pub storage: BTreeMap<B256, B256>,
}

/// The output of one tracer for one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum TxTrace {
    Call(Frame),
    Struct(StructResult),
    Opcodes(OpcodeSummary),
    Console(crate::console::ConsoleTrace),
    Keccak(BTreeMap<B256, Bytes>),
    Erc7562(crate::erc7562::Erc7562Frame),
    Prestate {
        pre: BTreeMap<Address, PreAccount>,
        /// `diffMode` only.
        post: Option<BTreeMap<Address, PreAccount>>,
    },
}

/// geth `callTracer`: a revm inspector. Run one transaction with it, then [`CallTracer::finish`].
#[derive(Debug, Clone, Default)]
pub struct CallTracer {
    only_top_call: bool,
    with_log: bool,
    /// Open frames, outermost first.
    stack: Vec<Frame>,
    /// Depth of the frames skipped under `onlyTopCall`.
    skipped: usize,
    done: Option<Frame>,
    /// Opcode and stack length of the latest step, for the text of a stack error or an invalid
    /// opcode (geth names the opcode and the stack depth).
    last_step: Option<crate::call::HaltStep>,
    /// Bytes of the frames, inputs, outputs and logs kept so far (see [`MAX_TRACE_BYTES`]).
    bytes: usize,
    /// The byte limit was reached: a frame with the error `trace limit` marks where, and no later
    /// frame, log or self-destruct is kept.
    pub(crate) cut: bool,
    /// Receipt logs of the transactions before this one in the block (geth `StateDB.logSize`).
    next_index: u64,
    /// Logs of this transaction the journal holds: a failed frame drops its own.
    tx_logs: u64,
    /// `tx_logs` when each open frame (kept or skipped) started.
    log_marks: Vec<u64>,
    /// The SELFDESTRUCT a revm step is about to run (see [`HookState`]).
    selfdestructs: HookState,
}

impl CallTracer {
    /// The block holds `n` more logs (a transaction this tracer did not watch).
    pub(crate) fn skip_logs(&mut self, n: usize) {
        self.next_index = self
            .next_index
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }

    pub fn new(only_top_call: bool, with_log: bool) -> Self {
        Self {
            only_top_call,
            with_log,
            ..Self::default()
        }
    }

    /// The tree of the transaction just run; the top frame carries the transaction's gas limit and
    /// the gas it used after refunds, as geth's `OnTxEnd` sets them. Resets the tracer.
    pub fn finish(&mut self, gas_limit: u64, gas_used: u64) -> Option<Frame> {
        self.stack.clear();
        self.skipped = 0;
        self.bytes = 0;
        self.cut = false;
        self.tx_logs = 0;
        self.log_marks.clear();
        let mut f = self.done.take()?;
        f.gas = gas_limit;
        f.gas_used = gas_used;
        Some(f)
    }

    /// Whether the next frame's input is still kept.
    fn keeps(&self) -> bool {
        !self.cut && self.bytes <= MAX_TRACE_BYTES
    }

    fn open(&mut self, mut f: Frame) {
        if self.cut || (self.only_top_call && !self.stack.is_empty()) {
            self.skipped += 1;
            return;
        }
        self.bytes = self.bytes.saturating_add(256 + f.input.len());
        // the top frame is always kept
        if let (false, Some(parent)) = (self.keeps(), self.stack.last_mut()) {
            f.input = Bytes::new();
            f.error = Some("trace limit".to_owned());
            parent.calls.push(f);
            self.cut = true;
            self.skipped += 1;
            return;
        }
        self.stack.push(f);
    }

    /// geth `callFrame.processOutput` and `OnExit`.
    fn close(&mut self, r: InstructionResult, output: &Bytes, gas_left: u64, created: bool) {
        if self.skipped > 0 {
            self.skipped -= 1;
            return;
        }
        let Some(mut f) = self.stack.pop() else {
            return;
        };
        f.gas_used = f.gas.saturating_sub(gas_left);
        self.bytes = self.bytes.saturating_add(output.len());
        match SuccessOrHalt::<HaltReason>::from(r) {
            SuccessOrHalt::Success(_) => f.output = Some(output.clone()),
            SuccessOrHalt::Revert => {
                f.error = Some("execution reverted".to_owned());
                if created {
                    f.to = None;
                }
                if !output.is_empty() {
                    f.output = Some(output.clone());
                    f.revert_reason = revert_reason(output);
                }
            }
            SuccessOrHalt::Halt(h) => {
                // geth: an exceptional halt consumes all the gas given to the frame,
                // except the pre-execution failures (no balance, too deep, the creator's
                // nonce at its limit), which return it
                if !matches!(
                    h,
                    HaltReason::OutOfFunds | HaltReason::CallTooDeep | HaltReason::NonceOverflow
                ) {
                    f.gas_used = f.gas;
                }
                f.error = Some(match h {
                    HaltReason::PrecompileError | HaltReason::PrecompileErrorWithContext(_)
                        if f.to == Some(Address::with_last_byte(5)) =>
                    {
                        crate::call::modexp_text(&f.input, f.gas).to_owned()
                    }
                    _ => crate::call::halt_text_at(&h, self.last_step),
                });
                if created {
                    f.to = None;
                }
            }
            SuccessOrHalt::FatalExternalError | SuccessOrHalt::Internal(_) => {
                f.error = Some(format!("{r:?}"));
            }
        }
        if f.error.is_some() && self.with_log {
            clear_logs(&mut f);
        }
        match self.stack.last_mut() {
            Some(parent) => parent.calls.push(f),
            None => self.done = Some(f),
        }
    }
}

/// geth `clearFailedLogs`: a failed frame and all its descendants keep no logs.
///
/// A child that failed already cleared its own subtree when it exited, so the walk skips it:
/// each frame is visited once, not once per failed ancestor.
fn clear_logs(f: &mut Frame) {
    f.logs.clear();
    for c in f.calls.iter_mut().filter(|c| c.error.is_none()) {
        clear_logs(c);
    }
}

impl Tracer for CallTracer {
    fn step(&mut self, s: &Step<'_>) {
        self.last_step = Some(crate::call::halt_step(s));
    }

    fn enter(&mut self, e: &Enter<'_>) {
        self.log_marks.push(self.tx_logs);
        // geth `OnEnter(typ, from, to, input, gas, value)`: `to` is the code address
        // (`evm.DelegateCall(…, addr, …)`), no value for STATICCALL; a create's address is known
        // when it exits.
        let create = e.kind.is_create();
        self.open(Frame {
            kind: e.kind.name(),
            from: e.from,
            to: (!create).then_some(e.to),
            value: (e.kind != CallKind::StaticCall).then_some(e.value),
            gas: e.gas,
            // a cut trace copies no more call data
            input: if create || self.keeps() {
                e.input.clone()
            } else {
                Bytes::new()
            },
            ..Frame::default()
        });
    }

    fn exit(&mut self, x: &Exit<'_>) {
        // the journal drops the logs of a frame that fails, as geth's `logSize` does
        if let Some(mark) = self.log_marks.pop() {
            if !x.result.is_ok() {
                self.tx_logs = mark;
            }
        }
        let create = x.kind.is_create();
        if create && self.skipped == 0 {
            if let Some(f) = self.stack.last_mut() {
                f.to = x.created;
            }
        }
        self.close(x.result, x.output, x.gas_left, create);
    }

    fn log(&mut self, log: &Log) {
        // every log of the transaction that the journal still holds counts, kept here or not
        let at = self.tx_logs;
        self.tx_logs += 1;
        if !self.with_log || self.skipped > 0 || self.cut {
            return;
        }
        if let Some(f) = self.stack.last_mut() {
            self.bytes = self
                .bytes
                .saturating_add(64 + log.data.data.len() + 32 * log.data.topics().len());
            f.logs.push(FrameLog {
                address: log.address,
                topics: log.data.topics().to_vec(),
                data: log.data.data.clone(),
                position: u64::try_from(f.calls.len()).unwrap_or(u64::MAX),
                index: self.next_index + at,
            });
        }
    }

    /// geth `OnEnter(SELFDESTRUCT, contract, beneficiary, nil, 0, balance)` then `OnExit`.
    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if self.cut || (self.only_top_call && !self.stack.is_empty()) {
            return;
        }
        if let Some(f) = self.stack.last_mut() {
            f.calls.push(Frame {
                kind: "SELFDESTRUCT",
                from: contract,
                to: Some(target),
                value: Some(value),
                ..Frame::default()
            });
        }
    }
}

/// The [`Tracer`] hooks of [`CallTracer`] as revm's inspector, for the inspectors that hold one.
impl<CTX: ReadState> Inspector<CTX, EthInterpreter> for CallTracer {
    fn step(
        &mut self,
        interp: &mut xone_evm::backend::interpreter::Interpreter<EthInterpreter>,
        ctx: &mut CTX,
    ) {
        let mut sd = std::mem::take(&mut self.selfdestructs);
        sd.step(interp, ctx);
        self.selfdestructs = sd;
        Tracer::step(self, &Step::of(interp));
    }

    fn step_end(
        &mut self,
        interp: &mut xone_evm::backend::interpreter::Interpreter<EthInterpreter>,
        _: &mut CTX,
    ) {
        let mut sd = std::mem::take(&mut self.selfdestructs);
        sd.step_end(interp, self);
    }

    fn call(&mut self, context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        Hooked::new(&mut *self).call(context, inputs);
        None
    }

    fn call_end(&mut self, _: &mut CTX, inputs: &CallInputs, outcome: &mut CallOutcome) {
        Hooked::new(&mut *self).call_end(inputs, outcome);
    }

    fn create(&mut self, ctx: &mut CTX, inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        Hooked::new(&mut *self).create(ctx, inputs);
        None
    }

    fn create_end(&mut self, _: &mut CTX, inputs: &CreateInputs, outcome: &mut CreateOutcome) {
        Hooked::new(&mut *self).create_end(inputs, outcome);
    }

    fn log(&mut self, _: &mut CTX, log: Log) {
        Tracer::log(self, &log);
    }

    // reported from the step (see [`HookState`])
    fn selfdestruct(&mut self, _: Address, _: Address, _: U256) {}
}

/// The values of an account in the state under the transaction (`db`, before the commit).
fn before<DB: Database>(db: &mut DB, a: Address) -> Result<PreAccount, DB::Error> {
    let Some(info) = db.basic(a)? else {
        return Ok(PreAccount {
            balance: Some(U256::ZERO),
            ..PreAccount::default()
        });
    };
    let code = match info.code {
        Some(c) if !c.is_empty() => Some(c.original_bytes()),
        _ if info.code_hash != xone_evm::backend::primitives::KECCAK_EMPTY
            && !info.code_hash.is_zero() =>
        {
            Some(db.code_by_hash(info.code_hash)?.original_bytes())
        }
        _ => None,
    };
    let code_hash = code.is_some().then_some(info.code_hash);
    Ok(PreAccount {
        balance: Some(info.balance),
        nonce: Some(info.nonce),
        code,
        code_hash,
        storage: BTreeMap::new(),
    })
}

/// geth `prestateTracer` for one transaction: `state` is what the revm journal holds for it
/// (every account and slot it read or wrote), `db` the state before it. Without `diff_mode`, the
/// earlier value of every touched account and slot; with it, geth `processDiffState`: only the
/// accounts that changed, `pre` with their earlier values and changed slots, `post` with the
/// changed fields only (an account the transaction deleted has no `post` entry, one it created no
/// `pre` entry, a slot that was zero is left out of `pre` and a slot cleared to zero out of `post`).
pub fn prestate<DB: Database>(
    db: &mut DB,
    state: &EvmState,
    cfg: PrestateConfig,
    coinbase: Address,
) -> Result<TxTrace, DB::Error> {
    let diff_mode = cfg.diff_mode;
    let mut pre = BTreeMap::new();
    let mut post = BTreeMap::new();
    // geth `OnTxStart` looks the coinbase up whether or not the transaction pays it
    if !diff_mode && !state.contains_key(&coinbase) {
        pre.insert(coinbase, before(db, coinbase)?);
    }
    for (a, acct) in state {
        let existed = db.basic(*a)?.is_some();
        let mut p = before(db, *a)?;
        let mut q = PreAccount::default();
        let mut changed = false;
        let deleted = acct.is_selfdestructed() || (acct.is_touched() && acct.is_empty());
        // geth never looks a slot up with `disableStorage`
        for (k, slot) in acct.storage.iter().filter(|_| !cfg.disable_storage) {
            let key = B256::from(*k);
            let (old, new) = (slot.original_value, slot.present_value);
            if !diff_mode {
                p.storage.insert(key, B256::from(old));
            } else if old != new {
                changed = true;
                // geth `processDiffState`: "don't include the empty slot" in `pre`, a pruning it
                // skips for a deleted account (`continue` on `t.deleted` comes first)
                if deleted || !old.is_zero() {
                    p.storage.insert(key, B256::from(old));
                }
                if !new.is_zero() {
                    q.storage.insert(key, B256::from(new));
                }
            }
        }
        if !diff_mode {
            pre.insert(*a, p);
            continue;
        }
        if deleted && existed {
            pre.insert(*a, p);
            continue;
        }
        if p.balance != Some(acct.info.balance) {
            changed = true;
            q.balance = Some(acct.info.balance);
        }
        if p.nonce.unwrap_or(0) != acct.info.nonce {
            changed = true;
            q.nonce = Some(acct.info.nonce);
        }
        let code = acct
            .info
            .code
            .as_ref()
            .filter(|c| !c.is_empty())
            .map(|c| c.original_bytes());
        if !cfg.disable_code && code.is_some() && code != p.code {
            changed = true;
            q.code_hash = acct.info.code.as_ref().map(|c| c.hash_slow());
            q.code = code;
        }
        if !changed {
            continue;
        }
        if existed {
            pre.insert(*a, p);
        }
        post.insert(*a, q);
    }
    // geth `OnTxEnd`: an account that was empty before the transaction is dropped unless
    // `includeEmpty` (without the code when `disableCode`, as geth never loaded it)
    if cfg.disable_code {
        for p in pre.values_mut().chain(post.values_mut()) {
            p.code = None;
            p.code_hash = None;
        }
    }
    if !cfg.include_empty {
        pre.retain(|_, p: &mut PreAccount| {
            p.nonce.is_some_and(|n| n > 0)
                || p.code.is_some()
                || p.balance.is_some_and(|b| !b.is_zero())
        });
    }
    Ok(TxTrace::Prestate {
        pre,
        post: diff_mode.then_some(post),
    })
}

/// The inspector of a traced run: the call tracer or the struct logger, per `kind`; no hook for
/// the prestate tracer (and none when the run is not traced).
pub struct TxTracer {
    kind: Option<TraceKind>,
    call: CallTracer,
    steps: StructLogger,
    ops: OpCounter,
    erc: Hooked<crate::erc7562::Erc7562>,
    console: crate::console::ConsoleTrace,
    keccak: BTreeMap<B256, Bytes>,
    depth: usize,
    live: Option<Hooked<LiveTracer>>,
    /// The transaction entered a frame (revm enters none for an Amsterdam runtime charge that
    /// runs out of gas; see [`TxTracer::halt_top_frame`]).
    entered: bool,
}

/// Gas a frame used as the JS tracer sees it: a halted frame (not a revert) used all its gas,
/// as geth zeroes its leftover.
pub(crate) fn live_gas_used(limit: u64, remaining: u64, r: InstructionResult) -> u64 {
    if r.is_halt() {
        limit
    } else {
        limit.saturating_sub(remaining)
    }
}

impl fmt::Debug for TxTracer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxTracer")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Default for TxTracer {
    fn default() -> Self {
        Self::new(None)
    }
}

impl TxTracer {
    pub fn new(kind: Option<TraceKind>) -> Self {
        let (call, steps) = match kind {
            Some(TraceKind::Call {
                only_top_call,
                with_log,
            }) => (
                CallTracer::new(only_top_call, with_log),
                StructLogger::default(),
            ),
            Some(TraceKind::Struct(cfg)) => (CallTracer::default(), StructLogger::new(cfg)),
            _ => (CallTracer::default(), StructLogger::default()),
        };
        let erc = match kind {
            Some(TraceKind::Erc7562(cfg)) => Hooked::new(crate::erc7562::Erc7562::new(cfg)),
            _ => Default::default(),
        };
        Self {
            kind,
            call,
            steps,
            erc,
            ops: OpCounter::default(),
            console: Default::default(),
            keccak: Default::default(),
            depth: 0,
            live: None,
            entered: false,
        }
    }

    /// geth `haltTopFrame` on revm: a halted transaction that entered no frame (an Amsterdam
    /// runtime charge ran out of gas) still reports its top frame, entered with the gas left after
    /// the intrinsic gas and halted out of gas, as evm2's hooks report it. `cap` is the EIP-7825
    /// cap of the run.
    pub fn halt_top_frame(
        &mut self,
        rules: &xone_evm::spec::XdcRules,
        cap: u64,
        tx: &xone_evm::api::TxInput,
    ) {
        if !self.entered {
            xone_evm::api::halt_top_frame(self, rules, cap, tx);
        }
    }

    /// Count `n` logs of a transaction the call tracer did not watch (see [`CallTracer::skip_logs`]).
    pub(crate) fn skip_logs(&mut self, n: usize) {
        self.call.skip_logs(n);
        self.erc.0.skip_logs(n);
    }

    /// Attach a live hook (JavaScript or other). The inspector fires `step`/`enter`/`exit`/`fault`.
    pub fn with_live(
        mut self,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<std::time::Instant>,
    ) -> Self {
        self.live = Some(Hooked::new(LiveTracer::new(hook, budget, deadline)));
        self
    }

    pub fn live_error(&self) -> Option<&str> {
        self.live.as_ref().and_then(|l| l.0.err.as_deref())
    }

    /// Whether the run must call the inspector hooks.
    pub fn inspects(&self) -> bool {
        self.live.is_some()
            || matches!(
                self.kind,
                Some(
                    TraceKind::Call { .. }
                        | TraceKind::Struct(_)
                        | TraceKind::Opcodes
                        | TraceKind::Console
                        | TraceKind::Keccak
                        | TraceKind::Erc7562(_)
                )
            )
    }

    /// The trace of the run just made by a hook tracer: `gas_limit` of the transaction, the gas
    /// it used, whether it failed and its output (the revert data when reverted, empty after a
    /// halt). `None` for a run without hooks or a call trace without a frame.
    pub fn finish(
        &mut self,
        gas_limit: u64,
        gas_used: u64,
        failed: bool,
        output: Bytes,
    ) -> Option<TxTrace> {
        self.entered = false;
        match self.kind? {
            TraceKind::Call { .. } => self.call.finish(gas_limit, gas_used).map(TxTrace::Call),
            TraceKind::Struct(_) => Some(TxTrace::Struct(StructResult {
                gas: gas_used,
                failed,
                return_value: output,
                logs: self.steps.finish(),
            })),
            TraceKind::Opcodes => Some(TxTrace::Opcodes(self.ops.finish(gas_used, failed))),
            TraceKind::Console => Some(TxTrace::Console(std::mem::take(&mut self.console))),
            TraceKind::Keccak => Some(TxTrace::Keccak(std::mem::take(&mut self.keccak))),
            TraceKind::Erc7562(_) => self.erc.0.finish(gas_limit, gas_used).map(TxTrace::Erc7562),
            TraceKind::Prestate { .. } => None,
        }
    }
}

impl TxTracer {
    /// Whether this trace runs on the neutral hooks, so on evm2 as well as revm: the call, struct,
    /// opcode-count, keccak, console and ERC-7562 tracers. The XDC fault-marking struct logger
    /// reads revm's interpreter and journal, and runs on revm. A live (JS) hook runs on the
    /// neutral hooks too, but only a message takes it to evm2 ([`TxTracer::neutral_live`]).
    pub fn neutral(&self) -> bool {
        self.live.is_none()
            && match self.kind {
                Some(
                    TraceKind::Call { .. }
                    | TraceKind::Opcodes
                    | TraceKind::Keccak
                    | TraceKind::Console
                    | TraceKind::Erc7562(_),
                ) => true,
                Some(TraceKind::Struct(_)) => self.steps.neutral_exact(),
                _ => false,
            }
    }
}

impl TxTracer {
    /// A live (JS) hook alone, which runs on the neutral hooks (see [`LiveTracer`]): the message
    /// path takes it to evm2. The block path keeps it on revm.
    pub fn neutral_live(&self) -> bool {
        self.live.is_some() && self.kind.is_none()
    }

    /// The live hook's static costs for `rules` (the evm2 run; revm's hooks read its config).
    pub fn live_rules(&mut self, rules: &xone_evm::spec::XdcRules) {
        if let Some(l) = self.live.as_mut() {
            l.0.set_rules(rules);
        }
    }

    /// How the live hook's top frame ended, when it halted, and the step then.
    pub fn live_top_halt(&self) -> Option<(InstructionResult, Option<crate::call::HaltStep>)> {
        self.live.as_ref().and_then(|l| l.0.top_halt())
    }

    /// [`TxTracer::live_finish`] over any state reader (evm2: the run's diff over its state).
    pub fn live_finish_with(
        &mut self,
        db: &mut dyn xone_evm::hooks::PeekDb,
        outcome: LiveTxOutcome,
    ) -> Result<LiveTxOutcome, String> {
        match self.live.as_mut() {
            Some(l) => l.0.finish(db, outcome),
            None => Ok(outcome),
        }
    }
}

/// The neutral hooks of the [`TxTracer::neutral`] kinds (the evm2 run).
impl Tracer for TxTracer {
    fn reads_state(&self) -> bool {
        matches!(self.kind, Some(TraceKind::Erc7562(_)))
    }

    fn reads_db(&self) -> bool {
        self.live.as_ref().is_some_and(|l| l.0.reads_db())
    }

    fn with_db(&mut self, db: &mut dyn xone_evm::hooks::PeekDb) {
        if let Some(l) = self.live.as_mut() {
            l.0.with_db(db);
        }
    }

    /// A copy to put back when evm2's result is dropped, so evm2 runs the transaction once
    /// None with a live hook: its script has seen the hooks and cannot be copied.
    fn checkpoint(&self) -> Option<Self> {
        if self.live.is_some() {
            return None;
        }
        Some(Self {
            kind: self.kind,
            call: self.call.clone(),
            steps: self.steps.clone(),
            ops: self.ops.clone(),
            erc: self.erc.clone(),
            console: self.console.clone(),
            keccak: self.keccak.clone(),
            depth: self.depth,
            live: None,
            entered: self.entered,
        })
    }

    fn step(&mut self, s: &Step<'_>) {
        if let Some(l) = self.live.as_mut() {
            l.0.step(s);
        }
        match self.kind {
            Some(TraceKind::Erc7562(_)) => Tracer::step(&mut self.erc.0, s),
            Some(TraceKind::Struct(_)) => Tracer::step(&mut self.steps, s),
            Some(TraceKind::Call { .. }) => Tracer::step(&mut self.call, s),
            Some(TraceKind::Opcodes) => Tracer::step(&mut self.ops, s),
            Some(TraceKind::Keccak) => self.keccak_step(s),
            _ => {}
        }
    }

    fn step_end(&mut self, s: &Step<'_>) {
        if let Some(l) = self.live.as_mut() {
            l.0.step_end(s);
        }
        match self.kind {
            Some(TraceKind::Struct(_)) => Tracer::step_end(&mut self.steps, s),
            Some(TraceKind::Call { .. }) => Tracer::step_end(&mut self.call, s),
            Some(TraceKind::Opcodes) => Tracer::step_end(&mut self.ops, s),
            Some(TraceKind::Erc7562(_)) => Tracer::step_end(&mut self.erc.0, s),
            _ => {}
        }
    }

    fn enter(&mut self, e: &Enter<'_>) {
        self.entered = true;
        if let Some(l) = self.live.as_mut() {
            l.0.enter(e);
        }
        match self.kind {
            Some(TraceKind::Erc7562(_)) => Tracer::enter(&mut self.erc.0, e),
            Some(TraceKind::Struct(_)) => Tracer::enter(&mut self.steps, e),
            Some(TraceKind::Call { .. }) => Tracer::enter(&mut self.call, e),
            Some(TraceKind::Opcodes) => Tracer::enter(&mut self.ops, e),
            Some(TraceKind::Console) => {
                self.depth += 1;
                // as revm's `target_address`: the callee of a CALL or STATICCALL (a DELEGATECALL
                // or CALLCODE runs at the caller's address)
                if e.to == crate::console::CONSOLE
                    && matches!(e.kind, CallKind::Call | CallKind::StaticCall)
                {
                    self.console.record(self.depth, e.input);
                }
            }
            _ => {}
        }
    }

    fn exit(&mut self, x: &Exit<'_>) {
        if let Some(l) = self.live.as_mut() {
            l.0.exit(x);
        }
        match self.kind {
            Some(TraceKind::Struct(_)) => Tracer::exit(&mut self.steps, x),
            Some(TraceKind::Call { .. }) => Tracer::exit(&mut self.call, x),
            Some(TraceKind::Opcodes) => Tracer::exit(&mut self.ops, x),
            Some(TraceKind::Console) => self.depth = self.depth.saturating_sub(1),
            Some(TraceKind::Erc7562(_)) => Tracer::exit(&mut self.erc.0, x),
            _ => {}
        }
    }

    fn log(&mut self, l: &Log) {
        match self.kind {
            Some(TraceKind::Call { .. }) => Tracer::log(&mut self.call, l),
            Some(TraceKind::Erc7562(_)) => Tracer::log(&mut self.erc.0, l),
            _ => {}
        }
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        match self.kind {
            Some(TraceKind::Call { .. }) => {
                Tracer::selfdestruct(&mut self.call, contract, target, value)
            }
            Some(TraceKind::Erc7562(_)) => {
                Tracer::selfdestruct(&mut self.erc.0, contract, target, value)
            }
            _ => {}
        }
    }
}

impl TxTracer {
    /// KECCAK256 (0x20): record `memory[offset..offset+size]` under its hash. geth reads the memory
    /// before the step, so bytes past the current memory are zero.
    fn keccak_step(&mut self, s: &Step<'_>) {
        if s.op() != 0x20 {
            return;
        }
        let (Some(off), Some(len)) = (s.peek(0), s.peek(1)) else {
            return;
        };
        // ponytail: 16 MiB cap; a longer hash cannot be paid for under any real gas limit
        let (Ok(len), Ok(off)) = (usize::try_from(len), usize::try_from(off)) else {
            return;
        };
        if len > 1 << 24 {
            return;
        }
        let mut data = vec![0u8; len];
        s.with_memory(|m| {
            if let Some(have) = m.get(off..) {
                let n = len.min(have.len());
                data[..n].copy_from_slice(&have[..n]);
            }
        });
        self.keccak
            .insert(alloy_primitives::keccak256(&data), data.into());
    }

    /// Run `result(ctx, db)` on the live hook over revm's state after the run, and store the
    /// JSON on `outcome`.
    pub fn live_finish<CTX: ReadState>(
        &mut self,
        ctx: &mut CTX,
        outcome: LiveTxOutcome,
    ) -> Result<LiveTxOutcome, String> {
        let Some(l) = self.live.as_mut() else {
            return Ok(outcome);
        };
        let (db, state) = ctx.journal_mut().db_and_state_mut();
        l.0.finish(&mut RevmPeek::new(db, state), outcome)
    }
}

impl<
        CTX: ContextTr<Journal: xone_evm::backend::context_interface::JournalTr<State = EvmState>>,
    > Inspector<CTX, EthInterpreter> for TxTracer
{
    fn step(
        &mut self,
        interp: &mut xone_evm::backend::interpreter::Interpreter<EthInterpreter>,
        c: &mut CTX,
    ) {
        match self.kind {
            Some(TraceKind::Struct(_)) => {
                Inspector::<CTX, EthInterpreter>::step(&mut self.steps, interp, c)
            }
            Some(TraceKind::Call { .. }) => {
                Inspector::<CTX, EthInterpreter>::step(&mut self.call, interp, c)
            }
            Some(TraceKind::Opcodes) => Tracer::step(&mut self.ops, &Step::of(interp)),
            Some(TraceKind::Keccak) => self.keccak_step(&Step::of(interp)),
            Some(TraceKind::Erc7562(_)) => {
                Inspector::<CTX, EthInterpreter>::step(&mut self.erc, interp, c)
            }
            _ => {}
        }
        if let Some(l) = self.live.as_mut() {
            if !l.0.has_spec() {
                use xone_evm::backend::context_interface::Cfg;
                let table = xone_evm::backend::interpreter::instructions::gas_table_spec(
                    c.cfg().spec().into(),
                );
                l.0.set_costs(table, c.cfg().gas_params().create_cost());
            }
            Inspector::<CTX, EthInterpreter>::step(l, interp, c);
        }
    }

    fn step_end(
        &mut self,
        interp: &mut xone_evm::backend::interpreter::Interpreter<EthInterpreter>,
        c: &mut CTX,
    ) {
        match self.kind {
            Some(TraceKind::Struct(_)) => {
                Inspector::<CTX, EthInterpreter>::step_end(&mut self.steps, interp, c)
            }
            Some(TraceKind::Call { .. }) => {
                Inspector::<CTX, EthInterpreter>::step_end(&mut self.call, interp, c)
            }
            Some(TraceKind::Erc7562(_)) => {
                Inspector::<CTX, EthInterpreter>::step_end(&mut self.erc, interp, c)
            }
            Some(TraceKind::Opcodes) => Tracer::step_end(&mut self.ops, &Step::of(interp)),
            _ => {}
        }
        if let Some(l) = self.live.as_mut() {
            Inspector::<CTX, EthInterpreter>::step_end(l, interp, c);
        }
    }

    fn log(&mut self, c: &mut CTX, log: Log) {
        match self.kind {
            Some(TraceKind::Call { .. }) => {
                Inspector::<CTX, EthInterpreter>::log(&mut self.call, c, log)
            }
            Some(TraceKind::Erc7562(_)) => {
                Inspector::<CTX, EthInterpreter>::log(&mut self.erc, c, log)
            }
            _ => {}
        }
    }

    fn call(&mut self, c: &mut CTX, i: &mut CallInputs) -> Option<CallOutcome> {
        self.entered = true;
        if let Some(l) = self.live.as_mut() {
            Inspector::<CTX, EthInterpreter>::call(l, c, i);
        }
        if let Some(TraceKind::Console) = self.kind {
            self.depth += 1;
            if i.target_address == crate::console::CONSOLE {
                let input = i.input.bytes(c);
                self.console.record(self.depth, &input);
            }
            return None;
        }
        match self.kind {
            Some(TraceKind::Call { .. }) => self.call.call(c, i),
            Some(TraceKind::Erc7562(_)) => {
                Inspector::<CTX, EthInterpreter>::call(&mut self.erc, c, i)
            }
            Some(TraceKind::Struct(_)) => {
                Inspector::<CTX, EthInterpreter>::call(&mut self.steps, c, i)
            }
            _ => None,
        }
    }

    fn call_end(&mut self, c: &mut CTX, i: &CallInputs, o: &mut CallOutcome) {
        if let Some(l) = self.live.as_mut() {
            Inspector::<CTX, EthInterpreter>::call_end(l, c, i, o);
        }
        if let Some(TraceKind::Console) = self.kind {
            self.depth = self.depth.saturating_sub(1);
            return;
        }
        match self.kind {
            Some(TraceKind::Call { .. }) => self.call.call_end(c, i, o),
            Some(TraceKind::Erc7562(_)) => {
                Inspector::<CTX, EthInterpreter>::call_end(&mut self.erc, c, i, o)
            }
            Some(TraceKind::Struct(_)) => {
                Inspector::<CTX, EthInterpreter>::call_end(&mut self.steps, c, i, o)
            }
            _ => {}
        }
    }

    fn create(&mut self, c: &mut CTX, i: &mut CreateInputs) -> Option<CreateOutcome> {
        self.entered = true;
        if let Some(l) = self.live.as_mut() {
            Inspector::<CTX, EthInterpreter>::create(l, c, i);
        }
        if let Some(TraceKind::Console) = self.kind {
            self.depth += 1;
            return None;
        }
        match self.kind {
            Some(TraceKind::Call { .. }) => self.call.create(c, i),
            Some(TraceKind::Erc7562(_)) => {
                Inspector::<CTX, EthInterpreter>::create(&mut self.erc, c, i)
            }
            Some(TraceKind::Struct(_)) => {
                Inspector::<CTX, EthInterpreter>::create(&mut self.steps, c, i)
            }
            _ => None,
        }
    }

    fn create_end(&mut self, c: &mut CTX, i: &CreateInputs, o: &mut CreateOutcome) {
        if let Some(l) = self.live.as_mut() {
            Inspector::<CTX, EthInterpreter>::create_end(l, c, i, o);
        }
        if let Some(TraceKind::Console) = self.kind {
            self.depth = self.depth.saturating_sub(1);
            return;
        }
        match self.kind {
            Some(TraceKind::Call { .. }) => self.call.create_end(c, i, o),
            Some(TraceKind::Erc7562(_)) => {
                Inspector::<CTX, EthInterpreter>::create_end(&mut self.erc, c, i, o)
            }
            Some(TraceKind::Struct(_)) => {
                Inspector::<CTX, EthInterpreter>::create_end(&mut self.steps, c, i, o)
            }
            _ => {}
        }
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        match self.kind {
            Some(TraceKind::Call { .. }) => Inspector::<CTX, EthInterpreter>::selfdestruct(
                &mut self.call,
                contract,
                target,
                value,
            ),
            Some(TraceKind::Erc7562(_)) => Inspector::<CTX, EthInterpreter>::selfdestruct(
                &mut self.erc,
                contract,
                target,
                value,
            ),
            _ => {}
        }
    }
}

#[cfg(test)]
mod opcode_counter {
    use super::*;

    #[test]
    fn clear_logs_is_linear_on_a_deep_chain_of_failed_frames() {
        // each failed frame exits once; a rescan of its subtree makes this quadratic
        let n = 50_000;
        let start = std::time::Instant::now();
        let mut f = Frame::default();
        for _ in 0..n {
            let mut p = Frame {
                error: Some("execution reverted".to_owned()),
                logs: vec![FrameLog::default()],
                calls: vec![f],
                ..Frame::default()
            };
            clear_logs(&mut p);
            f = p;
        }
        let mut depth = 0;
        let mut cur = f;
        loop {
            assert!(cur.logs.is_empty());
            depth += 1;
            match cur.calls.pop() {
                Some(c) => cur = c,
                None => break,
            }
        }
        assert_eq!(depth, n + 1);
        assert!(start.elapsed().as_secs() < 5);
    }

    #[test]
    fn counters_saturate_and_reset() {
        let mut c = OpCounter::default();
        c.preset(0x01, u64::MAX - 1, u64::MAX - 2);
        c.record(0x01, 3);
        c.record(0x01, 3);
        c.record(0xff, 7);
        let s = c.finish(10, false);
        assert_eq!(
            s.ops,
            [
                OpcodeStat {
                    op: 0x01,
                    count: u64::MAX,
                    gas: u64::MAX
                },
                OpcodeStat {
                    op: 0xff,
                    count: 1,
                    gas: 7
                },
            ]
        );
        assert_eq!(s.steps, 3);
        assert!(c.finish(0, false).ops.is_empty());
    }
}

#[cfg(test)]
mod log_index {
    use super::*;

    /// erc7562Tracer logs carry the block log index too; earlier transactions' logs count.
    #[test]
    fn erc7562_log_index_counts_earlier_txs() {
        use xone_evm::backend::{
            bytecode::Bytecode,
            context::{Context, TxEnv},
            database::InMemoryDB,
            primitives::TxKind,
            state::AccountInfo,
            InspectEvm, MainBuilder, MainContext,
        };
        let a = Address::repeat_byte(0xaa);
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            a,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[
                0x5f, 0x5f, 0xa0, 0x00,
            ]))),
        );
        let mut t = TxTracer::new(Some(TraceKind::Erc7562(
            crate::erc7562::Erc7562Config::with_ignored(true, None),
        )));
        t.skip_logs(3);
        let mut evm = Context::mainnet()
            .with_db(db)
            .build_mainnet_with_inspector(&mut t);
        evm.inspect_tx(TxEnv {
            kind: TxKind::Call(a),
            gas_limit: 1_000_000,
            ..TxEnv::default()
        })
        .unwrap();
        drop(evm);
        let Some(TxTrace::Erc7562(f)) = t.finish(1_000_000, 0, false, Bytes::new()) else {
            panic!("no erc7562 frame")
        };
        let idx: Vec<_> = f.call.logs.iter().map(|l| l.index).collect();
        assert_eq!(idx, [3]);
    }

    /// With `onlyTopCall` a child frame's log leaves the trace but keeps its place in the block's
    /// log numbering, and the logs of earlier transactions count.
    #[test]
    fn only_top_call_log_index_counts_child_logs_and_earlier_txs() {
        use xone_evm::backend::{
            bytecode::Bytecode,
            context::{Context, TxEnv},
            database::InMemoryDB,
            primitives::TxKind,
            state::AccountInfo,
            InspectEvm, MainBuilder, MainContext,
        };
        let (a, b) = (Address::repeat_byte(0xaa), Address::repeat_byte(0x10));
        let mut db = InMemoryDB::default();
        let mut put = |at: Address, code: &[u8]| {
            db.insert_account_info(
                at,
                AccountInfo::default().with_code(Bytecode::new_raw(Bytes::copy_from_slice(code))),
            )
        };
        // A: LOG0, CALL B, LOG0.  B: LOG0.
        put(
            a,
            &[
                0x5f, 0x5f, 0xa0, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73, 0x10, 0x10, 0x10, 0x10, 0x10,
                0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
                0x10, 0x5a, 0xf1, 0x50, 0x5f, 0x5f, 0xa0, 0x00,
            ],
        );
        put(b, &[0x5f, 0x5f, 0xa0, 0x00]);
        let mut t = CallTracer::new(true, true);
        // an earlier transaction of the block left three logs
        t.skip_logs(3);
        let mut evm = Context::mainnet()
            .with_db(db)
            .build_mainnet_with_inspector(Hooked::new(&mut t));
        evm.inspect_tx(TxEnv {
            kind: TxKind::Call(a),
            gas_limit: 1_000_000,
            ..TxEnv::default()
        })
        .unwrap();
        drop(evm);
        let f = t.finish(0, 0).unwrap();
        // the child's log is left out of the trace but still counts: 3 + 2
        assert_eq!(f.logs.iter().map(|l| l.index).collect::<Vec<_>>(), [3, 5]);
    }

    /// A child that logs and then reverts is cleared; a later sibling's log
    /// keeps the receipt index the reverted log would have used (journal
    /// truncation, as geth `logSize--`).
    #[test]
    fn call_tracer_reverted_child_log_leaves_sibling_index() {
        use xone_evm::backend::{
            bytecode::Bytecode,
            context::{Context, TxEnv},
            database::InMemoryDB,
            primitives::TxKind,
            state::AccountInfo,
            InspectEvm, MainBuilder, MainContext,
        };
        let (a, b, c) = (
            Address::repeat_byte(0xaa),
            Address::repeat_byte(0x10),
            Address::repeat_byte(0x20),
        );
        let mut db = InMemoryDB::default();
        let mut put = |at: Address, code: &[u8]| {
            db.insert_account_info(
                at,
                AccountInfo::default().with_code(Bytecode::new_raw(Bytes::copy_from_slice(code))),
            )
        };
        // A: CALL B, CALL C.  B: LOG0, REVERT.  C: LOG0.
        put(
            a,
            &[
                0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
                0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x5a, 0xf1,
                0x50, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
                0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x5a,
                0xf1, 0x50, 0x00,
            ],
        );
        put(b, &[0x5f, 0x5f, 0xa0, 0x5f, 0x5f, 0xfd]);
        put(c, &[0x5f, 0x5f, 0xa0, 0x00]);
        let mut t = CallTracer::new(false, true);
        // an earlier transaction of the block left three logs
        t.skip_logs(3);
        let mut evm = Context::mainnet()
            .with_db(db)
            .build_mainnet_with_inspector(Hooked::new(&mut t));
        evm.inspect_tx(TxEnv {
            kind: TxKind::Call(a),
            gas_limit: 1_000_000,
            ..TxEnv::default()
        })
        .unwrap();
        drop(evm);
        let f = t.finish(0, 0).unwrap();
        assert!(f.logs.is_empty(), "parent does not log");
        assert_eq!(f.calls.len(), 2);
        assert_eq!(f.calls[0].error.as_deref(), Some("execution reverted"));
        assert!(
            f.calls[0].logs.is_empty(),
            "reverted child's log is cleared"
        );
        assert!(f.calls[1].error.is_none());
        // B's log is dropped from the journal on revert, so C reuses 3 + 0
        assert_eq!(
            f.calls[1].logs.iter().map(|l| l.index).collect::<Vec<_>>(),
            [3]
        );
    }
}
