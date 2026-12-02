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
use revm::{
    context_interface::{result::HaltReason, ContextTr, CreateScheme},
    inspector::Inspector,
    interpreter::{
        interpreter::EthInterpreter, CallInputs, CallOutcome, CallScheme, CreateInputs,
        CreateOutcome, InstructionResult, SuccessOrHalt,
    },
    state::EvmState,
    Database,
};

use crate::call::revert_reason;
use crate::live::{self, LiveHooks, LiveTxOutcome, StepLog};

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

impl<CTX: ContextTr> Inspector<CTX, EthInterpreter> for AccessListTracer {
    /// geth `AccessListTracer.OnOpcode`.
    fn step(&mut self, interp: &mut revm::interpreter::Interpreter<EthInterpreter>, _: &mut CTX) {
        use revm::bytecode::opcode;
        use revm::interpreter::interpreter_types::{InputsTr, Jumps};
        let op = interp.bytecode.opcode();
        let peek = |n: usize| interp.stack.peek(n).ok();
        let addr = |v: U256| Address::from_word(B256::from(v));
        match op {
            opcode::SLOAD | opcode::SSTORE => {
                if let Some(k) = peek(0) {
                    let a = interp.input.target_address();
                    self.list.entry(a).or_default().insert(B256::from(k));
                }
            }
            opcode::EXTCODECOPY
            | opcode::EXTCODEHASH
            | opcode::EXTCODESIZE
            | opcode::BALANCE
            | opcode::SELFDESTRUCT => {
                if let Some(v) = peek(0) {
                    self.address(addr(v));
                }
            }
            opcode::DELEGATECALL | opcode::CALL | opcode::STATICCALL | opcode::CALLCODE => {
                if let Some(v) = peek(1) {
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
}

/// geth `vm.OpCode.String`: the mnemonic, `opcode 0x.. not defined` for an unknown byte.
pub fn op_name(op: u8) -> String {
    revm::bytecode::OpCode::new(op).map_or_else(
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
#[derive(Debug)]
pub struct OpCounter {
    count: Box<[u64; 256]>,
    gas: Box<[u64; 256]>,
    steps: u64,
    /// Opcode and gas before the step in progress.
    at: Option<(u8, u64)>,
}

impl Default for OpCounter {
    fn default() -> Self {
        Self {
            count: Box::new([0; 256]),
            gas: Box::new([0; 256]),
            steps: 0,
            at: None,
        }
    }
}

impl OpCounter {
    fn left(interp: &revm::interpreter::Interpreter<EthInterpreter>) -> u64 {
        interp
            .gas
            .remaining()
            .saturating_add(interp.gas.reservoir())
    }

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

impl<CTX: ContextTr> Inspector<CTX, EthInterpreter> for OpCounter {
    fn step(&mut self, interp: &mut revm::interpreter::Interpreter<EthInterpreter>, _: &mut CTX) {
        use revm::interpreter::interpreter_types::Jumps;
        self.at = Some((interp.bytecode.opcode(), Self::left(interp)));
    }

    fn step_end(
        &mut self,
        interp: &mut revm::interpreter::Interpreter<EthInterpreter>,
        _: &mut CTX,
    ) {
        if let Some((op, before)) = self.at.take() {
            self.record(op, before.saturating_sub(Self::left(interp)));
        }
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
#[derive(Debug, Default)]
struct TxRefund {
    /// The refund of the open parent frames.
    base: i64,
    /// `base` and `frame` of each open parent, restored when its child returns.
    saved: Vec<(i64, i64)>,
    /// The current frame's counter at its latest step.
    frame: i64,
}

impl TxRefund {
    /// The transaction's counter at a step whose frame counter is `frame`.
    fn at(&mut self, frame: i64) -> u64 {
        self.frame = frame;
        u64::try_from(self.base.saturating_add(frame)).unwrap_or(0)
    }

    fn enter(&mut self) {
        self.saved.push((self.base, self.frame));
        self.base = self.base.saturating_add(self.frame);
        self.frame = 0;
    }

    fn exit(&mut self) {
        if let Some(s) = self.saved.pop() {
            (self.base, self.frame) = s;
        }
    }
}

/// geth `logger.StructLogger`: a revm inspector that records every step.
#[derive(Debug, Default)]
pub struct StructLogger {
    cfg: StructConfig,
    logs: Vec<StructLog>,
    depth: u64,
    /// geth `StructLogger.storage`: per contract, every slot seen so far.
    storage: BTreeMap<Address, BTreeMap<B256, B256>>,
    /// The contract of the step in progress, for an SLOAD whose value is read at `step_end`.
    current: Option<Address>,
    /// Opcode and stack length of the latest step, for the text of a stack error.
    last_step: Option<(u8, usize)>,
    /// Bytes of stack, memory, storage and return data kept so far (see [`MAX_TRACE_BYTES`]).
    bytes: usize,
    /// The step or byte limit was reached: nothing more is recorded.
    full: bool,
    refund: TxRefund,
}

impl StructLogger {
    pub fn new(cfg: StructConfig) -> Self {
        Self {
            cfg,
            ..Self::default()
        }
    }

    /// geth logs an error on the step that fails before it runs: out of gas, stack underflow or
    /// overflow. The failing step is the frame's last one.
    fn fault(&mut self, r: InstructionResult) {
        use crate::call::halt_text_at;
        let h = match SuccessOrHalt::<HaltReason>::from(r) {
            SuccessOrHalt::Halt(h) => h,
            _ => return,
        };
        if !matches!(
            h,
            HaltReason::OutOfGas(_) | HaltReason::StackUnderflow | HaltReason::StackOverflow
        ) {
            return;
        }
        if let Some(l) = self
            .logs
            .last_mut()
            .filter(|l| l.depth == self.depth && l.error.is_none())
        {
            l.error = Some(halt_text_at(&h, self.last_step));
        }
    }

    /// The steps of the transaction just run; resets the logger.
    pub fn finish(&mut self) -> Vec<StructLog> {
        self.depth = 0;
        self.storage.clear();
        self.current = None;
        self.bytes = 0;
        self.full = false;
        self.refund = TxRefund::default();
        std::mem::take(&mut self.logs)
    }
}

impl<CTX: ContextTr> Inspector<CTX, EthInterpreter> for StructLogger {
    fn step(&mut self, interp: &mut revm::interpreter::Interpreter<EthInterpreter>, _: &mut CTX) {
        use revm::bytecode::opcode;
        use revm::interpreter::interpreter_types::{
            InputsTr, Jumps, MemoryTr, ReturnData, StackTr,
        };
        if self.full || self.logs.len() >= MAX_STRUCT_LOG_STEPS || self.bytes >= MAX_TRACE_BYTES {
            self.current = None;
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
        let op = interp.bytecode.opcode();
        let stack = StackTr::data(&interp.stack);
        let top = |n: usize| {
            stack
                .len()
                .checked_sub(n + 1)
                .and_then(|i| stack.get(i))
                .copied()
        };
        let addr = interp.input.target_address();
        let mut storage = None;
        self.current = None;
        if !self.cfg.disable_storage {
            match op {
                // the value is on the stack after the step: `step_end` fills it in
                opcode::SLOAD if top(0).is_some() => self.current = Some(addr),
                opcode::SSTORE => {
                    if let (Some(k), Some(v)) = (top(0), top(1)) {
                        let m = self.storage.entry(addr).or_default();
                        m.insert(B256::from(k), B256::from(v));
                        storage = Some(m.clone());
                    }
                }
                _ => {}
            }
        }
        let memory = self.cfg.enable_memory.then(|| {
            let size = interp.memory.size();
            Bytes::copy_from_slice(&interp.memory.slice(0..size))
        });
        self.last_step = Some((op, stack.len()));
        self.logs.push(StructLog {
            pc: u64::try_from(interp.bytecode.pc()).unwrap_or(u64::MAX),
            op,
            // EIP-8037 splits the gas: geth's tracer shows both parts
            gas: interp
                .gas
                .remaining()
                .saturating_add(interp.gas.reservoir()),
            depth: self.depth,
            stack: (!self.cfg.disable_stack).then(|| stack.to_vec()),
            memory,
            return_data: self
                .cfg
                .enable_return_data
                .then(|| interp.return_data.buffer().clone()),
            storage,
            refund: self.refund.at(interp.gas.refunded()),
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
        if let (Some(_), Some(k)) = (self.current, top(0)) {
            if let Some(l) = self.logs.last_mut() {
                l.storage = Some(BTreeMap::from([(B256::from(k), B256::ZERO)]));
            }
        }
    }

    fn step_end(
        &mut self,
        interp: &mut revm::interpreter::Interpreter<EthInterpreter>,
        _: &mut CTX,
    ) {
        use revm::interpreter::interpreter_types::StackTr;
        let Some(l) = self.logs.last_mut() else {
            return;
        };
        l.gas_cost = l.gas.saturating_sub(
            interp
                .gas
                .remaining()
                .saturating_add(interp.gas.reservoir()),
        );
        if let Some(a) = self.current.take() {
            let key = l.storage.as_ref().and_then(|m| m.keys().next().copied());
            let value = StackTr::data(&interp.stack).last().copied();
            if let (Some(k), Some(v)) = (key, value) {
                let m = self.storage.entry(a).or_default();
                m.insert(k, B256::from(v));
                self.bytes = self.bytes.saturating_add(m.len() * 64);
                l.storage = Some(m.clone());
            }
        }
    }

    fn call(&mut self, _: &mut CTX, _: &mut CallInputs) -> Option<CallOutcome> {
        self.depth += 1;
        self.refund.enter();
        None
    }

    fn call_end(&mut self, _: &mut CTX, _: &CallInputs, o: &mut CallOutcome) {
        self.fault(o.result.result);
        self.depth = self.depth.saturating_sub(1);
        self.refund.exit();
    }

    fn create(&mut self, _: &mut CTX, _: &mut CreateInputs) -> Option<CreateOutcome> {
        self.depth += 1;
        self.refund.enter();
        None
    }

    fn create_end(&mut self, _: &mut CTX, _: &CreateInputs, o: &mut CreateOutcome) {
        self.fault(o.result.result);
        self.depth = self.depth.saturating_sub(1);
        self.refund.exit();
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
#[derive(Debug, Default)]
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
    last_step: Option<(u8, usize)>,
    /// Bytes of the frames, inputs, outputs and logs kept so far (see [`MAX_TRACE_BYTES`]).
    bytes: usize,
    /// The byte limit was reached: a frame with the error `trace limit` marks where, and no later
    /// frame, log or self-destruct is kept.
    pub(crate) cut: bool,
}

impl CallTracer {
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
        let mut f = self.done.take()?;
        f.gas = gas_limit;
        f.gas_used = gas_used;
        Some(f)
    }

    /// Whether the next frame's input is still kept.
    fn keeps(&self) -> bool {
        !self.cut && self.bytes <= MAX_TRACE_BYTES
    }

    fn enter(&mut self, mut f: Frame) {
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
    fn exit(&mut self, r: InstructionResult, output: &Bytes, gas_left: u64, created: bool) {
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
                f.error = Some(crate::call::halt_text_at(&h, self.last_step));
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
fn clear_logs(f: &mut Frame) {
    f.logs.clear();
    for c in &mut f.calls {
        clear_logs(c);
    }
}

fn call_kind(s: CallScheme) -> &'static str {
    match s {
        CallScheme::Call => "CALL",
        CallScheme::CallCode => "CALLCODE",
        CallScheme::DelegateCall => "DELEGATECALL",
        CallScheme::StaticCall => "STATICCALL",
    }
}

impl<CTX: ContextTr> Inspector<CTX, EthInterpreter> for CallTracer {
    fn step(&mut self, interp: &mut revm::interpreter::Interpreter<EthInterpreter>, _: &mut CTX) {
        use revm::interpreter::interpreter_types::{Jumps, StackTr};
        self.last_step = Some((interp.bytecode.opcode(), StackTr::len(&interp.stack)));
    }

    fn call(&mut self, context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        // geth `OnEnter(typ, from, to, input, gas, value)`: `to` is the code address
        // (`evm.DelegateCall(…, addr, …)`), no value for STATICCALL.
        let value = (inputs.scheme != CallScheme::StaticCall).then(|| inputs.value.get());
        self.enter(Frame {
            kind: call_kind(inputs.scheme),
            from: inputs.caller,
            to: Some(inputs.bytecode_address),
            value,
            gas: inputs.gas_limit,
            // a cut trace copies no more call data out of memory
            input: if self.keeps() {
                inputs.input.bytes(context)
            } else {
                Bytes::new()
            },
            ..Frame::default()
        });
        None
    }

    fn call_end(&mut self, _: &mut CTX, _: &CallInputs, outcome: &mut CallOutcome) {
        let r = &outcome.result;
        self.exit(r.result, &r.output, r.gas.remaining(), false);
    }

    fn create(&mut self, _: &mut CTX, inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        let kind = match inputs.scheme() {
            CreateScheme::Create2 { .. } => "CREATE2",
            _ => "CREATE",
        };
        self.enter(Frame {
            kind,
            from: inputs.caller(),
            value: Some(inputs.value()),
            gas: inputs.gas_limit(),
            input: inputs.init_code().clone(),
            ..Frame::default()
        });
        None
    }

    fn create_end(&mut self, _: &mut CTX, _: &CreateInputs, outcome: &mut CreateOutcome) {
        if self.skipped == 0 {
            if let Some(f) = self.stack.last_mut() {
                f.to = outcome.address;
            }
        }
        let r = &outcome.result;
        self.exit(r.result, &r.output, r.gas.remaining(), true);
    }

    fn log(&mut self, _: &mut CTX, log: Log) {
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
        _ if info.code_hash != revm::primitives::KECCAK_EMPTY && !info.code_hash.is_zero() => {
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
    erc: crate::erc7562::Erc7562,
    console: crate::console::ConsoleTrace,
    keccak: BTreeMap<B256, Bytes>,
    depth: usize,
    live: Option<LiveAttach>,
}

struct LiveAttach {
    hook: Rc<RefCell<dyn LiveHooks>>,
    err: Option<String>,
    pending: Option<StepLog>,
    last: Option<StepLog>,
    depth: u64,
    steps: u64,
    budget: u64,
    deadline: Option<std::time::Instant>,
    refund: TxRefund,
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
            Some(TraceKind::Erc7562(cfg)) => crate::erc7562::Erc7562::new(cfg),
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
        }
    }

    /// Attach a live hook (JavaScript or other). The inspector fires `step`/`enter`/`exit`/`fault`.
    pub fn with_live(
        mut self,
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<std::time::Instant>,
    ) -> Self {
        self.live = Some(LiveAttach {
            hook,
            err: None,
            pending: None,
            last: None,
            depth: 0,
            steps: 0,
            budget,
            deadline,
            refund: TxRefund::default(),
        });
        self
    }

    pub fn live_error(&self) -> Option<&str> {
        self.live.as_ref().and_then(|l| l.err.as_deref())
    }

    fn live_ok(&mut self) -> bool {
        self.live.as_ref().is_some_and(|l| l.err.is_none())
    }

    fn live_fail(&mut self, e: String) {
        if let Some(l) = self.live.as_mut() {
            if l.err.is_none() {
                l.err = Some(e);
            }
        }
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
            TraceKind::Erc7562(_) => self.erc.finish(gas_limit, gas_used).map(TxTrace::Erc7562),
            TraceKind::Prestate { .. } => None,
        }
    }
}

impl TxTracer {
    /// KECCAK256 (0x20): record `memory[offset..offset+size]` under its hash. geth reads the memory
    /// before the step, so bytes past the current memory are zero.
    fn keccak_step(&mut self, interp: &revm::interpreter::Interpreter<EthInterpreter>) {
        use revm::interpreter::interpreter_types::{Jumps, MemoryTr};
        if interp.bytecode.opcode() != 0x20 {
            return;
        }
        let (Ok(off), Ok(len)) = (interp.stack.peek(0), interp.stack.peek(1)) else {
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
        let size = interp.memory.size();
        if off < size {
            let n = len.min(size - off);
            data[..n].copy_from_slice(&interp.memory.slice(off..off + n));
        }
        self.keccak
            .insert(alloy_primitives::keccak256(&data), data.into());
    }

    fn live_step_begin<CTX: ContextTr>(
        &mut self,
        interp: &revm::interpreter::Interpreter<EthInterpreter>,
        c: &CTX,
    ) {
        if !self.live_ok() {
            return;
        }
        let Some(l) = self.live.as_mut() else {
            return;
        };
        if l.deadline.is_some_and(|d| std::time::Instant::now() > d) {
            l.err = Some("JS tracer timed out".to_owned());
            return;
        }
        l.steps = l.steps.saturating_add(1);
        if l.steps > l.budget {
            l.err = Some("JS tracer step budget exceeded".to_owned());
            return;
        }
        l.pending = Some(live::capture_step(interp, c, l.depth.max(1)));
    }

    fn live_step_end<CTX: ContextTr>(
        &mut self,
        interp: &revm::interpreter::Interpreter<EthInterpreter>,
        c: &mut CTX,
    ) {
        if !self.live_ok() {
            return;
        }
        let Some(l) = self.live.as_mut() else {
            return;
        };
        let Some(mut log) = l.pending.take() else {
            return;
        };
        log.cost = log.gas.saturating_sub(live::remaining_gas(interp));
        log.refund = l.refund.at(interp.gas.refunded());
        l.last = Some(log.clone());
        let hook = l.hook.clone();
        let mut db = live::db_from_ctx(c);
        let step_err = hook.borrow_mut().step(&log, &mut db).err();
        if let Some(e) = step_err {
            self.live_fail(e);
        }
    }

    fn live_enter(&mut self, frame: live::EnterFrame) {
        if !self.live_ok() {
            return;
        }
        let Some(l) = self.live.as_mut() else {
            return;
        };
        l.depth = l.depth.saturating_add(1);
        if !l.hook.borrow().has_enter() {
            return;
        }
        let hook = l.hook.clone();
        let enter_err = hook.borrow_mut().enter(&frame).err();
        if let Some(e) = enter_err {
            self.live_fail(e);
        }
    }

    fn live_exit<CTX: ContextTr>(
        &mut self,
        c: &mut CTX,
        gas_used: u64,
        output: Bytes,
        result: InstructionResult,
    ) {
        if !self.live_ok() {
            return;
        }
        let err = live::result_error(result);
        if let Some(e) = err.as_ref() {
            let hook_and_log = self.live.as_mut().and_then(|l| {
                l.last.clone().map(|mut log| {
                    log.error = Some(e.clone());
                    (l.hook.clone(), log)
                })
            });
            if let Some((hook, log)) = hook_and_log {
                let mut db = live::db_from_ctx(c);
                let fault_err = hook.borrow_mut().fault(&log, &mut db).err();
                if let Some(e) = fault_err {
                    self.live_fail(e);
                }
            }
        }
        if !self.live_ok() {
            if let Some(l) = self.live.as_mut() {
                l.depth = l.depth.saturating_sub(1);
            }
            return;
        }
        let Some((hook, has_enter)) = self.live.as_mut().map(|l| {
            l.depth = l.depth.saturating_sub(1);
            let hook = l.hook.clone();
            let has_enter = hook.borrow().has_enter();
            (hook, has_enter)
        }) else {
            return;
        };
        if has_enter {
            let frame = live::ExitFrame {
                gas_used,
                output,
                error: err,
            };
            let exit_err = hook.borrow_mut().exit(&frame).err();
            if let Some(e) = exit_err {
                self.live_fail(e);
            }
        }
    }

    /// Run `result(ctx, db)` on the hook and store the JSON on `outcome`.
    pub fn live_finish<CTX: ContextTr>(
        &mut self,
        ctx: &mut CTX,
        mut outcome: LiveTxOutcome,
    ) -> Result<LiveTxOutcome, String> {
        if let Some(e) = self.live_error() {
            return Err(e.to_owned());
        }
        let Some(l) = self.live.as_ref() else {
            return Ok(outcome);
        };
        let hook = l.hook.clone();
        let mut db = live::db_from_ctx(ctx);
        let v = hook.borrow_mut().finish(&outcome, &mut db)?;
        outcome.result = v;
        l.hook.borrow_mut().reset()?;
        if let Some(l) = self.live.as_mut() {
            l.pending = None;
            l.last = None;
            l.depth = 0;
        }
        Ok(outcome)
    }
}

impl<CTX: ContextTr<Journal: revm::context_interface::JournalTr<State = EvmState>>>
    Inspector<CTX, EthInterpreter> for TxTracer
{
    fn step(&mut self, interp: &mut revm::interpreter::Interpreter<EthInterpreter>, c: &mut CTX) {
        match self.kind {
            Some(TraceKind::Struct(_)) => self.steps.step(interp, c),
            Some(TraceKind::Call { .. }) => self.call.step(interp, c),
            Some(TraceKind::Opcodes) => self.ops.step(interp, c),
            Some(TraceKind::Keccak) => self.keccak_step(interp),
            Some(TraceKind::Erc7562(_)) => self.erc.step(interp, c),
            _ => {}
        }
        self.live_step_begin(interp, c);
    }

    fn step_end(
        &mut self,
        interp: &mut revm::interpreter::Interpreter<EthInterpreter>,
        c: &mut CTX,
    ) {
        match self.kind {
            Some(TraceKind::Struct(_)) => self.steps.step_end(interp, c),
            Some(TraceKind::Opcodes) => self.ops.step_end(interp, c),
            _ => {}
        }
        self.live_step_end(interp, c);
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
        if let Some(l) = self.live.as_mut() {
            l.refund.enter();
            let frame = live::enter_call(c, i);
            self.live_enter(frame);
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
            l.refund.exit();
            let r = &o.result;
            let used = i.gas_limit.saturating_sub(r.gas.remaining());
            self.live_exit(c, used, r.output.clone(), r.result);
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
        if let Some(l) = self.live.as_mut() {
            l.refund.enter();
            self.live_enter(live::enter_create(i));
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
            l.refund.exit();
            let r = &o.result;
            let used = i.gas_limit().saturating_sub(r.gas.remaining());
            self.live_exit(c, used, r.output.clone(), r.result);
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
