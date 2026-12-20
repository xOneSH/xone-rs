//! Live step hooks for tracers that must see each opcode as it runs (JavaScript tracers).
//!
//! The types here have no JavaScript engine. `xone-rpc` no longer implements [`LiveHooks`]
//! (the JS tracer was removed).

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::Value;
use xone_evm::backend::{
    context_interface::result::HaltReason,
    interpreter::{InstructionResult, SuccessOrHalt},
};

use crate::call::halt_text_at;
use crate::trace::{entry_cost, live_gas_used, op_name, settled_cost, Settle, TxRefund};
use xone_evm::hooks::{CallKind, Enter, Exit, PeekDb, Step, Tracer};

/// State reads as geth's JS `db` object exposes them (`StateDB` getters: they warm nothing).
pub trait LiveDb {
    fn balance(&mut self, address: Address) -> U256;
    fn nonce(&mut self, address: Address) -> u64;
    fn code(&mut self, address: Address) -> Bytes;
    fn state(&mut self, address: Address, slot: B256) -> B256;
    fn exists(&mut self, address: Address) -> bool;
}

/// [`LiveDb`] over an engine's gas-neutral reads ([`PeekDb`]). A journal load would warm the
/// account or slot, so a later access would cost less than in the untraced run and in geth.
pub struct PeekLive<P>(pub P);

impl<P: PeekDb> LiveDb for PeekLive<P> {
    fn balance(&mut self, address: Address) -> U256 {
        self.0.balance(address)
    }

    fn nonce(&mut self, address: Address) -> u64 {
        self.0.nonce(address)
    }

    fn code(&mut self, address: Address) -> Bytes {
        self.0.code(address)
    }

    fn state(&mut self, address: Address, slot: B256) -> B256 {
        B256::from(self.0.storage(address, U256::from_be_bytes(slot.0)))
    }

    fn exists(&mut self, address: Address) -> bool {
        self.0.exists(address)
    }
}

/// One pre-opcode snapshot for geth's JS `log` object.
#[derive(Debug, Clone, Default)]
pub struct StepLog {
    pub pc: u64,
    pub op: u8,
    pub gas: u64,
    pub cost: u64,
    /// From 1 at the top call, as geth's tracer depth.
    pub depth: u64,
    pub refund: u64,
    /// Top of the stack last; `peek(0)` is the last element.
    pub stack: Vec<U256>,
    pub memory: Bytes,
    pub caller: Address,
    pub address: Address,
    pub value: U256,
    pub input: Bytes,
    pub error: Option<String>,
}

impl StepLog {
    pub fn op_name(&self) -> String {
        op_name(self.op)
    }
}

/// geth `OnEnter` frame.
#[derive(Debug, Clone, Default)]
pub struct EnterFrame {
    pub typ: &'static str,
    pub from: Address,
    pub to: Option<Address>,
    pub input: Bytes,
    pub gas: u64,
    pub value: U256,
}

/// geth `OnExit` frame.
#[derive(Debug, Clone, Default)]
pub struct ExitFrame {
    pub gas_used: u64,
    pub output: Bytes,
    pub error: Option<String>,
}

/// Transaction context passed to JS `result(ctx, db)`.
#[derive(Debug, Clone, Default)]
pub struct LiveTxOutcome {
    pub typ: &'static str,
    pub from: Address,
    pub to: Option<Address>,
    pub input: Bytes,
    pub gas: u64,
    pub gas_used: u64,
    pub gas_price: U256,
    pub value: U256,
    pub block: u64,
    pub output: Bytes,
    pub error: Option<String>,
    pub intrinsic_gas: u64,
    pub block_hash: B256,
    pub tx_index: usize,
    pub tx_hash: B256,
    pub coinbase: Address,
    /// Filled by [`LiveHooks::finish`].
    pub result: Value,
}

/// Callbacks of a live tracer (geth `step` / `fault` / `enter` / `exit` / `result`).
pub trait LiveHooks {
    fn step(&mut self, log: &StepLog, db: &mut dyn LiveDb) -> Result<(), String> {
        let _ = (log, db);
        Ok(())
    }

    fn fault(&mut self, log: &StepLog, db: &mut dyn LiveDb) -> Result<(), String> {
        let _ = (log, db);
        Ok(())
    }

    fn enter(&mut self, frame: &EnterFrame) -> Result<(), String> {
        let _ = frame;
        Ok(())
    }

    fn exit(&mut self, frame: &ExitFrame) -> Result<(), String> {
        let _ = frame;
        Ok(())
    }

    /// When false, enter/exit are not called (geth only hooks them when the object defines them).
    fn has_enter(&self) -> bool {
        false
    }

    fn finish(&mut self, outcome: &LiveTxOutcome, db: &mut dyn LiveDb) -> Result<Value, String> {
        let _ = (outcome, db);
        Ok(Value::Null)
    }

    /// Re-arm the tracer before the next transaction of a block (a fresh JS object).
    fn reset(&mut self) -> Result<(), String> {
        Ok(())
    }
}

pub fn result_error(r: InstructionResult) -> Option<String> {
    match SuccessOrHalt::<HaltReason>::from(r) {
        SuccessOrHalt::Success(_) => None,
        SuccessOrHalt::Revert => Some("execution reverted".to_owned()),
        SuccessOrHalt::Halt(h) => Some(halt_text_at(&h, None)),
        SuccessOrHalt::FatalExternalError => Some("fatal".to_owned()),
        _ => Some("execution failed".to_owned()),
    }
}

/// What a frame's steps report of it (geth's `contract` object).
#[derive(Debug, Clone)]
struct LiveFrame {
    caller: Address,
    value: U256,
    input: Bytes,
    /// The gas it was given.
    gas: u64,
}

/// A hook call held until the engine lends its state ([`Tracer::with_db`]).
#[derive(Debug)]
enum LiveEv {
    Step(StepLog),
    Fault(StepLog),
    Enter(EnterFrame),
    Exit(ExitFrame),
}

/// A [`LiveHooks`] tracer on the neutral hooks, so on either engine: geth's `step`, `fault`,
/// `enter` and `exit` in geth's order, each `step` and `fault` with the state as it is after the
/// op ran, read gas-neutrally.
pub struct LiveTracer {
    hook: Rc<RefCell<dyn LiveHooks>>,
    pub(crate) err: Option<String>,
    steps: u64,
    budget: u64,
    deadline: Option<std::time::Instant>,
    frames: Vec<LiveFrame>,
    /// Per open frame (by depth), its step in progress and whether it was fired already (evm2
    /// ends a call or create step after the child ran, so it fires at the child's entry).
    open: Vec<Option<(StepLog, bool)>>,
    /// A step that halted its frame, held until the frame's exit says why.
    halted: Option<StepLog>,
    /// A CREATE/CREATE2 step held back until the child's gas is known (revm, whose step ends
    /// before the child starts, with the child's gas already taken).
    deferred: Option<StepLog>,
    /// The latest step fired, for the `fault` of a REVERT.
    last: Option<StepLog>,
    settle: Settle,
    refund: TxRefund,
    /// revm's static gas per opcode for the spec of the run and the CREATE cost: geth's `cost`
    /// of a step that fails a stack or gas check before it runs.
    table: Option<([u16; 256], u64)>,
    settles: bool,
    queue: Vec<LiveEv>,
    /// The latest step, for the text of a halt that names it.
    last_step: Option<crate::call::HaltStep>,
    /// How the top frame ended.
    top: Option<InstructionResult>,
}

impl fmt::Debug for LiveTracer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveTracer")
            .field("err", &self.err)
            .finish_non_exhaustive()
    }
}

/// The halts geth reports on the step itself, before the op ran: a stack or gas check failed, so
/// `step` gets the error with the op's static cost and no `fault` follows.
fn fails_before_op(r: InstructionResult) -> bool {
    matches!(
        r,
        InstructionResult::StackUnderflow
            | InstructionResult::StackOverflow
            | InstructionResult::OutOfGas
            | InstructionResult::MemoryOOG
            | InstructionResult::MemoryLimitOOG
            | InstructionResult::InvalidOperandOOG
            | InstructionResult::ReentrancySentryOOG
            // geth `gasCreateEip3860`: a dynamic-gas error, so a step error too
            | InstructionResult::CreateInitCodeSizeLimit
    )
}

impl LiveTracer {
    pub fn new(
        hook: Rc<RefCell<dyn LiveHooks>>,
        budget: u64,
        deadline: Option<std::time::Instant>,
    ) -> Self {
        Self {
            hook,
            err: None,
            steps: 0,
            budget,
            deadline,
            frames: Vec::new(),
            open: Vec::new(),
            halted: None,
            deferred: None,
            last: None,
            settle: Settle::default(),
            refund: TxRefund::default(),
            table: None,
            settles: false,
            queue: Vec::new(),
            last_step: None,
            top: None,
        }
    }

    /// The static gas and CREATE cost of the run's rules, for a step that fails before it runs.
    pub fn set_rules(&mut self, rules: &xone_evm::spec::XdcRules) {
        let table = xone_evm::backend::interpreter::instructions::gas_table_spec(rules.spec_id);
        self.set_costs(table, xone_evm::gas::gas_params(rules).create_cost());
    }

    /// [`LiveTracer::set_rules`] from the engine's own static gas table and CREATE cost.
    pub fn set_costs(&mut self, table: [u16; 256], create: u64) {
        self.table.get_or_insert((table, create));
    }

    pub fn has_spec(&self) -> bool {
        self.table.is_some()
    }

    /// How the top frame ended, when it halted, and the latest step then (for the halt's text).
    pub fn top_halt(&self) -> Option<(InstructionResult, Option<crate::call::HaltStep>)> {
        self.top
            .filter(|r| r.is_halt())
            .map(|r| (r, self.last_step))
    }

    /// The error that stopped the tracer (a hook's, the step budget's or the deadline's).
    pub fn live_error(&self) -> Option<&str> {
        self.err.as_deref()
    }

    fn fire(&mut self, log: StepLog) {
        self.last = Some(log.clone());
        self.queue.push(LiveEv::Step(log));
    }

    /// Fire a held-back CREATE step, less the gas forwarded to the child.
    fn flush_create(&mut self, forwarded: u64) {
        if let Some(mut log) = self.deferred.take() {
            log.cost = log.cost.saturating_sub(forwarded);
            self.fire(log);
        }
    }

    /// Run the held hook calls with `db`.
    fn drain(&mut self, db: &mut dyn PeekDb) {
        let hook = self.hook.clone();
        for ev in std::mem::take(&mut self.queue) {
            if self.err.is_some() {
                return;
            }
            let mut h = hook.borrow_mut();
            let r = match &ev {
                LiveEv::Step(l) => h.step(l, &mut PeekLive(&mut *db)),
                LiveEv::Fault(l) => h.fault(l, &mut PeekLive(&mut *db)),
                LiveEv::Enter(f) => h.enter(f),
                LiveEv::Exit(f) => h.exit(f),
            };
            if let Err(e) = r {
                self.err = Some(e);
            }
        }
    }

    /// Run `result(ctx, db)` with `db` (the state after the transaction), store the JSON on
    /// `outcome` and re-arm for the next transaction.
    pub fn finish(
        &mut self,
        db: &mut dyn PeekDb,
        mut outcome: LiveTxOutcome,
    ) -> Result<LiveTxOutcome, String> {
        self.drain(db);
        if let Some(e) = self.err.as_ref() {
            return Err(e.clone());
        }
        let hook = self.hook.clone();
        outcome.result = hook
            .borrow_mut()
            .finish(&outcome, &mut PeekLive(&mut *db))?;
        hook.borrow_mut().reset()?;
        self.frames.clear();
        self.open.clear();
        self.halted = None;
        self.deferred = None;
        self.last = None;
        self.settle.clear();
        self.refund = TxRefund::default();
        self.last_step = None;
        self.top = None;
        Ok(outcome)
    }
}

impl Tracer for LiveTracer {
    fn reads_db(&self) -> bool {
        !self.queue.is_empty()
    }

    fn with_db(&mut self, db: &mut dyn PeekDb) {
        self.drain(db);
    }

    fn step(&mut self, s: &Step<'_>) {
        if self.err.is_some() || !s.runs_code() {
            return;
        }
        // the CREATE ran no child: nothing was forwarded
        self.flush_create(0);
        if self.deadline.is_some_and(|d| std::time::Instant::now() > d) {
            self.err = Some("JS tracer timed out".to_owned());
            return;
        }
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.budget {
            self.err = Some("JS tracer step budget exceeded".to_owned());
            return;
        }
        self.settles = s.settles_calls();
        self.last_step = Some(crate::call::halt_step(s));
        let d = self.frames.len();
        self.settle.step(d, 0, s);
        let (caller, value, input) = self.frames.last().map_or_else(
            || (Address::ZERO, U256::ZERO, Bytes::new()),
            |f| (f.caller, f.value, f.input.clone()),
        );
        let log = StepLog {
            pc: u64::try_from(s.pc()).unwrap_or(u64::MAX),
            op: s.op(),
            gas: s.gas_left(),
            cost: 0,
            depth: u64::try_from(d.max(1)).unwrap_or(u64::MAX),
            refund: 0,
            stack: s.stack_vec(),
            memory: s.with_memory(Bytes::copy_from_slice),
            caller,
            address: s.target(),
            value,
            input,
            error: None,
        };
        if self.open.len() <= d {
            self.open.resize(d.saturating_add(1), None);
        }
        if let Some(o) = self.open.get_mut(d) {
            *o = Some((log, false));
        }
    }

    fn step_end(&mut self, s: &Step<'_>) {
        if self.err.is_some() || !s.runs_code() {
            return;
        }
        let d = self.frames.len();
        let Some((mut log, fired)) = self.open.get_mut(d).and_then(Option::take) else {
            return;
        };
        if fired {
            return;
        }
        log.cost = log.gas.saturating_sub(s.gas_left());
        log.refund = self.refund.at(s.refund());
        if s.halted() {
            self.halted = Some(log);
            return;
        }
        // evm2: a call refused without a frame or a create that failed before one
        if let Some(c) = s
            .settles_calls()
            .then(|| self.settle.get(d))
            .flatten()
            .and_then(|o| settled_cost(log.op, o, s))
        {
            log.cost = c;
        }
        // revm: the gas after a CREATE step has lost the child's share, which geth's cost does
        // not include; the child's entry tells it
        if !s.settles_calls() && matches!(log.op, 0xf0 | 0xf5) {
            self.deferred = Some(log);
            return;
        }
        self.fire(log);
    }

    fn enter(&mut self, e: &Enter<'_>) {
        if self.err.is_some() {
            return;
        }
        let d = self.frames.len();
        self.settle.enter(d, e);
        if self.settles {
            let o = self.settle.get(d);
            let pending = self
                .open
                .get_mut(d)
                .and_then(Option::as_mut)
                .filter(|(_, fired)| !fired);
            if let Some((log, fired)) = pending {
                if let Some(c) = o.and_then(|o| entry_cost(log.op, o)) {
                    log.cost = c;
                    log.refund = self.refund.current();
                    *fired = true;
                    let log = log.clone();
                    self.fire(log);
                }
            }
        } else {
            self.flush_create(if e.kind.is_create() { e.gas } else { 0 });
        }
        self.refund.enter();
        let parent = self.frames.last();
        let (caller, value) = match (e.kind, parent) {
            // a DELEGATECALL runs for the calling frame's sender, with its value
            (CallKind::DelegateCall, Some(p)) => (p.caller, p.value),
            _ => (e.from, e.value),
        };
        self.frames.push(LiveFrame {
            caller,
            value,
            // geth's contract of a create has the init code as its code and no input
            input: if e.kind.is_create() {
                Bytes::new()
            } else {
                e.input.clone()
            },
            gas: e.gas,
        });
        if self.hook.borrow().has_enter() {
            self.queue.push(LiveEv::Enter(EnterFrame {
                typ: e.kind.name(),
                from: e.from,
                to: (!e.kind.is_create()).then_some(e.to),
                input: e.input.clone(),
                gas: e.gas,
                value: e.value,
            }));
        }
    }

    fn exit(&mut self, x: &Exit<'_>) {
        if self.err.is_some() {
            return;
        }
        self.flush_create(0);
        let depth = u64::try_from(self.frames.len()).unwrap_or(u64::MAX);
        let error = result_error(x.result);
        // geth calls `fault` from the interpreter loop only: for the frame's own last step, not
        // for a frame that ran no opcode, nor a failure outside an op (CREATE code deposit)
        if let Some(mut log) = self.halted.take().filter(|l| l.depth == depth) {
            if fails_before_op(x.result) {
                if let Some((table, create)) = self.table {
                    log.cost = if matches!(log.op, 0xf0 | 0xf5) {
                        create
                    } else {
                        u64::from(table[usize::from(log.op)])
                    };
                }
                log.error = error.clone();
                self.fire(log);
            } else {
                self.fire(log.clone());
                log.error = error.clone();
                self.queue.push(LiveEv::Fault(log));
            }
        } else if x.result.is_revert() {
            if let Some(mut log) = self
                .last
                .clone()
                .filter(|l| l.depth == depth && l.op == 0xfd)
            {
                log.error = error.clone();
                self.queue.push(LiveEv::Fault(log));
            }
        }
        let gas = self.frames.pop().map_or(0, |f| f.gas);
        let d = self.frames.len();
        if d == 0 {
            self.top = Some(x.result);
        }
        self.open.truncate(d.saturating_add(1));
        self.refund.exit();
        self.settle.exit(d, x.gas_left);
        if self.hook.borrow().has_enter() {
            self.queue.push(LiveEv::Exit(ExitFrame {
                gas_used: live_gas_used(gas, x.gas_left, x.result),
                output: x.output.clone(),
                error,
            }));
        }
    }
}
