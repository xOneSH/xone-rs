//! Tracer hooks in engine-neutral terms. A tracer implements [`Tracer`]: it sees each opcode step
//! as a [`Step`], each call or create frame as an [`Enter`] and an [`Exit`], and each log and
//! self-destruct; it never names the engine's interpreter. revm runs a tracer through [`Hooked`]
//! (an `Inspector`), evm2 through its own inspector adapter, and a tracer that is part of a larger
//! revm inspector is called with [`Step::of`]. The accessors are inlined reads of the interpreter,
//! so a hooked tracer costs what the inspector it replaces cost.

use alloy_primitives::{Address, Bytes, Log, U256};
use revm::interpreter::interpreter::EthInterpreter;
use revm::{
    context_interface::{ContextTr, JournalTr},
    interpreter::{
        interpreter_types::{InputsTr, Jumps, LoopControl, StackTr},
        CallInputs, CallOutcome, CallScheme, CreateInputs, CreateOutcome, InstructionResult,
        Interpreter,
    },
    state::EvmState,
    Inspector,
};

/// One opcode step, borrowed from the engine for the length of a hook call.
pub struct Step<'a> {
    v: View<'a>,
    peeked: Peeked,
}

/// What a step's op names in the state, read without loading, warming or journaling anything, so
/// a traced run spends the gas of an untraced one (geth's tracers read `StateDB.GetCode` and
/// `GetState` the same way). The adapter fills it only for a tracer with [`Tracer::reads_state`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Peeked {
    /// EXTCODESIZE, EXTCODEHASH, EXTCODECOPY (stack item 0) and CALL, CALLCODE, DELEGATECALL,
    /// STATICCALL (stack item 1): the account the op names and the size of its code now.
    pub code: Option<(Address, usize)>,
    /// SLOAD: the value now of the slot it reads, in the storage of [`Step::target`].
    pub slot: Option<U256>,
}

impl Peeked {
    /// Whether `op` names state that [`Peeked`] reads; most do not, and skip the reads.
    #[inline]
    pub(crate) fn names_state(op: u8) -> bool {
        use revm::bytecode::opcode;
        matches!(
            op,
            opcode::EXTCODESIZE
                | opcode::EXTCODEHASH
                | opcode::EXTCODECOPY
                | opcode::CALL
                | opcode::CALLCODE
                | opcode::DELEGATECALL
                | opcode::STATICCALL
                | opcode::SLOAD
        )
    }

    /// What `op` names, given the stack (`peek`), the running account and the two state reads.
    #[inline]
    pub(crate) fn of(
        op: u8,
        peek: impl Fn(usize) -> Option<U256>,
        target: Address,
        code_len: impl FnOnce(Address) -> usize,
        slot: impl FnOnce(Address, U256) -> U256,
    ) -> Self {
        use revm::bytecode::opcode;
        let named = match op {
            opcode::EXTCODESIZE | opcode::EXTCODEHASH | opcode::EXTCODECOPY => peek(0),
            opcode::CALL | opcode::CALLCODE | opcode::DELEGATECALL | opcode::STATICCALL => peek(1),
            _ => None,
        };
        Self {
            code: named.map(|v| {
                let a = Address::from_word(v.into());
                (a, code_len(a))
            }),
            slot: (op == opcode::SLOAD)
                .then(|| peek(0))
                .flatten()
                .map(|k| slot(target, k)),
        }
    }
}

enum View<'a> {
    Revm(&'a Interpreter<EthInterpreter>),
    #[cfg(feature = "evm2-backend")]
    Evm2(&'a dyn Evm2View),
}

/// What a [`Step`] reads of an evm2 interpreter (implemented in the evm2 engine).
#[cfg(feature = "evm2-backend")]
pub(crate) trait Evm2View {
    fn op(&self) -> u8;
    fn pc(&self) -> usize;
    fn gas_left(&self) -> u64;
    fn regular_gas_left(&self) -> u64;
    fn stack_len(&self) -> usize;
    fn peek(&self, n: usize) -> Option<U256>;
    fn stack_vec(&self) -> Vec<U256>;
    fn target(&self) -> Address;
    fn imm(&self) -> u8;
    fn memory(&self) -> &[u8];
    fn return_data(&self) -> Bytes;
    fn refund(&self) -> i64;
    fn halted(&self) -> bool;
}

impl<'a> Step<'a> {
    /// The revm adapter: the step revm's interpreter is at.
    #[inline]
    pub fn of(interp: &'a Interpreter<EthInterpreter>) -> Self {
        Self {
            v: View::Revm(interp),
            peeked: Peeked::default(),
        }
    }

    /// This step with the state its op names (see [`Peeked`]).
    #[inline]
    pub fn with_peeked(self, peeked: Peeked) -> Self {
        Self { peeked, ..self }
    }

    /// The state the op names, read without touching it; empty unless the tracer asked for it
    /// with [`Tracer::reads_state`] (and in `step_end`).
    #[inline]
    pub fn peeked(&self) -> Peeked {
        self.peeked
    }

    #[cfg(feature = "evm2-backend")]
    #[inline]
    pub(crate) fn of_evm2(interp: &'a dyn Evm2View) -> Self {
        Self {
            v: View::Evm2(interp),
            peeked: Peeked::default(),
        }
    }

    /// The opcode about to run (in `step`) or that ran (in `step_end`, the next one).
    #[inline]
    pub fn op(&self) -> u8 {
        match self.v {
            View::Revm(i) => i.bytecode.opcode(),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.op(),
        }
    }

    /// The program counter of the opcode.
    #[inline]
    pub fn pc(&self) -> usize {
        match self.v {
            View::Revm(i) => i.bytecode.pc(),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.pc(),
        }
    }

    /// Gas left in the frame, the EIP-8037 state-gas reservoir included.
    #[inline]
    pub fn gas_left(&self) -> u64 {
        match self.v {
            View::Revm(i) => i.gas.remaining().saturating_add(i.gas.reservoir()),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.gas_left(),
        }
    }

    /// Gas left in the frame for regular (not EIP-8037 state) costs.
    #[inline]
    pub fn regular_gas_left(&self) -> u64 {
        match self.v {
            View::Revm(i) => i.gas.remaining(),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.regular_gas_left(),
        }
    }

    /// The stack depth.
    #[inline]
    pub fn stack_len(&self) -> usize {
        match self.v {
            View::Revm(i) => StackTr::len(&i.stack),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.stack_len(),
        }
    }

    /// The stack word `n` from the top, if the stack is that deep.
    #[inline]
    pub fn peek(&self, n: usize) -> Option<U256> {
        match self.v {
            View::Revm(i) => i.stack.peek(n).ok(),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.peek(n),
        }
    }

    /// A copy of the stack, bottom first.
    pub fn stack_vec(&self) -> Vec<U256> {
        match self.v {
            View::Revm(i) => StackTr::data(&i.stack).to_vec(),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.stack_vec(),
        }
    }

    /// The byte after the opcode (the immediate of an EIP-8024 DUPN, SWAPN or EXCHANGE), 0 past
    /// the end of the code (geth reads a missing immediate as 0).
    pub fn imm(&self) -> u8 {
        match self.v {
            View::Revm(i) => i
                .bytecode
                .original_byte_slice()
                .get(i.bytecode.pc() + 1)
                .copied()
                .unwrap_or(0),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.imm(),
        }
    }

    /// `f` of the frame's memory as it is before the op runs (not yet expanded for it).
    pub fn with_memory<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        match self.v {
            View::Revm(i) => f(&i.memory.context_memory()),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => f(i.memory()),
        }
    }

    /// The return data of the frame's latest call.
    pub fn return_data(&self) -> Bytes {
        match self.v {
            View::Revm(i) => {
                use revm::interpreter::interpreter_types::ReturnData;
                i.return_data.buffer().clone()
            }
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.return_data(),
        }
    }

    /// The frame's refund counter (a child frame starts at zero; its refund joins the parent's
    /// only when it succeeds).
    pub fn refund(&self) -> i64 {
        match self.v {
            View::Revm(i) => i.gas.refunded(),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.refund(),
        }
    }

    /// In `step_end`: the op halted its frame (an exceptional stop, not STOP, RETURN or REVERT).
    pub fn halted(&self) -> bool {
        match self.v {
            View::Revm(i) => i
                .bytecode
                .action
                .as_ref()
                .and_then(|a| a.instruction_result())
                .is_some_and(|r| r.is_halt()),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.halted(),
        }
    }

    /// Whether the frame has code to run. revm steps the padding STOP of an empty init code; geth
    /// and evm2 run no step there, so the neutral hooks skip it.
    pub fn runs_code(&self) -> bool {
        match self.v {
            View::Revm(i) => {
                !revm::interpreter::interpreter_types::LegacyBytecode::bytecode_slice(&i.bytecode)
                    .is_empty()
            }
            #[cfg(feature = "evm2-backend")]
            View::Evm2(_) => true,
        }
    }

    /// Whether `step_end` of a call or create op comes once the op settled: after the child frame
    /// returned its gas (evm2), rather than when the op handed the gas over (revm, before the
    /// child runs; the gas of a refused call comes back later).
    pub fn settles_calls(&self) -> bool {
        match self.v {
            View::Revm(_) => false,
            #[cfg(feature = "evm2-backend")]
            View::Evm2(_) => true,
        }
    }

    /// The account whose code runs (its storage is the one SLOAD and SSTORE use).
    #[inline]
    pub fn target(&self) -> Address {
        match self.v {
            View::Revm(i) => i.input.target_address(),
            #[cfg(feature = "evm2-backend")]
            View::Evm2(i) => i.target(),
        }
    }
}

/// The kind of a frame (geth's call types).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
    Create,
    Create2,
}

impl CallKind {
    /// geth's name of the frame type: `CALL`, `CREATE2`, ...
    pub const fn name(self) -> &'static str {
        match self {
            Self::Call => "CALL",
            Self::CallCode => "CALLCODE",
            Self::DelegateCall => "DELEGATECALL",
            Self::StaticCall => "STATICCALL",
            Self::Create => "CREATE",
            Self::Create2 => "CREATE2",
        }
    }

    pub const fn is_create(self) -> bool {
        matches!(self, Self::Create | Self::Create2)
    }
}

/// A frame starts: the transaction's top call or create, or one its code made.
#[derive(Debug, Clone, Copy)]
pub struct Enter<'a> {
    pub kind: CallKind,
    pub from: Address,
    /// The address the call names (geth `OnEnter`'s `to`: the code address for DELEGATECALL and
    /// CALLCODE); for a create, the address it creates at (it holds code only if
    /// [`Exit::created`] names it).
    pub to: Address,
    /// The value sent, or for DELEGATECALL the value of the calling frame. Zero for STATICCALL.
    pub value: U256,
    /// Gas given to the frame.
    pub gas: u64,
    /// Call data, or the init code of a create.
    pub input: &'a Bytes,
    /// The EIP-8037 state-gas reservoir the frame starts with, after the op took its own state
    /// gas, when the engine knows it at entry (evm2's message); `None` on revm, whose child's first
    /// step tells. evm2 gives a refused call's or a failed create's state gas back inside the op,
    /// so only this shows what the op took.
    pub reservoir: Option<u64>,
    /// The calling frame's regular gas left at entry, the op's own gas (and for a call the gas
    /// it forwards) already taken, when the engine knows it then (evm2); `None` on revm.
    pub parent_regular: Option<u64>,
}

/// A frame ends.
#[derive(Debug, Clone, Copy)]
pub struct Exit<'a> {
    pub kind: CallKind,
    /// How it ended, in revm's terms (evm2's stops map onto them one to one).
    pub result: InstructionResult,
    pub output: &'a Bytes,
    /// Gas the frame did not use.
    pub gas_left: u64,
    /// A create that succeeded: the new contract.
    pub created: Option<Address>,
}

/// A tracer. Every hook defaults to doing nothing.
pub trait Tracer {
    /// Whether the tracer uses [`Tracer::enter`] and [`Tracer::exit`]. A step-only tracer sets it
    /// false, so that no call data is copied out of the engine for it.
    const FRAMES: bool = true;
    /// Whether the tracer reads [`Step::peeked`] in [`Tracer::step`]. Off by default, so that no
    /// other tracer pays for the reads; asked at each step, so a tracer of several kinds can say.
    #[inline]
    fn reads_state(&self) -> bool {
        false
    }
    /// Whether the tracer reads the state through [`Tracer::with_db`]. Off by default, so that no
    /// other tracer pays for lending the state; asked after each hook.
    #[inline]
    fn reads_db(&self) -> bool {
        false
    }
    /// After [`Tracer::step_end`], [`Tracer::enter`] and [`Tracer::exit`], when
    /// [`Tracer::reads_db`]: the state as it is then, read without loading, warming or journaling
    /// anything (geth's JS tracer `db`). A hook of its own because evm2 lends its state only once
    /// the step's borrow of the interpreter has ended.
    fn with_db(&mut self, _db: &mut dyn PeekDb) {}
    /// Asked before each opcode: true stops the run (geth `evm.Cancel`). The adapter halts the
    /// frame out of gas before the op runs (revm) or takes all its gas so the op fails its gas
    /// check (evm2), and every frame after it the same way; the caller drops the result.
    #[inline]
    fn stops(&self) -> bool {
        false
    }
    /// A copy of the tracer as it is now, put back in its place if the run it is about to see is
    /// dropped (evm2's wide-balance guard hands the transaction to revm, which then traces it).
    /// With a copy, evm2 runs a traced transaction once; without one (the default, for a tracer
    /// whose hooks cannot be taken back, such as a live hook), evm2 decides on an untraced run and
    /// runs a kept transaction again with the tracer.
    fn checkpoint(&self) -> Option<Self>
    where
        Self: Sized,
    {
        None
    }
    /// Before an opcode runs.
    fn step(&mut self, _s: &Step<'_>) {}
    /// After it ran.
    fn step_end(&mut self, _s: &Step<'_>) {}
    /// A frame starts (before its first step).
    fn enter(&mut self, _f: &Enter<'_>) {}
    /// A frame ended.
    fn exit(&mut self, _f: &Exit<'_>) {}
    /// A log was emitted (it may still be dropped by a revert).
    fn log(&mut self, _l: &Log) {}
    /// `contract` self-destructed, sending `value` to `target`.
    fn selfdestruct(&mut self, _contract: Address, _target: Address, _value: U256) {}
}

impl<T: Tracer> Tracer for &mut T {
    const FRAMES: bool = T::FRAMES;
    #[inline]
    fn reads_state(&self) -> bool {
        (**self).reads_state()
    }
    #[inline]
    fn reads_db(&self) -> bool {
        (**self).reads_db()
    }
    #[inline]
    fn stops(&self) -> bool {
        (**self).stops()
    }
    #[inline]
    fn with_db(&mut self, db: &mut dyn PeekDb) {
        (**self).with_db(db)
    }
    #[inline]
    fn step(&mut self, s: &Step<'_>) {
        (**self).step(s)
    }
    #[inline]
    fn step_end(&mut self, s: &Step<'_>) {
        (**self).step_end(s)
    }
    #[inline]
    fn enter(&mut self, f: &Enter<'_>) {
        (**self).enter(f)
    }
    #[inline]
    fn exit(&mut self, f: &Exit<'_>) {
        (**self).exit(f)
    }
    #[inline]
    fn log(&mut self, l: &Log) {
        (**self).log(l)
    }
    #[inline]
    fn selfdestruct(&mut self, c: Address, t: Address, v: U256) {
        (**self).selfdestruct(c, t, v)
    }
}

/// Two tracers on one run (geth `muxTracer`), each given every hook in turn.
impl<A: Tracer, B: Tracer> Tracer for (A, B) {
    const FRAMES: bool = A::FRAMES || B::FRAMES;
    #[inline]
    fn reads_state(&self) -> bool {
        self.0.reads_state() || self.1.reads_state()
    }
    #[inline]
    fn reads_db(&self) -> bool {
        self.0.reads_db() || self.1.reads_db()
    }
    #[inline]
    fn stops(&self) -> bool {
        self.0.stops() || self.1.stops()
    }
    fn with_db(&mut self, db: &mut dyn PeekDb) {
        if self.0.reads_db() {
            self.0.with_db(db);
        }
        if self.1.reads_db() {
            self.1.with_db(db);
        }
    }
    #[inline]
    fn step(&mut self, s: &Step<'_>) {
        self.0.step(s);
        self.1.step(s);
    }
    #[inline]
    fn step_end(&mut self, s: &Step<'_>) {
        self.0.step_end(s);
        self.1.step_end(s);
    }
    fn enter(&mut self, f: &Enter<'_>) {
        self.0.enter(f);
        self.1.enter(f);
    }
    fn exit(&mut self, f: &Exit<'_>) {
        self.0.exit(f);
        self.1.exit(f);
    }
    fn log(&mut self, l: &Log) {
        self.0.log(l);
        self.1.log(l);
    }
    fn selfdestruct(&mut self, c: Address, t: Address, v: U256) {
        self.0.selfdestruct(c, t, v);
        self.1.selfdestruct(c, t, v);
    }
}

/// A [`Tracer`] run as revm's inspector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hooked<T>(pub T, pub HookState);

impl<T> Hooked<T> {
    pub fn new(t: T) -> Self {
        Self(t, HookState::default())
    }
}

/// The SELFDESTRUCT a revm step is about to run. geth reports every SELFDESTRUCT that runs, with
/// the balance the contract held (`OnEnter(SELFDESTRUCT, contract, beneficiary, nil, 0,
/// balance)`), as evm2 does. revm's `selfdestruct` hook fires only when the journal records a
/// destruction or a transfer, so not for a contract that names itself after Cancun, and with the
/// journal's amount; the adapter reads both at the step instead and drops revm's hook.
///
/// It also records whether revm entered a frame: from Amsterdam a transaction whose runtime
/// charges (EIP-2780 recipient, EIP-7702 authorizations) run out of gas enters none on revm,
/// while geth (`haltTopFrame`) and evm2 report a top frame that halted out of gas.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookState {
    selfdestruct: Option<(Address, Address, U256)>,
    /// A frame was entered.
    pub entered: bool,
}

/// The revm contexts whose journal state can be read: all of them in this crate.
pub trait ReadState: ContextTr<Journal: JournalTr<State = EvmState>> {}
impl<C: ContextTr<Journal: JournalTr<State = EvmState>>> ReadState for C {}

impl HookState {
    /// revm's `step`: note a SELFDESTRUCT, its beneficiary and the contract's balance.
    #[inline]
    pub fn step<CTX: ReadState>(&mut self, interp: &Interpreter<EthInterpreter>, ctx: &CTX) {
        self.selfdestruct = None;
        if interp.bytecode.opcode() != 0xff {
            return;
        }
        let Ok(b) = interp.stack.peek(0) else {
            return;
        };
        let contract = interp.input.target_address();
        let value = ctx
            .journal_ref()
            .evm_state()
            .get(&contract)
            .map_or(U256::ZERO, |a| a.info.balance);
        self.selfdestruct = Some((contract, Address::from_word(b.into()), value));
    }

    /// revm's `step_end`: the SELFDESTRUCT noted at the step, if it ran.
    #[inline]
    pub fn step_end<T: Tracer>(&mut self, interp: &mut Interpreter<EthInterpreter>, t: &mut T) {
        let Some((c, b, v)) = self.selfdestruct.take() else {
            return;
        };
        if interp.bytecode.instruction_result() == Some(InstructionResult::SelfDestruct) {
            t.selfdestruct(c, b, v);
        }
    }
}

/// Gas-neutral reads of the state a hook runs on, as geth's tracers read `StateDB` (the JS
/// tracer's `db`, the ERC-7562 tracer's code sizes and slots): nothing is loaded, warmed or
/// journaled, so a traced run spends the gas of an untraced one.
pub trait PeekDb {
    fn balance(&mut self, a: Address) -> U256;
    fn nonce(&mut self, a: Address) -> u64;
    /// The code as deployed (an EIP-7702 designator as its 23 bytes).
    fn code(&mut self, a: Address) -> Bytes;
    fn storage(&mut self, a: Address, slot: U256) -> U256;
    /// Not empty by the EIP-161 definition.
    fn exists(&mut self, a: Address) -> bool;
}

impl<P: PeekDb + ?Sized> PeekDb for &mut P {
    fn balance(&mut self, a: Address) -> U256 {
        (**self).balance(a)
    }
    fn nonce(&mut self, a: Address) -> u64 {
        (**self).nonce(a)
    }
    fn code(&mut self, a: Address) -> Bytes {
        (**self).code(a)
    }
    fn storage(&mut self, a: Address, k: U256) -> U256 {
        (**self).storage(a, k)
    }
    fn exists(&mut self, a: Address) -> bool {
        (**self).exists(a)
    }
}

/// [`PeekDb`] on revm: the journal's accounts and slots, else the database, with nothing loaded
/// into the journal.
pub struct RevmPeek<'a, DB> {
    db: &'a mut DB,
    state: &'a EvmState,
}

impl<'a, DB: revm::Database> RevmPeek<'a, DB> {
    /// Over the database and the state of a journal (`JournalTr::db_and_state_mut`).
    pub fn new(db: &'a mut DB, state: &'a EvmState) -> Self {
        Self { db, state }
    }

    fn info(&mut self, a: Address) -> Option<revm::state::AccountInfo> {
        match self.state.get(&a) {
            Some(acct) => Some(acct.info.clone()),
            None => self.db.basic(a).ok().flatten(),
        }
    }
}

impl<DB: revm::Database> PeekDb for RevmPeek<'_, DB> {
    fn balance(&mut self, a: Address) -> U256 {
        self.info(a).map_or(U256::ZERO, |i| i.balance)
    }

    fn nonce(&mut self, a: Address) -> u64 {
        self.info(a).map_or(0, |i| i.nonce)
    }

    fn code(&mut self, a: Address) -> Bytes {
        use revm::primitives::KECCAK_EMPTY;
        let Some(info) = self.info(a) else {
            return Bytes::new();
        };
        match info.code {
            Some(c) => c.original_bytes(),
            None if info.code_hash == KECCAK_EMPTY || info.code_hash.is_zero() => Bytes::new(),
            None => self
                .db
                .code_by_hash(info.code_hash)
                .map_or_else(|_| Bytes::new(), |c| c.original_bytes()),
        }
    }

    fn storage(&mut self, a: Address, k: U256) -> U256 {
        match self.state.get(&a) {
            Some(acct) => match acct.storage.get(&k) {
                Some(s) => s.present_value,
                None if acct.is_created() => U256::ZERO,
                None => self.db.storage(a, k).unwrap_or(U256::ZERO),
            },
            None => self.db.storage(a, k).unwrap_or(U256::ZERO),
        }
    }

    fn exists(&mut self, a: Address) -> bool {
        self.info(a).is_some_and(|i| !i.is_empty())
    }
}

/// [`Peeked`] on revm, through [`RevmPeek`].
pub fn peek_revm<CTX: ReadState>(interp: &Interpreter<EthInterpreter>, ctx: &mut CTX) -> Peeked {
    let op = interp.bytecode.opcode();
    if !Peeked::names_state(op) {
        return Peeked::default();
    }
    let (db, st) = ctx.journal_mut().db_and_state_mut();
    let db = std::cell::RefCell::new(RevmPeek::new(db, st));
    Peeked::of(
        op,
        |n| interp.stack.peek(n).ok(),
        interp.input.target_address(),
        |a| db.borrow_mut().code(a).len(),
        |a, k| db.borrow_mut().storage(a, k),
    )
}

/// The revm frame kind of a call.
pub fn call_kind(s: CallScheme) -> CallKind {
    match s {
        CallScheme::Call => CallKind::Call,
        CallScheme::CallCode => CallKind::CallCode,
        CallScheme::DelegateCall => CallKind::DelegateCall,
        CallScheme::StaticCall => CallKind::StaticCall,
    }
}

impl<T: Tracer> Hooked<T> {
    /// revm's `call` hook in neutral terms.
    pub fn call<CTX: ContextTr>(&mut self, ctx: &CTX, i: &CallInputs) {
        if T::FRAMES {
            let input = i.input.bytes(ctx);
            let kind = call_kind(i.scheme);
            self.0.enter(&Enter {
                kind,
                // geth `OnEnter(DELEGATECALL, caller.Address(), …)`: the contract that runs the op,
                // where revm's inputs carry the frame's msg.sender
                from: if i.scheme == CallScheme::DelegateCall {
                    i.target_address
                } else {
                    i.caller
                },
                to: i.bytecode_address,
                value: if kind == CallKind::StaticCall {
                    U256::ZERO
                } else {
                    i.value.get()
                },
                gas: i.gas_limit,
                input: &input,
                reservoir: None,
                parent_regular: None,
            });
        }
    }

    /// revm's `call_end` hook in neutral terms.
    pub fn call_end(&mut self, i: &CallInputs, o: &CallOutcome) {
        if T::FRAMES {
            let r = &o.result;
            self.0.exit(&Exit {
                kind: call_kind(i.scheme),
                result: r.result,
                output: &r.output,
                gas_left: gas_left(r),
                created: None,
            });
        }
    }

    /// revm's `create` hook in neutral terms.
    pub fn create<CTX: ReadState>(&mut self, ctx: &CTX, i: &CreateInputs) {
        if T::FRAMES {
            // geth `OnEnter(CREATE, from, to: the new address)`: the creator's nonce before the
            // create bumps it
            let nonce = ctx
                .journal_ref()
                .evm_state()
                .get(&i.caller())
                .map_or(0, |a| a.info.nonce);
            self.0.enter(&Enter {
                kind: create_kind(i),
                from: i.caller(),
                to: i.created_address(nonce),
                value: i.value(),
                gas: i.gas_limit(),
                input: i.init_code(),
                reservoir: None,
                parent_regular: None,
            });
        }
    }

    /// revm's `create_end` hook in neutral terms.
    pub fn create_end(&mut self, i: &CreateInputs, o: &CreateOutcome) {
        if T::FRAMES {
            let r = &o.result;
            // revm ends a create whose creator's nonce is at its limit with Return and no address,
            // gas returned; geth (`ErrNonceUintOverflow`) and evm2 name the halt
            let result = match (r.result, o.address) {
                (InstructionResult::Return, None) => InstructionResult::NonceOverflow,
                (x, _) => x,
            };
            self.0.exit(&Exit {
                kind: create_kind(i),
                result,
                output: &r.output,
                gas_left: gas_left(r),
                created: o.address.filter(|_| r.result.is_ok()),
            });
        }
    }
}

impl<T: Tracer> Hooked<T> {
    /// [`Tracer::with_db`] over revm's journal and database, for a tracer that reads them.
    #[inline]
    fn lend_db<CTX: ReadState>(&mut self, ctx: &mut CTX) {
        if self.0.reads_db() {
            let (db, state) = ctx.journal_mut().db_and_state_mut();
            self.0.with_db(&mut RevmPeek::new(db, state));
        }
    }
}

/// Gas a frame hands back. A frame that reverts also returns the state gas it spilled into its
/// regular gas (EIP-8037 LIFO refill, geth `OnExit` gas left); revm credits it only when the
/// parent settles the child, after the inspector's `call_end`, so it is applied here.
fn gas_left(r: &revm::interpreter::InterpreterResult) -> u64 {
    if r.result.is_revert() {
        let mut g = r.gas;
        g.rollback_state_gas();
        g.remaining()
    } else {
        r.gas.remaining()
    }
}

fn create_kind(i: &CreateInputs) -> CallKind {
    match i.scheme() {
        revm::context_interface::CreateScheme::Create2 { .. } => CallKind::Create2,
        _ => CallKind::Create,
    }
}

impl<CTX: ReadState, T: Tracer> Inspector<CTX, EthInterpreter> for Hooked<T> {
    #[inline]
    fn step(&mut self, interp: &mut Interpreter<EthInterpreter>, ctx: &mut CTX) {
        if self.0.stops() {
            interp.halt(InstructionResult::OutOfGas);
            return;
        }
        let mut s = Step::of(interp);
        if !s.runs_code() {
            return;
        }
        if T::FRAMES {
            self.1.step(interp, ctx);
        }
        if self.0.reads_state() {
            s = s.with_peeked(peek_revm(interp, ctx));
        }
        self.0.step(&s);
    }

    #[inline]
    fn step_end(&mut self, interp: &mut Interpreter<EthInterpreter>, ctx: &mut CTX) {
        if !Step::of(interp).runs_code() {
            return;
        }
        if T::FRAMES {
            self.1.step_end(interp, &mut self.0);
        }
        self.0.step_end(&Step::of(interp));
        self.lend_db(ctx);
    }

    fn call(&mut self, ctx: &mut CTX, i: &mut CallInputs) -> Option<CallOutcome> {
        self.1.entered = true;
        Hooked::call(self, ctx, i);
        self.lend_db(ctx);
        None
    }

    fn call_end(&mut self, ctx: &mut CTX, i: &CallInputs, o: &mut CallOutcome) {
        Hooked::call_end(self, i, o);
        self.lend_db(ctx);
    }

    fn create(&mut self, ctx: &mut CTX, i: &mut CreateInputs) -> Option<CreateOutcome> {
        self.1.entered = true;
        Hooked::create(self, ctx, i);
        self.lend_db(ctx);
        None
    }

    fn create_end(&mut self, ctx: &mut CTX, i: &CreateInputs, o: &mut CreateOutcome) {
        Hooked::create_end(self, i, o);
        self.lend_db(ctx);
    }

    fn log(&mut self, _: &mut CTX, log: Log) {
        self.0.log(&log);
    }

    // reported from the step (see [`HookState`])
    fn selfdestruct(&mut self, _: Address, _: Address, _: U256) {}
}
