//! geth `erc7562Tracer` (`eth/tracers/native/erc7562.go`): the `callTracer` frame tree, and per
//! frame the opcodes used, the storage slots accessed, the `EXTCODE*` accesses, the sizes of the
//! contracts called and the keccak preimages (ERC-7562 validation rules for ERC-4337 bundlers).
//!
//! The tree is a [`CallTracer`] run (same frames, same errors, same logs); this tracer adds an
//! [`Extra`] per frame, in the order the frames are entered, and joins both in [`Erc7562::finish`].
//! It reads state without touching the journal, so the traced run keeps its gas (a journal
//! `sload` would warm the slot before the opcode charges for it).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, Bytes, Log, B256, U256};
use revm::{
    bytecode::opcode,
    context_interface::{result::HaltReason, ContextTr, JournalTr},
    inspector::Inspector,
    interpreter::{
        interpreter::EthInterpreter, interpreter_types::InputsTr, interpreter_types::MemoryTr,
        CallInputs, CallOutcome, CreateInputs, CreateOutcome, InstructionResult, SuccessOrHalt,
    },
    primitives::KECCAK_EMPTY,
    state::EvmState,
    Database,
};

use crate::trace::{CallTracer, Frame};

/// geth `erc7562TracerConfig`. `stackTopItemsSize` is accepted and unused: geth reads only the
/// top item of the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Erc7562Config {
    pub with_log: bool,
    /// The opcodes that `usedOpcodes` leaves out, one bit per opcode byte.
    pub ignored: [u64; 4],
}

impl Default for Erc7562Config {
    fn default() -> Self {
        Self::with_ignored(false, None)
    }
}

impl Erc7562Config {
    /// `ignored`: the `ignoredOpcodes` list; `None` is geth `defaultIgnoredOpcodes` (PUSH0..SWAP16,
    /// POP, ADD, SUB, MUL, DIV, EQ, LT, GT, SLT, SGT, SHL, SHR, AND, OR, NOT, ISZERO).
    pub fn with_ignored(with_log: bool, ignored: Option<&[u8]>) -> Self {
        let mut c = Self {
            with_log,
            ignored: [0; 4],
        };
        match ignored {
            Some(l) => l.iter().for_each(|o| c.ignore(*o)),
            None => {
                (opcode::PUSH0..=opcode::SWAP16).for_each(|o| c.ignore(o));
                for o in [
                    opcode::POP,
                    opcode::ADD,
                    opcode::SUB,
                    opcode::MUL,
                    opcode::DIV,
                    opcode::EQ,
                    opcode::LT,
                    opcode::GT,
                    opcode::SLT,
                    opcode::SGT,
                    opcode::SHL,
                    opcode::SHR,
                    opcode::AND,
                    opcode::OR,
                    opcode::NOT,
                    opcode::ISZERO,
                ] {
                    c.ignore(o);
                }
            }
        }
        c
    }

    fn ignore(&mut self, op: u8) {
        if let Some(w) = self.ignored.get_mut(usize::from(op >> 6)) {
            *w |= 1 << (op & 63);
        }
    }

    pub fn ignores(&self, op: u8) -> bool {
        self.ignored
            .get(usize::from(op >> 6))
            .is_some_and(|w| w >> (op & 63) & 1 == 1)
    }
}

/// What the tracer adds to one frame.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extra {
    /// `accessedSlots.reads`: the value a slot had at its first `SLOAD`, unless the frame wrote it
    /// first.
    pub reads: BTreeMap<B256, B256>,
    pub writes: BTreeMap<B256, u64>,
    pub transient_reads: BTreeMap<B256, u64>,
    pub transient_writes: BTreeMap<B256, u64>,
    /// `extCodeAccessInfo`, in order.
    pub ext_code: Vec<Address>,
    /// `usedOpcodes`: opcode byte to count.
    pub used: BTreeMap<u8, u64>,
    /// `contractSize`: per address, the code size and the opcode that first reached it.
    pub sizes: BTreeMap<Address, (usize, u8)>,
    pub out_of_gas: bool,
}

/// One frame of the result: the `callTracer` frame (its `calls` empty) and the extras.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Erc7562Frame {
    pub call: Frame,
    pub extra: Extra,
    /// The preimages of every `KECCAK256` of the transaction, sorted, on the root frame only.
    pub keccak: Vec<Bytes>,
    pub calls: Vec<Erc7562Frame>,
}

#[derive(Debug, Default)]
pub struct Erc7562 {
    cfg: Erc7562Config,
    call: CallTracer,
    /// One per frame entered (a `SELFDESTRUCT` too), in order.
    all: Vec<Extra>,
    /// Indexes into `all` of the open frames.
    open: Vec<usize>,
    /// geth `lastOpWithStack`: the previous opcode of the transaction and its top stack item.
    last: Option<(u8, Option<U256>)>,
    keccak: BTreeSet<Vec<u8>>,
}

fn is_ext(op: u8) -> bool {
    matches!(
        op,
        opcode::EXTCODEHASH | opcode::EXTCODESIZE | opcode::EXTCODECOPY
    )
}

fn is_call(op: u8) -> bool {
    matches!(
        op,
        opcode::CALL | opcode::CALLCODE | opcode::DELEGATECALL | opcode::STATICCALL
    )
}

fn low64(v: U256) -> u64 {
    v.as_limbs()[0]
}

/// geth `internal.GetMemoryCopyPadded`: `size` bytes of `mem` from `off`, zero-padded past its end;
/// `None` for a negative argument or a padding over 1 MiB.
fn memory_copy_padded(mem: &[u8], off: u64, size: u64) -> Option<Vec<u8>> {
    let (off, size) = (i64::try_from(off).ok()?, i64::try_from(size).ok()?);
    let len = i64::try_from(mem.len()).ok()?;
    let end = off.checked_add(size)?;
    let at = |i: i64| usize::try_from(i).ok();
    if end < len {
        return Some(mem.get(at(off)?..at(end)?)?.to_vec());
    }
    if end - len > 1024 * 1024 {
        return None;
    }
    let mut out = vec![0u8; at(size)?];
    if len > off {
        let have = mem.get(at(off)?..)?;
        out.get_mut(..have.len())?.copy_from_slice(have);
    }
    Some(out)
}

type Ctx<C> = <C as ContextTr>::Journal;

/// The value of `slot` now, as geth `StateDB.GetState` sees it; the journal is not touched.
fn peek_slot<C: ContextTr<Journal: JournalTr<State = EvmState>>>(
    c: &mut C,
    a: Address,
    slot: U256,
) -> B256 {
    let j: &mut Ctx<C> = c.journal_mut();
    let (db, st) = j.db_and_state_mut();
    let v = match st.get(&a) {
        Some(acct) => match acct.storage.get(&slot) {
            Some(s) => s.present_value,
            None if acct.is_created() => U256::ZERO,
            None => db.storage(a, slot).unwrap_or(U256::ZERO),
        },
        None => db.storage(a, slot).unwrap_or(U256::ZERO),
    };
    B256::from(v)
}

/// The size of the code of `a` now (geth `len(StateDB.GetCode(a))`); the journal is not touched.
fn peek_code_len<C: ContextTr<Journal: JournalTr<State = EvmState>>>(
    c: &mut C,
    a: Address,
) -> usize {
    let j: &mut Ctx<C> = c.journal_mut();
    let (db, st) = j.db_and_state_mut();
    let info = match st.get(&a) {
        Some(acct) => Some(acct.info.clone()),
        None => db.basic(a).ok().flatten(),
    };
    let Some(info) = info else {
        return 0;
    };
    match info.code {
        Some(c) => c.original_bytes().len(),
        None if info.code_hash == KECCAK_EMPTY || info.code_hash.is_zero() => 0,
        None => db
            .code_by_hash(info.code_hash)
            .map_or(0, |c| c.original_bytes().len()),
    }
}

impl Erc7562 {
    pub fn new(cfg: Erc7562Config) -> Self {
        Self {
            cfg,
            call: CallTracer::new(false, cfg.with_log),
            ..Self::default()
        }
    }

    /// The result of the transaction just run (the top frame carries the gas limit and the gas used);
    /// resets the tracer.
    pub fn finish(&mut self, gas_limit: u64, gas_used: u64) -> Option<Erc7562Frame> {
        let root = self.call.finish(gas_limit, gas_used)?;
        let mut extras = std::mem::take(&mut self.all).into_iter();
        let mut out = build(root, &mut extras)?;
        // geth `GetResult`: the set of preimages, sorted
        out.keccak = std::mem::take(&mut self.keccak)
            .into_iter()
            .map(Bytes::from)
            .collect();
        self.open.clear();
        self.last = None;
        Some(out)
    }

    /// A frame after the call tracer's cut has no extras (its index points past `all`).
    fn enter(&mut self) {
        self.open.push(self.all.len());
        if !self.call.cut {
            self.all.push(Extra::default());
        }
    }

    fn exit(&mut self, r: InstructionResult) {
        let Some(i) = self.open.pop() else {
            return;
        };
        // geth `OnExit`: the top frame (depth 0) never sets `outOfGas`
        let oog = matches!(
            SuccessOrHalt::<HaltReason>::from(r),
            SuccessOrHalt::Halt(HaltReason::OutOfGas(_))
        );
        if let (true, false, Some(e)) = (oog, self.open.is_empty(), self.all.get_mut(i)) {
            e.out_of_gas = true;
        }
    }
}

/// The frames and the extras in the same (pre-)order.
fn build(mut f: Frame, extras: &mut std::vec::IntoIter<Extra>) -> Option<Erc7562Frame> {
    let extra = extras.next()?;
    let kids = std::mem::take(&mut f.calls);
    let calls = kids
        .into_iter()
        .map(|k| build(k, extras))
        .collect::<Option<Vec<_>>>()?;
    Some(Erc7562Frame {
        call: f,
        extra,
        keccak: Vec::new(),
        calls,
    })
}

impl<CTX: ContextTr<Journal: JournalTr<State = EvmState>>> Inspector<CTX, EthInterpreter>
    for Erc7562
{
    /// geth `OnOpcode`, in its order.
    fn step(&mut self, interp: &mut revm::interpreter::Interpreter<EthInterpreter>, c: &mut CTX) {
        use revm::interpreter::interpreter_types::Jumps;
        Inspector::<CTX, EthInterpreter>::step(&mut self.call, interp, c);
        let op = interp.bytecode.opcode();
        let peek = |n: usize| interp.stack.peek(n).ok();
        let top = peek(0);
        if matches!(op, opcode::REVERT | opcode::RETURN) {
            self.last = None;
        }
        let Some(cur) = self.open.last().copied() else {
            return;
        };
        let last = self.last;
        let cfg = self.cfg;
        let mut size = None;
        // handleAccessedContractSize [OP-041]
        if is_ext(op) || is_call(op) {
            if let Some(v) = peek(usize::from(!is_ext(op))) {
                let a = Address::from_word(B256::from(v));
                if self.all.get(cur).is_some_and(|e| !e.sizes.contains_key(&a)) {
                    size = Some((a, peek_code_len(c, a)));
                }
            }
        }
        let slot_value = (op == opcode::SLOAD)
            .then_some(top)
            .flatten()
            .map(|k| peek_slot(c, interp.input.target_address(), k));
        let Some(e) = self.all.get_mut(cur) else {
            return;
        };
        // handleExtOpcodes [OP-051]
        if let Some((l, Some(l_top))) = last {
            if is_ext(l) && !(l == opcode::EXTCODESIZE && op == opcode::ISZERO) {
                e.ext_code.push(Address::from_word(B256::from(l_top)));
            }
        }
        if let Some((a, n)) = size {
            e.sizes.insert(a, (n, op));
        }
        // handleGasObserved [OP-012]
        if matches!(last, Some((opcode::GAS, _))) && !is_call(op) {
            *e.used.entry(opcode::GAS).or_default() += 1;
        }
        // storeUsedOpcode
        if op != opcode::GAS && !cfg.ignores(op) {
            *e.used.entry(op).or_default() += 1;
        }
        // handleStorageAccess
        if let Some(k) = top.map(B256::from) {
            match op {
                opcode::SLOAD => {
                    if let (false, false, Some(v)) = (
                        e.reads.contains_key(&k),
                        e.writes.contains_key(&k),
                        slot_value,
                    ) {
                        e.reads.insert(k, v);
                    }
                }
                opcode::SSTORE => *e.writes.entry(k).or_default() += 1,
                opcode::TLOAD => *e.transient_reads.entry(k).or_default() += 1,
                opcode::TSTORE => *e.transient_writes.entry(k).or_default() += 1,
                _ => {}
            }
        }
        // storeKeccak
        if let (opcode::KECCAK256, Some(off), Some(len)) = (op, top, peek(1)) {
            let n = interp.memory.size();
            let mem = interp.memory.slice(0..n);
            if let Some(p) = memory_copy_padded(&mem, low64(off), low64(len)) {
                self.keccak.insert(p);
            }
        }
        self.last = Some((op, top));
    }

    fn call(&mut self, c: &mut CTX, i: &mut CallInputs) -> Option<CallOutcome> {
        self.enter();
        Inspector::<CTX, EthInterpreter>::call(&mut self.call, c, i)
    }

    fn call_end(&mut self, c: &mut CTX, i: &CallInputs, o: &mut CallOutcome) {
        self.exit(o.result.result);
        Inspector::<CTX, EthInterpreter>::call_end(&mut self.call, c, i, o);
    }

    fn create(&mut self, c: &mut CTX, i: &mut CreateInputs) -> Option<CreateOutcome> {
        self.enter();
        Inspector::<CTX, EthInterpreter>::create(&mut self.call, c, i)
    }

    fn create_end(&mut self, c: &mut CTX, i: &CreateInputs, o: &mut CreateOutcome) {
        self.exit(o.result.result);
        Inspector::<CTX, EthInterpreter>::create_end(&mut self.call, c, i, o);
    }

    fn log(&mut self, c: &mut CTX, log: Log) {
        Inspector::<CTX, EthInterpreter>::log(&mut self.call, c, log);
    }

    /// geth `OnEnter(SELFDESTRUCT, …)` then `OnExit`: a frame with nothing in it.
    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if !self.call.cut {
            self.all.push(Extra::default());
        }
        Inspector::<CTX, EthInterpreter>::selfdestruct(&mut self.call, contract, target, value);
    }
}
