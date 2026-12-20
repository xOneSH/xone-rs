//! geth `erc7562Tracer` (`eth/tracers/native/erc7562.go`): the `callTracer` frame tree, and per
//! frame the opcodes used, the storage slots accessed, the `EXTCODE*` accesses, the sizes of the
//! contracts called and the keccak preimages (ERC-7562 validation rules for ERC-4337 bundlers).
//!
//! The tree is a [`CallTracer`] run (same frames, same errors, same logs); this tracer adds an
//! [`Extra`] per frame, in the order the frames are entered, and joins both in [`Erc7562::finish`].
//! It runs on the neutral hooks, so on evm2 as on revm, and reads state through
//! [`Step::peeked`], which touches nothing, so the traced run keeps its gas (a journal `sload`
//! would warm the slot before the opcode charges for it).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, Bytes, Log, B256, U256};
use xone_evm::backend::{
    bytecode::opcode,
    context_interface::result::HaltReason,
    interpreter::{InstructionResult, SuccessOrHalt},
};
use xone_evm::hooks::{Enter, Exit, Step, Tracer};

use crate::trace::{CallTracer, Frame, MAX_TRACE_BYTES};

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

#[derive(Debug, Clone, Default)]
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
    /// Bytes the preimages and the slot maps hold (see [`MAX_TRACE_BYTES`]); 64 per new slot.
    bytes: usize,
    /// The byte limit stopped the recording: the root frame gets the error `trace limit`.
    capped: bool,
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

/// Count one slot access; a new slot costs 64 bytes and is not kept once the budget is full.
fn bump(m: &mut BTreeMap<B256, u64>, k: B256, full: bool, added: &mut usize) {
    if let Some(n) = m.get_mut(&k) {
        *n += 1;
    } else if !full {
        m.insert(k, 1);
        *added += 64;
    }
}

impl Erc7562 {
    /// The block holds `n` more logs (a transaction this tracer did not watch).
    pub(crate) fn skip_logs(&mut self, n: usize) {
        self.call.skip_logs(n);
    }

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
        if std::mem::take(&mut self.capped) && out.call.error.is_none() {
            out.call.error = Some("trace limit".to_owned());
        }
        self.bytes = 0;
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

/// geth `OnOpcode`, `OnEnter`, `OnExit` and `OnLog`, on the neutral hooks (so on both engines).
impl Tracer for Erc7562 {
    fn reads_state(&self) -> bool {
        true
    }

    fn step(&mut self, s: &Step<'_>) {
        Tracer::step(&mut self.call, s);
        let op = s.op();
        let top = s.peek(0);
        if matches!(op, opcode::REVERT | opcode::RETURN) {
            self.last = None;
        }
        let Some(cur) = self.open.last().copied() else {
            return;
        };
        let last = self.last;
        let cfg = self.cfg;
        let peeked = s.peeked();
        let full = self.bytes >= MAX_TRACE_BYTES;
        let mut added = 0usize;
        let Some(e) = self.all.get_mut(cur) else {
            return;
        };
        // handleExtOpcodes [OP-051]
        if let Some((l, Some(l_top))) = last {
            if is_ext(l) && !(l == opcode::EXTCODESIZE && op == opcode::ISZERO) {
                e.ext_code.push(Address::from_word(B256::from(l_top)));
            }
        }
        // handleAccessedContractSize [OP-041]: the first op of the frame that reached the account
        if let Some((a, n)) = peeked.code {
            e.sizes.entry(a).or_insert((n, op));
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
                        peeked.slot,
                    ) {
                        if !full {
                            e.reads.insert(k, B256::from(v));
                            added += 64;
                        }
                    }
                }
                opcode::SSTORE => bump(&mut e.writes, k, full, &mut added),
                opcode::TLOAD => bump(&mut e.transient_reads, k, full, &mut added),
                opcode::TSTORE => bump(&mut e.transient_writes, k, full, &mut added),
                _ => {}
            }
        }
        self.bytes = self.bytes.saturating_add(added);
        self.capped |= full
            && matches!(
                op,
                opcode::SLOAD | opcode::SSTORE | opcode::TLOAD | opcode::TSTORE | opcode::KECCAK256
            );
        // storeKeccak
        if let (opcode::KECCAK256, false, Some(off), Some(len)) = (op, full, top, s.peek(1)) {
            if let Some(p) = s.with_memory(|mem| memory_copy_padded(mem, low64(off), low64(len))) {
                let n = p.len();
                if self.keccak.insert(p) {
                    self.bytes = self.bytes.saturating_add(n);
                }
            }
        }
        self.last = Some((op, top));
    }

    fn step_end(&mut self, s: &Step<'_>) {
        Tracer::step_end(&mut self.call, s);
    }

    fn enter(&mut self, f: &Enter<'_>) {
        self.enter();
        Tracer::enter(&mut self.call, f);
    }

    fn exit(&mut self, x: &Exit<'_>) {
        self.exit(x.result);
        Tracer::exit(&mut self.call, x);
    }

    fn log(&mut self, l: &Log) {
        Tracer::log(&mut self.call, l);
    }

    /// geth `OnEnter(SELFDESTRUCT, …)` then `OnExit`: a frame with nothing in it.
    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if !self.call.cut {
            self.all.push(Extra::default());
        }
        Tracer::selfdestruct(&mut self.call, contract, target, value);
    }
}
