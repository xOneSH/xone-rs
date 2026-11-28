//! Live step hooks for tracers that must see each opcode as it runs (JavaScript tracers).
//!
//! The types here have no JavaScript engine. `xone-rpc` implements [`LiveHooks`] with Boa
//! behind the `js-tracer` feature (#170).

use alloy_primitives::{Address, Bytes, B256, U256};
use revm::{
    context_interface::result::HaltReason,
    context_interface::{ContextTr, JournalTr},
    interpreter::interpreter::EthInterpreter,
    interpreter::{
        interpreter_types::{InputsTr, Jumps, MemoryTr, StackTr},
        CallInputs, CallScheme, CreateInputs, InstructionResult, SuccessOrHalt,
    },
};
use serde_json::Value;

use crate::call::halt_text_at;
use crate::trace::op_name;

/// Journaled state reads as geth's JS `db` object exposes them.
pub trait LiveDb {
    fn balance(&mut self, address: Address) -> U256;
    fn nonce(&mut self, address: Address) -> u64;
    fn code(&mut self, address: Address) -> Bytes;
    fn state(&mut self, address: Address, slot: B256) -> B256;
    fn exists(&mut self, address: Address) -> bool;
}

/// Journal-backed [`LiveDb`] over a revm context.
pub struct JournalDb<'a, J: JournalTr>(&'a mut J);

impl<'a, J: JournalTr> JournalDb<'a, J> {
    pub fn new(journal: &'a mut J) -> Self {
        Self(journal)
    }
}

impl<J: JournalTr> LiveDb for JournalDb<'_, J> {
    fn balance(&mut self, address: Address) -> U256 {
        self.0
            .load_account(address)
            .ok()
            .map_or(U256::ZERO, |a| a.info.balance)
    }

    fn nonce(&mut self, address: Address) -> u64 {
        self.0
            .load_account(address)
            .ok()
            .map_or(0, |a| a.info.nonce)
    }

    fn code(&mut self, address: Address) -> Bytes {
        self.0
            .code(address)
            .ok()
            .map_or_else(Bytes::new, |c| c.data)
    }

    fn state(&mut self, address: Address, slot: B256) -> B256 {
        self.0
            .sload(address, U256::from_be_bytes(slot.0))
            .ok()
            .map(|v| B256::from(v.data.to_be_bytes::<32>()))
            .unwrap_or(B256::ZERO)
    }

    fn exists(&mut self, address: Address) -> bool {
        self.0
            .load_account(address)
            .ok()
            .is_some_and(|a| !a.info.is_empty())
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
    pub gas_price: u128,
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

/// Capture a pre-opcode `log` snapshot from the interpreter.
pub fn capture_step<CTX: ContextTr>(
    interp: &revm::interpreter::Interpreter<EthInterpreter>,
    ctx: &CTX,
    depth: u64,
) -> StepLog {
    let stack = StackTr::data(&interp.stack).to_vec();
    let size = interp.memory.size();
    let memory = Bytes::copy_from_slice(&interp.memory.slice(0..size));
    StepLog {
        pc: u64::try_from(interp.bytecode.pc()).unwrap_or(u64::MAX),
        op: interp.bytecode.opcode(),
        gas: interp
            .gas
            .remaining()
            .saturating_add(interp.gas.reservoir()),
        cost: 0,
        depth,
        refund: u64::try_from(interp.gas.refunded()).unwrap_or(0),
        stack,
        memory,
        caller: interp.input.caller_address(),
        address: interp.input.target_address(),
        value: interp.input.call_value(),
        input: interp.input.input().bytes(ctx),
        error: None,
    }
}

/// Remaining + reservoir gas, as the struct logger reports it.
pub fn remaining_gas(interp: &revm::interpreter::Interpreter<EthInterpreter>) -> u64 {
    interp
        .gas
        .remaining()
        .saturating_add(interp.gas.reservoir())
}

pub fn call_kind(scheme: CallScheme) -> &'static str {
    match scheme {
        CallScheme::Call => "CALL",
        CallScheme::CallCode => "CALLCODE",
        CallScheme::DelegateCall => "DELEGATECALL",
        CallScheme::StaticCall => "STATICCALL",
    }
}

pub fn enter_call<CTX: ContextTr>(context: &mut CTX, inputs: &CallInputs) -> EnterFrame {
    let value = if inputs.scheme == CallScheme::StaticCall {
        U256::ZERO
    } else {
        inputs.value.get()
    };
    EnterFrame {
        typ: call_kind(inputs.scheme),
        from: inputs.caller,
        to: Some(inputs.bytecode_address),
        input: inputs.input.bytes(context),
        gas: inputs.gas_limit,
        value,
    }
}

pub fn enter_create(inputs: &CreateInputs) -> EnterFrame {
    let typ = match inputs.scheme() {
        revm::context_interface::CreateScheme::Create2 { .. } => "CREATE2",
        _ => "CREATE",
    };
    EnterFrame {
        typ,
        from: inputs.caller(),
        to: None,
        input: inputs.init_code().clone(),
        gas: inputs.gas_limit(),
        value: inputs.value(),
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

pub fn db_from_ctx<'a, CTX: ContextTr>(ctx: &'a mut CTX) -> JournalDb<'a, CTX::Journal> {
    JournalDb::new(ctx.journal_mut())
}
