//! EIP-8141 public mempool trace rules for the validation prefix (`Validation Trace Rules`,
//! `Banned Opcodes`): an inspector that watches the prefix frames run ([`crate::frame_exec::run_prefix`])
//! and records the first rule they break. It never changes the execution.

use crate::frame::{Mode, EXPIRY_VERIFIER};
use crate::handler::XdcCtx;
use crate::journal::StorageProbe;
use alloy_primitives::{Address, B256, U256};
use revm::{
    bytecode::opcode,
    context_interface::{Database, JournalTr},
    inspector::Inspector,
    interpreter::{
        interpreter::EthInterpreter,
        interpreter_types::{InputsTr, Jumps},
        CallInputs, CallOutcome, CreateInputs, CreateOutcome, Interpreter,
    },
    primitives::KECCAK_EMPTY,
};
use std::collections::HashSet;

/// `SETDELEGATE` (EIP-7819).
const SETDELEGATE: u8 = 0xf6;

/// The trace rules of one validation prefix.
#[derive(Debug, Default)]
pub struct PrefixRules {
    /// `tx.sender`.
    sender: Address,
    /// Index of the first `deploy` frame, when the prefix has one.
    deploy: Option<usize>,
    /// Precompile addresses of the fork.
    precompiles: HashSet<Address>,
    /// The first rule broken.
    violation: Option<String>,
    /// Call depth inside the running frame (0 outside any call).
    depth: usize,
    /// The frame running, and whether it is the deploy frame or the expiry verifier.
    in_deploy: bool,
    in_expiry: bool,
    /// The frame running is a `proof` frame, where `GAS` depends only on the transaction.
    in_proof: bool,
    /// The previous opcode was `GAS`.
    after_gas: bool,
}

impl PrefixRules {
    pub fn new(sender: Address, deploy: Option<usize>, precompiles: HashSet<Address>) -> Self {
        Self {
            sender,
            deploy,
            precompiles,
            ..Self::default()
        }
    }

    /// The fork's precompiles, known once the EVM is built.
    pub fn set_precompiles(&mut self, p: impl IntoIterator<Item = Address>) {
        self.precompiles = p.into_iter().collect();
    }

    /// The first rule the run broke, if any.
    pub fn violation(&self) -> Option<&str> {
        self.violation.as_deref()
    }

    fn fail(&mut self, why: impl Into<String>) {
        if self.violation.is_none() {
            self.violation = Some(why.into());
        }
    }
}

fn is_call(op: u8) -> bool {
    matches!(
        op,
        opcode::CALL | opcode::CALLCODE | opcode::DELEGATECALL | opcode::STATICCALL
    )
}

fn is_ext(op: u8) -> bool {
    matches!(
        op,
        opcode::EXTCODEHASH | opcode::EXTCODESIZE | opcode::EXTCODECOPY
    )
}

/// What an account is for the `CALL*` and `EXTCODE*` rule.
enum Target {
    Contract,
    Delegated,
    Empty,
}

fn target_of<DB: Database + StorageProbe>(c: &mut XdcCtx<DB>, a: Address) -> Target {
    let (db, st) = c.journaled_state.db_and_state_mut();
    let info = match st.get(&a) {
        Some(acct) => Some(acct.info.clone()),
        None => db.basic(a).ok().flatten(),
    };
    let Some(info) = info else {
        return Target::Empty;
    };
    if info.code_hash == KECCAK_EMPTY || info.code_hash == B256::ZERO {
        return Target::Empty;
    }
    let code = match info.code {
        Some(code) => Some(code.original_bytes()),
        None => db
            .code_by_hash(info.code_hash)
            .ok()
            .map(|x| x.original_bytes()),
    };
    match code {
        // an EIP-7702 `0xef0100` or an EIP-7851 `0xef0101` indicator
        Some(b) if crate::self_delegate::delegate_of(&b).is_some() => Target::Delegated,
        Some(b) if b.is_empty() => Target::Empty,
        _ => Target::Contract,
    }
}

impl PrefixRules {
    /// A `CALL*` or `EXTCODE*` target: an existing contract or a precompile, not delegated; the
    /// sender's own default code aside.
    fn check_target<DB: Database + StorageProbe>(&mut self, c: &mut XdcCtx<DB>, a: Address) {
        if a == self.sender || self.precompiles.contains(&a) {
            return;
        }
        match target_of(c, a) {
            Target::Contract => {}
            Target::Delegated => self.fail(format!("{a} uses an EIP-7702 delegation")),
            Target::Empty => self.fail(format!("{a} is not an existing contract")),
        }
    }

    fn sender_code<DB: Database + StorageProbe>(&self, c: &mut XdcCtx<DB>) -> bool {
        !matches!(target_of(c, self.sender), Target::Empty)
    }
}

impl<DB: Database + StorageProbe> Inspector<XdcCtx<DB>, EthInterpreter> for PrefixRules {
    fn step(&mut self, interp: &mut Interpreter<EthInterpreter>, c: &mut XdcCtx<DB>) {
        let op = interp.bytecode.opcode();
        // GAS only to pass gas to the call that follows
        if self.after_gas && !is_call(op) && !self.in_proof {
            self.fail("GAS not followed by a call");
        }
        self.after_gas = op == opcode::GAS;
        let storage = interp.input.target_address();
        match op {
            opcode::GASPRICE
            | opcode::BLOCKHASH
            | opcode::COINBASE
            | opcode::NUMBER
            | opcode::DIFFICULTY
            | opcode::GASLIMIT
            | opcode::BASEFEE
            | opcode::BLOBBASEFEE
            | opcode::SLOTNUM
            | opcode::INVALID
            | opcode::SELFDESTRUCT
            | opcode::BALANCE
            | opcode::SELFBALANCE => self.fail(format!("banned opcode 0x{op:02x}")),
            opcode::TIMESTAMP if !self.in_expiry => self.fail("banned opcode TIMESTAMP"),
            opcode::CREATE | opcode::CREATE2 | SETDELEGATE if !self.in_deploy => {
                self.fail(format!("opcode 0x{op:02x} outside the deploy frame"));
            }
            opcode::SLOAD if storage != self.sender => {
                self.fail("storage read outside the sender");
            }
            opcode::SSTORE if !(self.in_deploy && storage == self.sender) => {
                self.fail("state write");
            }
            _ => {}
        }
        if is_ext(op) {
            if let Ok(v) = interp.stack.peek(0) {
                self.check_target(c, Address::from_word(B256::from(v)));
            }
        } else if is_call(op) {
            if let Ok(v) = interp.stack.peek(1) {
                self.check_target(c, Address::from_word(B256::from(v)));
            }
            // CALL carries its value third on the stack
            if op == opcode::CALL && interp.stack.peek(2).is_ok_and(|v| v != U256::ZERO) {
                self.fail("value transfer");
            }
        }
    }

    fn call(&mut self, c: &mut XdcCtx<DB>, i: &mut CallInputs) -> Option<CallOutcome> {
        if self.depth == 0 {
            let cur = c.journaled_state.frame.as_ref().map(|f| {
                let fr = f.frame();
                (f.current, f.tx.target(fr), fr.mode)
            });
            self.in_deploy = cur.is_some_and(|(n, _, _)| Some(n) == self.deploy);
            self.in_expiry = cur.is_some_and(|(_, t, _)| t == EXPIRY_VERIFIER);
            self.in_proof = cur.is_some_and(|(_, _, m)| m == Mode::Proof);
            self.after_gas = false;
            if i.transfers_value() {
                self.fail("a prefix frame carries value");
            }
        }
        self.depth += 1;
        None
    }

    fn call_end(&mut self, c: &mut XdcCtx<DB>, _: &CallInputs, _: &mut CallOutcome) {
        self.depth = self.depth.saturating_sub(1);
        if self.depth == 0 && self.in_deploy && !self.sender_code(c) {
            self.fail("the deploy frame installed no code at the sender");
        }
    }

    fn create(&mut self, _: &mut XdcCtx<DB>, _: &mut CreateInputs) -> Option<CreateOutcome> {
        self.depth += 1;
        None
    }

    fn create_end(&mut self, _: &mut XdcCtx<DB>, _: &CreateInputs, o: &mut CreateOutcome) {
        self.depth = self.depth.saturating_sub(1);
        if o.address.is_some_and(|a| a != self.sender) {
            self.fail("CREATE installed code away from the sender");
        }
    }
}
