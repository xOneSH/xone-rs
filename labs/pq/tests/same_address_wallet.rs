#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! Ethereum profile, lab: one same-address leanSPHINCS wallet through its whole life (issue scope:
//! migrate, retire ECDSA, rotate, recover, sponsor). One wallet, the pinned Hegotá profile
//! (EIP-8141 `2a8d5a46`, EIP-7851 `7620737a`, EIP-8151 `78597b80`, leanSPHINCS `e03316d`). No XDC claim.
//!
//! This file builds the contracts (an in-file assembler is the pinned compiler: the wallet bytes are
//! committed and a rebuild must match them byte for byte) and the signed transactions of the ten
//! stages. The campaign itself runs on real nodes through HTTP RPC, the pool, the payload builder,
//! execution and Engine forkchoice: `labs/pq/e2e/same_address_wallet.py` reads the plan that
//! `write_plan` writes. Keys are lab test keys only (fixed seeds), never real keys.
//!
//! The account: an EOA already delegated by EIP-7702 (`0xef0100 || INIT`). One ECDSA transaction to
//! itself stores the two leanSPHINCS key words and runs `SETSELFDELEGATE(WALLET)`; from then on it holds
//! `0xef0101 || WALLET` (EIP-7851): its ECDSA key is retired and `ecRecover` returns nothing for it
//! (EIP-8151). The wallet has no administrator, no classical owner and no upgrade path.

#[path = "../src/lean_sphincs_sign.rs"]
mod lean_sphincs_sign;

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use alloy_primitives::{address, hex, keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use xone_evm::{
    frame::{Frame, FrameTx, Mode, Profile, APPROVE_EXECUTION, APPROVE_PAYMENT, APPROVE_SCOPE},
    frame_claim::{leansphincs_verifier, resolve_claim, LEANSPHINCS_VERIFIER},
};

// ---------------------------------------------------------------- the assembler

const PUSH0: u8 = 0x5f;

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: HashMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str)>,
}

impl Asm {
    fn op(&mut self, o: u8) -> &mut Self {
        self.code.push(o);
        self
    }
    /// PUSH of `v` with no leading zero byte (`PUSH0` for zero).
    fn n(&mut self, v: u64) -> &mut Self {
        let b = v.to_be_bytes();
        let z = b.iter().take_while(|x| **x == 0).count();
        if z == 8 {
            return self.op(PUSH0);
        }
        self.code.push(0x5f + (8 - z) as u8);
        self.code.extend_from_slice(&b[z..]);
        self
    }
    fn bytes(&mut self, v: &[u8]) -> &mut Self {
        assert!(!v.is_empty() && v.len() <= 32);
        self.code.push(0x5f + v.len() as u8);
        self.code.extend_from_slice(v);
        self
    }
    fn addr(&mut self, a: Address) -> &mut Self {
        self.bytes(a.as_slice())
    }
    fn target(&mut self, label: &'static str) -> &mut Self {
        self.code.push(0x61);
        self.fixups.push((self.code.len(), label));
        self.code.extend_from_slice(&[0, 0]);
        self
    }
    fn jumpi(&mut self, label: &'static str) -> &mut Self {
        self.target(label).op(JUMPI)
    }
    fn jump(&mut self, label: &'static str) -> &mut Self {
        self.target(label).op(JUMP)
    }
    fn label(&mut self, l: &'static str) -> &mut Self {
        assert!(
            self.labels.insert(l, self.code.len()).is_none(),
            "label {l} twice"
        );
        self.op(JUMPDEST)
    }
    /// `REVERT` with one 32-byte word: `code`, so a trace names the check that refused.
    fn revert_with(&mut self, code: u64) -> &mut Self {
        self.n(code).n(0).op(MSTORE).n(32).n(0).op(REVERT)
    }
    fn done(mut self) -> Vec<u8> {
        for (at, l) in &self.fixups {
            let to = u16::try_from(self.labels[l]).unwrap();
            self.code[*at..*at + 2].copy_from_slice(&to.to_be_bytes());
        }
        self.code
    }
}

// opcodes by name, for reading the programs below
const STOP: u8 = 0x00;
const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const DIV: u8 = 0x04;
const GT: u8 = 0x11;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const SHL: u8 = 0x1b;
const SHR: u8 = 0x1c;
const KECCAK: u8 = 0x20;
const ADDRESS: u8 = 0x30;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const RETURNDATASIZE: u8 = 0x3d;
const SELFBALANCE: u8 = 0x47;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const GAS: u8 = 0x5a;
const JUMPDEST: u8 = 0x5b;
const TLOAD: u8 = 0x5c;
const TSTORE: u8 = 0x5d;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;
const SWAP2: u8 = 0x91;
const LOG3: u8 = 0xa3;
const SETSELFDELEGATE: u8 = 0xa7;
const APPROVE: u8 = 0xaa;
const TXPARAM: u8 = 0xb0;
const FRAMEPARAM: u8 = 0xb3;
const HASCLAIM: u8 = 0xb4;
const CALL: u8 = 0xf1;
const RETURN: u8 = 0xf3;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;

/// The caller of every frame that is not a SENDER frame (EIP-8141 `FRAME_ENTRY_POINT`).
const ENTRY_POINT: u64 = 0xaa;

// revert words: which check refused
const NO_CLAIM: u64 = 0xa1;
const REENTRY: u64 = 0xa2;
const NOT_AUTHORIZED: u64 = 0xa3;
const BAD_OP: u64 = 0xa4;
const OP_FAILED: u64 = 0xa5;

// ---------------------------------------------------------------- the contracts

/// Lab addresses of the contracts and the accounts without a key.
const WALLET: Address = address!("000000000000000000000000000000005a1e0001");
const INIT: Address = address!("000000000000000000000000000000005a1e0002");
const TOKEN: Address = address!("000000000000000000000000000000005a1e0003");
const SPENDER: Address = address!("000000000000000000000000000000005a1e0004");
const PERMIT: Address = address!("000000000000000000000000000000005a1e0005");
const SPONSOR: Address = address!("000000000000000000000000000000005a1e0006");
/// Another wallet (same code, its own key): the foreign-wallet stage.
const W2: Address = address!("000000000000000000000000000000005a1e0007");
const NC1_CODE: Address = address!("000000000000000000000000000000005a1e0008");
const W_NC1: Address = address!("000000000000000000000000000000005a1e0009");
const NC2_CODE: Address = address!("000000000000000000000000000000005a1e000a");
const W_NC2: Address = address!("000000000000000000000000000000005a1e000b");
const REVERTER: Address = address!("000000000000000000000000000000005a1e000c");
const SWEEP: Address = address!("000000000000000000000000000000005a1e000d");
const ECR_WALLET: Address = address!("000000000000000000000000000000005a1e000e");
const RECIPIENT: Address = address!("000000000000000000000000000000005a1e00b0");
const THIEF: Address = address!("000000000000000000000000000000005a1e00b1");

/// What a wallet build changes: the real wallet has neither flag.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Build {
    /// Negative control 1: VERIFY trusts `HASCLAIM` alone, with the key taken from the frame data,
    /// so the claim is not bound to this wallet's key.
    unbound_claim: bool,
    /// Negative control 2: no re-entry lock, so the wallet accepts a call from itself inside its
    /// own batch.
    self_call: bool,
}

/// The wallet's runtime code. Three entries by caller:
/// - `FRAME_ENTRY_POINT` (a VERIFY frame): approve the frame's allowed scope when the transaction
///   proves `(0x81a3, storage[0], signature hash)` (primary key) or `(0x81a3, storage[1], signature hash)`
///   (recovery key); else revert `NO_CLAIM`.
/// - the account itself (its SENDER frame): run the batch in the call data, all or nothing, under a
///   transient re-entry lock (a nested call from itself reverts `REENTRY`).
/// - anyone else: accept plain ether (empty call data); anything else reverts `NOT_AUTHORIZED`.
///
/// Batch: words `kind | arg | ...`. Kind 0 `to, value, len, data` (padded to 32 bytes): CALL. Kind 1
/// `word`: new primary key. Kind 2 `word`: new recovery key. Kind 3 `to`: send the whole balance.
/// A failed CALL reverts the batch (`OP_FAILED`); an unknown kind reverts `BAD_OP`.
fn wallet_code(b: Build) -> Vec<u8> {
    let mut a = Asm::default();
    a.op(CALLER).n(ENTRY_POINT).op(EQ).jumpi("verify");
    a.op(CALLER).op(ADDRESS).op(EQ).jumpi("exec");
    a.op(CALLDATASIZE).op(ISZERO).jumpi("receive");
    a.revert_with(NOT_AUTHORIZED);
    a.label("receive").op(STOP);

    // VERIFY: HASCLAIM(verifier, key, msg) takes the verifier from the top of the stack
    a.label("verify");
    if b.unbound_claim {
        a.n(8).op(TXPARAM).n(0).op(CALLDATALOAD);
        a.addr(LEANSPHINCS_VERIFIER).op(HASCLAIM).jumpi("ok");
    } else {
        for slot in [0, 1] {
            a.n(8).op(TXPARAM).n(slot).op(SLOAD);
            a.addr(LEANSPHINCS_VERIFIER).op(HASCLAIM).jumpi("ok");
        }
    }
    a.revert_with(NO_CLAIM);
    // APPROVE(offset, len, scope): scope = FRAMEPARAM(6, current frame), the frame's allowed scope
    a.label("ok").n(6).n(10).op(TXPARAM).op(FRAMEPARAM);
    a.n(0).n(0).op(APPROVE);

    // the batch; memory word 0 holds the read offset
    a.label("exec");
    if !b.self_call {
        a.n(0).op(TLOAD).jumpi("reentry");
        a.n(1).n(0).op(TSTORE);
    }
    a.n(0).n(0).op(MSTORE);
    a.label("loop");
    a.n(0)
        .op(MLOAD)
        .op(CALLDATASIZE)
        .op(GT)
        .op(ISZERO)
        .jumpi("done");
    a.n(0).op(MLOAD).op(CALLDATALOAD);
    a.op(DUP1).op(ISZERO).jumpi("call");
    a.op(DUP1).n(1).op(EQ).jumpi("primary");
    a.op(DUP1).n(2).op(EQ).jumpi("recovery");
    a.op(DUP1).n(3).op(EQ).jumpi("sweep");
    a.revert_with(BAD_OP);
    for (label, slot) in [("primary", 0), ("recovery", 1)] {
        a.label(label).op(POP);
        a.n(0)
            .op(MLOAD)
            .n(32)
            .op(ADD)
            .op(CALLDATALOAD)
            .n(slot)
            .op(SSTORE);
        a.n(0).op(MLOAD).n(64).op(ADD).n(0).op(MSTORE).jump("loop");
    }
    a.label("sweep").op(POP);
    a.n(0).n(0).n(0).n(0).op(SELFBALANCE);
    a.n(0)
        .op(MLOAD)
        .n(32)
        .op(ADD)
        .op(CALLDATALOAD)
        .op(GAS)
        .op(CALL);
    a.op(ISZERO).jumpi("failed");
    a.n(0).op(MLOAD).n(64).op(ADD).n(0).op(MSTORE).jump("loop");
    // CALL: data copied to 0x100; the offset moves by 128 and the padded length
    a.label("call").op(POP);
    a.n(0).op(MLOAD).n(96).op(ADD).op(CALLDATALOAD); // len
    a.op(DUP1)
        .n(0)
        .op(MLOAD)
        .n(128)
        .op(ADD)
        .n(0x100)
        .op(CALLDATACOPY); // CALLDATACOPY(0x100, o + 128, len)
    a.n(0).n(0).op(SWAP2); // [len, 0, 0] -> [0, 0, len]: retLen, retOff, argsLen
    a.n(0x100); // argsOff
    a.n(0).op(MLOAD).n(64).op(ADD).op(CALLDATALOAD); // value
    a.n(0).op(MLOAD).n(32).op(ADD).op(CALLDATALOAD); // to
    a.op(GAS).op(CALL);
    a.op(ISZERO).jumpi("failed");
    a.n(0)
        .op(MLOAD)
        .n(96)
        .op(ADD)
        .op(CALLDATALOAD)
        .n(31)
        .op(ADD);
    a.n(32).op(SWAP1).op(DIV).n(32).op(MUL);
    a.n(128)
        .op(ADD)
        .n(0)
        .op(MLOAD)
        .op(ADD)
        .n(0)
        .op(MSTORE)
        .jump("loop");
    a.label("done");
    if !b.self_call {
        a.n(0).n(0).op(TSTORE);
    }
    a.op(STOP);
    a.label("failed").revert_with(OP_FAILED);
    if !b.self_call {
        a.label("reentry").revert_with(REENTRY);
    }
    a.done()
}

/// The bootstrap delegate of the EOA (`0xef0100 || INIT`): only a call from the account itself
/// stores the primary and recovery key words and moves the account to `0xef0101 || WALLET`.
fn init_code() -> Vec<u8> {
    let mut a = Asm::default();
    a.op(CALLER).op(ADDRESS).op(EQ).op(ISZERO).jumpi("fail");
    a.n(0).op(CALLDATALOAD).n(0).op(SSTORE);
    a.n(32).op(CALLDATALOAD).n(1).op(SSTORE);
    a.addr(WALLET).op(SETSELFDELEGATE);
    a.label("fail").revert_with(NOT_AUTHORIZED);
    a.done()
}

const TRANSFER_EVENT: &[u8] = b"Transfer(address,address,uint256)";
const APPROVAL_EVENT: &[u8] = b"Approval(address,address,uint256)";

fn selector(sig: &str) -> [u8; 4] {
    keccak256(sig.as_bytes())[..4].try_into().unwrap()
}

/// A minimal ERC-20 (lab code): `balanceOf`, `transfer`, `approve`, `allowance`, `transferFrom`, with the
/// standard events. Balance of `a` in slot `a`; allowance in `keccak256(owner | spender)`.
fn token_code() -> Vec<u8> {
    // move m[0xc0] from m[0x80] to m[0xa0], with the Transfer log
    fn transfer_from_memory(a: &mut Asm) {
        a.n(0x80).op(MLOAD).op(SLOAD);
        a.op(DUP1).n(0xc0).op(MLOAD).op(GT).jumpi("fail");
        a.n(0xc0)
            .op(MLOAD)
            .op(SWAP1)
            .op(SUB)
            .n(0x80)
            .op(MLOAD)
            .op(SSTORE);
        a.n(0xa0)
            .op(MLOAD)
            .op(SLOAD)
            .n(0xc0)
            .op(MLOAD)
            .op(ADD)
            .n(0xa0)
            .op(MLOAD)
            .op(SSTORE);
        a.n(0xa0)
            .op(MLOAD)
            .n(0x80)
            .op(MLOAD)
            .bytes(keccak256(TRANSFER_EVENT).as_slice());
        a.n(32).n(0xc0).op(LOG3);
    }
    let mut a = Asm::default();
    a.n(0).op(CALLDATALOAD).n(0xe0).op(SHR);
    for (sig, l) in [
        ("balanceOf(address)", "balance"),
        ("transfer(address,uint256)", "transfer"),
        ("approve(address,uint256)", "approve"),
        ("allowance(address,address)", "allowance"),
        ("transferFrom(address,address,uint256)", "transferFrom"),
    ] {
        a.op(DUP1).bytes(&selector(sig)).op(EQ).jumpi(l);
    }
    a.label("fail").n(0).n(0).op(REVERT);
    a.label("balance")
        .op(POP)
        .n(4)
        .op(CALLDATALOAD)
        .op(SLOAD)
        .n(0)
        .op(MSTORE);
    a.n(32).n(0).op(RETURN);
    a.label("transfer").op(POP).op(CALLER).n(0x80).op(MSTORE);
    a.n(4)
        .op(CALLDATALOAD)
        .n(0xa0)
        .op(MSTORE)
        .n(36)
        .op(CALLDATALOAD)
        .n(0xc0)
        .op(MSTORE);
    transfer_from_memory(&mut a);
    a.jump("true");
    a.label("approve")
        .op(POP)
        .op(CALLER)
        .n(0)
        .op(MSTORE)
        .n(4)
        .op(CALLDATALOAD)
        .n(32)
        .op(MSTORE);
    a.n(36).op(CALLDATALOAD).n(64).n(0).op(KECCAK).op(SSTORE);
    a.n(36).op(CALLDATALOAD).n(0xc0).op(MSTORE);
    a.n(4)
        .op(CALLDATALOAD)
        .op(CALLER)
        .bytes(keccak256(APPROVAL_EVENT).as_slice());
    a.n(32).n(0xc0).op(LOG3);
    a.jump("true");
    a.label("allowance")
        .op(POP)
        .n(4)
        .op(CALLDATALOAD)
        .n(0)
        .op(MSTORE);
    a.n(36)
        .op(CALLDATALOAD)
        .n(32)
        .op(MSTORE)
        .n(64)
        .n(0)
        .op(KECCAK)
        .op(SLOAD)
        .n(0)
        .op(MSTORE);
    a.n(32).n(0).op(RETURN);
    a.label("transferFrom").op(POP);
    a.n(4)
        .op(CALLDATALOAD)
        .n(0x80)
        .op(MSTORE)
        .n(36)
        .op(CALLDATALOAD)
        .n(0xa0)
        .op(MSTORE);
    a.n(68).op(CALLDATALOAD).n(0xc0).op(MSTORE);
    a.n(4)
        .op(CALLDATALOAD)
        .n(0)
        .op(MSTORE)
        .op(CALLER)
        .n(32)
        .op(MSTORE)
        .n(64)
        .n(0)
        .op(KECCAK);
    a.op(DUP1)
        .op(SLOAD)
        .op(DUP1)
        .n(0xc0)
        .op(MLOAD)
        .op(GT)
        .jumpi("fail");
    a.n(0xc0).op(MLOAD).op(SWAP1).op(SUB).op(SWAP1).op(SSTORE);
    transfer_from_memory(&mut a);
    a.label("true").n(1).n(0).op(MSTORE).n(32).n(0).op(RETURN);
    a.done()
}

/// The allowance consumer: call data `token | from | to | amount` -> `token.transferFrom(from, to, amount)`,
/// revert unless it returns true.
fn spender_code() -> Vec<u8> {
    let mut a = Asm::default();
    a.bytes(&selector("transferFrom(address,address,uint256)"))
        .n(0xe0)
        .op(SHL)
        .n(0)
        .op(MSTORE);
    a.n(32).op(CALLDATALOAD).n(4).op(MSTORE);
    a.n(64).op(CALLDATALOAD).n(36).op(MSTORE);
    a.n(96).op(CALLDATALOAD).n(68).op(MSTORE);
    a.n(32)
        .n(0)
        .n(100)
        .n(0)
        .n(0)
        .n(0)
        .op(CALLDATALOAD)
        .op(GAS)
        .op(CALL);
    a.op(ISZERO).jumpi("fail");
    a.n(0).op(MLOAD).op(ISZERO).jumpi("fail");
    a.op(STOP);
    a.label("fail").n(0).n(0).op(REVERT);
    a.done()
}

/// Recover `(hash, v, r, s)` from call data words 0..4 into memory word 0x80; revert when `ecRecover`
/// returns no output or another address than `owner` (left on the stack by `owner`).
fn ecrecover_or_fail(a: &mut Asm, owner: impl Fn(&mut Asm)) {
    a.n(128).n(0).n(0).op(CALLDATACOPY);
    a.n(32)
        .n(0x80)
        .n(128)
        .n(0)
        .n(1)
        .op(GAS)
        .op(STATICCALL)
        .op(POP);
    a.op(RETURNDATASIZE).op(ISZERO).jumpi("fail");
    a.n(0x80).op(MLOAD);
    owner(a);
    a.op(EQ).op(ISZERO).jumpi("fail");
}

/// A permit-style contract (lab): call data `hash | v | r | s | owner`; when `ecRecover` gives `owner`,
/// store 1 in slot `owner`, else revert. EIP-8151 makes it fail for an EIP-7851 account.
fn permit_code() -> Vec<u8> {
    let mut a = Asm::default();
    ecrecover_or_fail(&mut a, |a| {
        a.n(128).op(CALLDATALOAD);
    });
    a.n(1).n(128).op(CALLDATALOAD).op(SSTORE).op(STOP);
    a.label("fail").n(0).n(0).op(REVERT);
    a.done()
}

/// The H0-7851-03 wallet pattern (expected failure): authorizes only through `ecRecover` of the account's
/// own key. Call data `hash | v | r | s | to`: send the whole balance to `to`.
fn ecrecover_wallet_code() -> Vec<u8> {
    let mut a = Asm::default();
    ecrecover_or_fail(&mut a, |a| {
        a.op(ADDRESS);
    });
    a.n(0)
        .n(0)
        .n(0)
        .n(0)
        .op(SELFBALANCE)
        .n(128)
        .op(CALLDATALOAD)
        .op(GAS)
        .op(CALL)
        .op(POP)
        .op(STOP);
    a.label("fail").n(0).n(0).op(REVERT);
    a.done()
}

/// The sponsor: in a VERIFY frame, approve the frame's allowed scope when the transaction proves
/// `(0x81a3, keccak256 of the sponsor's key, signature hash)`, the key word being an immediate of its
/// code (the public pool refuses a storage read outside the sender). Nothing else.
fn sponsor_code() -> Vec<u8> {
    let mut a = Asm::default();
    a.op(CALLER).n(ENTRY_POINT).op(EQ).op(ISZERO).jumpi("fail");
    // the key word is in the code: the public pool refuses a storage read outside the sender
    a.n(8)
        .op(TXPARAM)
        .bytes(word(5).as_slice())
        .addr(LEANSPHINCS_VERIFIER)
        .op(HASCLAIM);
    a.op(ISZERO).jumpi("fail");
    a.n(6)
        .n(10)
        .op(TXPARAM)
        .op(FRAMEPARAM)
        .n(0)
        .n(0)
        .op(APPROVE);
    a.label("fail").revert_with(NO_CLAIM);
    a.done()
}

/// Always reverts: the last operation of the rollback batch.
fn reverter_code() -> Vec<u8> {
    let mut a = Asm::default();
    a.n(0).n(0).op(REVERT);
    a.done()
}

const SWEPT: u64 = 100_000_000_000_000_000; // 0.1 ether

/// The H0-7851-01/02 delegate: send `SWEPT` to the caller, then `SETSELFDELEGATE(word 0)`; with word
/// 1 non-zero the top-level frame reverts after a self-call ran `SETSELFDELEGATE`.
fn sweep_code() -> Vec<u8> {
    let mut a = Asm::default();
    a.op(CALLER).op(ADDRESS).op(EQ).jumpi("set");
    a.n(0)
        .n(0)
        .n(0)
        .n(0)
        .n(SWEPT)
        .op(CALLER)
        .op(GAS)
        .op(CALL)
        .op(POP);
    a.n(32).op(CALLDATALOAD).op(ISZERO).jumpi("set");
    a.n(0).op(CALLDATALOAD).n(0).op(MSTORE);
    a.n(0)
        .n(0)
        .n(32)
        .n(0)
        .n(0)
        .op(ADDRESS)
        .op(GAS)
        .op(CALL)
        .op(POP);
    a.n(0).n(0).op(REVERT);
    a.label("set").n(0).op(CALLDATALOAD).op(SETSELFDELEGATE);
    a.done()
}

/// The opcodes of `code`, push data skipped.
fn opcodes(code: &[u8]) -> Vec<u8> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < code.len() {
        let o = code[i];
        out.push(o);
        i += 1 + if (0x60..=0x7f).contains(&o) {
            usize::from(o - 0x5f)
        } else {
            0
        };
    }
    out
}

// ---------------------------------------------------------------- keys

/// leanSPHINCS test keys by index (seed `[0xa0 + i; 32]`): 1 primary, 2 recovery, 3 primary after the
/// rotation, 4 recovery after the rotation, 5 the sponsor, 6 the other wallet, 7 primary after the
/// recovery.
fn key(i: u8) -> &'static lean_sphincs_sign::Key {
    static KEYS: [OnceLock<lean_sphincs_sign::Key>; 8] = [const { OnceLock::new() }; 8];
    KEYS[usize::from(i)].get_or_init(|| lean_sphincs_sign::Key::new([0xa0 + i; 32]))
}

fn word(i: u8) -> B256 {
    keccak256(key(i).public())
}

/// ECDSA test keys (secp256k1, seed `[n; 32]`).
const OWNER: u8 = 0x51;
const FUNDER: u8 = 0x52;
const VAULT: u8 = 0x53;
const X1: u8 = 0x54;
const X2: u8 = 0x55;
const FRESH: u8 = 0x56;
const LOCKED: u8 = 0x57;

fn ecdsa(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn eoa(n: u8) -> Address {
    let p = ecdsa(n).verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

// ---------------------------------------------------------------- ECDSA transactions

fn list(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    RlpHeader {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

/// `(y, r, s)` of key `n` over `hash`, low `s`.
fn sign(n: u8, hash: B256) -> (u8, U256, U256) {
    let k = ecdsa(n);
    let (sig, id) = k.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let (sig, id) = sig.normalize_s().map_or((sig, id), |s| {
        (s, k256::ecdsa::RecoveryId::new(!id.is_y_odd(), false))
    });
    let b = sig.to_bytes();
    (
        u8::from(id.is_y_odd()),
        U256::from_be_slice(&b[..32]),
        U256::from_be_slice(&b[32..]),
    )
}

/// The `ecRecover` input words `v | r | s` of key `n` over `hash`.
fn vrs(n: u8, hash: B256) -> Vec<u8> {
    let (y, r, s) = sign(n, hash);
    [
        U256::from(27 + u64::from(y)).to_be_bytes::<32>(),
        r.to_be_bytes::<32>(),
        s.to_be_bytes::<32>(),
    ]
    .concat()
}

/// An EIP-7702 authorization by key `n`: `keccak(0x05 || rlp([chain_id, address, nonce]))`.
fn authorization(n: u8, address: Address, nonce: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    chain_id().encode(&mut payload);
    address.encode(&mut payload);
    nonce.encode(&mut payload);
    let mut msg = vec![0x05];
    msg.extend(list(payload.clone()));
    let (y, r, s) = sign(n, keccak256(&msg));
    y.encode(&mut payload);
    r.encode(&mut payload);
    s.encode(&mut payload);
    list(payload)
}

std::thread_local! {
    /// Sender and nonce of every ECDSA transaction this thread signed, by keccak256 of its bytes.
    static SIGNED: std::cell::RefCell<HashMap<B256, (Address, u64)>> = std::cell::RefCell::new(HashMap::new());
}

const TIP: u64 = 2_000_000_000;

/// The chain id the plan signs for: `$SAW_CHAIN_ID`, default 1 (the Ethereum-profile lab). Any
/// other id is an XDC chain with `bogotaTime` (5054, 5055), whose base fee is XDC's 625 gwei
/// tier, so the fee caps rise with it ([`max_fee_per_gas`], [`max_fee_total`]).
fn chain_id() -> u64 {
    std::env::var("SAW_CHAIN_ID").map_or(1, |v| v.parse().expect("SAW_CHAIN_ID: a chain id"))
}

/// The fee cap per gas of an ECDSA transaction: 100 gwei, or 1,000 gwei on an XDC chain.
fn max_fee_per_gas() -> u64 {
    if chain_id() == 1 {
        100_000_000_000
    } else {
        1_000_000_000_000
    }
}

/// A signed type-2 transaction of key `n`, or type 4 with `auths`, on [`chain_id`].
fn ecdsa_tx(
    n: u8,
    nonce: u64,
    to: Address,
    value: U256,
    data: &[u8],
    gas: u64,
    auths: &[Vec<u8>],
) -> Vec<u8> {
    let ty: u8 = if auths.is_empty() { 2 } else { 4 };
    let fields = |p: &mut Vec<u8>| {
        chain_id().encode(p);
        nonce.encode(p);
        TIP.encode(p);
        max_fee_per_gas().encode(p);
        gas.encode(p);
        TxKind::Call(to).encode(p);
        value.encode(p);
        Bytes::copy_from_slice(data).encode(p);
        p.push(alloy_rlp::EMPTY_LIST_CODE);
        if ty == 4 {
            p.extend(list(auths.concat()));
        }
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    let mut pre = vec![ty];
    pre.extend(list(unsigned));
    let (y, r, s) = sign(n, keccak256(&pre));
    let mut signed = Vec::new();
    fields(&mut signed);
    y.encode(&mut signed);
    r.encode(&mut signed);
    s.encode(&mut signed);
    let mut raw = vec![ty];
    raw.extend(list(signed));
    SIGNED.with(|m| m.borrow_mut().insert(keccak256(&raw), (eoa(n), nonce)));
    raw
}

// ---------------------------------------------------------------- frame transactions

/// One operation of the wallet batch.
enum Op {
    Call(Address, U256, Vec<u8>),
    Primary(B256),
    Recovery(B256),
    Sweep(Address),
}

fn w(v: impl Into<U256>) -> [u8; 32] {
    v.into().to_be_bytes::<32>()
}

fn aw(a: Address) -> [u8; 32] {
    B256::left_padding_from(a.as_slice()).0
}

fn batch(ops: &[Op]) -> Vec<u8> {
    let mut out = Vec::new();
    for op in ops {
        match op {
            Op::Call(to, value, data) => {
                out.extend(w(U256::ZERO));
                out.extend(aw(*to));
                out.extend(w(*value));
                out.extend(w(U256::from(data.len())));
                out.extend(data);
                out.resize(out.len() + (32 - data.len() % 32) % 32, 0);
            }
            Op::Primary(k) => {
                out.extend(w(U256::from(1)));
                out.extend(k.0);
            }
            Op::Recovery(k) => {
                out.extend(w(U256::from(2)));
                out.extend(k.0);
            }
            Op::Sweep(to) => {
                out.extend(w(U256::from(3)));
                out.extend(aw(*to));
            }
        }
    }
    out
}

fn erc20(sig: &str, args: &[[u8; 32]]) -> Vec<u8> {
    let mut d = selector(sig).to_vec();
    for a in args {
        d.extend(a);
    }
    d
}

const PROOF_GAS: u64 = 21_300;
/// Two proof frames and two VERIFY frames stay under the pool's 100,000 validation gas.
const VERIFY_GAS: u64 = 20_000;
const SENDER_GAS: u64 = 250_000;
const SENDER_STATE_GAS: u64 = 150_000;
/// The total fee the sender (or sponsor) allows (EIP-8141 `max_fee`, a total): 10^13 wei, which the
/// pool reserves from the payer. On an XDC chain 10^18 wei: room for about 1.5 million gas
/// at the 625 gwei base fee.
fn max_fee_total() -> u64 {
    if chain_id() == 1 {
        10_000_000_000_000
    } else {
        1_000_000_000_000_000_000
    }
}

fn be_min(v: u64) -> Bytes {
    let b = v.to_be_bytes();
    let z = b.iter().take_while(|x| **x == 0).count();
    Bytes::copy_from_slice(&b[z..])
}

/// A VERIFY frame on `to` (`None`: the sender) with `flags` and `data`.
fn verify(to: Option<Address>, flags: u8, data: Vec<u8>) -> Frame {
    Frame {
        mode: Mode::Verify,
        flags,
        to,
        execution_gas: VERIFY_GAS,
        state_gas: 0,
        value: U256::ZERO,
        data: data.into(),
    }
}

/// A frame transaction of `sender`: one leanSPHINCS proof frame per key in `proofs`, the VERIFY
/// frames, then one SENDER frame on the sender with `ops` as its batch; every proof signed over the
/// signature hash.
fn frame_tx(
    sender: Address,
    nonce: u64,
    proofs: &[u8],
    verifies: Vec<Frame>,
    ops: &[Op],
) -> FrameTx {
    let mut frames: Vec<Frame> = proofs
        .iter()
        .map(|i| {
            let k = key(*i);
            let data = [
                word(*i).as_slice(),
                &[0; 32],
                k.public().as_slice(),
                &[0; lean_sphincs_sign::SIG_LEN],
            ]
            .concat();
            Frame {
                mode: Mode::Proof,
                flags: 0,
                to: Some(LEANSPHINCS_VERIFIER),
                execution_gas: PROOF_GAS,
                state_gas: 0,
                value: U256::ZERO,
                data: data.into(),
            }
        })
        .collect();
    frames.extend(verifies);
    frames.push(Frame {
        mode: Mode::Sender,
        flags: 0,
        to: None,
        execution_gas: SENDER_GAS,
        state_gas: SENDER_STATE_GAS,
        value: U256::ZERO,
        data: batch(ops).into(),
    });
    let mut t = FrameTx {
        chain_id: chain_id(),
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: nonce,
        sender,
        frames,
        max_fee: be_min(max_fee_total()),
        max_priority_fee: be_min(TIP),
        blob_hashes: vec![],
    };
    let mut m = [0u8; lean_sphincs_sign::MSG_LEN];
    m[..32].copy_from_slice(t.signature_hash().as_slice());
    for (f, i) in t.frames.iter_mut().zip(proofs) {
        let mut d = f.data[..64 + lean_sphincs_sign::PK_LEN].to_vec();
        d.extend(key(*i).sign(&m));
        f.data = d.into();
    }
    t
}

/// A self-paid wallet transaction: one proof by key `k`, the VERIFY frame on the sender (both scopes).
fn own(sender: Address, nonce: u64, k: u8, ops: &[Op]) -> FrameTx {
    frame_tx(
        sender,
        nonce,
        &[k],
        vec![verify(None, APPROVE_SCOPE, vec![])],
        ops,
    )
}

/// A sponsored wallet transaction: proofs by `k` and the sponsor's key 5; the wallet approves execution
/// only, the sponsor approves payment.
fn sponsored(sender: Address, nonce: u64, k: u8, ops: &[Op]) -> FrameTx {
    frame_tx(
        sender,
        nonce,
        &[k, 5],
        vec![
            verify(None, APPROVE_EXECUTION, vec![]),
            verify(Some(SPONSOR), APPROVE_PAYMENT, vec![]),
        ],
        ops,
    )
}

// ---------------------------------------------------------------- the plan

const ETHER: u128 = 1_000_000_000_000_000_000;

fn hexs(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn indicator(marker: u8, to: Address) -> Vec<u8> {
    [&[0xef, 0x01, marker][..], to.as_slice()].concat()
}

/// A transaction that must never be included; the pool's verdict is recorded, not required
/// (on the Ethereum profile the pool leaves the EIP-7851 retired-key check to block validation).
fn excluded(name: &str, raw: Vec<u8>, why: &str) -> Value {
    let mut v = sub(name, raw, false, None, why);
    v["expect"] = "excluded".into();
    v
}

/// One submission: the raw bytes, what the pool must do and, when included, the receipt status.
fn sub(name: &str, raw: Vec<u8>, accepted: bool, status: Option<u8>, why: &str) -> Value {
    let mut v = json!({
        "name": name, "raw": hexs(&raw), "keccak": format!("{:#x}", keccak256(&raw)),
        "expect": if accepted { "accepted" } else { "rejected" }, "why": why,
    });
    if raw[0] == 6 {
        let t = FrameTx::decode(&raw[1..]).unwrap();
        v["kind"] = "frame".into();
        v["sender"] = format!("{:#x}", t.sender).into();
        v["nonce"] = t.nonce_seq.into();
        v["identifyingHash"] = format!("{:#x}", t.identifying_hash()).into();
        v["maxFee"] = t.max_fee().to_string().into();
    } else {
        v["kind"] = format!("type{}", raw[0]).into();
        let (from, nonce) = SIGNED.with(|m| m.borrow()[&keccak256(&raw)]);
        v["sender"] = format!("{from:#x}").into();
        v["nonce"] = nonce.into();
    }
    if let Some(s) = status {
        v["status"] = s.into();
    }
    v
}

fn frame(name: &str, t: &FrameTx, accepted: bool, why: &str) -> Value {
    sub(name, t.encode(), accepted, accepted.then_some(1), why)
}

/// A readback after the step: `eq` an exact value, or `delta` against the value before the step, less
/// the fees the address paid for `fees` (transactions of this step).
fn chk(what: &str, addr: Address, extra: Value) -> Value {
    let mut v = json!({"what": what, "addr": format!("{addr:#x}")});
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

fn token_balance(a: Address) -> String {
    hexs(&erc20("balanceOf(address)", &[aw(a)]))
}

fn allowance(o: Address, s: Address) -> String {
    hexs(&erc20("allowance(address,address)", &[aw(o), aw(s)]))
}

fn word_hex(v: U256) -> String {
    format!("{v:#066x}")
}

fn step(id: &str, stage: u8, title: &str, subs: Vec<Value>, checks: Vec<Value>) -> Value {
    json!({"id": id, "stage": stage, "title": title, "submit": subs, "checks": checks})
}

/// The base allocation: the system contracts of the official `hegota-devnet` fixture release (see the
/// README next to it), and the genesis header fields.
fn base_genesis() -> Value {
    serde_json::from_str(include_str!(
        "../testdata/same-address-wallet/base-genesis.json"
    ))
    .unwrap()
}

fn acct(code: &[u8], nonce: u64, balance: u128, storage: &[(U256, B256)]) -> Value {
    let st: BTreeMap<String, String> = storage
        .iter()
        .map(|(k, v)| (word_hex(*k), format!("{v:#x}")))
        .collect();
    json!({"code": hexs(code), "nonce": format!("{nonce:#x}"), "balance": format!("{balance:#x}"), "storage": st})
}

fn genesis() -> Value {
    let mut g = base_genesis();
    let alloc = g["alloc"].as_object_mut().unwrap();
    let mut put = |a: Address, v: Value| {
        assert!(alloc.insert(format!("{a:#x}"), v).is_none());
    };
    let e = eoa(OWNER);
    put(e, acct(&indicator(0, INIT), 1, 1000 * ETHER, &[]));
    put(eoa(FUNDER), acct(&[], 0, 1000 * ETHER, &[]));
    // 1 wei: a SENDER frame that creates an account needs state gas the plan does not budget
    put(eoa(VAULT), acct(&[], 0, 1, &[]));
    put(eoa(X1), acct(&[], 0, ETHER, &[]));
    put(eoa(X2), acct(&[], 0, ETHER, &[]));
    put(eoa(FRESH), acct(&[], 0, ETHER, &[]));
    put(eoa(LOCKED), acct(&indicator(1, ECR_WALLET), 1, ETHER, &[]));
    put(WALLET, acct(&wallet_code(Build::default()), 1, 0, &[]));
    put(INIT, acct(&init_code(), 1, 0, &[]));
    let tokens = U256::from(1000u64) * U256::from(ETHER);
    put(
        TOKEN,
        acct(
            &token_code(),
            1,
            0,
            &[(U256::from_be_slice(e.as_slice()), B256::from(tokens))],
        ),
    );
    put(SPENDER, acct(&spender_code(), 1, 0, &[]));
    put(PERMIT, acct(&permit_code(), 1, 0, &[]));
    put(SPONSOR, acct(&sponsor_code(), 1, 1000 * ETHER, &[]));
    put(
        W2,
        acct(
            &indicator(1, WALLET),
            1,
            100 * ETHER,
            &[(U256::ZERO, word(6))],
        ),
    );
    let nc1 = Build {
        unbound_claim: true,
        ..Build::default()
    };
    let nc2 = Build {
        self_call: true,
        ..Build::default()
    };
    put(NC1_CODE, acct(&wallet_code(nc1), 1, 0, &[]));
    put(
        W_NC1,
        acct(
            &indicator(1, NC1_CODE),
            1,
            100 * ETHER,
            &[(U256::ZERO, word(1))],
        ),
    );
    put(NC2_CODE, acct(&wallet_code(nc2), 1, 0, &[]));
    put(
        W_NC2,
        acct(
            &indicator(1, NC2_CODE),
            1,
            100 * ETHER,
            &[(U256::ZERO, word(1))],
        ),
    );
    put(REVERTER, acct(&reverter_code(), 1, 0, &[]));
    put(SWEEP, acct(&sweep_code(), 1, 0, &[]));
    put(ECR_WALLET, acct(&ecrecover_wallet_code(), 1, 0, &[]));
    put(RECIPIENT, acct(&[], 0, 1, &[]));
    put(THIEF, acct(&[], 0, 1, &[]));
    g
}

fn plan() -> Value {
    let e = eoa(OWNER);
    let funder = eoa(FUNDER);
    let one = U256::from(ETHER);
    let tok = |n: u64| U256::from(n) * U256::from(ETHER);
    let mut steps = Vec::new();
    let mut en = 1u64; // the wallet's nonce
    let mut fnonce = 0u64; // the funder's nonce
    let mut fnext = || {
        fnonce += 1;
        fnonce - 1
    };
    let fee = |txs: &[&str]| json!(txs);

    // 1. migrate
    let t1 = ecdsa_tx(
        OWNER,
        en,
        e,
        U256::ZERO,
        &[word(1).0, word(2).0].concat(),
        500_000,
        &[],
    );
    steps.push(step(
        "S01-migrate",
        1,
        "migrate the delegated EOA at the same address; ECDSA retired (0xef0101 || WALLET)",
        vec![sub(
            "T01-migrate",
            t1,
            true,
            Some(1),
            "ECDSA call to itself: INIT stores the two key words and runs SETSELFDELEGATE(WALLET)",
        )],
        vec![
            chk(
                "code",
                e,
                json!({"before": hexs(&indicator(0, INIT)), "eq": hexs(&indicator(1, WALLET))}),
            ),
            chk(
                "storage",
                e,
                json!({"slot": word_hex(U256::from(0)), "eq": format!("{:#x}", word(1))}),
            ),
            chk(
                "storage",
                e,
                json!({"slot": word_hex(U256::from(1)), "eq": format!("{:#x}", word(2))}),
            ),
            chk("nonce", e, json!({"eq": (en + 1).to_string()})),
            chk(
                "balance",
                e,
                json!({"delta": "0", "fees": fee(&["T01-migrate"])}),
            ),
            chk(
                "call",
                TOKEN,
                json!({"data": token_balance(e), "label": "token(wallet)", "delta": "0"}),
            ),
        ],
    ));
    en += 1;

    // 2. pay ether and the token with a PQ proof
    let t2 = own(
        e,
        en,
        1,
        &[
            Op::Call(RECIPIENT, one, vec![]),
            Op::Call(
                TOKEN,
                U256::ZERO,
                erc20("transfer(address,uint256)", &[aw(RECIPIENT), w(tok(100))]),
            ),
        ],
    );
    steps.push(step("S02-pay", 2, "pay 1 ether and 100 tokens from the migrated account with a leanSPHINCS proof frame",
        vec![frame("T02-pay", &t2, true, "primary key 1")],
        vec![
            chk("balance", RECIPIENT, json!({"delta": ETHER.to_string()})),
            chk("balance", e, json!({"delta": format!("-{ETHER}"), "fees": fee(&["T02-pay"])})),
            chk("call", TOKEN, json!({"data": token_balance(RECIPIENT), "label": "token(recipient)", "delta": tok(100).to_string()})),
            chk("call", TOKEN, json!({"data": token_balance(e), "label": "token(wallet)", "delta": format!("-{}", tok(100))})),
            chk("nonce", e, json!({"eq": (en + 1).to_string()})),
        ]));
    en += 1;

    // 3. allowances
    let t3 = own(
        e,
        en,
        1,
        &[Op::Call(
            TOKEN,
            U256::ZERO,
            erc20("approve(address,uint256)", &[aw(SPENDER), w(tok(50))]),
        )],
    );
    steps.push(step("S03a-approve", 3, "approve 50 tokens to the allowance consumer",
        vec![frame("T03-approve", &t3, true, "primary key 1")],
        vec![chk("call", TOKEN, json!({"data": allowance(e, SPENDER), "label": "allowance(wallet, spender)", "eq": word_hex(tok(50))}))]));
    en += 1;
    let pull = |amount: U256| [aw(TOKEN), aw(e), aw(funder), w(amount)].concat();
    let t3b = ecdsa_tx(
        FUNDER,
        fnext(),
        SPENDER,
        U256::ZERO,
        &pull(tok(30)),
        200_000,
        &[],
    );
    let t3c = ecdsa_tx(
        FUNDER,
        fnext(),
        SPENDER,
        U256::ZERO,
        &pull(tok(21)),
        200_000,
        &[],
    );
    steps.push(step("S03b-spend", 3, "the consumer spends 30 of the allowance; 21 more is over the rest and reverts",
        vec![
            sub("T03b-spend-30", t3b, true, Some(1), "within the allowance"),
            sub("T03c-spend-21", t3c, true, Some(0), "over the remaining 20: transferFrom refuses"),
        ],
        vec![
            chk("call", TOKEN, json!({"data": allowance(e, SPENDER), "label": "allowance(wallet, spender)", "eq": word_hex(tok(20))})),
            chk("call", TOKEN, json!({"data": token_balance(funder), "label": "token(funder)", "delta": tok(30).to_string()})),
            chk("call", TOKEN, json!({"data": token_balance(e), "label": "token(wallet)", "delta": format!("-{}", tok(30))})),
        ]));

    // 4. atomic rollback and fees
    let t4 = own(
        e,
        en,
        1,
        &[
            Op::Call(RECIPIENT, one / U256::from(2), vec![]),
            Op::Call(
                TOKEN,
                U256::ZERO,
                erc20("transfer(address,uint256)", &[aw(RECIPIENT), w(tok(10))]),
            ),
            Op::Call(
                TOKEN,
                U256::ZERO,
                erc20("approve(address,uint256)", &[aw(SPENDER), w(U256::ZERO)]),
            ),
            Op::Call(REVERTER, U256::ZERO, vec![]),
        ],
    );
    steps.push(step("S04-rollback", 4, "a batch whose last operation reverts rolls back every earlier effect; the fee is still charged",
        vec![sub("T04-rollback", t4.encode(), true, None, "SENDER frame reverts (OP_FAILED); the transaction is included")],
        vec![
            chk("balance", RECIPIENT, json!({"delta": "0"})),
            chk("balance", e, json!({"delta": "0", "fees": fee(&["T04-rollback"]), "feeNonZero": true})),
            chk("call", TOKEN, json!({"data": token_balance(RECIPIENT), "label": "token(recipient)", "delta": "0"})),
            chk("call", TOKEN, json!({"data": allowance(e, SPENDER), "label": "allowance(wallet, spender)", "eq": word_hex(tok(20))})),
            chk("nonce", e, json!({"eq": (en + 1).to_string()})),
            chk("senderFrameStatus", e, json!({"tx": "T04-rollback", "eq": "0"})),
        ]));
    en += 1;

    // 5. rotate both keys
    let t5 = own(e, en, 1, &[Op::Primary(word(3)), Op::Recovery(word(4))]);
    steps.push(step("S05a-rotate", 5, "rotate the primary key (1 -> 3) and the recovery key (2 -> 4)",
        vec![frame("T05-rotate", &t5, true, "signed by the old primary key 1")],
        vec![
            chk("storage", e, json!({"slot": word_hex(U256::from(0)), "eq": format!("{:#x}", word(3))})),
            chk("storage", e, json!({"slot": word_hex(U256::from(1)), "eq": format!("{:#x}", word(4))})),
            chk("code", e, json!({"eq": hexs(&indicator(1, WALLET)), "label": "still 0xef0101: the ECDSA key does not come back"})),
        ]));
    en += 1;
    let pay1 = |k: u8, n: u64| own(e, n, k, &[Op::Call(RECIPIENT, U256::from(1), vec![])]);
    steps.push(step(
        "S05b-old-keys",
        5,
        "the old PQ keys stop working; the old ECDSA key does not come back",
        vec![
            frame(
                "T05x-old-primary",
                &pay1(1, en),
                false,
                "key 1 no longer in slot 0 or 1: VERIFY refuses (NO_CLAIM)",
            ),
            frame(
                "T05y-old-recovery",
                &pay1(2, en),
                false,
                "key 2 no longer in slot 1: VERIFY refuses (NO_CLAIM)",
            ),
            frame(
                "T05-new-primary",
                &pay1(3, en),
                true,
                "the new primary key 3",
            ),
        ],
        vec![
            chk("balance", RECIPIENT, json!({"delta": "1"})),
            chk("nonce", e, json!({"eq": (en + 1).to_string()})),
        ],
    ));
    en += 1;

    // 6. restart, then recover
    steps.push(json!({"id": "S06a-restart", "stage": 6, "title": "restart the building node mid-flow; state, nonce and keys as before",
        "special": "restart", "submit": [], "checks": [
            chk("nonce", e, json!({"eq": en.to_string()})),
            chk("code", e, json!({"eq": hexs(&indicator(1, WALLET))})),
            chk("storage", e, json!({"slot": word_hex(U256::from(0)), "eq": format!("{:#x}", word(3))})),
            chk("storage", e, json!({"slot": word_hex(U256::from(1)), "eq": format!("{:#x}", word(4))})),
            chk("balance", e, json!({"delta": "0"})),
        ]}));
    let t6 = own(e, en, 4, &[Op::Primary(word(7))]);
    steps.push(step(
        "S06b-recover",
        6,
        "recover with the recovery key 4: new primary key 7",
        vec![frame("T06-recover", &t6, true, "recovery key 4")],
        vec![
            chk(
                "storage",
                e,
                json!({"slot": word_hex(U256::from(0)), "eq": format!("{:#x}", word(7))}),
            ),
            chk(
                "storage",
                e,
                json!({"slot": word_hex(U256::from(1)), "eq": format!("{:#x}", word(4))}),
            ),
        ],
    ));
    en += 1;
    steps.push(step(
        "S06c-after-recovery",
        6,
        "the replaced primary key fails, the recovered one works",
        vec![
            frame(
                "T06x-replaced-primary",
                &pay1(3, en),
                false,
                "key 3 replaced: VERIFY refuses",
            ),
            frame("T06-recovered-primary", &pay1(7, en), true, "key 7"),
        ],
        vec![chk("balance", RECIPIENT, json!({"delta": "1"}))],
    ));
    en += 1;

    // 7. sponsorship
    let vault = eoa(VAULT);
    let t7a = sponsored(e, en, 7, &[Op::Sweep(vault)]);
    steps.push(step(
        "S07a-empty",
        7,
        "sponsored: the wallet sends its whole ether balance away and holds zero ether",
        vec![frame(
            "T07a-sponsored-sweep",
            &t7a,
            true,
            "wallet approves execution (key 7), sponsor approves payment (key 5)",
        )],
        vec![
            chk("balance", e, json!({"eq": "0"})),
            chk(
                "balance",
                SPONSOR,
                json!({"delta": "0", "fees": fee(&["T07a-sponsored-sweep"]), "feeNonZero": true}),
            ),
            chk("payer", SPONSOR, json!({"tx": "T07a-sponsored-sweep"})),
        ],
    ));
    en += 1;
    let t7x = frame_tx(
        e,
        en,
        &[5],
        vec![
            verify(None, APPROVE_EXECUTION, vec![]),
            verify(Some(SPONSOR), APPROVE_PAYMENT, vec![]),
        ],
        &[Op::Call(
            TOKEN,
            U256::ZERO,
            erc20("transfer(address,uint256)", &[aw(SPONSOR), w(tok(1))]),
        )],
    );
    let t7n = own(
        e,
        en,
        7,
        &[Op::Call(
            TOKEN,
            U256::ZERO,
            erc20("transfer(address,uint256)", &[aw(RECIPIENT), w(tok(1))]),
        )],
    );
    let t7b = sponsored(
        e,
        en,
        7,
        &[Op::Call(
            TOKEN,
            U256::ZERO,
            erc20("transfer(address,uint256)", &[aw(RECIPIENT), w(tok(5))]),
        )],
    );
    steps.push(step("S07b-sponsored", 7, "a zero-ether sender pays nothing; the sponsor has no spend rights over the sender's assets",
        vec![
            frame("T07x-sponsor-spends", &t7x, false, "only the sponsor's proof: the wallet's VERIFY refuses (NO_CLAIM)"),
            frame("T07n-unsponsored", &t7n, false, "the zero-ether sender cannot pay its own fee"),
            frame("T07b-sponsored-token", &t7b, true, "key 7 + sponsor key 5"),
        ],
        vec![
            chk("balance", e, json!({"eq": "0"})),
            chk("call", TOKEN, json!({"data": token_balance(RECIPIENT), "label": "token(recipient)", "delta": tok(5).to_string()})),
            chk("call", TOKEN, json!({"data": token_balance(SPONSOR), "label": "token(sponsor)", "eq": word_hex(U256::from(0))})),
            chk("balance", SPONSOR, json!({"delta": "0", "fees": fee(&["T07b-sponsored-token"]), "feeNonZero": true})),
        ]));
    en += 1;
    let back = U256::from(500 * ETHER);
    steps.push(step(
        "S07c-refill",
        7,
        "the vault sends 500 ether back (plain transfer into the wallet)",
        vec![sub(
            "T07c-refill",
            ecdsa_tx(VAULT, 0, e, back, &[], 100_000, &[]),
            true,
            Some(1),
            "plain ether into the wallet's receive entry",
        )],
        vec![chk("balance", e, json!({"eq": back.to_string()}))],
    ));

    // 8. foreign wallet, and negative control 1
    let foreign_plain = frame_tx(
        e,
        en,
        &[6],
        vec![verify(None, APPROVE_SCOPE, vec![])],
        &[Op::Sweep(THIEF)],
    );
    let foreign_keyed = frame_tx(
        e,
        en,
        &[6],
        vec![verify(None, APPROVE_SCOPE, word(6).to_vec())],
        &[Op::Sweep(THIEF)],
    );
    let w2 = own(W2, 1, 6, &[Op::Call(RECIPIENT, U256::from(1), vec![])]);
    let nc1 = frame_tx(
        W_NC1,
        1,
        &[6],
        vec![verify(None, APPROVE_SCOPE, word(6).to_vec())],
        &[Op::Sweep(THIEF)],
    );
    steps.push(step("S08-foreign", 8, "a valid claim for another wallet's key never authorizes this wallet",
        vec![
            frame("T08x-foreign-claim", &foreign_plain, false, "key 6 proven, slot 0/1 hold keys 7/4: NO_CLAIM"),
            frame("NC1-real-wallet", &foreign_keyed, false, "negative control 1 against the real wallet: key 6 named in the VERIFY data, still NO_CLAIM (the claim is bound to storage)"),
            frame("T08-other-wallet", &w2, true, "positive control: key 6 does authorize its own wallet W2"),
            frame("NC1-mutant", &nc1, true, "negative control 1 mutant (HASCLAIM alone, key from frame data): the attacker's key 6 drains it"),
        ],
        vec![
            chk("balance", e, json!({"delta": "0"})),
            chk("balance", RECIPIENT, json!({"delta": "1"})),
            // what the sweep leaves is the fee refund of EIP-8141: 0 at the lab's fees, the
            // unused gas at the fee price on an XDC chain (stage 8 on 5054 and 5055)
            chk("balance", W_NC1, json!({"leftAtMostRefund": fee(&["NC1-mutant"])})),
            chk("balance", THIEF, json!({"deltaPositive": true})),
        ]));

    // negative control 2: a call into the wallet from itself
    let inner = batch(&[Op::Call(RECIPIENT, U256::from(1), vec![])]);
    let nested =
        |s: Address, n: u64, k: u8| own(s, n, k, &[Op::Call(s, U256::ZERO, inner.clone())]);
    steps.push(step(
        "S08b-self-call",
        8,
        "negative control 2: the wallet refuses a call from itself inside its own batch",
        vec![sub(
            "NC2-real-wallet",
            nested(e, en, 7).encode(),
            true,
            None,
            "nested self-call: REENTRY, the batch reverts (OP_FAILED); fee charged",
        )],
        vec![
            chk("balance", RECIPIENT, json!({"delta": "0"})),
            chk(
                "senderFrameStatus",
                e,
                json!({"tx": "NC2-real-wallet", "eq": "0"}),
            ),
            chk("nonce", e, json!({"eq": (en + 1).to_string()})),
        ],
    ));
    en += 1;
    steps.push(step(
        "S08c-self-call-mutant",
        8,
        "negative control 2 mutant (no re-entry lock): the same nested call goes through",
        vec![frame(
            "NC2-mutant",
            &nested(W_NC2, 1, 1),
            true,
            "the mutant runs the nested batch",
        )],
        vec![
            chk("balance", RECIPIENT, json!({"delta": "1"})),
            chk(
                "senderFrameStatus",
                W_NC2,
                json!({"tx": "NC2-mutant", "eq": "1"}),
            ),
        ],
    ));

    // 9. reorg
    let t9 = own(e, en, 7, &[Op::Call(RECIPIENT, one, vec![])]);
    steps.push(json!({"id": "S09-reorg", "stage": 9, "title": "a reorganization re-includes the same signed bytes; valid once, never applied twice",
        "special": "reorg", "submit": [frame("T09-reorg", &t9, true, "pay 1 ether; included in X, X dropped, re-included in Y")],
        "checks": [
            chk("balance", RECIPIENT, json!({"delta": ETHER.to_string()})),
            chk("nonce", e, json!({"eq": (en + 1).to_string()})),
        ]}));
    en += 1;

    // 10. the old ECDSA key, everywhere
    let permit_hash = keccak256(b"xOne lab permit: same-address wallet");
    let permit = |n: u8| {
        [
            permit_hash.0.to_vec(),
            vrs(n, permit_hash),
            aw(eoa(n)).to_vec(),
        ]
        .concat()
    };
    let fresh = eoa(FRESH);
    steps.push(step("S10-old-key", 10, "the retired key fails for transactions, new EIP-7702 authorizations and ecRecover paths (EIP-8151)",
        vec![
            excluded("T10a-ecdsa-tx", ecdsa_tx(OWNER, en, RECIPIENT, U256::from(1), &[], 50_000, &[]), "retired key (EIP-7851): never included"),
            sub("T10b-7702-auth", ecdsa_tx(FUNDER, fnext(), RECIPIENT, U256::ZERO, &[], 200_000, &[authorization(OWNER, SWEEP, en)]), true, Some(1), "the authorization by the retired key is skipped"),
            sub("T10c-permit-retired", ecdsa_tx(FUNDER, fnext(), PERMIT, U256::ZERO, &permit(OWNER), 200_000, &[]), true, Some(0), "ecRecover gives no output for the 0xef0101 account"),
            sub("T10d-permit-control", ecdsa_tx(FUNDER, fnext(), PERMIT, U256::ZERO, &permit(FRESH), 200_000, &[]), true, Some(1), "control: a key-only account still permits"),
        ],
        vec![
            chk("code", e, json!({"eq": hexs(&indicator(1, WALLET))})),
            chk("nonce", e, json!({"eq": en.to_string()})),
            chk("storage", PERMIT, json!({"slot": format!("{:#x}", B256::left_padding_from(e.as_slice())), "eq": word_hex(U256::from(0))})),
            chk("storage", PERMIT, json!({"slot": format!("{:#x}", B256::left_padding_from(fresh.as_slice())), "eq": word_hex(U256::from(1))})),
        ]));

    // the EIP-7851 cases of the pin refresh, as negative scenarios
    let (x1, x2, locked) = (eoa(X1), eoa(X2), eoa(LOCKED));
    let sweep_data = |revert: bool| [aw(WALLET), w(U256::from(u8::from(revert)))].concat();
    steps.push(step(
        "H0-7851-01",
        10,
        "stealth sweep reverted: 7702 install, sweep, SETSELFDELEGATE, top-level revert",
        vec![sub(
            "H01-install-revert",
            ecdsa_tx(
                FUNDER,
                fnext(),
                x1,
                U256::ZERO,
                &sweep_data(true),
                300_000,
                &[authorization(X1, SWEEP, 0)],
            ),
            true,
            Some(0),
            "the sweep and the pending update roll back",
        )],
        vec![
            chk("code", x1, json!({"eq": hexs(&indicator(0, SWEEP))})),
            chk("balance", x1, json!({"delta": "0"})),
        ],
    ));
    steps.push(step(
        "H0-7851-01b",
        10,
        "after the reverted sweep the account's ECDSA key still works",
        vec![sub(
            "H01b-x1-ecdsa",
            ecdsa_tx(X1, 1, RECIPIENT, U256::from(1), &[], 100_000, &[]),
            true,
            Some(1),
            "indicator still 0xef0100",
        )],
        vec![chk("balance", RECIPIENT, json!({"delta": "1"}))],
    ));
    steps.push(step(
        "H0-7851-02",
        10,
        "stealth sweep: one authorization installs, sweeps and retires the key",
        vec![sub(
            "H02-install-sweep",
            ecdsa_tx(
                FUNDER,
                fnext(),
                x2,
                U256::ZERO,
                &sweep_data(false),
                300_000,
                &[authorization(X2, SWEEP, 0)],
            ),
            true,
            Some(1),
            "the account ends at 0xef0101 || WALLET",
        )],
        vec![
            chk("code", x2, json!({"eq": hexs(&indicator(1, WALLET))})),
            chk("balance", x2, json!({"delta": format!("-{SWEPT}")})),
        ],
    ));
    steps.push(step(
        "H0-7851-02b",
        10,
        "the swept account's ECDSA key is refused in the next block",
        vec![excluded(
            "H02b-x2-ecdsa",
            ecdsa_tx(X2, 1, RECIPIENT, U256::from(1), &[], 100_000, &[]),
            "retired key: never included",
        )],
        vec![chk("nonce", x2, json!({"eq": "1"}))],
    ));
    let lock_hash = keccak256(b"xOne lab: one-time key wallet");
    let lock_data = [
        lock_hash.0.to_vec(),
        vrs(LOCKED, lock_hash),
        aw(funder).to_vec(),
    ]
    .concat();
    steps.push(step("H0-7851-03", 10, "EXPECTED FAILURE of a wallet pattern: authorization only through ecRecover of its own key locks the funds",
        vec![sub("H03-ecrecover-wallet", ecdsa_tx(FUNDER, fnext(), locked, U256::ZERO, &lock_data, 200_000, &[]), true, Some(0), "ecRecover gives no output for the 0xef0101 account: the funds cannot move")],
        vec![
            chk("balance", locked, json!({"eq": ETHER.to_string()})),
            chk("nonce", e, json!({"eq": en.to_string(), "label": "the retired-key transaction T10a was never included"})),
            chk("nonce", x2, json!({"eq": "1", "label": "the retired-key transaction H02b was never included"})),
        ]));

    let mut names: BTreeMap<&str, String> = BTreeMap::new();
    for (n, a) in [
        ("wallet", e),
        ("funder", funder),
        ("vault", vault),
        ("x1", x1),
        ("x2", x2),
        ("fresh", fresh),
        ("locked", locked),
        ("WALLET", WALLET),
        ("INIT", INIT),
        ("TOKEN", TOKEN),
        ("SPENDER", SPENDER),
        ("PERMIT", PERMIT),
        ("SPONSOR", SPONSOR),
        ("W2", W2),
        ("W_NC1", W_NC1),
        ("W_NC2", W_NC2),
        ("RECIPIENT", RECIPIENT),
        ("THIEF", THIEF),
    ] {
        names.insert(n, format!("{a:#x}"));
    }
    let code = wallet_code(Build::default());
    let label = if chain_id() == 1 {
        "lab | Ethereum profile | one wallet | no XDC claim".to_string()
    } else {
        format!(
            "lab | XDC chain {} (XDPoS, bogotaTime) | one wallet",
            chain_id()
        )
    };
    json!({
        "label": label,
        "chainId": chain_id(),
        "pins": {"eip8141": "2a8d5a46", "eip7851": "7620737a", "eip8151": "78597b80", "leanSphincs": "ethereum/lean-sphincs@e03316d"},
        "wallet": {"runtime": hexs(&code), "keccak": format!("{:#x}", keccak256(&code))},
        "accounts": names,
        "genesis": genesis(),
        "steps": steps,
    })
}

// ---------------------------------------------------------------- tests

fn committed_wallet() -> Vec<u8> {
    hex::decode(include_str!("../testdata/same-address-wallet/wallet.runtime.hex").trim()).unwrap()
}

/// keccak256 of the committed wallet runtime code.
const WALLET_CODE_HASH: &str =
    include_str!("../testdata/same-address-wallet/wallet.runtime.keccak");

/// The wallet build is reproducible: two builds are byte-identical and equal the committed bytes.
#[test]
fn wallet_rebuild_is_byte_identical() {
    let (a, b) = (wallet_code(Build::default()), wallet_code(Build::default()));
    assert_eq!(a, b);
    assert_eq!(
        a,
        committed_wallet(),
        "rebuild differs from testdata/same-address-wallet/wallet.runtime.hex"
    );
    assert_eq!(format!("{:#x}", keccak256(&a)), WALLET_CODE_HASH.trim());
}

/// Immutable: no upgrade path and no classical owner in the wallet's opcodes (no delegatecall,
/// callcode, selfdestruct, create, SETSELFDELEGATE, ecRecover call), and it stores only its two
/// key slots.
#[test]
fn wallet_has_no_upgrade_path_and_no_classical_owner() {
    let ops = opcodes(&wallet_code(Build::default()));
    for banned in [0xf4u8, 0xf2, 0xff, 0xf0, 0xf5, SETSELFDELEGATE, STATICCALL] {
        assert!(!ops.contains(&banned), "opcode {banned:#04x} in the wallet");
    }
    // every SSTORE is preceded by PUSH0 or PUSH1 1: slot 0 or 1
    let code = wallet_code(Build::default());
    for (i, b) in code.iter().enumerate() {
        if *b == SSTORE && opcodes(&code[..=i]).last() == Some(&SSTORE) {
            assert!(
                code[i - 1] == PUSH0 || code[i - 2..i] == [0x60, 1],
                "SSTORE at {i} is not on slot 0 or 1"
            );
        }
    }
}

/// The two negative controls differ from the wallet exactly at the intended check.
#[test]
fn negative_controls_differ_only_at_their_check() {
    let real = wallet_code(Build::default());
    let nc1 = wallet_code(Build {
        unbound_claim: true,
        ..Build::default()
    });
    let nc2 = wallet_code(Build {
        self_call: true,
        ..Build::default()
    });
    assert_ne!(real, nc1);
    assert_ne!(real, nc2);
    // NC1 reads the key from call data in VERIFY, the wallet never does before its batch
    assert!(
        opcodes(&nc1).iter().filter(|o| **o == CALLDATALOAD).count()
            > opcodes(&real)
                .iter()
                .filter(|o| **o == CALLDATALOAD)
                .count()
    );
    // NC2 has no transient storage: no lock
    assert!(!opcodes(&nc2).contains(&TLOAD) && !opcodes(&nc2).contains(&TSTORE));
    assert!(opcodes(&real).contains(&TLOAD) && opcodes(&real).contains(&TSTORE));
}

/// Every frame transaction of the plan decodes, and each proof frame's claim holds under the
/// shipping verifier, except where the plan expects a refusal for another reason: the refusals
/// are VERIFY or fee refusals, never a broken proof.
#[test]
fn every_planned_proof_holds() {
    let p = plan();
    let mut frames = 0;
    for s in p["steps"].as_array().unwrap() {
        for t in s["submit"].as_array().unwrap() {
            let raw = hex::decode(t["raw"].as_str().unwrap().trim_start_matches("0x")).unwrap();
            if raw[0] != 6 {
                continue;
            }
            let tx = FrameTx::decode(&raw[1..]).unwrap();
            assert_eq!(tx.encode(), raw);
            let h = tx.signature_hash();
            for f in tx.frames.iter().filter(|f| f.mode == Mode::Proof) {
                let (k, m, proof) = resolve_claim(&f.data, h).unwrap();
                assert_eq!(m, h, "{}: the claim is over the signature hash", t["name"]);
                assert!(
                    leansphincs_verifier(&[k.as_slice(), m.as_slice(), proof].concat()),
                    "{}: proof frame claim must hold",
                    t["name"]
                );
                frames += 1;
            }
        }
    }
    assert!(frames >= 20, "{frames} proof frames");
}

/// Write the plan the campaign driver reads: `SAW_PLAN=/path/plan.json cargo test -p pq-lab --test same_address_wallet -- --ignored write_plan`.
/// For an XDC chain add `SAW_CHAIN_ID=5054` (or 5055): the transactions are signed for that chain with
/// XDC fee caps, and `same_address_wallet.py alloc` takes the accounts for its genesis.
#[test]
#[ignore = "writes the campaign plan to $SAW_PLAN"]
fn write_plan() {
    let path = std::env::var("SAW_PLAN").expect("SAW_PLAN");
    std::fs::write(&path, serde_json::to_string_pretty(&plan()).unwrap() + "\n").unwrap();
}

/// Write the committed wallet bytes after a deliberate change:
/// `cargo test -p pq-lab --test same_address_wallet -- --ignored write_wallet`.
#[test]
#[ignore = "writes testdata/same-address-wallet/wallet.runtime.*"]
fn write_wallet() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/same-address-wallet");
    let code = wallet_code(Build::default());
    std::fs::write(dir.join("wallet.runtime.hex"), hex::encode(&code) + "\n").unwrap();
    std::fs::write(
        dir.join("wallet.runtime.keccak"),
        format!("{:#x}\n", keccak256(&code)),
    )
    .unwrap();
}
