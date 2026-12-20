//! Lab hash-based one-time-key vault for the EVM. Research only: nothing here ships
//! (`tests/no_ship.rs`), nothing is deployed, no PQ id is used.
//!
//! The PQSB paper (section 2.2, Figure 1) needs its puzzle only because Bitcoin Script cannot read
//! the transaction. EVM code can: `CALLDATACOPY` + `KECCAK256` give the verifier the message, so a
//! plain Winternitz one-time signature (the section 2.1 idea with w = 16) verifies directly, with
//! no search by the signer and only opcodes that XDC already runs.
//!
//! Scheme: n = 32 bytes, w = 16, 64 message digits + 3 checksum digits = 67 chains.
//! Chain step `F(x, i, j) = keccak256(x ++ uint256(16 i + j))`; `pk_i = F^15(sk_i)`;
//! `root = keccak256(pk_0 ++ ... ++ pk_66)`. Message digest
//! `d = keccak256(chainid ++ vault ++ payload)`, payload = `next_root ++ to ++ value` (32 bytes each).
//! The vault stores `root` in slot 0. A valid spend sets slot 0 to `next_root` (a fresh one-time
//! key) and sends `value` to `to`. Calldata = `sig (67 * 32) ++ payload (96)`.

use alloy_primitives::{keccak256, Address, B256, U256};

pub const CHAINS: usize = 67;
pub const SIG_LEN: usize = CHAINS * 32;
pub const PAYLOAD_LEN: usize = 96;
pub const CALLDATA_LEN: usize = SIG_LEN + PAYLOAD_LEN;

fn step(x: &[u8; 32], i: usize, j: usize) -> [u8; 32] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(x);
    b[32..].copy_from_slice(&U256::from(16 * i + j).to_be_bytes::<32>());
    keccak256(b).0
}

fn chain(mut x: [u8; 32], i: usize, from: usize, to: usize) -> [u8; 32] {
    for j in from..to {
        x = step(&x, i, j);
    }
    x
}

/// 64 base-16 digits of `d`, most significant first, then 3 checksum digits of sum(15 - d_i).
pub fn digits(d: &B256) -> [usize; CHAINS] {
    let mut out = [0usize; CHAINS];
    let mut csum = 0usize;
    for (i, o) in out.iter_mut().take(64).enumerate() {
        let b = d[i / 2];
        *o = if i % 2 == 0 {
            (b >> 4) as usize
        } else {
            (b & 15) as usize
        };
        csum += 15 - *o;
    }
    out[64] = (csum >> 8) & 15;
    out[65] = (csum >> 4) & 15;
    out[66] = csum & 15;
    out
}

pub struct Wots {
    sk: [[u8; 32]; CHAINS],
    pub root: B256,
}

impl Wots {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut sk = [[0u8; 32]; CHAINS];
        for (i, s) in sk.iter_mut().enumerate() {
            let mut b = [0u8; 40];
            b[..32].copy_from_slice(seed);
            b[32..].copy_from_slice(&(i as u64).to_be_bytes());
            *s = keccak256(b).0;
        }
        let mut ends = Vec::with_capacity(SIG_LEN);
        for (i, s) in sk.iter().enumerate() {
            ends.extend_from_slice(&chain(*s, i, 0, 15));
        }
        Self {
            sk,
            root: keccak256(&ends),
        }
    }

    pub fn sign_digest(&self, d: &B256) -> Vec<u8> {
        let mut sig = Vec::with_capacity(SIG_LEN);
        for (i, a) in digits(d).iter().enumerate() {
            sig.extend_from_slice(&chain(self.sk[i], i, 0, *a));
        }
        sig
    }
}

/// The root a signature implies for digest `d` (the native mirror of the bytecode).
pub fn implied_root(d: &B256, sig: &[u8]) -> Option<B256> {
    if sig.len() != SIG_LEN {
        return None;
    }
    let mut ends = Vec::with_capacity(SIG_LEN);
    for (i, a) in digits(d).iter().enumerate() {
        let x: [u8; 32] = sig[32 * i..32 * i + 32].try_into().unwrap();
        ends.extend_from_slice(&chain(x, i, *a, 15));
    }
    Some(keccak256(&ends))
}

pub fn payload(next_root: B256, to: Address, value: U256) -> [u8; PAYLOAD_LEN] {
    let mut p = [0u8; PAYLOAD_LEN];
    p[..32].copy_from_slice(next_root.as_slice());
    p[44..64].copy_from_slice(to.as_slice());
    p[64..].copy_from_slice(&value.to_be_bytes::<32>());
    p
}

/// `d = keccak256(chainid ++ vault ++ payload)`, chainid and vault as 32-byte words.
pub fn digest(chain_id: u64, vault: Address, payload: &[u8]) -> B256 {
    let mut b = Vec::with_capacity(64 + payload.len());
    b.extend_from_slice(&U256::from(chain_id).to_be_bytes::<32>());
    b.extend_from_slice(&[0u8; 12]);
    b.extend_from_slice(vault.as_slice());
    b.extend_from_slice(payload);
    keccak256(&b)
}

// ------------------------------------------------------------------------- assembler

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: Vec<(u32, usize)>,
    fix: Vec<(usize, u32)>,
}

impl Asm {
    fn op(&mut self, ops: &[u8]) -> &mut Self {
        self.code.extend_from_slice(ops);
        self
    }
    fn push1(&mut self, v: u8) -> &mut Self {
        self.op(&[0x60, v])
    }
    fn push2(&mut self, v: usize) -> &mut Self {
        let v = u16::try_from(v).expect("fits PUSH2");
        self.op(&[0x61, (v >> 8) as u8, v as u8])
    }
    fn push_label(&mut self, l: u32) -> &mut Self {
        self.fix.push((self.code.len() + 1, l));
        self.op(&[0x61, 0, 0])
    }
    fn label(&mut self, l: u32) -> &mut Self {
        self.labels.push((l, self.code.len()));
        self.op(&[JUMPDEST])
    }
    fn finish(mut self) -> Vec<u8> {
        for (at, l) in &self.fix {
            let pos = self.labels.iter().find(|(x, _)| x == l).expect("label").1;
            self.code[*at] = (pos >> 8) as u8;
            self.code[*at + 1] = pos as u8;
        }
        self.code
    }
}

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const SHR: u8 = 0x1c;
const KECCAK: u8 = 0x20;
const ADDRESS: u8 = 0x30;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const CHAINID: u8 = 0x46;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const GAS: u8 = 0x5a;
const JUMPDEST: u8 = 0x5b;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;
const CALL: u8 = 0xf1;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;
const STOP: u8 = 0x00;

const L_REVERT: u32 = 0;

/// Memory: 0x00..0x40 chain-step input, 0x40 digest, 0x60 checksum, 0x80.. chain ends (67 words),
/// then the hashed region `chainid ++ vault ++ payload`.
const ENDS: usize = 0x80;
const HASHED: usize = ENDS + SIG_LEN;

/// Runtime bytecode of the W-OTS vault. The 67 chains are unrolled; each keeps a short loop over
/// its remaining steps, so the code is straight-line except for those loops.
pub fn wots_vault_code() -> Vec<u8> {
    let mut a = Asm::default();
    // exact calldata length
    a.push2(CALLDATA_LEN)
        .op(&[CALLDATASIZE, EQ, ISZERO])
        .push_label(L_REVERT)
        .op(&[JUMPI]);
    // d = keccak256(chainid ++ address ++ payload)
    a.op(&[CHAINID]).push2(HASHED).op(&[MSTORE]);
    a.op(&[ADDRESS]).push2(HASHED + 32).op(&[MSTORE]);
    a.push1(PAYLOAD_LEN as u8)
        .push2(SIG_LEN)
        .push2(HASHED + 64)
        .op(&[CALLDATACOPY]);
    a.push2(64 + PAYLOAD_LEN)
        .push2(HASHED)
        .op(&[KECCAK])
        .push1(0x40)
        .op(&[MSTORE]);
    for i in 0..CHAINS {
        let (src, shift) = if i < 64 {
            (0x40, 4 * (63 - i))
        } else {
            (0x60, 4 * (66 - i))
        };
        a.push1(src)
            .op(&[MLOAD])
            .push1(shift as u8)
            .op(&[SHR])
            .push1(0x0f)
            .op(&[AND]); // [a]
        if i < 64 {
            a.op(&[DUP1])
                .push1(0x0f)
                .op(&[SUB])
                .push1(0x60)
                .op(&[MLOAD, ADD])
                .push1(0x60)
                .op(&[MSTORE]);
        }
        a.push2(32 * i).op(&[CALLDATALOAD, SWAP1]); // [x, j]
        let (lp, end) = (1 + 2 * i as u32, 2 + 2 * i as u32);
        a.label(lp);
        a.op(&[DUP1])
            .push1(0x0f)
            .op(&[EQ])
            .push_label(end)
            .op(&[JUMPI]);
        a.op(&[SWAP1]).push1(0).op(&[MSTORE]); // mstore(0, x)            [j]
        a.op(&[DUP1])
            .push2(16 * i)
            .op(&[ADD])
            .push1(0x20)
            .op(&[MSTORE]); // mstore(0x20, 16i + j)
        a.push1(0x40)
            .push1(0)
            .op(&[KECCAK, SWAP1])
            .push1(1)
            .op(&[ADD]); // [x', j + 1]
        a.push_label(lp).op(&[JUMP]);
        a.label(end);
        a.op(&[POP]).push2(ENDS + 32 * i).op(&[MSTORE]);
    }
    // root check, rotate, pay
    a.push2(SIG_LEN)
        .push2(ENDS)
        .op(&[KECCAK])
        .push1(0)
        .op(&[SLOAD, EQ, ISZERO]);
    a.push_label(L_REVERT).op(&[JUMPI]);
    a.push2(SIG_LEN).op(&[CALLDATALOAD]).push1(0).op(&[SSTORE]);
    a.push1(0).op(&[DUP1, DUP1, DUP1]);
    a.push2(SIG_LEN + 64)
        .op(&[CALLDATALOAD])
        .push2(SIG_LEN + 32)
        .op(&[CALLDATALOAD, GAS, CALL, ISZERO]);
    a.push_label(L_REVERT).op(&[JUMPI, STOP]);
    a.label(L_REVERT).push1(0).op(&[DUP1, REVERT]);
    a.finish()
}

/// Classical reference vault with the same payload and digest: `ecrecover(d, v, r, s)` must equal
/// the owner address in slot 0, then slot 0 is set to the next owner and `value` is sent.
/// Calldata = `v ++ r ++ s ++ payload` (6 words); payload `next_owner ++ to ++ value`.
pub fn ecdsa_vault_code() -> Vec<u8> {
    let mut a = Asm::default();
    const H: usize = 0x100;
    a.push2(96 + PAYLOAD_LEN)
        .op(&[CALLDATASIZE, EQ, ISZERO])
        .push_label(L_REVERT)
        .op(&[JUMPI]);
    a.op(&[CHAINID]).push2(H).op(&[MSTORE]);
    a.op(&[ADDRESS]).push2(H + 32).op(&[MSTORE]);
    a.push1(PAYLOAD_LEN as u8)
        .push1(96)
        .push2(H + 64)
        .op(&[CALLDATACOPY]);
    a.push2(64 + PAYLOAD_LEN)
        .push2(H)
        .op(&[KECCAK])
        .push1(0)
        .op(&[MSTORE]);
    a.push1(96).push1(0).push1(0x20).op(&[CALLDATACOPY]); // v r s at 0x20..0x80
    a.push1(0x20)
        .push1(0x80)
        .push1(0x80)
        .push1(0)
        .push1(1)
        .op(&[GAS, STATICCALL, POP]);
    a.push1(0x80).op(&[MLOAD]).push1(0).op(&[SLOAD, EQ, ISZERO]);
    a.push_label(L_REVERT).op(&[JUMPI]);
    a.push1(96).op(&[CALLDATALOAD]).push1(0).op(&[SSTORE]);
    a.push1(0).op(&[DUP1, DUP1, DUP1]);
    a.push1(160)
        .op(&[CALLDATALOAD])
        .push1(128)
        .op(&[CALLDATALOAD, GAS, CALL, ISZERO]);
    a.push_label(L_REVERT).op(&[JUMPI, STOP]);
    a.label(L_REVERT).push1(0).op(&[DUP1, REVERT]);
    a.finish()
}
