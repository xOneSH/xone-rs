#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! A leanSPHINCS account as an EIP-8141 account under the Hegotá frame payload (lab, in memory).
//!
//! The account is lab code assembled in this file. A PROOF frame on the protocol verifier
//! `LEANSPHINCS_VERIFIER` (`0x81a3`, evaluated natively, 21,200 gas) carries the public key and a
//! signature of the transaction's signature hash. The account's VERIFY frame tests that claim with
//! `HASCLAIM(0x81a3, storage[0], TXPARAM 8)`, where storage slot 0 holds keccak256 of the public key,
//! and `APPROVE`s only when the claim holds. The signatures come from the lab signer
//! `src/lean_sphincs_sign.rs` (test keys only).
//!
//! The EVM verifier is the runtime code of slice-so/wallet `LeanSphincsVerifier` at `e249d5cf` (MIT; see
//! `testdata/lean-sphincs/README.md`), a second implementation of EthLib `c4474ed4` next to
//! `src/lean_sphincs.rs`. It can no longer authorize a frame account: a contract verifier runs in the
//! pure context on the raw input `key || msg || proof`, and this verifier takes an ABI call, while no
//! frame can read a proof. It stays as a measured verifier (part 1) and as the code the gas probe
//! calls from a DEFAULT frame.
//!
//! Parts: 1. the EVM verifier against every EthLib KAT; 2. the committed state-test fixtures
//! (`testdata/frame-account`) are what this file generates; 3. the public pool and the prefix
//! simulator; 4. sizes, intrinsic gas and the gas cap. The state tests themselves run in
//! `xone evm statetest` (`bin/xone` test `pq_frame_account_fixtures`). Nothing here proves the
//! scheme is secure, the verifier audited, or the parameter set final.

#[allow(dead_code)]
#[path = "../src/lean_sphincs.rs"]
mod lean_sphincs;
#[path = "../src/lean_sphincs_sign.rs"]
mod lean_sphincs_sign;

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use alloy_primitives::{address, hex, keccak256, Address, Bytes, B256, U256};
use revm::{
    context::TxEnv,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use serde_json::{json, Value};
use xone_builder::txpool::{
    frame::{PrefixSimulator, MAX_VERIFY_GAS},
    special::Authority,
    Config, Error, Pool, PoolTx, TX_MAX_SIZE,
};
use xone_evm::{
    frame::{self, Frame, FrameError, FrameTx, Mode, Profile, APPROVE_SCOPE},
    frame_claim::LEANSPHINCS_VERIFIER,
    frame_sphincs,
    handler::{build_evm, XdcHandler},
    spec::XdcBlock,
};
use xone_executor::frame_sim::{DynView, SimHead};
use xone_state::{Account, StateRead};

const VERIFIER: Address = address!("00000000000000000000000000000000001ea115");
const ACCOUNT: Address = address!("00000000000000000000000000000000a5500001");
/// The contract of the gas probe: the account's program in its probe variant, run in a DEFAULT frame.
const PROBE: Address = address!("00000000000000000000000000000000a5500002");
const RECIPIENT: Address = address!("00000000000000000000000000000000000b0b01");
/// keccak256 of the verifier runtime code in `testdata/lean-sphincs/verifier-e249d5cf.runtime.hex`.
const VERIFIER_CODE_HASH: &str = "9605490ae022ba82392ec3a87af8016ff24a2bba7ea83eaa16bf4962372d984c";
const SIG_LEN: usize = lean_sphincs::SIG_LEN;
/// logsHash of the one EIP-7708 transfer log of the SENDER frame (this client's own value, no second client).
const TRANSFER_LOGS: &str = "0x6e880b8030cc673c4904311ef8a5bcb47975affc2064af422f752f158dcfd664";
/// Foundry `forge test` (Osaka rules) gas of one warm STATICCALL of the valid known answer, from
/// `xcheck/lean-sphincs` `Gas.t.sol`: 138,746 measured in Solidity around the call, 137,159 with only the
/// two GAS reads (the way the frame probe measures).
const FORGE_WARM_GAS_SOLIDITY: u64 = 138_746;
const FORGE_WARM_GAS: u64 = 137_159;
const NO_LOGS: &str = "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347";
/// The leanSPHINCS proof frame's limit: the warm entry access (100) and the verifier's 21,200.
const PROOF_GAS: u64 = 21_300;
const LEAN_PK_LEN: usize = lean_sphincs_sign::PK_LEN;
const LEAN_SIG_LEN: usize = lean_sphincs_sign::SIG_LEN;

fn verifier_code() -> Vec<u8> {
    let c =
        hex::decode(include_str!("../testdata/lean-sphincs/verifier-e249d5cf.runtime.hex").trim())
            .unwrap();
    assert_eq!(hex::encode(keccak256(&c)), VERIFIER_CODE_HASH);
    c
}

fn verify_selector() -> [u8; 4] {
    keccak256(b"verify(bytes,bytes32,bytes)")[..4]
        .try_into()
        .unwrap()
}

// ---------------------------------------------------------------- the account, assembled

const PUSH0: u8 = 0x5f;
const JUMPDEST: u8 = 0x5b;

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
        self.code.push(0x5f + v.len() as u8);
        self.code.extend_from_slice(v);
        self
    }
    fn jumpi(&mut self, label: &'static str) -> &mut Self {
        self.code.push(0x61);
        self.fixups.push((self.code.len(), label));
        self.code.extend_from_slice(&[0, 0]);
        self.op(0x57)
    }
    fn label(&mut self, l: &'static str) -> &mut Self {
        self.labels.insert(l, self.code.len());
        self.op(JUMPDEST)
    }
    fn done(mut self) -> Vec<u8> {
        for (at, l) in &self.fixups {
            let to = u16::try_from(self.labels[l]).unwrap();
            self.code[*at..*at + 2].copy_from_slice(&to.to_be_bytes());
        }
        self.code
    }
}

// opcodes by name, for reading the program below
const MSTORE: u8 = 0x52;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const MLOAD: u8 = 0x51;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const SHL: u8 = 0x1b;
const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const GAS: u8 = 0x5a;
const POP: u8 = 0x50;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;
const SWAP2: u8 = 0x91;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;
const TIMESTAMP: u8 = 0x42;
const APPROVE: u8 = 0xaa;
const TXPARAM: u8 = 0xb0;
const HASCLAIM: u8 = 0xb4;

/// What the account adds to the plain program (off in the account the fixtures call "valid").
#[derive(Clone, Copy, Default)]
struct Variant {
    /// A banned opcode (`TIMESTAMP`) before the work, for the public-pool trace rule.
    banned: bool,
}

/// The account's runtime code: approve both scopes when the transaction proves the claim
/// `(verifier, storage[0], signature hash)`, else revert.
fn account_code(verifier: Address, v: Variant) -> Vec<u8> {
    let mut a = Asm::default();
    if v.banned {
        a.op(TIMESTAMP).op(POP);
    }
    // HASCLAIM(verifier, key, msg): msg is pushed first, the verifier last (the top of the stack)
    a.n(8).op(TXPARAM).n(0).op(SLOAD);
    a.bytes(verifier.as_slice()).op(HASCLAIM);
    a.op(ISZERO).jumpi("fail");
    a.n(3).n(0).n(0).op(APPROVE); // both scopes, empty return
    a.label("fail").n(0).n(0).op(REVERT);
    a.done()
}

fn plain_probe(verifier: Address, store: bool) -> Vec<u8> {
    let mut a = Asm::default();
    a.bytes(&verify_selector()).n(0xe0).op(SHL).n(0).op(MSTORE);
    a.n(0x60)
        .n(4)
        .op(MSTORE)
        .n(0xa0)
        .n(68)
        .op(MSTORE)
        .n(32)
        .n(100)
        .op(MSTORE);
    a.n(0).op(CALLDATALOAD).n(132).op(MSTORE);
    a.n(32).op(CALLDATALOAD).n(36).op(MSTORE);
    a.n(64).op(CALLDATASIZE).op(SUB).op(DUP1).n(164).op(MSTORE);
    a.n(64).n(196).op(CALLDATACOPY);
    let call = |a: &mut Asm| {
        a.n(32).n(0).n(164).op(MLOAD).n(196).op(ADD).n(0);
        a.bytes(verifier.as_slice()).op(GAS).op(STATICCALL);
    };
    call(&mut a);
    a.op(POP).op(GAS);
    call(&mut a);
    a.op(GAS).op(SWAP1).op(SWAP2).op(SUB);
    if store {
        a.n(1).op(SSTORE).op(POP).op(0x00);
    } else {
        a.n(0).op(MSTORE).op(POP);
        a.n(32).n(0).op(0xf3);
    }
    a.done()
}

/// A verifier stand-in that accepts everything: returns the success selector. Plumbing tests only.
fn accept_all() -> Vec<u8> {
    let mut a = Asm::default();
    a.bytes(&verify_selector())
        .n(0xe0)
        .op(SHL)
        .n(0)
        .op(MSTORE)
        .n(32)
        .n(0)
        .op(0xf3);
    a.done()
}

/// A stand-in that reads its own storage (a foreign read for the caller's trace rules).
fn reads_storage() -> Vec<u8> {
    let mut a = Asm::default();
    a.n(0).op(SLOAD).op(POP);
    a.code.extend(accept_all());
    a.done()
}

const SAFE: Address = address!("00000000000000000000000000000000a5500003");
const CALLER: u8 = 0x33;
const ADDRESS: u8 = 0x30;
const KECCAK: u8 = 0x20;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const OR: u8 = 0x17;
const CALL: u8 = 0xf1;

/// A 2-of-3 owner contract in the shape of a Safe, lab code. Storage: slot 0 the PQ owner (the account), slots
/// 1 and 2 the ECDSA co-signers, slot 3 the nonce. Call data `to(32) | value(32) | { v(32) r(32) s(32) } x n`.
/// The PQ owner counts when it is the caller (the SENDER frame, so only after its VERIFY frame approved);
/// each ECDSA signature over `keccak256(safe | nonce | to | value)` counts once, in strictly rising signer order,
/// when it recovers to slot 1 or 2. Fewer than 2 counted: revert. Else nonce + 1, then CALL `to` with `value` (a failed call reverts both).
fn safe_code() -> Vec<u8> {
    let mut a = Asm::default();
    a.op(ADDRESS).n(0).op(MSTORE);
    a.n(3).op(SLOAD).n(32).op(MSTORE);
    a.n(0).op(CALLDATALOAD).n(64).op(MSTORE);
    a.n(32).op(CALLDATALOAD).n(96).op(MSTORE);
    a.n(128).n(0).op(KECCAK).n(0x100).op(MSTORE); // hash
    a.op(CALLER).n(0).op(SLOAD).op(EQ).n(0x200).op(MSTORE); // count
    for (i, next) in ["next0", "next1"].into_iter().enumerate() {
        let o = 64 + 96 * i as u64;
        a.n(o + 96).op(CALLDATASIZE).op(LT).jumpi("enough");
        a.n(o).op(CALLDATALOAD).n(0x120).op(MSTORE);
        a.n(o + 32).op(CALLDATALOAD).n(0x140).op(MSTORE);
        a.n(o + 64).op(CALLDATALOAD).n(0x160).op(MSTORE);
        a.n(0).n(0x180).op(MSTORE);
        // ecrecover(hash, v, r, s) -> mem[0x180]
        a.n(32)
            .n(0x180)
            .n(128)
            .n(0x100)
            .n(1)
            .op(GAS)
            .op(STATICCALL)
            .op(POP);
        // the signer must rise above the last counted one
        a.n(0x220)
            .op(MLOAD)
            .n(0x180)
            .op(MLOAD)
            .op(GT)
            .op(ISZERO)
            .jumpi(next);
        a.n(0x180).op(MLOAD).n(1).op(SLOAD).op(EQ);
        a.n(0x180).op(MLOAD).n(2).op(SLOAD).op(EQ);
        a.op(OR).op(ISZERO).jumpi(next);
        a.n(0x200).op(MLOAD).n(1).op(ADD).n(0x200).op(MSTORE);
        a.n(0x180).op(MLOAD).n(0x220).op(MSTORE);
        a.label(next);
    }
    a.label("enough");
    a.n(2).n(0x200).op(MLOAD).op(LT).jumpi("fail");
    a.n(3).op(SLOAD).n(1).op(ADD).n(3).op(SSTORE); // the nonce goes up before the call: no re-entry on it
    a.n(0)
        .n(0)
        .n(0)
        .n(0)
        .n(96)
        .op(MLOAD)
        .n(64)
        .op(MLOAD)
        .op(GAS)
        .op(CALL);
    a.op(ISZERO).jumpi("fail");
    a.op(0x00);
    a.label("fail").n(0).n(0).op(REVERT);
    a.done()
}

// ---------------------------------------------------------------- part 1: the EVM verifier

fn bogota_spec(chain_id: u64) -> xone_chainspec::ChainSpec {
    let mut spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    spec.eip7910
        .as_mut()
        .unwrap()
        .time_forks
        .push((0, "bogota".into()));
    spec.chain_id = chain_id;
    spec
}

/// One CALL of `to` in memory under the Bogota rules: success, output, gas used by the transaction.
fn evm_call(
    spec: &xone_chainspec::ChainSpec,
    codes: &[(Address, Vec<u8>)],
    to: Address,
    data: Vec<u8>,
) -> (bool, Vec<u8>, u64) {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        Address::repeat_byte(0xca),
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(20)),
            ..Default::default()
        },
    );
    for (a, c) in codes {
        let code = Bytecode::new_raw(Bytes::copy_from_slice(c));
        db.insert_account_info(
            *a,
            AccountInfo {
                code_hash: code.hash_slow(),
                code: Some(code),
                ..Default::default()
            },
        );
    }
    let block = XdcBlock {
        number: 1,
        timestamp: 2_000_000_000,
        gas_limit: 100_000_000,
        base_fee: Some(7),
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };
    let mut evm = build_evm(db, spec, &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: Address::repeat_byte(0xca),
        kind: TxKind::Call(to),
        data: data.into(),
        gas_limit: 20_000_000,
        gas_price: 7,
        chain_id: Some(1),
        ..Default::default()
    };
    let res = XdcHandler::default().run(&mut evm).unwrap();
    let out = match &res {
        revm::context::result::ExecutionResult::Success { output, .. } => output.data().to_vec(),
        _ => vec![],
    };
    (res.is_success(), out, res.tx_gas_used())
}

/// ABI call data of `verify(bytes key, bytes32 hash, bytes sig)`.
fn verify_calldata(pk: &[u8], msg: &[u8; 32], sig: &[u8]) -> Vec<u8> {
    let word = |n: usize| U256::from(n).to_be_bytes::<32>();
    let pad = |b: &[u8]| {
        let mut v = b.to_vec();
        v.resize(b.len().div_ceil(32) * 32, 0);
        v
    };
    let key_part = [word(pk.len()).to_vec(), pad(pk)].concat();
    [
        verify_selector().to_vec(),
        word(0x60).to_vec(),
        msg.to_vec(),
        word(0x60 + key_part.len()).to_vec(),
        key_part,
        word(sig.len()).to_vec(),
        pad(sig),
    ]
    .concat()
}

fn evm_verify(pk: &[u8], msg: &[u8; 32], sig: &[u8]) -> (bool, u64) {
    let (ok, out, gas) = evm_call(
        &bogota_spec(1),
        &[(VERIFIER, verifier_code())],
        VERIFIER,
        verify_calldata(pk, msg, sig),
    );
    assert!(ok, "the verifier refuses by value, it does not revert");
    assert_eq!(out.len(), 32);
    (out[..4] == verify_selector(), gas)
}

struct Kat {
    name: String,
    expected: Option<bool>,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn kats(tsv: &str) -> Vec<Kat> {
    let h = |s: &str| hex::decode(s).unwrap();
    tsv.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Kat {
                name: f[0].into(),
                expected: match f[1] {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                },
                pk: h(f[2]),
                msg: h(f[3]),
                sig: h(f[4]),
            }
        })
        .collect()
}

/// Step 1: every EthLib `c4474ed4` verify case through the EVM verifier under the Bogota rules gives the
/// expected answer, and a vector of the scheme before EthLib `dce7a2de` is rejected, by the EVM verifier
/// and by the lab verifier.
#[test]
fn evm_verifier_passes_every_c4474ed4_case_and_rejects_the_older_revision() {
    verifier_code();
    let all = kats(include_str!("../testdata/lean-sphincs/ethlib-c4474ed4.tsv"));
    assert_eq!(all.len(), 26);
    let (mut run, mut not_representable, mut valid) = (0, vec![], 0);
    for c in &all {
        let want = c.expected.unwrap_or(false);
        // the interface takes a bytes32: a message of another length cannot be passed
        let Ok(msg) = <[u8; 32]>::try_from(c.msg.as_slice()) else {
            not_representable.push(c.name.clone());
            continue;
        };
        let (got, _) = evm_verify(&c.pk, &msg, &c.sig);
        assert_eq!(got, want, "{}", c.name);
        assert_eq!(
            lean_sphincs::verify(&c.pk, &msg, &c.sig),
            want,
            "{} (lab)",
            c.name
        );
        run += 1;
        valid += usize::from(got);
    }
    assert_eq!(not_representable, ["verify_short_message"]);
    assert_eq!((run, valid), (25, 3));
    for c in kats(include_str!("../testdata/lean-sphincs/older-61b63f1a.tsv")) {
        let msg: [u8; 32] = c.msg.as_slice().try_into().unwrap();
        assert_eq!(c.sig.len(), SIG_LEN);
        assert!(!evm_verify(&c.pk, &msg, &c.sig).0, "{}", c.name);
        assert!(
            !lean_sphincs::verify(&c.pk, &msg, &c.sig),
            "{} (lab)",
            c.name
        );
    }
}

/// The gas of one warm verifier call on the valid known answer, from the same call sequence the frame
/// account uses (no frame opcodes), under the Osaka rules (what Foundry runs) and the Bogota rules (what
/// the state tests run). Lab, not a performance claim: the numbers are printed with `--nocapture` and
/// recorded in docs/pq. The two rules agree here or they do not; the test pins what this client does.
#[test]
fn warm_verifier_call_gas_under_osaka_and_bogota() {
    let all = kats(include_str!("../testdata/lean-sphincs/ethlib-c4474ed4.tsv"));
    let c = all
        .iter()
        .find(|c| c.name == "verify_valid_known_answer")
        .unwrap();
    let data = [c.pk.clone(), c.msg.clone(), c.sig.clone()].concat();
    let mut osaka = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    osaka.chain_id = 1;
    let probe = [
        (VERIFIER, verifier_code()),
        (PROBE, plain_probe(VERIFIER, false)),
    ];
    let gas = |spec: &xone_chainspec::ChainSpec| {
        let (ok, out, _) = evm_call(spec, &probe, PROBE, data.clone());
        assert!(ok);
        u64::from_be_bytes(out[24..32].try_into().unwrap())
    };
    let (o, b) = (gas(&osaka), gas(&bogota_spec(1)));
    eprintln!("warm verifier call gas: osaka {o}, bogota {b}, Foundry {FORGE_WARM_GAS} ({FORGE_WARM_GAS_SOLIDITY} with Solidity around the call)");
    assert_eq!(o, b, "the rules do not change this call");
    assert!(o.abs_diff(FORGE_WARM_GAS) <= 5, "{o}");
}

/// The probe fixture's warm verifier call gas: the plain probe on the probe frame's input (the valid
/// known answer), which `bin/xone` `pq_frame_account_fixtures` checks against the in-frame run to the unit.
const FRAME_PROBE_GAS: u64 = 137_156;

/// The in-frame probe and the plain probe give the same gas on the same input: a gap between two figures
/// is the input, not the frame. The verifier's gas depends on the signature and message (the spread over
/// a few inputs is printed). The probe frame's own input, run through the plain probe with no frame
/// opcodes under the Osaka and the Bogota rules, gives the figure the probe fixture records.
#[test]
fn in_frame_gas_gap_is_the_input_not_the_frame() {
    let probe_tx = probe_transaction();
    let data = probe_tx.frames[2].data.to_vec();
    let mut osaka = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    osaka.chain_id = 1;
    let probe = [
        (VERIFIER, verifier_code()),
        (PROBE, plain_probe(VERIFIER, false)),
    ];
    for spec in [&osaka, &bogota_spec(1)] {
        let (ok, out, _) = evm_call(spec, &probe, PROBE, data.clone());
        assert!(ok);
        let g = u64::from_be_bytes(out[24..32].try_into().unwrap());
        assert_eq!(
            g, FRAME_PROBE_GAS,
            "same input, no frame: the recorded figure"
        );
    }
    // other inputs move the figure by more than 60 gas (lab): it is a property of the signature
    let k = lab_key(1);
    let spread: Vec<u64> = (0u8..3)
        .map(|m| {
            let msg = [m; 32];
            let d = [k.public().to_vec(), msg.to_vec(), k.sign(&msg)].concat();
            let (_, out, _) = evm_call(&osaka, &probe, PROBE, d);
            u64::from_be_bytes(out[24..32].try_into().unwrap())
        })
        .collect();
    eprintln!("same key, three messages: {spread:?}");
    assert!(spread.iter().any(|g| g.abs_diff(FRAME_PROBE_GAS) > 60));
}

// ---------------------------------------------------------------- part 2: the fixtures

/// A key of the lab signer for the EthLib `c4474ed4` scheme the EVM verifier checks (the probe's spread).
fn lab_key(n: u8) -> lean_sphincs::sign::Key {
    lean_sphincs::sign::Key::new([n; 32], [n ^ 0x5a; 16])
}

/// A leanSPHINCS test key (the scheme of `0x81a3`), seed `[n; 32]`, made once per test binary.
fn key(n: u8) -> &'static lean_sphincs_sign::Key {
    static KEYS: [OnceLock<lean_sphincs_sign::Key>; 3] = [const { OnceLock::new() }; 3];
    KEYS[usize::from(n)].get_or_init(|| lean_sphincs_sign::Key::new([n; 32]))
}

/// The claim key of `k`: keccak256 of its public key, what the account stores in slot 0.
fn key_word(k: &lean_sphincs_sign::Key) -> [u8; 32] {
    keccak256(k.public()).0
}

/// 10^18 wei, the total the sender allows (as the EEST frame fixtures), and 2 wei of tip per gas.
const MAX_FEE: &[u8] = &[0x0d, 0xe0, 0xb6, 0xb3, 0xa7, 0x64, 0x00, 0x00];
const VERIFY_GAS: u64 = 10_000;

/// A transaction of `ACCOUNT` with `proof` as frame 0, the VERIFY frame on the sender (both scopes)
/// and a SENDER frame paying `value` to `RECIPIENT`.
fn with_proof(proof: Frame, nonce: u64, value: u64, verify_gas: u64) -> FrameTx {
    FrameTx {
        chain_id: 1,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: nonce,
        sender: ACCOUNT,
        frames: vec![
            proof,
            Frame {
                mode: Mode::Verify,
                flags: APPROVE_SCOPE,
                to: None,
                execution_gas: verify_gas,
                state_gas: 0,
                value: U256::ZERO,
                data: Bytes::new(),
            },
            Frame {
                mode: Mode::Sender,
                flags: 0,
                to: Some(RECIPIENT),
                execution_gas: 50_000,
                state_gas: 0,
                value: U256::from(value),
                data: Bytes::new(),
            },
        ],
        max_fee: Bytes::from_static(MAX_FEE),
        max_priority_fee: Bytes::from_static(&[2]),
        blob_hashes: vec![],
    }
}

/// A PROOF frame on `verifier` with the claim `(key, signature hash)` and `proof`.
fn proof_frame(verifier: Address, key: [u8; 32], proof: &[u8], gas: u64) -> Frame {
    Frame {
        mode: Mode::Proof,
        flags: 0,
        to: Some(verifier),
        execution_gas: gas,
        state_gas: 0,
        value: U256::ZERO,
        data: Bytes::from([key.as_slice(), &[0; 32], proof].concat()),
    }
}

/// The transaction with a leanSPHINCS proof frame for `k`: the public key, then a signature of zero
/// bytes until `signed` fills it (the proof is elided from the signature hash, its length is not).
fn tx(k: &lean_sphincs_sign::Key, nonce: u64, value: u64, verify_gas: u64) -> FrameTx {
    let proof = [k.public().as_slice(), &[0; LEAN_SIG_LEN]].concat();
    let p = proof_frame(LEANSPHINCS_VERIFIER, key_word(k), &proof, PROOF_GAS);
    with_proof(p, nonce, value, verify_gas)
}

/// `t` with its proof signed by `k` over the signature hash followed by four zero bytes.
fn signed(k: &lean_sphincs_sign::Key, mut t: FrameTx) -> FrameTx {
    let mut m = [0u8; lean_sphincs_sign::MSG_LEN];
    m[..32].copy_from_slice(t.signature_hash().as_slice());
    let mut d = t.frames[0].data[..64 + LEAN_PK_LEN].to_vec();
    d.extend_from_slice(&k.sign(&m));
    t.frames[0].data = Bytes::from(d);
    t
}

/// The signature inside `t`'s proof frame.
fn signature_of(t: &FrameTx) -> &[u8] {
    &t.frames[0].data[64 + LEAN_PK_LEN..]
}

/// `t` with byte `i` of its signature flipped.
fn flip(t: &FrameTx, i: usize) -> FrameTx {
    let mut t = t.clone();
    let mut d = t.frames[0].data.to_vec();
    d[64 + LEAN_PK_LEN + i] ^= 1;
    t.frames[0].data = Bytes::from(d);
    t
}

fn pre_account(code: &[u8], nonce: u64, balance: u64, key0: Option<[u8; 32]>) -> Value {
    json!({
        "nonce": format!("{nonce:#x}"),
        "balance": format!("{balance:#x}"),
        "code": format!("0x{}", hex::encode(code)),
        "storage": key0.map_or(json!({}), |k| json!({"0x00": format!("0x{}", hex::encode(k))})),
    })
}

/// One state-test case (the EEST `state_test` shape the `xone evm statetest` runner reads): the signed
/// transaction in `txbytes`, `expectException` when it must be rejected. `hash` is filled by
/// `xone evm statetest` (see `testdata/frame-account/README.md`); `_pq` is what the runner test asserts.
fn case(name: &str, t: &FrameTx, k0: [u8; 32], nonce: u64, variant: Variant, pq: Value) -> Value {
    let mut pre = BTreeMap::new();
    let mut put = |a: Address, v: Value| pre.insert(format!("{a:#x}"), v);
    put(VERIFIER, pre_account(&verifier_code(), 1, 0, None));
    put(
        ACCOUNT,
        pre_account(
            &account_code(LEANSPHINCS_VERIFIER, variant),
            nonce,
            10u64.pow(18),
            Some(k0),
        ),
    );
    put(RECIPIENT, pre_account(&[], 0, 1, None));
    let mut entry = json!({
        "hash": format!("{:#x}", B256::ZERO),
        "logs": pq["logs"].as_str().unwrap_or(if pq["expectException"].is_null() { TRANSFER_LOGS } else { NO_LOGS }),
        "txbytes": format!("0x{}", hex::encode(t.encode())),
        "indexes": {"data": 0, "gas": 0, "value": 0},
    });
    if let Some(e) = pq["expectException"].as_str() {
        entry["expectException"] = e.into();
    }
    json!({
        name: {
            "_info": {"comment": "lab fixture of labs/pq/tests/frame_account.rs, re-encoded for the Hegota frame payload (EIP-8141 at 2a8d5a46): a leanSPHINCS proof frame on 0x81a3 and an account that tests its claim with HASCLAIM; the expected root is from a run of xone evm statetest. The EVM verifier in pre is slice-so/wallet e249d5cf (MIT), called only by the gas probe"},
            "_pq": pq,
            "config": {"chainid": "0x01", "blobSchedule": {}},
            "env": {
                "currentCoinbase": "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba",
                "currentGasLimit": "0x07270e00", "currentNumber": "0x01", "currentTimestamp": "0x03e8",
                "currentRandom": format!("{:#x}", B256::ZERO), "currentDifficulty": "0x00",
                "currentBaseFee": "0x07", "currentExcessBlobGas": "0x00", "slotNumber": "0x00",
            },
            "pre": pre,
            "transaction": {"chainId": "0x01", "frames": "see txbytes"},
            "post": {"Bogota": [entry]},
        }
    })
}

/// The ECDSA test keys of the Safe co-signers (secp256k1, `[n; 32]`): test code only.
fn ecdsa_key(n: u8) -> Address {
    let sk = k256::ecdsa::SigningKey::from_bytes(&[n; 32].into()).unwrap();
    let point = sk.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
}

/// What the owners sign: `keccak256(safe | nonce 1 | to | value)`, as `safe_code` computes it.
fn safe_hash(value: U256) -> B256 {
    keccak256(
        [
            B256::left_padding_from(SAFE.as_slice()).0,
            U256::from(1).to_be_bytes::<32>(),
            B256::left_padding_from(RECIPIENT.as_slice()).0,
            value.to_be_bytes::<32>(),
        ]
        .concat(),
    )
}

/// One co-signature as `safe_code` reads it: v, r, s, each in a 32-byte word.
fn ecdsa_sign(n: u8, hash: &B256) -> Vec<u8> {
    let sk = k256::ecdsa::SigningKey::from_bytes(&[n; 32].into()).unwrap();
    let (sig, rec) = sk.sign_prehash_recoverable(&hash.0).unwrap();
    let mut v = [0u8; 32];
    v[31] = 27 + rec.to_byte();
    [v.to_vec(), sig.to_bytes().to_vec()].concat()
}

/// Logs hash of the valid Safe payment: one EIP-7708 transfer log from the Safe to the recipient (arithmetic: the
/// same construction gives `TRANSFER_LOGS` for a payment from the account).
const SAFE_LOGS: &str = "0x835fabe568b27595a3f3ea7f4009d4c9cf0cd256a6d1e8216bd851140b98017c";

const VERIFY_FAILED: &str = "invalid frame execution: VERIFY frame failed";
/// The text of a transaction whose proof frame claim does not hold.
const REPLACE_OUTCOME: &str = "replacement transaction underpriced";
const PROOF_FAILED: &str = "invalid frame execution: proof frame claim does not hold";
const INVALID: &str = "TransactionException.TYPE_6_INVALID_FRAME_EXECUTION";

/// The valid transaction with a DEFAULT frame between VERIFY and SENDER, to the probe contract, which
/// calls the EVM verifier twice on the valid known answer and stores the warm call's gas (lab).
fn probe_transaction() -> FrameTx {
    let k = key(1);
    let kat = kats(include_str!("../testdata/lean-sphincs/ethlib-c4474ed4.tsv"))
        .into_iter()
        .find(|c| c.name == "verify_valid_known_answer")
        .unwrap();
    let mut t = tx(k, 1, 1000, VERIFY_GAS);
    t.frames.insert(
        2,
        Frame {
            mode: Mode::Default,
            flags: 0,
            to: Some(PROBE),
            execution_gas: 600_000,
            state_gas: 300_000,
            value: U256::ZERO,
            data: Bytes::from([kat.pk, kat.msg, kat.sig].concat()),
        },
    );
    signed(k, t)
}

/// Every fixture file by name. Deterministic: the lab signer has no randomness.
fn fixtures() -> BTreeMap<&'static str, Value> {
    let (k, other) = (key(1), key(2));
    let w = key_word(k);
    let mut m = BTreeMap::new();
    let good = signed(k, tx(k, 1, 1000, VERIFY_GAS));
    m.insert(
        "valid",
        case(
            "pq_valid_verify_frame",
            &good,
            w,
            1,
            Variant::default(),
            json!({"expectGasUsed": "0x5df20"}),
        ),
    );
    // the gas probe: the valid transaction with a DEFAULT frame to the probe contract, which stores the
    // gas of its second verifier call
    let mut c = case(
        "pq_gas_probe",
        &probe_transaction(),
        w,
        1,
        Variant::default(),
        json!({"expectGasUsed": "0xf0660", "probeSlot": "0x01", "probeAddress": format!("{PROBE:#x}"), "probeGas": FRAME_PROBE_GAS}),
    );
    c["pq_gas_probe"]["pre"][format!("{PROBE:#x}")] =
        pre_account(&plain_probe(VERIFIER, true), 1, 0, None);
    m.insert("probe", c);
    let rejected = |text: &str| json!({"expectException": INVALID, "expectError": text});
    m.insert(
        "tampered",
        case(
            "pq_tampered_signature",
            &flip(&good, 5000),
            w,
            1,
            Variant::default(),
            rejected(PROOF_FAILED),
        ),
    );
    // one byte short: the committed proof length changes too, and the verifier refuses any other length
    let mut short = good.clone();
    let n = short.frames[0].data.len();
    short.frames[0].data = short.frames[0].data.slice(..n - 1);
    m.insert(
        "wrong_length",
        case(
            "pq_wrong_length",
            &short,
            w,
            1,
            Variant::default(),
            rejected(PROOF_FAILED),
        ),
    );
    // a good proof of key 1, the account holds key 2: the claim holds, the account's test fails
    m.insert(
        "wrong_key",
        case(
            "pq_wrong_key",
            &good,
            key_word(other),
            1,
            Variant::default(),
            rejected(VERIFY_FAILED),
        ),
    );
    // the transaction changed after signing: the signature hash no longer matches
    let mut moved = good.clone();
    moved.frames[2].value = U256::from(1001);
    m.insert(
        "altered_transaction",
        case(
            "pq_altered_transaction",
            &moved,
            w,
            1,
            Variant::default(),
            rejected(PROOF_FAILED),
        ),
    );
    // Safe 2-of-3: the account is the PQ owner; one ECDSA co-signer signs the Safe hash inside the SENDER frame
    let cosigner = ecdsa_key(0x11);
    let cosig = |n: u8| ecdsa_sign(n, &safe_hash(U256::from(1000)));
    let safe_tx = |sigs: &[u8]| {
        let mut t = tx(k, 1, 0, VERIFY_GAS);
        t.frames[2].to = Some(SAFE);
        t.frames[2].execution_gas = 150_000;
        t.frames[2].data = Bytes::from(
            [
                B256::left_padding_from(RECIPIENT.as_slice()).0.to_vec(),
                U256::from(1000).to_be_bytes::<32>().to_vec(),
                sigs.to_vec(),
            ]
            .concat(),
        );
        signed(k, t)
    };
    let with_safe = |mut c: Value, expect: Value| {
        let (_, t) = c.as_object_mut().unwrap().iter_mut().next().unwrap();
        t["pre"][format!("{SAFE:#x}")] = json!({
            "nonce": "0x1", "balance": format!("{:#x}", 10u64.pow(18)), "code": format!("0x{}", hex::encode(safe_code())),
            "storage": {
                "0x00": format!("{:#x}", B256::left_padding_from(ACCOUNT.as_slice())),
                "0x01": format!("{:#x}", B256::left_padding_from(cosigner.as_slice())),
                "0x02": format!("{:#x}", B256::left_padding_from(ecdsa_key(0x22).as_slice())),
                "0x03": "0x01",
            },
        });
        t["_pq"]["expectPost"] = expect;
        c
    };
    let paid = json!({format!("{RECIPIENT:#x}"): {"balance": "0x3e9"}, format!("{SAFE:#x}"): {"storage": {"0x03": "0x02"}}});
    let unpaid = json!({format!("{RECIPIENT:#x}"): {"balance": "0x1"}, format!("{SAFE:#x}"): {"storage": {"0x03": "0x01"}}});
    let good_safe = safe_tx(&cosig(0x11));
    m.insert(
        "safe_valid",
        with_safe(
            case(
                "pq_safe_valid",
                &good_safe,
                w,
                1,
                Variant::default(),
                json!({"expectGasUsed": "0x60760", "logs": SAFE_LOGS}),
            ),
            paid,
        ),
    );
    // the PQ signature is tampered: the proof fails, the transaction is rejected
    m.insert(
        "safe_tampered",
        with_safe(
            case(
                "pq_safe_tampered",
                &flip(&good_safe, 5000),
                w,
                1,
                Variant::default(),
                rejected(PROOF_FAILED),
            ),
            unpaid.clone(),
        ),
    );
    // no co-signer: the PQ signature is good, the Safe refuses in the SENDER frame. The transaction is valid and
    // included: the frame reverts, the sender still pays the fee, so there is no rejection and no exception name.
    m.insert(
        "safe_missing_cosigner",
        with_safe(
            case(
                "pq_safe_missing_cosigner",
                &safe_tx(&[]),
                w,
                1,
                Variant::default(),
                json!({"expectGasUsed": "0x5ef60", "logs": NO_LOGS}),
            ),
            unpaid.clone(),
        ),
    );
    // a signature of a key that is not an owner counts for nothing
    m.insert(
        "safe_stranger_cosigner",
        with_safe(
            case(
                "pq_safe_stranger_cosigner",
                &safe_tx(&cosig(0x33)),
                w,
                1,
                Variant::default(),
                json!({"expectGasUsed": "0x60760", "logs": NO_LOGS}),
            ),
            unpaid,
        ),
    );
    // the account's nonce is already 2: the same transaction (nonce 1) again
    m.insert("replayed_nonce", case("pq_replayed_nonce", &good, w, 2, Variant::default(),
        json!({"expectException": "TransactionException.NONCE_MISMATCH_TOO_LOW", "expectError": "nonce too low"})));
    m
}

fn fixture_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/frame-account")
}

/// Regenerate the fixtures keeping the `hash` roots they already hold:
/// `cargo test -p pq-lab --test frame_account -- --ignored write_fixtures`, then fill the roots.
#[test]
#[ignore = "writes testdata/frame-account"]
fn write_fixtures() {
    std::fs::create_dir_all(fixture_dir()).unwrap();
    for (n, mut v) in fixtures() {
        let p = fixture_dir().join(format!("{n}.json"));
        if let Ok(old) = std::fs::read_to_string(&p) {
            let old: Value = serde_json::from_str(&old).unwrap();
            let (k, t) = v.as_object_mut().unwrap().iter_mut().next().unwrap();
            if let Some(h) = old[k]["post"]["Bogota"][0]["hash"].as_str() {
                t["post"]["Bogota"][0]["hash"] = h.into();
            }
        }
        std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
}

/// The committed fixtures are what this file generates (the roots aside).
#[test]
fn committed_fixtures_are_current() {
    for (n, v) in fixtures() {
        let p = fixture_dir().join(format!("{n}.json"));
        let mut have: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        let mut want = v;
        for d in [&mut have, &mut want] {
            let (_, t) = d.as_object_mut().unwrap().iter_mut().next().unwrap();
            t["post"]["Bogota"][0]["hash"] = Value::Null;
        }
        assert_eq!(have, want, "{n}: regenerate with `write_fixtures`");
    }
}

fn fixture_tx(n: &str) -> (Value, Vec<u8>) {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(fixture_dir().join(format!("{n}.json"))).unwrap(),
    )
    .unwrap();
    let (_, t) = v.as_object().unwrap().iter().next().unwrap();
    let raw = hex::decode(
        t["post"]["Bogota"][0]["txbytes"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    (t.clone(), raw)
}

fn decode(n: &str) -> FrameTx {
    FrameTx::decode_with(&fixture_tx(n).1[1..], Profile::Hegota0).unwrap()
}

/// The protocol verifier's verdict on a proof frame's data, by the shipping code.
fn proof_holds(t: &FrameTx) -> bool {
    let d = &t.frames[0].data;
    let mut input = d[..32].to_vec();
    input.extend_from_slice(t.signature_hash().as_slice());
    input.extend_from_slice(&d[64..]);
    xone_evm::frame_claim::leansphincs_verifier(&input)
}

/// What the fixtures claim, checked without any EVM: the valid transaction's proof holds under the
/// shipping verifier over its signature hash, for the key the account stores; the tamper cases differ
/// from it exactly where they say and fail the verifier.
#[test]
fn fixtures_carry_what_they_claim() {
    let pk = key(1).public();
    let good = decode("valid");
    assert_eq!(good.frames[0].to, Some(LEANSPHINCS_VERIFIER));
    assert_eq!(&good.frames[0].data[..32], keccak256(pk).as_slice());
    assert_eq!(
        &good.frames[0].data[32..64],
        &[0; 32],
        "msg 0: the signature hash"
    );
    assert_eq!(&good.frames[0].data[64..100], pk.as_slice());
    let sig = signature_of(&good);
    assert_eq!(sig.len(), frame_sphincs::SIGNATURE_LEN);
    assert!(proof_holds(&good));
    let t = decode("tampered");
    assert_eq!(
        t.signature_hash(),
        good.signature_hash(),
        "the proof is elided from the hash"
    );
    assert!(!proof_holds(&t));
    let diff: Vec<usize> = (0..LEAN_SIG_LEN)
        .filter(|i| signature_of(&t)[*i] != sig[*i])
        .collect();
    assert_eq!(diff, [5000]);
    let s = decode("wrong_length");
    assert_eq!(signature_of(&s).len(), LEAN_SIG_LEN - 1);
    assert_ne!(
        s.signature_hash(),
        good.signature_hash(),
        "the proof length is committed"
    );
    assert!(!proof_holds(&s));
    assert!(!proof_holds(&decode("altered_transaction")));
    // the wrong-key case carries the valid transaction; its account stores another key
    assert_eq!(decode("wrong_key"), good);
    let (v, _) = fixture_tx("wrong_key");
    let slot0 = v["pre"][format!("{ACCOUNT:#x}")]["storage"]["0x00"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(slot0, format!("0x{}", hex::encode(key_word(key(2)))));
    // the fixture's account holds the code this file assembles, and the probe the EVM verifier
    let (v, _) = fixture_tx("valid");
    let code = |a: Address| {
        v["pre"][format!("{a:#x}")]["code"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        code(ACCOUNT),
        format!(
            "0x{}",
            hex::encode(account_code(LEANSPHINCS_VERIFIER, Variant::default()))
        )
    );
    assert_eq!(
        code(VERIFIER),
        format!("0x{}", hex::encode(verifier_code()))
    );
}

/// The lab signer agrees with the shipping verifier: a signature verifies, and a flipped byte or another
/// message does not.
#[test]
fn lab_signer_round_trips_through_the_shipping_verifier() {
    let k = key(1);
    let m = [7u8; lean_sphincs_sign::MSG_LEN];
    let sig = k.sign(&m);
    assert_eq!(sig.len(), frame_sphincs::SIGNATURE_LEN);
    assert!(frame_sphincs::verify(&k.public(), &m, &sig));
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert!(!frame_sphincs::verify(&k.public(), &m, &bad));
    assert!(!frame_sphincs::verify(
        &k.public(),
        &[8u8; lean_sphincs_sign::MSG_LEN],
        &sig
    ));
}

// ---------------------------------------------------------------- part 3: the public pool

#[derive(Default)]
struct St(HashMap<Address, Account>, HashMap<(Address, B256), U256>);

impl StateRead for St {
    fn account(&self, a: Address) -> Option<Account> {
        self.0.get(&a).cloned()
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.1.get(&(a, k)).copied().unwrap_or(U256::ZERO)
    }
}

fn world(account: &[u8], verifier: Option<&[u8]>, key0: [u8; 32], nonce: u64, tx_cost: U256) -> St {
    let acc = |code: &[u8], nonce: u64, balance: U256| Account {
        nonce,
        balance: balance.into(),
        code_hash: keccak256(code),
        ..Account::default()
    };
    let mut s = St::default();
    s.0.insert(
        ACCOUNT,
        acc(
            account,
            nonce,
            U256::from(10u64).pow(U256::from(40)) + tx_cost,
        ),
    );
    if let Some(v) = verifier {
        s.0.insert(VERIFIER, acc(v, 1, U256::ZERO));
    }
    s.0.insert(
        RECIPIENT,
        Account {
            balance: U256::from(1).into(),
            ..Account::default()
        },
    );
    s.1.insert((ACCOUNT, B256::ZERO), U256::from_be_bytes(key0));
    s
}

/// The real simulator over an in-memory code store.
struct Sim {
    spec: xone_chainspec::ChainSpec,
    codes: BTreeMap<B256, Bytes>,
}

impl Sim {
    fn new(spec: xone_chainspec::ChainSpec, codes: &[&[u8]]) -> Self {
        Self {
            spec,
            codes: codes
                .iter()
                .map(|c| (keccak256(c), Bytes::copy_from_slice(c)))
                .collect(),
        }
    }
}

impl xone_consensus::chain::BlockReader for Sim {
    fn header(&self, _: B256, _: u64) -> Option<xone_consensus::chain::HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<xone_consensus::chain::SignTx>> {
        None
    }
}

impl xone_executor::Env for Sim {
    fn hash_of(&self, _: u64) -> Option<B256> {
        None
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, xone_primitives::WideBalance)> {
        vec![]
    }
    fn code(&self, h: B256) -> Option<Bytes> {
        self.codes.get(&h).cloned()
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

impl PrefixSimulator for Sim {
    fn simulate(
        &self,
        state: &dyn StateRead,
        head: &SimHead,
        f: &FrameTx,
        len: usize,
        deploy: Option<usize>,
    ) -> Result<(), String> {
        xone_executor::frame_sim::simulate_prefix(
            &self.spec,
            &DynView(state),
            self,
            head,
            f,
            len,
            deploy,
        )
    }
}

fn pool(sim: Sim) -> Pool {
    let mut p = Pool::new(
        bogota_spec(1),
        &Config::default(),
        Authority::Syncing,
        10,
        36_000_000,
    )
    .unwrap();
    p.set_head_info(2_000_000_000, Some(7));
    p.set_prefix_simulator(std::sync::Arc::new(sim));
    p
}

fn admit(p: &mut Pool, st: &St, t: &FrameTx) -> Result<(), String> {
    let t = PoolTx::decode_in(&t.encode(), 1, p.frame_profile()).map_err(|e| e.to_string())?;
    match p.add_decoded(st, 2_000_000_000, vec![Ok(t)]).remove(0) {
        Ok(()) => Ok(()),
        Err(Error::FrameTx(m)) => Err(m),
        Err(e) => Err(e.to_string()),
    }
}

fn sim_head() -> SimHead {
    SimHead {
        number: 11,
        timestamp: 2_000_000_000,
        gas_limit: 36_000_000,
        base_fee: 7,
    }
}

/// The native leanSPHINCS claim and the real account, simulated under the public-pool trace rules: the
/// valid prefix (proof and VERIFY frame) runs to approval without breaking a rule (no banned opcode, no
/// read of another account's storage, no write). A tampered or short proof, or a transaction changed
/// after signing, fails its claim; a valid claim for a key the account does not hold fails the VERIFY frame.
#[test]
fn real_verifier_obeys_the_trace_rules() {
    let code = account_code(LEANSPHINCS_VERIFIER, Variant::default());
    let sim = Sim::new(bogota_spec(1), &[&code]);
    let run = |n: &str, key0: [u8; 32]| {
        let st = world(&code, None, key0, 1, U256::from(10u64.pow(15)));
        xone_executor::frame_sim::simulate_prefix(
            &sim.spec,
            &DynView(&st),
            &sim,
            &sim_head(),
            &decode(n),
            2,
            None,
        )
    };
    let w = key_word(key(1));
    assert_eq!(run("valid", w), Ok(()));
    assert_eq!(run("tampered", w).unwrap_err(), PROOF_FAILED);
    assert_eq!(run("wrong_length", w).unwrap_err(), PROOF_FAILED);
    assert_eq!(run("altered_transaction", w).unwrap_err(), PROOF_FAILED);
    assert_eq!(run("valid", key_word(key(2))).unwrap_err(), VERIFY_FAILED);
}

/// Step 3: the native proof and the account's VERIFY frame fit the pool's `MAX_VERIFY_GAS` (100,000,
/// proof frames included). The valid prefix is admitted at the cap and refused one gas above it by its
/// size alone. (The EVM verifier of part 1 needs about 137,000 gas for one warm call, above the cap even
/// before it is wrapped; it cannot be a proof frame's verifier, see the file header.)
#[test]
fn pool_admits_the_native_prefix_within_the_cap() {
    let code = account_code(LEANSPHINCS_VERIFIER, Variant::default());
    let k = key(1);
    let new = || pool(Sim::new(bogota_spec(1), &[&code]));
    let st = world(&code, None, key_word(k), 1, U256::from(10u64.pow(15)));
    admit(&mut new(), &st, &signed(k, tx(k, 1, 1000, VERIFY_GAS))).unwrap();
    let edge = signed(k, tx(k, 1, 1000, MAX_VERIFY_GAS - PROOF_GAS));
    admit(&mut new(), &st, &edge).unwrap();
    let over = signed(k, tx(k, 1, 1000, MAX_VERIFY_GAS - PROOF_GAS + 1));
    let e = admit(&mut new(), &st, &over).unwrap_err();
    assert!(e.contains("validation gas above the mempool limit"), "{e}");
    const { assert!(FORGE_WARM_GAS > MAX_VERIFY_GAS) };
}

/// Step 3 with a stand-in contract verifier that accepts every proof and costs almost nothing: this tests
/// the pool's rules, not a verifier. The valid prefix is admitted; a second transaction of the sender is
/// refused; a banned opcode in the account is refused; a verifier that reads storage is refused by the trace
/// rules (a proof frame would run it in the pure context, where `SLOAD` halts, so it could not hold a claim).
#[test]
fn pool_rules_with_a_cheap_stand_in() {
    let (cheap, reads) = (accept_all(), reads_storage());
    let code = account_code(VERIFIER, Variant::default());
    let banned = account_code(VERIFIER, Variant { banned: true });
    let new = || pool(Sim::new(bogota_spec(1), &[&code, &banned, &cheap, &reads]));
    let cost = U256::from(10u64.pow(15));
    let key0 = [7u8; 32];
    let t = |n: u64| {
        with_proof(
            proof_frame(VERIFIER, key0, &[0; 32], 10_000),
            n,
            1000,
            20_000,
        )
    };
    // admitted
    let mut p = new();
    let st = world(&code, Some(&cheap), key0, 1, cost);
    admit(&mut p, &st, &t(1)).unwrap();
    // a second transaction of the sender on the next nonce: the sender has code, so the prefix is
    // simulated on the state nonce (the Hegotá payload has no nonce keys) and refuses it first. The pool's
    // "one pending frame transaction per sender" rule is reached only by a sender checked directly (no
    // code, protocol proofs); `txpool/frame.rs` test
    // `proof_profile_pool_admits_one_pending_transaction_per_sender` covers it.
    let e = admit(&mut p, &st, &t(2)).unwrap_err();
    assert!(e.contains("nonce too high"), "{e}");
    // the same nonce again, a different value: a replacement attempt, refused as underpriced (the fee
    // bump is zero), not by the one-per-sender rule
    let replacement = with_proof(
        proof_frame(VERIFIER, key0, &[0; 32], 10_000),
        1,
        2000,
        20_000,
    );
    let e = admit(&mut p, &st, &replacement).unwrap_err();
    assert_eq!(e, REPLACE_OUTCOME);
    // a banned opcode in the account
    let st = world(&banned, Some(&cheap), key0, 1, cost);
    let e = admit(&mut new(), &st, &t(1)).unwrap_err();
    assert!(e.contains("banned opcode"), "{e}");
    // a verifier that reads its own storage: the trace rules refuse the read before the claim is tested
    let st = world(&code, Some(&reads), key0, 1, cost);
    let e = admit(&mut new(), &st, &t(1)).unwrap_err();
    assert!(e.contains("storage read outside the sender"), "{e}");
}

// ---------------------------------------------------------------- part 4: sizes and gas

/// Step 4: the proof fits a transaction under `TX_MAX_SIZE`; the intrinsic gas is the Hegotá formula's
/// arithmetic for this transaction; the calldata floor is the larger bound; `TX_MAX_GAS_LIMIT` holds
/// and is checked at its boundary.
#[test]
fn size_intrinsic_gas_and_the_gas_cap() {
    let raw = fixture_tx("valid").1;
    let t = decode("valid");
    assert!((raw.len() as u64) < TX_MAX_SIZE, "{} bytes", raw.len());
    assert_eq!(TX_MAX_SIZE, 128 * 1024);
    // arithmetic: the proof frame's claim is priced as call data (32 zero bytes of msg at 1 token, the
    // key's bytes at 4 or 1), its proof (36 + 5,646 bytes) at 4 tokens a byte whatever its bytes; the
    // other two frames carry no data. 3 frames and a value to another account.
    let claim = &t.frames[0].data[..64];
    let zeros = claim.iter().filter(|b| **b == 0).count() as u64;
    let tokens = zeros + (64 - zeros) * 4 + (36 + 5_646) * 4;
    let base = 12_000 + 3 * 475 + 6_000;
    let i = frame::intrinsic(&t);
    assert_eq!(i.execution, base + tokens * 4);
    assert_eq!(i.execution, INTRINSIC_EXECUTION);
    // the floor prices every byte of each encoded frame
    assert!(i.calldata_floor > i.execution);
    assert_eq!(i.calldata_floor, CALLDATA_FLOOR);
    // the cap is on max(intrinsic + execution gas, floor)
    let cap = frame::gas::TX_MAX_GAS_LIMIT;
    assert_eq!(cap, 16_777_216);
    let checked = frame::validate(&t).unwrap();
    eprintln!(
        "intrinsic {} floor {} max_gas {}",
        i.execution, i.calldata_floor, checked.max_gas
    );
    assert_eq!(checked.max_gas, MAX_GAS);
    let with_verify_gas = |g: u64| {
        let mut x = t.clone();
        x.frames[1].execution_gas = g;
        frame::validate(&x).map(|_| ())
    };
    // the most gas is the intrinsic cost plus every frame's limits, or the floor when that is higher (it
    // is here: the proof's bytes); the cap edge is where the limits side reaches the cap
    let limits: u64 = t.frames.iter().map(|f| f.execution_gas + f.state_gas).sum();
    assert_eq!(
        checked.max_gas,
        (i.execution + limits).max(i.calldata_floor)
    );
    let edge = cap - (i.execution + limits - t.frames[1].execution_gas);
    assert_eq!(with_verify_gas(edge), Ok(()));
    assert_eq!(with_verify_gas(edge + 1), Err(FrameError::GasCap));
}

/// Measured on the valid fixture (see the arithmetic above).
const INTRINSIC_EXECUTION: u64 = 110_977;
const CALLDATA_FLOOR: u64 = 384_800;
const MAX_GAS: u64 = 384_800;
