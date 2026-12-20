#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! A dormant PQ backup record kept inside one plain-EVM contract account (lab, in memory).
//!
//! Prototype of `docs/pq/proposals/dormant-backup.md` section 3, ERC-8810 style: the account stores
//! `commitment = keccak256(alg_id || pk)`, at most one per scheme family, the first write final, a later
//! different write only setting `contested_at`, the chain id inside the registration digest, writes only
//! from the owner's own secp256k1 signature, and no way to replace a commitment. The contract is
//! assembled by `dormant_backup/gen.py`; its code is `testdata/dormant-backup/account.runtime.hex`.
//!
//! "Rotation" here means switching the account's signing key from ECDSA to the revealed PQ key;
//! "recovery" means that reveal after the ECDSA key is lost. The reveal is checked by the plain-EVM
//! leanSPHINCS verifier of `tests/frame_account.rs` (slice-so/wallet `e249d5cf`, MIT). The two algorithm
//! ids are lab labels, not xOne ids: no reserved or never_active id is enabled, and the contract refuses
//! every one of them. The cases run under the Bogota rules through the same in-memory harness as
//! `frame_account.rs` (plain calls, no `bin/xone` and no frame transaction: the account authenticates by
//! signature inside the call). Roots are not compared; each case checks storage, balances, the named
//! revert and the gas. Nothing here shows that the design is secure or that any scheme is final.

#[allow(dead_code)]
#[path = "../src/lean_sphincs.rs"]
mod lean_sphincs;

use std::collections::BTreeMap;

use alloy_primitives::{address, hex, keccak256, Address, Bytes, B256, U256};
use revm::{
    context::TxEnv,
    context_interface::JournalTr,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use serde_json::{json, Value};
use xone_evm::{
    handler::{build_evm, XdcHandler},
    spec::XdcBlock,
};

const VERIFIER: Address = address!("00000000000000000000000000000000001ea115");
const ACCOUNT: Address = address!("d1a0000000000000000000000000000000000001");
const RECIPIENT: Address = address!("00000000000000000000000000000000000b0b02");
const RELAYER: Address = address!("cacacacacacacacacacacacacacacacacacacaca");
const VERIFIER_CODE_HASH: &str = "9605490ae022ba82392ec3a87af8016ff24a2bba7ea83eaa16bf4962372d984c";
/// keccak256 of `testdata/dormant-backup/account.runtime.hex` (written by `dormant_backup/gen.py`).
const ACCOUNT_CODE_HASH: &str = "848ce3a6929182e30577a5fec2c976989f0de330678cc7039e6e44fdc7251cce";
const BLOCK: u64 = 100;
/// Lab labels, not xOne ids (the reserved ids are 2, 3, 4 and 6).
const HASH_ALG: u64 = 0xFE01;
const LATTICE_ALG: u64 = 0xFE02;
/// Keys: secp256k1 `[n; 32]` (test keys, public).
const OWNER_KEY: u8 = 0x11;
const DELEGATE_KEY: u8 = 0x44;
const THIEF_KEY: u8 = 0x66;
const ERRORS: [&str; 12] = [
    "BadSelector",
    "WrongChain",
    "UnknownAlg",
    "NotOwner",
    "NotClassical",
    "ZeroCommitment",
    "NoRecord",
    "NoVerifier",
    "WrongKey",
    "AlreadyPQ",
    "BadSignature",
    "CallFailed",
];

fn account_code() -> Vec<u8> {
    hex::decode(include_str!("../testdata/dormant-backup/account.runtime.hex").trim()).unwrap()
}

fn verifier_code() -> Vec<u8> {
    let c =
        hex::decode(include_str!("../testdata/lean-sphincs/verifier-e249d5cf.runtime.hex").trim())
            .unwrap();
    assert_eq!(hex::encode(keccak256(&c)), VERIFIER_CODE_HASH);
    c
}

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

// ---------------------------------------------------------------- the in-memory world

#[derive(Default, Clone)]
struct Acct {
    balance: U256,
    nonce: u64,
    code: Vec<u8>,
    storage: BTreeMap<U256, U256>,
}

struct World {
    spec: xone_chainspec::ChainSpec,
    accts: BTreeMap<Address, Acct>,
    steps: Vec<Value>,
    gas: Vec<(String, u64)>,
}

fn word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

fn name_of(selector: &[u8]) -> String {
    ERRORS
        .iter()
        .find(|n| keccak256(format!("{n}()"))[..4] == *selector)
        .map_or_else(
            || format!("unknown:0x{}", hex::encode(selector)),
            |n| (*n).to_string(),
        )
}

impl World {
    /// The account with its owner in slot 0, the lab verifier, a funded account and an existing recipient.
    fn new() -> Self {
        let mut accts = BTreeMap::new();
        accts.insert(
            VERIFIER,
            Acct {
                nonce: 1,
                code: verifier_code(),
                ..Default::default()
            },
        );
        accts.insert(
            ACCOUNT,
            Acct {
                nonce: 1,
                balance: U256::from(10u64).pow(U256::from(18)),
                code: account_code(),
                storage: BTreeMap::from([(
                    U256::ZERO,
                    U256::from_be_slice(ecdsa_address(OWNER_KEY).as_slice()),
                )]),
            },
        );
        accts.insert(
            RECIPIENT,
            Acct {
                balance: U256::from(1),
                ..Default::default()
            },
        );
        Self {
            spec: bogota_spec(1),
            accts,
            steps: vec![],
            gas: vec![],
        }
    }

    fn slot(&self, a: Address, k: u64) -> U256 {
        self.accts[&a]
            .storage
            .get(&U256::from(k))
            .copied()
            .unwrap_or_default()
    }

    /// One transaction from `caller` to the account, under the Bogota rules. `expect` is `Ok(())` or the
    /// name of the error the contract must revert with. The call is recorded for the fixture file.
    fn send(
        &mut self,
        label: &str,
        caller: Address,
        data: Vec<u8>,
        expect: Result<(), &str>,
    ) -> u64 {
        let mut db = CacheDB::new(EmptyDB::default());
        db.insert_account_info(
            caller,
            AccountInfo {
                balance: U256::from(10u64).pow(U256::from(20)),
                ..Default::default()
            },
        );
        for (a, w) in &self.accts {
            let code = Bytecode::new_raw(Bytes::copy_from_slice(&w.code));
            db.insert_account_info(
                *a,
                AccountInfo {
                    balance: w.balance,
                    nonce: w.nonce,
                    code_hash: code.hash_slow(),
                    code: Some(code),
                    ..Default::default()
                },
            );
            for (k, v) in &w.storage {
                db.insert_account_storage(*a, *k, *v).unwrap();
            }
        }
        let block = XdcBlock {
            number: BLOCK,
            timestamp: 2_000_000_000,
            gas_limit: 100_000_000,
            base_fee: Some(7),
            prevrandao: Some(B256::ZERO),
            ..Default::default()
        };
        let mut evm = build_evm(db, &self.spec, &block, None).unwrap();
        evm.ctx.tx = TxEnv {
            caller,
            kind: TxKind::Call(ACCOUNT),
            data: data.clone().into(),
            gas_limit: 20_000_000,
            gas_price: 7,
            chain_id: Some(1),
            ..Default::default()
        };
        let res = XdcHandler::default().run(&mut evm).unwrap();
        let gas = res.tx_gas_used();
        let got = match &res {
            revm::context::result::ExecutionResult::Success { .. } => Ok(()),
            revm::context::result::ExecutionResult::Revert { output, .. } => {
                Err(name_of(&output[..output.len().min(4)]))
            }
            other => Err(format!("halt: {other:?}")),
        };
        assert_eq!(got, expect.map_err(str::to_string), "{label}");
        if got.is_ok() {
            let state = evm.ctx.journaled_state.finalize();
            for (a, s) in state {
                if a == caller {
                    continue;
                }
                let w = self.accts.entry(a).or_default();
                w.balance = s.info.balance;
                w.nonce = s.info.nonce;
                for (k, v) in s.storage {
                    w.storage.insert(k, v.present_value);
                }
            }
        }
        self.steps.push(json!({
            "step": label,
            "caller": format!("{caller:#x}"),
            "calldata_len": data.len(),
            "calldata_keccak": format!("{:#x}", keccak256(&data)),
            "result": match &got { Ok(()) => "ok".to_string(), Err(e) => format!("revert {e}") },
            "gas_used": gas,
        }));
        self.gas.push((label.to_string(), gas));
        gas
    }

    /// The case record: its steps and the account's record, mode and nonce at the end.
    fn finish(&self, name: &str, what: &str) -> Value {
        let slots = [0u64, 1, 2, 3, 4, 0x10, 0x11, 0x12, 0x13]
            .iter()
            .map(|k| {
                (
                    format!("{k:#04x}"),
                    format!("{:#x}", self.slot(ACCOUNT, *k)),
                )
            })
            .collect::<BTreeMap<_, _>>();
        json!({
            "name": name,
            "description": what,
            "rules": "Bogota",
            "steps": self.steps,
            "post": {"account_storage": slots, "recipient_balance": format!("{:#x}", self.accts[&RECIPIENT].balance)},
        })
    }
}

// ---------------------------------------------------------------- keys, digests and calldata

fn ecdsa_address(n: u8) -> Address {
    let sk = k256::ecdsa::SigningKey::from_bytes(&[n; 32].into()).unwrap();
    let point = sk.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
}

/// `r | s | v` as three words.
fn ecdsa_rsv(n: u8, hash: &B256) -> Vec<u8> {
    let sk = k256::ecdsa::SigningKey::from_bytes(&[n; 32].into()).unwrap();
    let (sig, rec) = sk.sign_prehash_recoverable(&hash.0).unwrap();
    let mut v = [0u8; 32];
    v[31] = 27 + rec.to_byte();
    [sig.to_bytes().to_vec(), v.to_vec()].concat()
}

fn pq_key(n: u8) -> lean_sphincs::sign::Key {
    lean_sphincs::sign::Key::new([n; 32], [n ^ 0x5a; 16])
}

/// The owner's registration, execution and reveal digests, as `gen.py` builds them: the domain, the chain
/// id, the account, then the words.
fn digest(dom: &str, chain: u64, words: &[[u8; 32]]) -> B256 {
    let d = keccak256(format!("xone-dormant-backup-lab-1/{dom}"));
    let mut m = vec![
        d.0.to_vec(),
        word(chain).to_vec(),
        word_addr(ACCOUNT).to_vec(),
    ];
    m.extend(words.iter().map(|w| w.to_vec()));
    keccak256(m.concat())
}

fn word_addr(a: Address) -> [u8; 32] {
    B256::left_padding_from(a.as_slice()).0
}

/// `commitment = keccak256(alg_id (2 bytes, big endian) || pk)`.
fn commitment(alg: u64, pk: &[u8]) -> [u8; 32] {
    keccak256([&(alg as u16).to_be_bytes()[..], pk].concat()).0
}

/// Calldata of `register`, signed by `signer` for `signed_chain` while the call names `named_chain`.
fn register(
    alg: u64,
    c: [u8; 32],
    nonce: u64,
    named_chain: u64,
    signed_chain: u64,
    signer: u8,
) -> Vec<u8> {
    let h = digest("register", signed_chain, &[word(alg), c, word(nonce)]);
    [
        vec![1],
        word(alg).to_vec(),
        c.to_vec(),
        word(named_chain).to_vec(),
        ecdsa_rsv(signer, &h),
    ]
    .concat()
}

fn execute_classical(nonce: u64, value: u64, signer: u8) -> Vec<u8> {
    let (to, v) = (word_addr(RECIPIENT), word(value));
    let h = digest("execute", 1, &[word(nonce), to, v]);
    [vec![2], to.to_vec(), v.to_vec(), ecdsa_rsv(signer, &h)].concat()
}

fn execute_pq(nonce: u64, value: u64, k: &lean_sphincs::sign::Key) -> Vec<u8> {
    let (to, v) = (word_addr(RECIPIENT), word(value));
    let h = digest("execute", 1, &[word(nonce), to, v]);
    [vec![2], to.to_vec(), v.to_vec(), k.sign(&h.0)].concat()
}

/// Calldata of `reveal` of key `k`, announced under `alg`, signed over the digest of `signed_chain`.
fn reveal(alg: u64, k: &lean_sphincs::sign::Key, nonce: u64, signed_chain: u64) -> Vec<u8> {
    let pk = k.public();
    let h = digest("reveal", signed_chain, &[word(alg), pk, word(nonce)]);
    [vec![3], word(alg).to_vec(), pk.to_vec(), k.sign(&h.0)].concat()
}

fn pk_word(k: &lean_sphincs::sign::Key) -> U256 {
    U256::from_be_slice(&k.public())
}

fn owner() -> Address {
    ecdsa_address(OWNER_KEY)
}

fn reg_hash(w: &mut World, label: &str, k: &lean_sphincs::sign::Key, nonce: u64) {
    let c = commitment(HASH_ALG, &k.public());
    w.send(
        label,
        RELAYER,
        register(HASH_ALG, c, nonce, 1, 1, OWNER_KEY),
        Ok(()),
    );
}

// ---------------------------------------------------------------- the cases

const CASES: [fn() -> Value; 14] = [
    set_while_classical,
    contested_write,
    classical_tx_unaffected,
    correct_reveal,
    wrong_pk,
    wrong_family,
    delegate_write_refused,
    wrong_chain_refused,
    unknown_and_reserved_ids_refused,
    permanent_only,
    rotation_flow,
    recovery_flow,
    pending_reveal_survives_classical_activity,
    truncated_pq_calls_refused,
];

/// One commitment per family, written while the account is classical; the account's behaviour is unchanged.
fn set_while_classical() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    reg_hash(&mut w, "register hash-family commitment", &a, 0);
    assert_eq!(
        w.slot(ACCOUNT, 0x12),
        U256::from_be_bytes(commitment(HASH_ALG, &a.public()))
    );
    assert_eq!(w.slot(ACCOUNT, 0x13), U256::ZERO, "no contested_at");
    assert_eq!(w.slot(ACCOUNT, 1), U256::ZERO, "still classical");
    // the lattice family has its own slot; the hash record is untouched
    let c2 = commitment(LATTICE_ALG, &[7u8; 1952]);
    w.send(
        "register lattice-family commitment",
        RELAYER,
        register(LATTICE_ALG, c2, 1, 1, 1, OWNER_KEY),
        Ok(()),
    );
    assert_eq!(w.slot(ACCOUNT, 0x10), U256::from_be_bytes(c2));
    assert_eq!(
        w.slot(ACCOUNT, 0x12),
        U256::from_be_bytes(commitment(HASH_ALG, &a.public()))
    );
    // the same commitment again is a no-op, not a contest
    let c = commitment(HASH_ALG, &a.public());
    w.send(
        "register the same commitment again",
        RELAYER,
        register(HASH_ALG, c, 2, 1, 1, OWNER_KEY),
        Ok(()),
    );
    assert_eq!(w.slot(ACCOUNT, 0x13), U256::ZERO);
    w.finish(
        "set_while_classical",
        "owner writes one commitment per family; same value again is a no-op",
    )
}

/// The first write is final: a later different write sets only `contested_at`.
fn contested_write() -> Value {
    let (mut w, a, b) = (World::new(), pq_key(1), pq_key(2));
    reg_hash(&mut w, "first write", &a, 0);
    let first = w.slot(ACCOUNT, 0x12);
    let c2 = commitment(HASH_ALG, &b.public());
    w.send(
        "later different write",
        RELAYER,
        register(HASH_ALG, c2, 1, 1, 1, OWNER_KEY),
        Ok(()),
    );
    assert_eq!(w.slot(ACCOUNT, 0x12), first, "the commitment is unchanged");
    assert_eq!(
        w.slot(ACCOUNT, 0x13),
        U256::from(BLOCK),
        "contested_at is the block number"
    );
    assert_eq!(
        w.slot(ACCOUNT, 0x10),
        U256::ZERO,
        "the other family is untouched"
    );
    assert_eq!(w.slot(ACCOUNT, 1), U256::ZERO);
    w.finish(
        "contested_write",
        "a different second write only sets contested_at",
    )
}

/// A classical transaction from an account with a record present is unaffected.
fn classical_tx_unaffected() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    reg_hash(&mut w, "register", &a, 0);
    w.send(
        "classical execute, record present",
        RELAYER,
        execute_classical(1, 1000, OWNER_KEY),
        Ok(()),
    );
    assert_eq!(w.accts[&RECIPIENT].balance, U256::from(1001));
    assert_eq!(
        w.slot(ACCOUNT, 3),
        U256::from(2),
        "nonce 2 after one write and one execute"
    );
    // and a signature by a key that is not the owner is still refused
    w.send(
        "classical execute by a thief key",
        RELAYER,
        execute_classical(2, 1000, THIEF_KEY),
        Err("BadSignature"),
    );
    w.finish(
        "classical_tx_unaffected",
        "an ECDSA-authorised payment works with a record present",
    )
}

/// Reveal with the committed key: the account now signs with the PQ key.
fn correct_reveal() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    reg_hash(&mut w, "register", &a, 0);
    w.send(
        "reveal the committed key",
        RELAYER,
        reveal(HASH_ALG, &a, 0, 1),
        Ok(()),
    );
    assert_eq!(w.slot(ACCOUNT, 1), U256::from(1), "PQ mode");
    assert_eq!(w.slot(ACCOUNT, 2), pk_word(&a));
    w.finish(
        "correct_reveal",
        "reveal of the committed key checked by the lab EVM verifier",
    )
}

/// A key that does not hash to the commitment is refused, though its own signature is valid.
fn wrong_pk() -> Value {
    let (mut w, a, b) = (World::new(), pq_key(1), pq_key(2));
    reg_hash(&mut w, "register key 1", &a, 0);
    w.send(
        "reveal key 2 with its own valid signature",
        RELAYER,
        reveal(HASH_ALG, &b, 0, 1),
        Err("WrongKey"),
    );
    assert_eq!(w.slot(ACCOUNT, 1), U256::ZERO);
    w.finish("wrong_pk", "a different key is refused: WrongKey")
}

/// An id of the other family finds no record there; a lattice record has no lab verifier.
fn wrong_family() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    reg_hash(&mut w, "register hash family", &a, 0);
    w.send(
        "reveal under a lattice id",
        RELAYER,
        reveal(LATTICE_ALG, &a, 0, 1),
        Err("NoRecord"),
    );
    w.send(
        "register lattice commitment",
        RELAYER,
        register(
            LATTICE_ALG,
            commitment(LATTICE_ALG, &a.public()),
            1,
            1,
            1,
            OWNER_KEY,
        ),
        Ok(()),
    );
    w.send(
        "reveal under the lattice id, record present",
        RELAYER,
        reveal(LATTICE_ALG, &a, 0, 1),
        Err("NoVerifier"),
    );
    assert_eq!(w.slot(ACCOUNT, 1), U256::ZERO);
    w.finish(
        "wrong_family",
        "wrong family: NoRecord; lattice family has no lab verifier: NoVerifier",
    )
}

/// A write is accepted only with the owner's own secp256k1 signature, never from a delegate or the
/// bare owner address.
fn delegate_write_refused() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    let c = commitment(HASH_ALG, &a.public());
    let delegate = ecdsa_address(DELEGATE_KEY);
    w.send(
        "write signed by the delegate key, sent by the delegate",
        delegate,
        register(HASH_ALG, c, 0, 1, 1, DELEGATE_KEY),
        Err("NotOwner"),
    );
    let mut unsigned = register(HASH_ALG, c, 0, 1, 1, OWNER_KEY);
    let n = unsigned.len();
    unsigned[n - 32..].fill(0); // v = 0: no recoverable signature
    w.send(
        "write sent by the owner address with no signature",
        owner(),
        unsigned,
        Err("NotOwner"),
    );
    assert_eq!(w.slot(ACCOUNT, 0x12), U256::ZERO, "nothing was written");
    // the owner's own signature, relayed by anyone, is the only accepted authority
    w.send(
        "write signed by the owner, sent by a relayer",
        RELAYER,
        register(HASH_ALG, c, 0, 1, 1, OWNER_KEY),
        Ok(()),
    );
    w.finish(
        "delegate_write_refused",
        "a delegate cannot write: NotOwner",
    )
}

/// The chain id is in the digest and must match the chain.
fn wrong_chain_refused() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    let c = commitment(HASH_ALG, &a.public());
    w.send(
        "call names chain 2",
        RELAYER,
        register(HASH_ALG, c, 0, 2, 2, OWNER_KEY),
        Err("WrongChain"),
    );
    w.send(
        "call names chain 1, signature is for chain 2",
        RELAYER,
        register(HASH_ALG, c, 0, 1, 2, OWNER_KEY),
        Err("NotOwner"),
    );
    assert_eq!(w.slot(ACCOUNT, 0x12), U256::ZERO);
    reg_hash(&mut w, "register", &a, 0);
    w.send(
        "reveal signed for chain 2",
        RELAYER,
        reveal(HASH_ALG, &a, 0, 2),
        Err("BadSignature"),
    );
    assert_eq!(w.slot(ACCOUNT, 1), U256::ZERO);
    w.finish(
        "wrong_chain_refused",
        "chain id in the digest: WrongChain, NotOwner, BadSignature",
    )
}

/// No reserved xOne id (2, 3, 4, 6), nor 0 or 1, is accepted.
fn unknown_and_reserved_ids_refused() -> Value {
    let mut w = World::new();
    for id in [0u64, 1, 2, 3, 4, 6, 0xFE03] {
        let c = commitment(id, &[1u8; 32]);
        w.send(
            &format!("register id {id:#x}"),
            RELAYER,
            register(id, c, 0, 1, 1, OWNER_KEY),
            Err("UnknownAlg"),
        );
    }
    w.send(
        "zero commitment",
        RELAYER,
        register(HASH_ALG, [0; 32], 0, 1, 1, OWNER_KEY),
        Err("ZeroCommitment"),
    );
    w.send("unknown call", RELAYER, vec![9], Err("BadSelector"));
    assert_eq!(w.slot(ACCOUNT, 0x12) + w.slot(ACCOUNT, 0x10), U256::ZERO);
    w.finish(
        "unknown_and_reserved_ids_refused",
        "ids outside the two lab labels are refused: UnknownAlg",
    )
}

/// The record is permanent: after the switch no write is accepted, and the contract has no call that
/// replaces or removes a commitment.
fn permanent_only() -> Value {
    let (mut w, a, b) = (World::new(), pq_key(1), pq_key(2));
    reg_hash(&mut w, "register", &a, 0);
    let c = w.slot(ACCOUNT, 0x12);
    w.send("reveal", RELAYER, reveal(HASH_ALG, &a, 0, 1), Ok(()));
    w.send(
        "write after the switch",
        RELAYER,
        register(
            HASH_ALG,
            commitment(HASH_ALG, &b.public()),
            1,
            1,
            1,
            OWNER_KEY,
        ),
        Err("NotClassical"),
    );
    w.send(
        "second reveal",
        RELAYER,
        reveal(HASH_ALG, &a, 0, 1),
        Err("AlreadyPQ"),
    );
    for sel in [4u8, 5, 6] {
        w.send(
            &format!("call {sel}: no rotate or remove entry point"),
            RELAYER,
            vec![sel; 33],
            Err("BadSelector"),
        );
    }
    assert_eq!(w.slot(ACCOUNT, 0x12), c, "the commitment is still there");
    w.finish(
        "permanent_only",
        "no commitment rotation: NotClassical, AlreadyPQ, BadSelector",
    )
}

/// Rotation: the owner still holds ECDSA, uses it, then switches to the revealed PQ key. After the
/// switch the old ECDSA key no longer authorises anything.
fn rotation_flow() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    reg_hash(&mut w, "register while classical", &a, 0);
    w.send(
        "classical payment",
        RELAYER,
        execute_classical(1, 1000, OWNER_KEY),
        Ok(()),
    );
    w.send(
        "reveal: switch to the PQ key",
        RELAYER,
        reveal(HASH_ALG, &a, 0, 1),
        Ok(()),
    );
    w.send(
        "old ECDSA payment after the switch",
        RELAYER,
        execute_classical(2, 1000, OWNER_KEY),
        Err("BadSignature"),
    );
    w.send(
        "PQ-signed payment",
        RELAYER,
        execute_pq(2, 1000, &a),
        Ok(()),
    );
    assert_eq!(w.accts[&RECIPIENT].balance, U256::from(2001));
    // a PQ signature of another key is refused
    w.send(
        "PQ payment signed by another key",
        RELAYER,
        execute_pq(3, 1000, &pq_key(2)),
        Err("BadSignature"),
    );
    w.finish(
        "rotation_flow",
        "ECDSA payment, switch to the PQ key, PQ payment, old key refused",
    )
}

/// Recovery: the ECDSA key is lost (no ECDSA signature is used after the record), so the switch is the
/// PQ reveal alone; a thief holding another ECDSA key gets nothing.
fn recovery_flow() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    reg_hash(
        &mut w,
        "record made earlier, while ECDSA was trusted",
        &a,
        0,
    );
    w.send(
        "thief key tries a payment",
        RELAYER,
        execute_classical(1, 1000, THIEF_KEY),
        Err("BadSignature"),
    );
    w.send(
        "reveal with the PQ key only",
        RELAYER,
        reveal(HASH_ALG, &a, 0, 1),
        Ok(()),
    );
    w.send(
        "PQ-signed payment",
        RELAYER,
        execute_pq(1, 1000, &a),
        Ok(()),
    );
    assert_eq!(w.accts[&RECIPIENT].balance, U256::from(1001));
    w.send(
        "thief key after the switch",
        RELAYER,
        execute_classical(2, 1000, THIEF_KEY),
        Err("BadSignature"),
    );
    w.finish(
        "recovery_flow",
        "ECDSA key lost: reveal and PQ payment work, the thief gets nothing",
    )
}

/// The reveal has its own nonce: a classical operation that lands first cannot invalidate a reveal signed
/// before it (the ECDSA key may be in a thief's hands while the owner's PQ reveal is pending).
fn pending_reveal_survives_classical_activity() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    reg_hash(&mut w, "register", &a, 0);
    let pending = reveal(HASH_ALG, &a, 0, 1); // signed now, sent later
    w.send(
        "classical payment lands first",
        RELAYER,
        execute_classical(1, 1000, OWNER_KEY),
        Ok(()),
    );
    w.send(
        "another classical write lands",
        RELAYER,
        register(
            HASH_ALG,
            commitment(HASH_ALG, &pq_key(2).public()),
            2,
            1,
            1,
            OWNER_KEY,
        ),
        Ok(()),
    );
    w.send("the pending reveal still works", RELAYER, pending, Ok(()));
    assert_eq!(w.slot(ACCOUNT, 1), U256::from(1));
    assert_eq!(
        w.slot(ACCOUNT, 4),
        U256::from(1),
        "only the reveal moves its nonce"
    );
    w.finish(
        "pending_reveal_survives_classical_activity",
        "a reveal signed earlier survives classical activity",
    )
}

/// A call too short to hold a signature reverts with a named error, it does not run out of gas.
fn truncated_pq_calls_refused() -> Value {
    let (mut w, a) = (World::new(), pq_key(1));
    reg_hash(&mut w, "register", &a, 0);
    let full = reveal(HASH_ALG, &a, 0, 1);
    w.send(
        "reveal with no signature bytes",
        RELAYER,
        full[..65].to_vec(),
        Err("BadSignature"),
    );
    w.send(
        "reveal cut inside the key",
        RELAYER,
        full[..40].to_vec(),
        Err("WrongKey"),
    );
    w.send("reveal", RELAYER, full, Ok(()));
    w.send(
        "PQ payment cut to 10 bytes",
        RELAYER,
        execute_pq(1, 1000, &a)[..10].to_vec(),
        Err("BadSignature"),
    );
    w.send(
        "PQ payment with one signature byte missing",
        RELAYER,
        {
            let mut c = execute_pq(1, 1000, &a);
            c.pop();
            c
        },
        Err("BadSignature"),
    );
    w.finish(
        "truncated_pq_calls_refused",
        "short calldata: BadSignature or WrongKey, never a halt",
    )
}

// ---------------------------------------------------------------- tests

#[test]
fn account_code_and_verifier_are_pinned() {
    assert_eq!(hex::encode(keccak256(account_code())), ACCOUNT_CODE_HASH);
    verifier_code();
    for e in ERRORS {
        assert_ne!(
            name_of(&keccak256(format!("{e}()"))[..4]),
            format!("unknown:{e}")
        );
    }
}

#[test]
fn set_while_classical_stores_one_commitment_per_family() {
    set_while_classical();
}
#[test]
fn contested_write_changes_only_contested_at() {
    contested_write();
}
#[test]
fn classical_transaction_is_unaffected_with_a_record_present() {
    classical_tx_unaffected();
}
#[test]
fn correct_reveal_switches_to_the_pq_key() {
    correct_reveal();
}
#[test]
fn reveal_of_a_wrong_pk_is_refused() {
    wrong_pk();
}
#[test]
fn reveal_under_the_wrong_family_is_refused() {
    wrong_family();
}
#[test]
fn write_from_a_delegate_is_refused() {
    delegate_write_refused();
}
#[test]
fn wrong_chain_id_is_refused() {
    wrong_chain_refused();
}
#[test]
fn reserved_and_unknown_ids_are_refused() {
    unknown_and_reserved_ids_refused();
}
#[test]
fn record_is_permanent_only() {
    permanent_only();
}
#[test]
fn pending_reveal_survives_a_classical_operation() {
    pending_reveal_survives_classical_activity();
}
#[test]
fn truncated_pq_calls_revert_with_a_name() {
    truncated_pq_calls_refused();
}
#[test]
fn rotation_flow_passes() {
    rotation_flow();
}
#[test]
fn recovery_flow_passes() {
    recovery_flow();
}

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/dormant-backup/cases.json")
}

fn all_cases() -> Value {
    json!({
        "_info": "lab fixture of labs/pq/tests/dormant_backup.rs; expectations of in-memory Bogota runs (no state roots); lab, not a performance claim",
        "cases": CASES.iter().map(|f| f()).collect::<Vec<_>>(),
    })
}

/// Regenerate: `cargo test -p pq-lab --test dormant_backup -- --ignored write_fixtures --nocapture`.
#[test]
#[ignore = "writes testdata/dormant-backup/cases.json"]
fn write_fixtures() {
    let v = all_cases();
    std::fs::write(
        fixture_path(),
        serde_json::to_string_pretty(&v).unwrap() + "\n",
    )
    .unwrap();
    for c in v["cases"].as_array().unwrap() {
        for s in c["steps"].as_array().unwrap() {
            eprintln!(
                "{}: {} -> {} gas {}",
                c["name"], s["step"], s["result"], s["gas_used"]
            );
        }
    }
}

/// The committed fixture is what the cases produce now (calldata hashes, results and gas included).
#[test]
fn committed_fixtures_are_current() {
    let have: Value =
        serde_json::from_str(&std::fs::read_to_string(fixture_path()).unwrap()).unwrap();
    assert_eq!(have, all_cases(), "regenerate with `write_fixtures`");
}
