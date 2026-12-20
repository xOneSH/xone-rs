#![cfg(feature = "pq-devnet")]
#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! EVM tests for slot-6 retirement of a superseded active candidate key and for candidate
//! self-rotation on `PQRegistry.sol` Option A1 (devnet only).

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use k256::ecdsa::SigningKey;
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_consensus::v2::pq_registry_a1::{
    framed_digest, is_key_retired, key_hash, pq_registry_a1_runtime_bytes, read_candidate_record,
    read_nonce, PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG,
};
use xone_evm::{
    api::{run_tx, AccountView, ExecResult, State, StateDiff, TxInput},
    spec::XdcBlock,
};

const VALIDATOR_0X88: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
]);
const SCHEME_MLDSA_65: u16 = 0x0002;
const FREEZE_BLOCK: u64 = 10_000;
const MOCK_0X88_CODE: [u8; 12] = [
    0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
];

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    storage: HashMap<(Address, U256), U256>,
}

impl Mem {
    fn fund(&mut self, a: Address) {
        let balance = U256::from(10u64).pow(U256::from(21));
        self.accounts.insert(
            a,
            AccountView {
                balance,
                code_hash: KECCAK256_EMPTY,
                ..Default::default()
            },
        );
    }
    fn deploy(&mut self, a: Address, bytecode: &[u8]) {
        let code = Bytes::copy_from_slice(bytecode);
        let code_hash = keccak256(&code);
        self.code.insert(code_hash, code);
        self.accounts.insert(
            a,
            AccountView {
                code_hash,
                ..Default::default()
            },
        );
    }
    fn set_slot(&mut self, a: Address, slot: U256, val: U256) {
        self.storage.insert((a, slot), val);
    }
    fn apply_diff(&mut self, diff: &StateDiff) {
        for (addr, acc) in diff {
            let entry = self.accounts.entry(*addr).or_default();
            entry.balance = acc.balance;
            entry.nonce = acc.nonce;
            for (k, v) in &acc.slots {
                self.storage.insert((*addr, *k), *v);
            }
        }
    }
    fn sload_registry(&self) -> impl Fn(B256) -> U256 + '_ {
        move |slot| {
            self.storage
                .get(&(PQ_REGISTRY_A1_ADDRESS, U256::from_be_bytes(slot.0)))
                .copied()
                .unwrap_or(U256::ZERO)
        }
    }
}

impl State for &mut Mem {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).cloned())
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        Ok(self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn pad32(data: &[u8]) -> Vec<u8> {
    let padded = data.len().div_ceil(32).saturating_mul(32);
    let mut out = Vec::with_capacity(32 + padded);
    out.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
    out.extend_from_slice(data);
    out.resize(32 + padded, 0u8);
    out
}

fn scheme_kh(scheme_id: u16, kh: B256) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&U256::from(scheme_id).to_be_bytes::<32>());
    out.extend_from_slice(kh.as_slice());
    out
}

fn encode_register_owner(scheme: u16, pk: &[u8], sig: &[u8]) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let sig_enc = pad32(sig);
    let mut out = Vec::new();
    out.extend_from_slice(&selector("registerOwnerPQ(uint16,bytes,bytes)"));
    out.extend_from_slice(&U256::from(scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96 + pk_enc.len()).to_be_bytes::<32>());
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&sig_enc);
    out
}

/// rotateCandidatePQ((candidate, newScheme, newPk, newPop, authScheme, authPk, authSig))
#[allow(clippy::too_many_arguments)]
fn encode_rotate_candidate(
    candidate: Address,
    new_scheme: u16,
    new_pk: &[u8],
    new_pop: &[u8],
    auth_scheme: u16,
    auth_pk: &[u8],
    auth_sig: &[u8],
) -> Vec<u8> {
    let a = pad32(new_pk);
    let b = pad32(new_pop);
    let c = pad32(auth_pk);
    let d = pad32(auth_sig);
    let head = 7 * 32;
    let mut out = Vec::new();
    out.extend_from_slice(&selector(
        "rotateCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
    ));
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&U256::from(new_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head + a.len()).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(auth_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head + a.len() + b.len()).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head + a.len() + b.len() + c.len()).to_be_bytes::<32>());
    out.extend_from_slice(&a);
    out.extend_from_slice(&b);
    out.extend_from_slice(&c);
    out.extend_from_slice(&d);
    out
}

/// registerCandidatePQ((candidate, candScheme, candPk, candPop, v, r, s, ownerScheme, ownerPk, ownerSig))
#[allow(clippy::too_many_arguments)]
fn encode_register_candidate(
    candidate: Address,
    cand_pk: &[u8],
    cand_pop: &[u8],
    v: u8,
    r: B256,
    s: B256,
    owner_pk: &[u8],
    owner_sig: &[u8],
) -> Vec<u8> {
    let parts = [
        pad32(cand_pk),
        pad32(cand_pop),
        pad32(owner_pk),
        pad32(owner_sig),
    ];
    let head = 10 * 32;
    let mut offs = Vec::new();
    let mut cur = head;
    for (i, p) in parts.iter().enumerate() {
        offs.push(cur);
        cur += p.len();
        let _ = i;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&selector(
        "registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))",
    ));
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&U256::from(SCHEME_MLDSA_65).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(offs[0]).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(offs[1]).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(v).to_be_bytes::<32>());
    out.extend_from_slice(r.as_slice());
    out.extend_from_slice(s.as_slice());
    out.extend_from_slice(&U256::from(SCHEME_MLDSA_65).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(offs[2]).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(offs[3]).to_be_bytes::<32>());
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

fn addr_of(sk: &SigningKey) -> Address {
    let e = sk.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&e.as_bytes()[1..])[12..])
}

fn ecdsa(sk: &SigningKey, d: B256) -> (u8, B256, B256) {
    let (sig, rec) = sk.sign_prehash_recoverable(d.as_slice()).unwrap();
    let b = sig.to_bytes();
    (
        27 + rec.to_byte(),
        B256::from_slice(&b[..32]),
        B256::from_slice(&b[32..]),
    )
}

fn kp(seed: u8) -> (Vec<u8>, ml_dsa_65::PrivateKey) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    (pk.into_bytes().to_vec(), sk)
}

fn sign(sk: &ml_dsa_65::PrivateKey, d: B256) -> Vec<u8> {
    sk.try_sign_with_seed(&[0u8; 32], d.as_slice(), &[])
        .unwrap()
        .to_vec()
}

fn dg(tag: &str, chain: u64, subject: Address, nonce: u64, payload: &[u8]) -> B256 {
    framed_digest(tag, chain, PQ_REGISTRY_A1_ADDRESS, subject, nonce, payload).unwrap()
}

fn exec(mem: &mut Mem, block: u64, caller: Address, data: Vec<u8>) -> ExecResult {
    let spec = Network::Devnet.spec();
    let mut rules = xone_evm::spec::rules(&spec, block).unwrap();
    rules.pq_verify = true;
    rules.fee_to_owner = false;
    let b = XdcBlock {
        number: block,
        timestamp: 1_700_000_000 + block,
        gas_limit: 30_000_000,
        beneficiary: Address::repeat_byte(0xfe),
        base_fee: Some(1_000_000_000),
        ..Default::default()
    };
    let nonce = mem.accounts.get(&caller).map_or(0, |a| a.nonce);
    let tx = TxInput {
        caller,
        to: Some(PQ_REGISTRY_A1_ADDRESS),
        nonce,
        gas_limit: 10_000_000,
        gas_price: 1_000_000_000,
        data: Bytes::from(data),
        ..Default::default()
    };
    let res = run_tx(&mut *mem, &spec, rules, &b, None, [], &tx).unwrap();
    if res.0.success {
        mem.apply_diff(&res.1);
    }
    res.0
}

struct Ctx {
    mem: Mem,
    chain: u64,
    owner: Address,
    relayer: Address,
    candidate: Address,
    owner_pk: Vec<u8>,
    owner_sk: ml_dsa_65::PrivateKey,
    cand_pk1: Vec<u8>,
    cand_sk1: ml_dsa_65::PrivateKey,
}

/// Owner and candidate registered pre-freeze; candidate nonce is 1 afterwards.
fn setup() -> Ctx {
    let spec = Network::Devnet.spec();
    let mut mem = Mem::default();
    mem.deploy(
        PQ_REGISTRY_A1_ADDRESS,
        &pq_registry_a1_runtime_bytes().unwrap(),
    );
    mem.deploy(VALIDATOR_0X88, &MOCK_0X88_CODE);
    let cfg = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(FREEZE_BLOCK) << 128)
        | (U256::from(5_000u64) << 192);
    mem.set_slot(PQ_REGISTRY_A1_ADDRESS, U256::from(SLOT_CONFIG), cfg);
    let chain = spec.chain_id;
    let owner = Address::repeat_byte(0x11);
    let relayer = Address::repeat_byte(0x33);
    let csk = SigningKey::from_slice(&[0x44u8; 32]).unwrap();
    let candidate = addr_of(&csk);
    for a in [owner, relayer, candidate] {
        mem.fund(a);
    }
    mem.set_slot(
        VALIDATOR_0X88,
        U256::from_be_bytes(candidate.into_word().0),
        U256::from_be_bytes(owner.into_word().0),
    );
    let (owner_pk, owner_sk) = kp(0x10);
    let okh = key_hash(SCHEME_MLDSA_65, &owner_pk);
    let d = dg(
        "XDC-PQ-V05-REG-OWNER",
        chain,
        owner,
        0,
        &scheme_kh(SCHEME_MLDSA_65, okh),
    );
    let r = exec(
        &mut mem,
        500,
        owner,
        encode_register_owner(SCHEME_MLDSA_65, &owner_pk, &sign(&owner_sk, d)),
    );
    assert!(r.success);

    let (cand_pk1, cand_sk1) = kp(0x30);
    let ckh = key_hash(SCHEME_MLDSA_65, &cand_pk1);
    let p = scheme_kh(SCHEME_MLDSA_65, ckh);
    let de = dg("XDC-PQ-V05-REG-CAND-ECDSA", chain, candidate, 0, &p);
    let (v, rr, ss) = ecdsa(&csk, de);
    let dp = dg("XDC-PQ-V05-REG-CAND-POP", chain, candidate, 0, &p);
    let doo = dg("XDC-PQ-V05-REG-CAND-OWNER", chain, candidate, 0, &p);
    let r = exec(
        &mut mem,
        510,
        relayer,
        encode_register_candidate(
            candidate,
            &cand_pk1,
            &sign(&cand_sk1, dp),
            v,
            rr,
            ss,
            &owner_pk,
            &sign(&owner_sk, doo),
        ),
    );
    assert!(r.success, "registerCandidatePQ");
    Ctx {
        mem,
        chain,
        owner,
        relayer,
        candidate,
        owner_pk,
        owner_sk,
        cand_pk1,
        cand_sk1,
    }
}

/// Rotate to `new` authorised by (`auth_pk`, `auth_sk`) at candidate `nonce`, block `block`.
#[allow(clippy::too_many_arguments)]
fn rotate(
    c: &mut Ctx,
    block: u64,
    nonce: u64,
    new_pk: &[u8],
    new_sk: &ml_dsa_65::PrivateKey,
    auth_scheme_pk: &[u8],
    auth_sk: &ml_dsa_65::PrivateKey,
    signed_nonce: u64,
) -> bool {
    let nkh = key_hash(SCHEME_MLDSA_65, new_pk);
    let p = scheme_kh(SCHEME_MLDSA_65, nkh);
    let dr = dg(
        "XDC-PQ-V05-ROT-CAND",
        c.chain,
        c.candidate,
        signed_nonce,
        &p,
    );
    let dp = dg("XDC-PQ-V05-POP-CAND", c.chain, c.candidate, nonce, &p);
    let data = encode_rotate_candidate(
        c.candidate,
        SCHEME_MLDSA_65,
        new_pk,
        &sign(new_sk, dp),
        SCHEME_MLDSA_65,
        auth_scheme_pk,
        &sign(auth_sk, dr),
    );
    exec(&mut c.mem, block, c.relayer, data).success
}

fn fin(c: &mut Ctx, block: u64) -> bool {
    let mut d = selector("finalizeCandidateRotation(address)").to_vec();
    d.extend_from_slice(c.candidate.into_word().as_slice());
    exec(&mut c.mem, block, c.relayer, d).success
}

#[test]
fn superseded_active_candidate_key_is_retired_in_slot_6() {
    let mut c = setup();
    let kh1 = key_hash(SCHEME_MLDSA_65, &c.cand_pk1);
    let (pk2, sk2) = kp(0x31);
    let kh2 = key_hash(SCHEME_MLDSA_65, &pk2);
    let (opk, osk) = (c.owner_pk.clone(), c.owner_sk.clone());
    // owner-authorised rotation at block 10_500: pending activates at epoch 13 (block 11_700)
    assert!(rotate(&mut c, 10_500, 1, &pk2, &sk2, &opk, &osk, 1));
    assert!(!is_key_retired(kh1, c.mem.sload_registry()));
    // before activation, finalize changes nothing
    assert!(fin(&mut c, 11_000));
    assert!(!is_key_retired(kh1, c.mem.sload_registry()));
    assert!(fin(&mut c, 11_700));
    assert!(
        is_key_retired(kh1, c.mem.sload_registry()),
        "old active key retired"
    );
    let rec = read_candidate_record(c.candidate, c.mem.sload_registry());
    assert_eq!(rec.active.as_ref().map(|k| k.key_hash), Some(kh2));
    assert!(rec.pending.is_none());
    // replaying the retired key as a new candidate key is rejected (SameKey/KeyRetired)
    let sk1 = c.cand_sk1.clone();
    let pk1 = c.cand_pk1.clone();
    assert!(!rotate(&mut c, 11_800, 2, &pk1, &sk1, &opk, &osk, 2));
    assert_eq!(read_nonce(c.candidate, c.mem.sload_registry()), 2);
    let _ = c.owner;
}

#[test]
fn candidate_self_rotation_by_current_candidate_key() {
    let mut c = setup();
    let (pk2, sk2) = kp(0x31);
    let kh2 = key_hash(SCHEME_MLDSA_65, &pk2);
    let (pk1, sk1) = (c.cand_pk1.clone(), c.cand_sk1.clone());
    let (pk3, sk3) = kp(0x32);
    // wrong nonce rejected
    assert!(!rotate(&mut c, 10_500, 1, &pk2, &sk2, &pk1, &sk1, 5));
    // unrelated key rejected
    assert!(!rotate(&mut c, 10_500, 1, &pk2, &sk2, &pk3, &sk3, 1));
    // current candidate key authorises self-rotation
    assert!(rotate(&mut c, 10_500, 1, &pk2, &sk2, &pk1, &sk1, 1));
    let rec = read_candidate_record(c.candidate, c.mem.sload_registry());
    assert_eq!(rec.pending.as_ref().map(|k| k.key_hash), Some(kh2));
    // A self-rotation reads the candidate nonce but does not bump it
    assert_eq!(read_nonce(c.candidate, c.mem.sload_registry()), 1);
    // the old active key still authorises while the pending key is not yet active
    // once activated, the retired old key no longer authorises, the new effective key does
    assert!(fin(&mut c, 11_700));
    let (pk4, sk4) = kp(0x34);
    assert!(!rotate(&mut c, 11_800, 1, &pk4, &sk4, &pk1, &sk1, 1));
    assert!(rotate(&mut c, 11_800, 1, &pk4, &sk4, &pk2, &sk2, 1));
    let _ = kh2;
}
