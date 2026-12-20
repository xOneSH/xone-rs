#![cfg(feature = "pq-devnet")]
#![allow(
    dead_code,
    unused_imports,
    clippy::all,
    clippy::restriction,
    clippy::expect_used,
    clippy::unwrap_used
)]
//! hunt h66: `nonces[subject]` (slot 4) is one counter shared by every role, so
//! a candidate-key holder can stale signatures made by the owner role of the same address.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use k256::ecdsa::SigningKey;
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_consensus::v2::pq_registry_a1::{
    framed_digest, key_hash, pq_registry_a1_runtime_bytes, read_candidate_record, read_nonce,
    read_owner_nonce, read_owner_pq_hash, PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG,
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

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    storage: HashMap<(Address, U256), U256>,
}

impl Mem {
    fn fund(&mut self, a: Address) {
        self.accounts.insert(
            a,
            AccountView {
                balance: U256::from(10u64).pow(U256::from(21)),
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
            if let Some(code) = &acc.code {
                self.code.insert(acc.code_hash, code.clone());
                entry.code_hash = acc.code_hash;
            }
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

fn w_u(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

fn sk_payload(scheme: u16, kh: B256) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&w_u(u64::from(scheme)));
    p.extend_from_slice(kh.as_slice());
    p
}

fn encode_register_owner(scheme_id: u16, pk: &[u8], pop_sig: &[u8]) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let mut out = Vec::new();
    out.extend_from_slice(&selector("registerOwnerPQ(uint16,bytes,bytes)"));
    out.extend_from_slice(&w_u(u64::from(scheme_id)));
    out.extend_from_slice(&w_u(96));
    out.extend_from_slice(&w_u(u64::try_from(96 + pk_enc.len()).unwrap_or(u64::MAX)));
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&pad32(pop_sig));
    out
}

#[allow(clippy::too_many_arguments)]
fn encode_onboard(
    owner: Address,
    candidate: Address,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_pop: &[u8],
    cand_scheme: u16,
    cand_pk: &[u8],
    cand_pop: &[u8],
) -> Vec<u8> {
    let parts = [
        pad32(owner_pk),
        pad32(owner_pop),
        pad32(cand_pk),
        pad32(cand_pop),
    ];
    let mut offs = Vec::new();
    let mut cur = 8 * 32;
    for p in &parts {
        offs.push(cur);
        cur += p.len();
    }
    let mut out = Vec::new();
    out.extend_from_slice(&selector(
        "onboardPQNewcomer((address,address,uint16,bytes,bytes,uint16,bytes,bytes))",
    ));
    out.extend_from_slice(&w_u(32));
    out.extend_from_slice(owner.into_word().as_slice());
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&w_u(u64::from(owner_scheme)));
    out.extend_from_slice(&w_u(offs[0] as u64));
    out.extend_from_slice(&w_u(offs[1] as u64));
    out.extend_from_slice(&w_u(u64::from(cand_scheme)));
    out.extend_from_slice(&w_u(offs[2] as u64));
    out.extend_from_slice(&w_u(offs[3] as u64));
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

fn encode_rotate_owner(
    subject: Address,
    scheme: u16,
    old_pk: &[u8],
    old_sig: &[u8],
    new_pk: &[u8],
    new_pop: &[u8],
) -> Vec<u8> {
    let parts = [pad32(old_pk), pad32(old_sig), pad32(new_pk), pad32(new_pop)];
    let mut offs = Vec::new();
    let mut cur = 7 * 32;
    for p in &parts {
        offs.push(cur);
        cur += p.len();
    }
    let mut out = Vec::new();
    out.extend_from_slice(&selector(
        "rotateOwnerPQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
    ));
    out.extend_from_slice(&w_u(32));
    out.extend_from_slice(subject.into_word().as_slice());
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(offs[0] as u64));
    out.extend_from_slice(&w_u(offs[1] as u64));
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(offs[2] as u64));
    out.extend_from_slice(&w_u(offs[3] as u64));
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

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
    out.extend_from_slice(&w_u(32));
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&w_u(u64::from(new_scheme)));
    out.extend_from_slice(&w_u(head as u64));
    out.extend_from_slice(&w_u((head + a.len()) as u64));
    out.extend_from_slice(&w_u(u64::from(auth_scheme)));
    out.extend_from_slice(&w_u((head + a.len() + b.len()) as u64));
    out.extend_from_slice(&w_u((head + a.len() + b.len() + c.len()) as u64));
    out.extend_from_slice(&a);
    out.extend_from_slice(&b);
    out.extend_from_slice(&c);
    out.extend_from_slice(&d);
    out
}

#[allow(clippy::too_many_arguments)]
fn encode_register_candidate(
    candidate: Address,
    cand_scheme: u16,
    cand_pk: &[u8],
    cand_pop_sig: &[u8],
    v: u8,
    r: B256,
    s: B256,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_pq_sig: &[u8],
) -> Vec<u8> {
    let parts = [
        pad32(cand_pk),
        pad32(cand_pop_sig),
        pad32(owner_pk),
        pad32(owner_pq_sig),
    ];
    let mut offs = Vec::new();
    let mut cur = 10 * 32;
    for p in &parts {
        offs.push(cur);
        cur += p.len();
    }
    let mut out = Vec::new();
    out.extend_from_slice(&selector(
        "registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))",
    ));
    out.extend_from_slice(&w_u(32));
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&w_u(u64::from(cand_scheme)));
    out.extend_from_slice(&w_u(offs[0] as u64));
    out.extend_from_slice(&w_u(offs[1] as u64));
    out.extend_from_slice(&w_u(u64::from(v)));
    out.extend_from_slice(r.as_slice());
    out.extend_from_slice(s.as_slice());
    out.extend_from_slice(&w_u(u64::from(owner_scheme)));
    out.extend_from_slice(&w_u(offs[2] as u64));
    out.extend_from_slice(&w_u(offs[3] as u64));
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

fn encode_revoke_candidate(candidate: Address, scheme: u16, pk: &[u8], sig: &[u8]) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let mut out = Vec::new();
    out.extend_from_slice(&selector("revokeCandidatePQ(address,uint16,bytes,bytes)"));
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(128));
    out.extend_from_slice(&w_u((128 + pk_enc.len()) as u64));
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&pad32(sig));
    out
}

fn mldsa65_keypair(seed_byte: u8) -> (Vec<u8>, ml_dsa_65::PrivateKey) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed_byte; 32]);
    (pk.into_bytes().to_vec(), sk)
}

fn mldsa65_sign(sk: &ml_dsa_65::PrivateKey, digest: B256) -> Vec<u8> {
    let Ok(sig) = sk.try_sign_with_seed(&[0u8; 32], digest.as_slice(), &[]) else {
        panic!("ML-DSA-65 deterministic sign must succeed");
    };
    sig.to_vec()
}

fn address_from_signing_key(sk: &SigningKey) -> Address {
    let enc = sk.verifying_key().to_encoded_point(false);
    let h = keccak256(&enc.as_bytes()[1..]);
    Address::from_slice(&h[12..])
}

fn ecdsa_sign_prehash(sk: &SigningKey, digest: B256) -> (u8, B256, B256) {
    let Ok((sig, recid)) = sk.sign_prehash_recoverable(digest.as_slice()) else {
        panic!("secp256k1 sign");
    };
    let b = sig.to_bytes();
    (
        27u8.saturating_add(recid.to_byte()),
        B256::from_slice(&b[..32]),
        B256::from_slice(&b[32..64]),
    )
}

fn digest_of(tag: &str, chain_id: u64, subject: Address, nonce: u64, payload: &[u8]) -> B256 {
    framed_digest(
        tag,
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        subject,
        nonce,
        payload,
    )
    .expect("digest must build")
}

fn exec_call(mem: &mut Mem, block_number: u64, caller: Address, data: Vec<u8>) -> ExecResult {
    let spec = Network::Devnet.spec();
    let Ok(mut rules) = xone_evm::spec::rules(&spec, block_number) else {
        panic!("devnet rules must build");
    };
    rules.pq_verify = true;
    rules.fee_to_owner = false;
    let block = XdcBlock {
        number: block_number,
        timestamp: 1_700_000_000 + block_number,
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
        gas_limit: 15_000_000,
        gas_price: 1_000_000_000,
        data: Bytes::from(data),
        ..Default::default()
    };
    let res = match run_tx(&mut *mem, &spec, rules, &block, None, [], &tx) {
        Ok(r) => r,
        Err(e) => panic!("EVM execution faulted: {e:?}"),
    };
    if res.0.success {
        mem.apply_diff(&res.1);
    }
    res.0
}

/// Mock 0x88 that distinguishes the two getters like the real XDCValidator:
/// getCandidateOwner(x) -> SLOAD(x); ownerToCandidate(x, 0) -> SLOAD(x + 1).
fn mock_0x88_code() -> Vec<u8> {
    let s = selector("getCandidateOwner(address)");
    let mut c = vec![0x60, 0x04, 0x35, 0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63];
    c.extend_from_slice(&s);
    c.extend_from_slice(&[
        0x14, 0x15, 0x01, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]);
    c
}

fn record_legacy(mem: &mut Mem, cand: Address, owner: Address) {
    let c = U256::from_be_slice(cand.as_slice());
    let o = U256::from_be_slice(owner.as_slice());
    mem.set_slot(VALIDATOR_0X88, c, o); // getCandidateOwner(cand) = owner
    mem.set_slot(VALIDATOR_0X88, o + U256::from(1u64), c); // ownerToCandidate(owner,0) = cand
}

fn setup_state() -> (Mem, u64) {
    let spec = Network::Devnet.spec();
    let mut mem = Mem::default();
    let runtime = pq_registry_a1_runtime_bytes().expect("pinned runtime must decode");
    mem.deploy(PQ_REGISTRY_A1_ADDRESS, &runtime);
    mem.deploy(VALIDATOR_0X88, &mock_0x88_code());
    let cfg = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(FREEZE_BLOCK) << 128)
        | (U256::from(5_000u64) << 192);
    mem.set_slot(PQ_REGISTRY_A1_ADDRESS, U256::from(SLOT_CONFIG), cfg);
    (mem, spec.chain_id)
}

/// Build a rotateOwnerPQ call for `subject` signed at the current slot-4 nonce.
fn owner_rotate_call(
    mem: &Mem,
    chain_id: u64,
    subject: Address,
    old: &(Vec<u8>, ml_dsa_65::PrivateKey),
    new: &(Vec<u8>, ml_dsa_65::PrivateKey),
) -> (u64, Vec<u8>) {
    let n = read_owner_nonce(subject, mem.sload_registry());
    let p = sk_payload(SCHEME_MLDSA_65, key_hash(SCHEME_MLDSA_65, &new.0));
    let d_rot = digest_of("XDC-PQ-V05-ROT-OWNER", chain_id, subject, n, &p);
    let d_pop = digest_of("XDC-PQ-V05-POP-OWNER", chain_id, subject, n, &p);
    (
        n,
        encode_rotate_owner(
            subject,
            SCHEME_MLDSA_65,
            &old.0,
            &mldsa65_sign(&old.1, d_rot),
            &new.0,
            &mldsa65_sign(&new.1, d_pop),
        ),
    )
}

/// Self-rotation of `candidate` authorised by `auth` (its current effective key).
fn self_rotate_call(
    mem: &Mem,
    chain_id: u64,
    candidate: Address,
    auth: &(Vec<u8>, ml_dsa_65::PrivateKey),
    new: &(Vec<u8>, ml_dsa_65::PrivateKey),
) -> Vec<u8> {
    let n = read_nonce(candidate, mem.sload_registry());
    let p = sk_payload(SCHEME_MLDSA_65, key_hash(SCHEME_MLDSA_65, &new.0));
    let d_rot = digest_of("XDC-PQ-V05-ROT-CAND", chain_id, candidate, n, &p);
    let d_pop = digest_of("XDC-PQ-V05-POP-CAND", chain_id, candidate, n, &p);
    encode_rotate_candidate(
        candidate,
        SCHEME_MLDSA_65,
        &new.0,
        &mldsa65_sign(&new.1, d_pop),
        SCHEME_MLDSA_65,
        &auth.0,
        &mldsa65_sign(&auth.1, d_rot),
    )
}

/// O = legacy 0x88 owner (owns candidate C) with an owner PQ key; A = attacker that onboards
/// O as a "newcomer candidate" after the freeze. Returns (mem, chain, O, A, O key, A cand key).
fn h66_setup(
    attack_onboard: bool,
) -> (
    Mem,
    u64,
    Address,
    (Vec<u8>, ml_dsa_65::PrivateKey),
    (Vec<u8>, ml_dsa_65::PrivateKey),
) {
    let (mut mem, chain_id) = setup_state();
    let o = Address::repeat_byte(0x61);
    let c = Address::repeat_byte(0x62);
    let a = Address::repeat_byte(0x63);
    let relayer = Address::repeat_byte(0x64);
    for x in [o, a, relayer] {
        mem.fund(x);
    }
    record_legacy(&mut mem, c, o);

    let o_key = mldsa65_keypair(0x71);
    let o_kh = key_hash(SCHEME_MLDSA_65, &o_key.0);
    let d = digest_of(
        "XDC-PQ-V05-REG-OWNER",
        chain_id,
        o,
        0,
        &sk_payload(SCHEME_MLDSA_65, o_kh),
    );
    let r = exec_call(
        &mut mem,
        500,
        o,
        encode_register_owner(SCHEME_MLDSA_65, &o_key.0, &mldsa65_sign(&o_key.1, d)),
    );
    assert!(r.success, "pre-freeze registerOwnerPQ(O) must succeed");

    let a_owner = mldsa65_keypair(0x72);
    let a_cand = mldsa65_keypair(0x73);
    if attack_onboard {
        let okh = key_hash(SCHEME_MLDSA_65, &a_owner.0);
        let ckh = key_hash(SCHEME_MLDSA_65, &a_cand.0);
        let mut p = Vec::new();
        p.extend_from_slice(a.into_word().as_slice());
        p.extend_from_slice(&w_u(u64::from(SCHEME_MLDSA_65)));
        p.extend_from_slice(okh.as_slice());
        p.extend_from_slice(&w_u(u64::from(SCHEME_MLDSA_65)));
        p.extend_from_slice(ckh.as_slice());
        let n = read_nonce(o, mem.sload_registry());
        let d = digest_of("XDC-PQ-V05-ONBOARD-NEWCOMER", chain_id, o, n, &p);
        let call = encode_onboard(
            a,
            o,
            SCHEME_MLDSA_65,
            &a_owner.0,
            &mldsa65_sign(&a_owner.1, d),
            SCHEME_MLDSA_65,
            &a_cand.0,
            &mldsa65_sign(&a_cand.1, d),
        );
        let r = exec_call(&mut mem, FREEZE_BLOCK + 1, relayer, call);
        println!(
            "[h66] onboardPQNewcomer(owner=A, candidate=O={o}) success={} nonces[O]={}",
            r.success,
            read_nonce(o, mem.sload_registry())
        );
        // A registered cold owner address cannot be onboarded as a candidate.
        assert!(
            !r.success,
            "a stranger onboarded O (a registered owner address) as a candidate"
        );
        let rec = read_candidate_record(o, mem.sload_registry());
        println!(
            "[h66] candidates[O].active = {:?}",
            rec.active.map(|k| k.key_hash)
        );
    }
    (mem, chain_id, o, o_key, a_cand)
}

#[test]
fn hunt_h66_control_owner_rotation_without_front_run_succeeds() {
    for onboard in [false, true] {
        let (mut mem, chain_id, o, o_key, _) = h66_setup(onboard);
        let new = mldsa65_keypair(0x81);
        let (n, call) = owner_rotate_call(&mem, chain_id, o, &o_key, &new);
        let r = exec_call(&mut mem, FREEZE_BLOCK + 5, o, call);
        println!("[h66-control onboard={onboard}] rotateOwnerPQ(O) at nonce {n}: success={} ownerPqHash[O]==new: {}",
            r.success, read_owner_pq_hash(o, mem.sload_registry()) == Some(key_hash(SCHEME_MLDSA_65, &new.0)));
        assert!(r.success);
    }
}

#[test]
fn hunt_h66_squatted_candidate_slot_blocks_owner_key_rotation() {
    let (mut mem, chain_id, o, o_key, a_cand) = h66_setup(true);
    let o_kh = key_hash(SCHEME_MLDSA_65, &o_key.0);
    let attacker_eoa = Address::repeat_byte(0x63);
    let mut landed = Vec::new();
    for round in 0..3u8 {
        let new = mldsa65_keypair(0x81 + round);
        // O signs offline at the current nonce and broadcasts.
        let (n_signed, call) = owner_rotate_call(&mem, chain_id, o, &o_key, &new);
        // A front-runs with a self-rotation of candidates[O] authorised by A's own candidate key
        // (the active key; pending keys are not yet effective, so auth stays a_cand).
        let junk = mldsa65_keypair(0x90 + round);
        let frc = self_rotate_call(&mem, chain_id, o, &a_cand, &junk);
        let fr = exec_call(
            &mut mem,
            FREEZE_BLOCK + 10 + u64::from(round) * 2,
            attacker_eoa,
            frc,
        );
        let n_after_fr = read_nonce(o, mem.sload_registry());
        let r = exec_call(&mut mem, FREEZE_BLOCK + 11 + u64::from(round) * 2, o, call);
        println!("[h66] round {round}: O signed at nonce {n_signed}; A rotateCandidatePQ(O) success={} -> nonces[O]={n_after_fr}; O rotateOwnerPQ success={} ownerPqHash[O] unchanged={}",
            fr.success, r.success, read_owner_pq_hash(o, mem.sload_registry()) == Some(o_kh));
        landed.push(r.success);
    }
    println!(
        "[h66] final nonces[O]={}",
        read_nonce(o, mem.sload_registry())
    );
    let rec = read_candidate_record(o, mem.sload_registry());
    assert!(
        rec.active.is_none(),
        "O's address carries a candidate record written by a stranger"
    );
    assert!(
        landed[0],
        "owner O's rotateOwnerPQ must not be blockable by a stranger who tried to onboard O as a candidate; landed={landed:?}"
    );
}
