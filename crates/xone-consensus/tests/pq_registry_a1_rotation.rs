#![cfg(feature = "pq-devnet")]
//! End-to-end EVM integration tests for PQ-only rotation, revocation, and Goal-5 ECDSA freeze
//! on `PQRegistry.sol` Option A1 (devnet only).
//!
//! Verifies pre-freeze vs at/post-freeze ECDSA rejection, PQ-only `rotateOwnerPQ`,
//! `rotateVoterPQ`, `rotateCandidatePQ`, and `revokeCandidatePQ` via `0x0101` `PQ_VERIFY`,
//! slot-6 `retiredKeys` replay rejection, monotonic slot-4 nonces, and `pending -> active`
//! epoch cutover parity with `xone_consensus::v2::pq_registry_a1`.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use k256::ecdsa::SigningKey;
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_consensus::v2::pq_registry_a1::{
    framed_digest, is_key_retired, key_hash, pq_registry_a1_runtime_bytes, read_candidate_record,
    read_nonce, read_owner_nonce, read_owner_pq_hash, read_voter_nonce, read_voter_pq_hash,
    PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG,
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

// Read-only mock 0x88 runtime: PUSH1 4 CALLDATALOAD SLOAD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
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
            let k = U256::from_be_bytes(slot.0);
            self.storage
                .get(&(PQ_REGISTRY_A1_ADDRESS, k))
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

fn abi_encode_scheme_and_kh(scheme_id: u16, kh: B256) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&U256::from(scheme_id).to_be_bytes::<32>());
    out.extend_from_slice(kh.as_slice());
    out
}

fn encode_register_owner_or_voter(
    fn_sig: &str,
    scheme_id: u16,
    pk: &[u8],
    pop_sig: &[u8],
) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let sig_enc = pad32(pop_sig);
    let mut out = Vec::new();
    out.extend_from_slice(&selector(fn_sig));
    out.extend_from_slice(&U256::from(scheme_id).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96 + pk_enc.len()).to_be_bytes::<32>());
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&sig_enc);
    out
}

#[allow(clippy::too_many_arguments)] // mirrors Solidity RegisterCandidateArgs struct fields 1:1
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
    let sig = "registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))";
    let cand_pk_enc = pad32(cand_pk);
    let cand_sig_enc = pad32(cand_pop_sig);
    let owner_pk_enc = pad32(owner_pk);
    let owner_sig_enc = pad32(owner_pq_sig);
    let head = 10 * 32;
    let off_cand_pk = head;
    let off_cand_sig = off_cand_pk + cand_pk_enc.len();
    let off_owner_pk = off_cand_sig + cand_sig_enc.len();
    let off_owner_sig = off_owner_pk + owner_pk_enc.len();

    let mut out = Vec::new();
    out.extend_from_slice(&selector(sig));
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&U256::from(cand_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_cand_pk).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_cand_sig).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(v).to_be_bytes::<32>());
    out.extend_from_slice(r.as_slice());
    out.extend_from_slice(s.as_slice());
    out.extend_from_slice(&U256::from(owner_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_owner_pk).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_owner_sig).to_be_bytes::<32>());
    out.extend_from_slice(&cand_pk_enc);
    out.extend_from_slice(&cand_sig_enc);
    out.extend_from_slice(&owner_pk_enc);
    out.extend_from_slice(&owner_sig_enc);
    out
}

#[allow(clippy::too_many_arguments)] // mirrors Solidity RotateKeyArgs struct fields 1:1
fn encode_rotate_key(
    fn_sig: &str,
    subject: Address,
    old_scheme: u16,
    old_pk: &[u8],
    old_sig: &[u8],
    new_scheme: u16,
    new_pk: &[u8],
    new_pop_sig: &[u8],
) -> Vec<u8> {
    let old_pk_enc = pad32(old_pk);
    let old_sig_enc = pad32(old_sig);
    let new_pk_enc = pad32(new_pk);
    let new_sig_enc = pad32(new_pop_sig);
    let head = 7 * 32;
    let off_old_pk = head;
    let off_old_sig = off_old_pk + old_pk_enc.len();
    let off_new_pk = off_old_sig + old_sig_enc.len();
    let off_new_sig = off_new_pk + new_pk_enc.len();

    let mut out = Vec::new();
    out.extend_from_slice(&selector(fn_sig));
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(subject.into_word().as_slice());
    out.extend_from_slice(&U256::from(old_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_old_pk).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_old_sig).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(new_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_new_pk).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_new_sig).to_be_bytes::<32>());
    out.extend_from_slice(&old_pk_enc);
    out.extend_from_slice(&old_sig_enc);
    out.extend_from_slice(&new_pk_enc);
    out.extend_from_slice(&new_sig_enc);
    out
}

fn encode_revoke_candidate(
    candidate: Address,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_sig: &[u8],
) -> Vec<u8> {
    let pk_enc = pad32(owner_pk);
    let sig_enc = pad32(owner_sig);
    let mut out = Vec::new();
    out.extend_from_slice(&selector("revokeCandidatePQ(address,uint16,bytes,bytes)"));
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&U256::from(owner_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(128u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(128 + pk_enc.len()).to_be_bytes::<32>());
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&sig_enc);
    out
}

fn address_from_signing_key(sk: &SigningKey) -> Address {
    let vk = sk.verifying_key();
    let encoded = vk.to_encoded_point(false);
    let h = keccak256(&encoded.as_bytes()[1..]);
    Address::from_slice(&h[12..])
}

fn ecdsa_sign_prehash(sk: &SigningKey, digest: B256) -> (u8, B256, B256) {
    let Ok((sig, recid)) = sk.sign_prehash_recoverable(digest.as_slice()) else {
        panic!("secp256k1 recoverable sign must succeed");
    };
    let bytes = sig.to_bytes();
    (
        27u8.saturating_add(recid.to_byte()),
        B256::from_slice(&bytes[..32]),
        B256::from_slice(&bytes[32..64]),
    )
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

fn exec_tx(
    mem: &mut Mem,
    block_number: u64,
    caller: Address,
    data: Vec<u8>,
) -> (ExecResult, StateDiff) {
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
        gas_limit: 10_000_000,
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
    res
}

fn setup_state() -> (Mem, u64) {
    let spec = Network::Devnet.spec();
    let mut mem = Mem::default();
    let Some(runtime) = pq_registry_a1_runtime_bytes() else {
        panic!("pinned runtime must decode");
    };
    mem.deploy(PQ_REGISTRY_A1_ADDRESS, &runtime);
    mem.deploy(VALIDATOR_0X88, &MOCK_0X88_CODE);
    let cfg = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(FREEZE_BLOCK) << 128)
        | (U256::from(5_000u64) << 192);
    mem.set_slot(PQ_REGISTRY_A1_ADDRESS, U256::from(SLOT_CONFIG), cfg);
    (mem, spec.chain_id)
}

#[test]
fn goal5_ecdsa_freeze_and_pq_only_rotation_revocation_round_trip() {
    let (mut mem, chain_id) = setup_state();
    let owner = Address::repeat_byte(0x11);
    let late_owner = Address::repeat_byte(0x12);
    let voter = Address::repeat_byte(0x22);
    let relayer = Address::repeat_byte(0x33);
    let Ok(cand_sk_ecdsa) = SigningKey::from_slice(&[0x44u8; 32]) else {
        panic!("valid secp256k1 key");
    };
    let candidate = address_from_signing_key(&cand_sk_ecdsa);

    for a in [owner, late_owner, voter, relayer] {
        mem.fund(a);
    }
    mem.set_slot(
        VALIDATOR_0X88,
        U256::from_be_bytes(candidate.into_word().0),
        U256::from_be_bytes(owner.into_word().0),
    );

    // --- Pre-freeze onboarding (block < 10_000) ---
    let (owner_pk1, owner_sk1) = mldsa65_keypair(0x10);
    let owner_kh1 = key_hash(SCHEME_MLDSA_65, &owner_pk1);
    let Some(d) = framed_digest(
        "XDC-PQ-V05-REG-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        0,
        &abi_encode_scheme_and_kh(SCHEME_MLDSA_65, owner_kh1),
    ) else {
        panic!("digest");
    };
    let (r, _) = exec_tx(
        &mut mem,
        500,
        owner,
        encode_register_owner_or_voter(
            "registerOwnerPQ(uint16,bytes,bytes)",
            SCHEME_MLDSA_65,
            &owner_pk1,
            &mldsa65_sign(&owner_sk1, d),
        ),
    );
    assert!(r.success, "pre-freeze registerOwnerPQ must succeed");

    let (voter_pk1, voter_sk1) = mldsa65_keypair(0x20);
    let voter_kh1 = key_hash(SCHEME_MLDSA_65, &voter_pk1);
    let Some(d) = framed_digest(
        "XDC-PQ-V05-REG-VOTER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        voter,
        0,
        &abi_encode_scheme_and_kh(SCHEME_MLDSA_65, voter_kh1),
    ) else {
        panic!("digest");
    };
    let (r, _) = exec_tx(
        &mut mem,
        501,
        voter,
        encode_register_owner_or_voter(
            "registerVoterPQ(uint16,bytes,bytes)",
            SCHEME_MLDSA_65,
            &voter_pk1,
            &mldsa65_sign(&voter_sk1, d),
        ),
    );
    assert!(r.success, "pre-freeze registerVoterPQ must succeed");

    let (cand_pk1, cand_sk1) = mldsa65_keypair(0x30);
    let cand_kh1 = key_hash(SCHEME_MLDSA_65, &cand_pk1);
    let cand_p1 = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, cand_kh1);
    let Some(d_ecdsa) = framed_digest(
        "XDC-PQ-V05-REG-CAND-ECDSA",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        0,
        &cand_p1,
    ) else {
        panic!("digest");
    };
    let Some(d_pop) = framed_digest(
        "XDC-PQ-V05-REG-CAND-POP",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        0,
        &cand_p1,
    ) else {
        panic!("digest");
    };
    let Some(d_own) = framed_digest(
        "XDC-PQ-V05-REG-CAND-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        0,
        &cand_p1,
    ) else {
        panic!("digest");
    };
    let (v, r_sig, s_sig) = ecdsa_sign_prehash(&cand_sk_ecdsa, d_ecdsa);
    let (r, _) = exec_tx(
        &mut mem,
        502,
        relayer,
        encode_register_candidate(
            candidate,
            SCHEME_MLDSA_65,
            &cand_pk1,
            &mldsa65_sign(&cand_sk1, d_pop),
            v,
            r_sig,
            s_sig,
            SCHEME_MLDSA_65,
            &owner_pk1,
            &mldsa65_sign(&owner_sk1, d_own),
        ),
    );
    assert!(r.success, "pre-freeze registerCandidatePQ must succeed");

    // --- At freezeBlock (block == 10_000): ECDSA onboarding paths hard-rejected ---
    let (late_pk, late_sk) = mldsa65_keypair(0x99);
    let late_kh = key_hash(SCHEME_MLDSA_65, &late_pk);
    let Some(d_late) = framed_digest(
        "XDC-PQ-V05-REG-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        late_owner,
        0,
        &abi_encode_scheme_and_kh(SCHEME_MLDSA_65, late_kh),
    ) else {
        panic!("digest");
    };
    let (r_freeze_own, _) = exec_tx(
        &mut mem,
        FREEZE_BLOCK,
        late_owner,
        encode_register_owner_or_voter(
            "registerOwnerPQ(uint16,bytes,bytes)",
            SCHEME_MLDSA_65,
            &late_pk,
            &mldsa65_sign(&late_sk, d_late),
        ),
    );
    assert!(
        !r_freeze_own.success,
        "registerOwnerPQ must revert at freezeBlock"
    );

    let (r_freeze_vot, _) = exec_tx(
        &mut mem,
        FREEZE_BLOCK,
        late_owner,
        encode_register_owner_or_voter(
            "registerVoterPQ(uint16,bytes,bytes)",
            SCHEME_MLDSA_65,
            &late_pk,
            &mldsa65_sign(&late_sk, d_late),
        ),
    );
    assert!(
        !r_freeze_vot.success,
        "registerVoterPQ must revert at freezeBlock"
    );

    let (r_freeze_cand, _) = exec_tx(
        &mut mem,
        FREEZE_BLOCK,
        relayer,
        encode_register_candidate(
            late_owner,
            SCHEME_MLDSA_65,
            &late_pk,
            &mldsa65_sign(&late_sk, d_late),
            v,
            r_sig,
            s_sig,
            SCHEME_MLDSA_65,
            &owner_pk1,
            &mldsa65_sign(&owner_sk1, d_late),
        ),
    );
    assert!(
        !r_freeze_cand.success,
        "registerCandidatePQ must revert at freezeBlock"
    );

    // --- Post-freeze PQ-only rotateOwnerPQ (zero ECDSA, sent by relayer) ---
    let (owner_pk2, owner_sk2) = mldsa65_keypair(0x11);
    let owner_kh2 = key_hash(SCHEME_MLDSA_65, &owner_pk2);
    let owner_p2 = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, owner_kh2);
    let Some(d_rot_own) = framed_digest(
        "XDC-PQ-V05-ROT-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        1,
        &owner_p2,
    ) else {
        panic!("digest");
    };
    let Some(d_pop_own) = framed_digest(
        "XDC-PQ-V05-POP-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        1,
        &owner_p2,
    ) else {
        panic!("digest");
    };
    let rot_owner_call = encode_rotate_key(
        "rotateOwnerPQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
        owner,
        SCHEME_MLDSA_65,
        &owner_pk1,
        &mldsa65_sign(&owner_sk1, d_rot_own),
        SCHEME_MLDSA_65,
        &owner_pk2,
        &mldsa65_sign(&owner_sk2, d_pop_own),
    );
    let (r, _) = exec_tx(&mut mem, FREEZE_BLOCK + 10, relayer, rot_owner_call.clone());
    assert!(r.success, "post-freeze rotateOwnerPQ must succeed");
    assert_eq!(
        read_owner_pq_hash(owner, mem.sload_registry()),
        Some(owner_kh2)
    );
    assert!(is_key_retired(owner_kh1, mem.sload_registry()));
    assert_eq!(read_owner_nonce(owner, mem.sload_registry()), 2);

    // Replay with consumed nonce must revert
    let (r_replay, _) = exec_tx(&mut mem, FREEZE_BLOCK + 11, relayer, rot_owner_call);
    assert!(!r_replay.success, "replayed rotateOwnerPQ must revert");

    // Rotating back to retired owner_pk1 must revert (slot 6 enforcement)
    let owner_p1 = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, owner_kh1);
    let Some(d_back_rot) = framed_digest(
        "XDC-PQ-V05-ROT-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        2,
        &owner_p1,
    ) else {
        panic!("digest");
    };
    let Some(d_back_pop) = framed_digest(
        "XDC-PQ-V05-POP-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        2,
        &owner_p1,
    ) else {
        panic!("digest");
    };
    let (r_retired, _) = exec_tx(
        &mut mem,
        FREEZE_BLOCK + 12,
        relayer,
        encode_rotate_key(
            "rotateOwnerPQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
            owner,
            SCHEME_MLDSA_65,
            &owner_pk2,
            &mldsa65_sign(&owner_sk2, d_back_rot),
            SCHEME_MLDSA_65,
            &owner_pk1,
            &mldsa65_sign(&owner_sk1, d_back_pop),
        ),
    );
    assert!(!r_retired.success, "re-registering retired key must revert");

    // --- Post-freeze PQ-only rotateVoterPQ ---
    let (voter_pk2, voter_sk2) = mldsa65_keypair(0x21);
    let voter_kh2 = key_hash(SCHEME_MLDSA_65, &voter_pk2);
    let voter_p2 = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, voter_kh2);
    let Some(d_rot_vot) = framed_digest(
        "XDC-PQ-V05-ROT-VOTER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        voter,
        1,
        &voter_p2,
    ) else {
        panic!("digest");
    };
    let Some(d_pop_vot) = framed_digest(
        "XDC-PQ-V05-POP-VOTER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        voter,
        1,
        &voter_p2,
    ) else {
        panic!("digest");
    };
    let (r, _) = exec_tx(
        &mut mem,
        FREEZE_BLOCK + 20,
        relayer,
        encode_rotate_key(
            "rotateVoterPQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
            voter,
            SCHEME_MLDSA_65,
            &voter_pk1,
            &mldsa65_sign(&voter_sk1, d_rot_vot),
            SCHEME_MLDSA_65,
            &voter_pk2,
            &mldsa65_sign(&voter_sk2, d_pop_vot),
        ),
    );
    assert!(r.success, "post-freeze rotateVoterPQ must succeed");
    assert_eq!(
        read_voter_pq_hash(voter, mem.sload_registry()),
        Some(voter_kh2)
    );
    assert!(is_key_retired(voter_kh1, mem.sload_registry()));
    assert_eq!(read_voter_nonce(voter, mem.sload_registry()), 2);

    // --- Post-freeze PQ-only rotateCandidatePQ staging pending -> active cutover ---
    // At block 10_500: targetEpoch = (10_500 + 450 - 1) / 900 + 1 = 13
    let (cand_pk2, cand_sk2) = mldsa65_keypair(0x31);
    let cand_kh2 = key_hash(SCHEME_MLDSA_65, &cand_pk2);
    let cand_p2 = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, cand_kh2);
    let Some(d_rot_cand) = framed_digest(
        "XDC-PQ-V05-ROT-CAND",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        1,
        &cand_p2,
    ) else {
        panic!("digest");
    };
    let Some(d_pop_cand) = framed_digest(
        "XDC-PQ-V05-POP-CAND",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        1,
        &cand_p2,
    ) else {
        panic!("digest");
    };
    let (r, _) = exec_tx(
        &mut mem,
        FREEZE_BLOCK + 500,
        relayer,
        encode_rotate_key(
            "rotateCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
            candidate,
            SCHEME_MLDSA_65,
            &cand_pk2,
            &mldsa65_sign(&cand_sk2, d_pop_cand),
            SCHEME_MLDSA_65,
            &owner_pk2,
            &mldsa65_sign(&owner_sk2, d_rot_cand),
        ),
    );
    assert!(r.success, "post-freeze rotateCandidatePQ must succeed");

    // Verify pending -> active epoch cutover parity through pq_registry_a1
    let rec = read_candidate_record(candidate, mem.sload_registry());
    let Some(ref pending) = rec.pending else {
        panic!("pending candidate key must be staged");
    };
    assert_eq!(pending.scheme_id, SCHEME_MLDSA_65);
    assert_eq!(pending.activation_epoch, 13);
    assert_eq!(pending.key_hash, cand_kh2);
    assert_eq!(pending.public_key, cand_pk2);
    assert_eq!(read_nonce(candidate, mem.sload_registry()), 2);

    let Some(eff_before) = rec.effective_at(12) else {
        panic!("active key must be effective at epoch 12");
    };
    assert_eq!(eff_before.key_hash, cand_kh1);
    let Some(eff_cutover) = rec.effective_at(13) else {
        panic!("pending key must take over at epoch 13");
    };
    assert_eq!(eff_cutover.key_hash, cand_kh2);

    // --- Post-freeze PQ-only revokeCandidatePQ ---
    let Some(d_rev) = framed_digest(
        "XDC-PQ-V05-REVOKE-CAND",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        2,
        cand_kh1.as_slice(),
    ) else {
        panic!("digest");
    };
    let (r, _) = exec_tx(
        &mut mem,
        FREEZE_BLOCK + 600,
        relayer,
        encode_revoke_candidate(
            candidate,
            SCHEME_MLDSA_65,
            &owner_pk2,
            &mldsa65_sign(&owner_sk2, d_rev),
        ),
    );
    assert!(r.success, "post-freeze revokeCandidatePQ must succeed");

    let rec_rev = read_candidate_record(candidate, mem.sload_registry());
    assert!(rec_rev.retired);
    assert!(rec_rev.pending.is_none());
    assert!(rec_rev.effective_at(13).is_none());
    assert!(is_key_retired(cand_kh1, mem.sload_registry()));
    assert!(is_key_retired(cand_kh2, mem.sload_registry()));
    assert_eq!(read_nonce(candidate, mem.sload_registry()), 3);
}
