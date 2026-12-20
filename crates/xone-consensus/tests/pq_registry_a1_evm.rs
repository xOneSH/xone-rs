#![cfg(feature = "pq-devnet")]
//! End-to-end EVM integration tests for `PQRegistry.sol` Option A1 core (devnet only).
//!
//! Deploys the pinned `PQRegistry.bin-runtime` at `0x0000...009b` alongside a read-only mock
//! `XDCValidator` at `0x0000...0088`, executes `registerOwnerPQ`, `registerVoterPQ`, and 3-sig
//! `registerCandidatePQ` through `xone_evm::api::run_tx` with live `0x0101` `PQ_VERIFY`
//! (ML-DSA-65 via `fips204`) and real secp256k1 `ecrecover`, then reads back every storage slot
//! through `xone_consensus::v2::pq_registry_a1`.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use k256::ecdsa::SigningKey;
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_consensus::v2::pq_registry_a1::{
    framed_digest, key_hash, pq_registry_a1_runtime_bytes, read_candidate_record, read_config,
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
const SCHEME_XMSS: u16 = 0x0006;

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
    // offset to pk = 96, offset to popSig = 96 + pk_enc.len()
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
    // registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))
    let sig = "registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))";
    let cand_pk_enc = pad32(cand_pk);
    let cand_sig_enc = pad32(cand_pop_sig);
    let owner_pk_enc = pad32(owner_pk);
    let owner_sig_enc = pad32(owner_pq_sig);

    let head_len = 10 * 32;
    let off_cand_pk = head_len;
    let off_cand_sig = off_cand_pk + cand_pk_enc.len();
    let off_owner_pk = off_cand_sig + cand_sig_enc.len();
    let off_owner_sig = off_owner_pk + owner_pk_enc.len();

    let mut out = Vec::new();
    out.extend_from_slice(&selector(sig));
    // outer tuple offset = 32
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    // struct head (10 slots)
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
    // struct tail
    out.extend_from_slice(&cand_pk_enc);
    out.extend_from_slice(&cand_sig_enc);
    out.extend_from_slice(&owner_pk_enc);
    out.extend_from_slice(&owner_sig_enc);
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
    let r = B256::from_slice(&bytes[..32]);
    let s = B256::from_slice(&bytes[32..64]);
    let v = 27u8.saturating_add(recid.to_byte());
    (v, r, s)
}

fn mldsa65_keypair(seed_byte: u8) -> (Vec<u8>, ml_dsa_65::PrivateKey) {
    let seed = [seed_byte; 32];
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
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
    // Slot 0 config: epochLen=900, gapLen=450, freezeBlock=10000, deadline1Block=5000
    let cfg = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(10_000u64) << 128)
        | (U256::from(5_000u64) << 192);
    mem.set_slot(PQ_REGISTRY_A1_ADDRESS, U256::from(SLOT_CONFIG), cfg);
    (mem, spec.chain_id)
}

#[test]
fn register_owner_voter_and_candidate_round_trip_with_pq_registry_a1_reader() {
    let (mut mem, chain_id) = setup_state();
    let owner = Address::repeat_byte(0x11);
    let voter = Address::repeat_byte(0x22);
    let relayer = Address::repeat_byte(0x33);
    let Ok(cand_ecdsa_sk) = SigningKey::from_slice(&[0x44u8; 32]) else {
        panic!("valid secp256k1 test key");
    };
    let candidate = address_from_signing_key(&cand_ecdsa_sk);

    mem.fund(owner);
    mem.fund(voter);
    mem.fund(relayer);
    // Wire read-only 0x88 candidate -> owner mapping
    mem.set_slot(
        VALIDATOR_0X88,
        U256::from_be_bytes(candidate.into_word().0),
        U256::from_be_bytes(owner.into_word().0),
    );

    // Verify config slot parity via pq_registry_a1 reader
    let cfg = read_config(mem.sload_registry());
    assert_eq!(cfg.epoch_len, 900);
    assert_eq!(cfg.gap_len, 450);
    assert_eq!(cfg.freeze_block, 10_000);
    assert_eq!(cfg.deadline1_block, 5_000);

    // 1. registerOwnerPQ (real ML-DSA-65 verified by 0x0101 PQ_VERIFY)
    let (owner_pk, owner_sk) = mldsa65_keypair(0x01);
    let owner_kh = key_hash(SCHEME_MLDSA_65, &owner_pk);
    let owner_payload = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, owner_kh);
    let Some(owner_digest) = framed_digest(
        "XDC-PQ-V05-REG-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        0,
        &owner_payload,
    ) else {
        panic!("owner digest must build");
    };
    let owner_pop = mldsa65_sign(&owner_sk, owner_digest);
    let call_owner = encode_register_owner_or_voter(
        "registerOwnerPQ(uint16,bytes,bytes)",
        SCHEME_MLDSA_65,
        &owner_pk,
        &owner_pop,
    );
    let (res, _) = exec_tx(&mut mem, 100, owner, call_owner.clone());
    assert!(res.success, "registerOwnerPQ must succeed");
    assert_eq!(
        read_owner_pq_hash(owner, mem.sload_registry()),
        Some(owner_kh)
    );
    assert_eq!(read_owner_nonce(owner, mem.sload_registry()), 1);

    // Write-once replay rejected
    let (replay, _) = exec_tx(&mut mem, 101, owner, call_owner);
    assert!(!replay.success, "second registerOwnerPQ must revert");

    // 2. registerVoterPQ
    let (voter_pk, voter_sk) = mldsa65_keypair(0x02);
    let voter_kh = key_hash(SCHEME_MLDSA_65, &voter_pk);
    let voter_payload = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, voter_kh);
    let Some(voter_digest) = framed_digest(
        "XDC-PQ-V05-REG-VOTER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        voter,
        0,
        &voter_payload,
    ) else {
        panic!("voter digest must build");
    };
    let voter_pop = mldsa65_sign(&voter_sk, voter_digest);
    let call_voter = encode_register_owner_or_voter(
        "registerVoterPQ(uint16,bytes,bytes)",
        SCHEME_MLDSA_65,
        &voter_pk,
        &voter_pop,
    );
    let (res, _) = exec_tx(&mut mem, 102, voter, call_voter);
    assert!(res.success, "registerVoterPQ must succeed");
    assert_eq!(
        read_voter_pq_hash(voter, mem.sload_registry()),
        Some(voter_kh)
    );
    assert_eq!(read_voter_nonce(voter, mem.sload_registry()), 1);

    // 3. 3-signature registerCandidatePQ sent by an untrusted relayer
    let (cand_pk, cand_sk) = mldsa65_keypair(0x03);
    let cand_kh = key_hash(SCHEME_MLDSA_65, &cand_pk);
    let cand_payload = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, cand_kh);
    let Some(d_ecdsa) = framed_digest(
        "XDC-PQ-V05-REG-CAND-ECDSA",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        0,
        &cand_payload,
    ) else {
        panic!("cand ecdsa digest");
    };
    let Some(d_pop) = framed_digest(
        "XDC-PQ-V05-REG-CAND-POP",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        0,
        &cand_payload,
    ) else {
        panic!("cand pop digest");
    };
    let Some(d_owner) = framed_digest(
        "XDC-PQ-V05-REG-CAND-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        0,
        &cand_payload,
    ) else {
        panic!("cand owner digest");
    };
    let (v, r, s) = ecdsa_sign_prehash(&cand_ecdsa_sk, d_ecdsa);
    let cand_pop = mldsa65_sign(&cand_sk, d_pop);
    let owner_consent = mldsa65_sign(&owner_sk, d_owner);

    // Negative check: corrupted owner consent must revert
    let mut bad_consent = owner_consent.clone();
    bad_consent[0] ^= 0xff;
    let bad_call = encode_register_candidate(
        candidate,
        SCHEME_MLDSA_65,
        &cand_pk,
        &cand_pop,
        v,
        r,
        s,
        SCHEME_MLDSA_65,
        &owner_pk,
        &bad_consent,
    );
    let (bad_res, _) = exec_tx(&mut mem, 500, relayer, bad_call);
    assert!(!bad_res.success, "bad owner PQ consent must revert");
    assert_eq!(read_nonce(candidate, mem.sload_registry()), 0);

    // Negative check: XMSS PoP with non-zero leaf index must revert before 0x0101
    let bad_xmss_call = encode_register_candidate(
        candidate,
        SCHEME_XMSS,
        &[0xaa; 64],
        &[0, 0, 0, 1, 0, 0, 0, 0], // leaf index 1 != 0
        v,
        r,
        s,
        SCHEME_MLDSA_65,
        &owner_pk,
        &owner_consent,
    );
    let (xmss_res, _) = exec_tx(&mut mem, 500, relayer, bad_xmss_call);
    assert!(!xmss_res.success, "non-zero XMSS PoP leaf must revert");

    // Valid 3-sig registration at block 500 -> targetEpoch = (500 + 450 - 1) / 900 + 1 = 2
    let good_call = encode_register_candidate(
        candidate,
        SCHEME_MLDSA_65,
        &cand_pk,
        &cand_pop,
        v,
        r,
        s,
        SCHEME_MLDSA_65,
        &owner_pk,
        &owner_consent,
    );
    let (ok_res, _) = exec_tx(&mut mem, 500, relayer, good_call);
    assert!(ok_res.success, "3-sig registerCandidatePQ must succeed");

    // Read back CandidateRecord through pq_registry_a1 consensus reader
    let rec = read_candidate_record(candidate, mem.sload_registry());
    let Some(ref active) = rec.active else {
        panic!("active candidate key must be present");
    };
    assert_eq!(active.scheme_id, SCHEME_MLDSA_65);
    assert_eq!(active.activation_epoch, 2);
    assert!(!rec.retired);
    assert_eq!(active.key_hash, cand_kh);
    assert_eq!(active.public_key, cand_pk);
    assert!(rec.pending.is_none());
    assert_eq!(read_nonce(candidate, mem.sload_registry()), 1);
    assert!(rec.effective_at(1).is_none());
    assert!(rec.effective_at(2).is_some());
}
