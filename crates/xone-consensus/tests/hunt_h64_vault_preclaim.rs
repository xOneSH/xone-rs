#![cfg(feature = "pq-devnet")]
#![allow(
    dead_code,
    unused_imports,
    clippy::all,
    clippy::expect_used,
    clippy::unwrap_used
)]
//! End-to-end EVM tests for Stage-3 `onboardPQNewcomer` (CREATE2 `PQOwnerVault`), the vault
//! PQ-authorised sweep, and Exit Path 2 (`requestExitPath2` -> slot 9 -> deterministic `0x88`
//! system call) on `PQRegistry.sol` Option A1 (devnet only).

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_consensus::v2::pq_exit_path2::{
    decode_exit_path2_log, exit_path2_system_call, predict_vault_address, EXIT_ACTION_WITHDRAW,
    VALIDATOR_0X88_ADDRESS,
};
use xone_consensus::v2::pq_registry_a1::{
    framed_digest, key_hash, pq_registry_a1_runtime_bytes, read_candidate_record,
    read_exit_bridge_nonce, read_nonce, read_owner_pq_hash, read_vault, PQ_REGISTRY_A1_ADDRESS,
    SLOT_CONFIG,
};
use xone_evm::{
    api::{run_tx, AccountView, ExecResult, State, StateDiff, TxInput},
    spec::XdcBlock,
};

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

    fn balance(&self, a: Address) -> U256 {
        self.accounts.get(&a).map_or(U256::ZERO, |x| x.balance)
    }

    fn code_len(&self, a: Address) -> usize {
        self.accounts
            .get(&a)
            .and_then(|x| self.code.get(&x.code_hash))
            .map_or(0, |b| b.as_ref().len())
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

#[allow(clippy::too_many_arguments)] // mirrors Solidity OnboardNewcomerArgs struct fields 1:1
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
    let head = 8 * 32;
    let mut offs = Vec::new();
    let mut cur = head;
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
    out.extend_from_slice(&w_u(u64::try_from(offs[0]).unwrap_or(u64::MAX)));
    out.extend_from_slice(&w_u(u64::try_from(offs[1]).unwrap_or(u64::MAX)));
    out.extend_from_slice(&w_u(u64::from(cand_scheme)));
    out.extend_from_slice(&w_u(u64::try_from(offs[2]).unwrap_or(u64::MAX)));
    out.extend_from_slice(&w_u(u64::try_from(offs[3]).unwrap_or(u64::MAX)));
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

#[allow(clippy::too_many_arguments)] // mirrors requestExitPath2 parameters 1:1
fn encode_exit(
    legacy_owner: Address,
    candidate: Address,
    action: u8,
    sweep_to: Address,
    wb: u64,
    wi: u64,
    scheme: u16,
    pk: &[u8],
    sig: &[u8],
) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let mut out = Vec::new();
    out.extend_from_slice(&selector(
        "requestExitPath2(address,address,uint8,address,uint64,uint64,uint16,bytes,bytes)",
    ));
    out.extend_from_slice(legacy_owner.into_word().as_slice());
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&w_u(u64::from(action)));
    out.extend_from_slice(sweep_to.into_word().as_slice());
    out.extend_from_slice(&w_u(wb));
    out.extend_from_slice(&w_u(wi));
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(9 * 32));
    out.extend_from_slice(&w_u(
        u64::try_from(9 * 32 + pk_enc.len()).unwrap_or(u64::MAX)
    ));
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&pad32(sig));
    out
}

fn encode_sweep(scheme: u16, pk: &[u8], sweep_to: Address, sig: &[u8]) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let mut out = Vec::new();
    out.extend_from_slice(&selector("vaultSweepPQ(uint16,bytes,address,bytes)"));
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(128));
    out.extend_from_slice(sweep_to.into_word().as_slice());
    out.extend_from_slice(&w_u(u64::try_from(128 + pk_enc.len()).unwrap_or(u64::MAX)));
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&pad32(sig));
    out
}

#[allow(clippy::too_many_arguments)]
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
    out.extend_from_slice(&w_u(u64::try_from(offs[0]).unwrap_or(u64::MAX)));
    out.extend_from_slice(&w_u(u64::try_from(offs[1]).unwrap_or(u64::MAX)));
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(u64::try_from(offs[2]).unwrap_or(u64::MAX)));
    out.extend_from_slice(&w_u(u64::try_from(offs[3]).unwrap_or(u64::MAX)));
    for p in &parts {
        out.extend_from_slice(p);
    }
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

fn digest_of(tag: &str, chain_id: u64, subject: Address, nonce: u64, payload: &[u8]) -> B256 {
    let Some(d) = framed_digest(
        tag,
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        subject,
        nonce,
        payload,
    ) else {
        panic!("digest must build");
    };
    d
}

fn exec_call(
    mem: &mut Mem,
    block_number: u64,
    caller: Address,
    to: Address,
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
        to: Some(to),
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
    res
}

fn setup_state() -> (Mem, u64) {
    let spec = Network::Devnet.spec();
    let mut mem = Mem::default();
    let Some(runtime) = pq_registry_a1_runtime_bytes() else {
        panic!("pinned runtime must decode");
    };
    mem.deploy(PQ_REGISTRY_A1_ADDRESS, &runtime);
    let cfg = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(FREEZE_BLOCK) << 128)
        | (U256::from(5_000u64) << 192);
    mem.set_slot(PQ_REGISTRY_A1_ADDRESS, U256::from(SLOT_CONFIG), cfg);
    (mem, spec.chain_id)
}

fn onboard_payload(
    owner: Address,
    owner_scheme: u16,
    owner_kh: B256,
    cand_scheme: u16,
    cand_kh: B256,
) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(owner.into_word().as_slice());
    p.extend_from_slice(&w_u(u64::from(owner_scheme)));
    p.extend_from_slice(owner_kh.as_slice());
    p.extend_from_slice(&w_u(u64::from(cand_scheme)));
    p.extend_from_slice(cand_kh.as_slice());
    p
}

/// Storage keyed by the first address argument answers both `getCandidateOwner(candidate)`
/// (candidate -> owner) and `ownerToCandidate(owner, 0)` (owner -> its first candidate).
const MOCK_0X88_LOOKUP: [u8; 12] = [
    0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
];

/// Deploys the mock 0x88 and records that `owner` proposed `cand` on 0x88.
fn deploy_mock_0x88_with_legacy(mem: &mut Mem, cand: Address, owner: Address) {
    mem.deploy(VALIDATOR_0X88_ADDRESS, &MOCK_0X88_LOOKUP);
    mem.set_slot(
        VALIDATOR_0X88_ADDRESS,
        U256::from_be_slice(cand.as_slice()),
        U256::from_be_slice(owner.as_slice()),
    );
    mem.set_slot(
        VALIDATOR_0X88_ADDRESS,
        U256::from_be_slice(owner.as_slice()),
        U256::from_be_slice(cand.as_slice()),
    );
}

#[allow(clippy::too_many_arguments)]
fn relayed_onboard(
    mem: &mut Mem,
    chain_id: u64,
    block_number: u64,
    relayer: Address,
    owner: Address,
    candidate: Address,
    owner_seed: u8,
    cand_seed: u8,
) -> bool {
    let (opk, osk) = mldsa65_keypair(owner_seed);
    let (cpk, csk) = mldsa65_keypair(cand_seed);
    let okh = key_hash(SCHEME_MLDSA_65, &opk);
    let ckh = key_hash(SCHEME_MLDSA_65, &cpk);
    let p = onboard_payload(owner, SCHEME_MLDSA_65, okh, SCHEME_MLDSA_65, ckh);
    let nonce = read_nonce(candidate, mem.sload_registry());
    let d = digest_of(
        "XDC-PQ-V05-ONBOARD-NEWCOMER",
        chain_id,
        candidate,
        nonce,
        &p,
    );
    let call = encode_onboard(
        owner,
        candidate,
        SCHEME_MLDSA_65,
        &opk,
        &mldsa65_sign(&osk, d),
        SCHEME_MLDSA_65,
        &cpk,
        &mldsa65_sign(&csk, d),
    );
    let (r, _) = exec_call(mem, block_number, relayer, PQ_REGISTRY_A1_ADDRESS, call);
    r.success
}

#[allow(clippy::too_many_arguments)]
fn hunt_h32_exit(
    mem: &mut Mem,
    chain_id: u64,
    block_number: u64,
    relayer: Address,
    owner: Address,
    cand: Address,
    action: u8,
    sweep_to: Address,
    key_seed: u8,
) -> ExecResult {
    let (opk, osk) = mldsa65_keypair(key_seed);
    let nonce = read_exit_bridge_nonce(owner, mem.sload_registry());
    let (wb, wi) = if action == 1 {
        (FREEZE_BLOCK + 2, 0)
    } else {
        (0, 0)
    };
    let mut ep = Vec::new();
    ep.extend_from_slice(cand.into_word().as_slice());
    ep.extend_from_slice(&w_u(u64::from(action)));
    ep.extend_from_slice(sweep_to.into_word().as_slice());
    ep.extend_from_slice(&w_u(wb));
    ep.extend_from_slice(&w_u(wi));
    let de = digest_of("XDC-PQ-V05-EXIT-PATH2", chain_id, owner, nonce, &ep);
    let (r, _) = exec_call(
        mem,
        block_number,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        encode_exit(
            owner,
            cand,
            action,
            sweep_to,
            wb,
            wi,
            SCHEME_MLDSA_65,
            &opk,
            &mldsa65_sign(&osk, de),
        ),
    );
    r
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

// ---- hunt_h64: CREATE2-predicted vault pre-claimed before deploy -> stranger revokes/rotates C ----

const H64_X_OWNER: u8 = 0xd1;
const H64_X_CAND: u8 = 0xd2;
const H64_M_OWNER: u8 = 0xd3;
const H64_M_CAND: u8 = 0xd4;
const H64_M_NEWKEY: u8 = 0xd5;

/// Steps 1-4. Returns (mem, chain_id, C, V, stranger_claim_succeeded).
fn hunt_h64_setup() -> (Mem, u64, Address, Address, bool) {
    let (mut mem, chain_id) = setup_state();
    let x = Address::repeat_byte(0xc1);
    let c = Address::repeat_byte(0xc2);
    let m = Address::repeat_byte(0xc3);
    let m_cand = Address::repeat_byte(0xc4);
    deploy_mock_0x88_with_legacy(
        &mut mem,
        Address::repeat_byte(0xcf),
        Address::repeat_byte(0xce),
    );
    mem.fund(m);

    // (1) predict X's future vault for (X, C, ownerKh_X, nonces[C] = 0)
    let (x_opk, _) = mldsa65_keypair(H64_X_OWNER);
    let x_okh = key_hash(SCHEME_MLDSA_65, &x_opk);
    let n0 = read_nonce(c, mem.sload_registry());
    let v = predict_vault_address(x, c, x_okh, n0).expect("predict");
    println!(
        "H64 step1: X={x} C={c} nonces[C]={n0} predicted V={v} code_len(V)={}",
        mem.code_len(v)
    );

    // (2) stranger M onboards its own throw-away candidate naming owner = V (not yet deployed)
    let claimed = relayed_onboard(
        &mut mem,
        chain_id,
        FREEZE_BLOCK,
        m,
        v,
        m_cand,
        H64_M_OWNER,
        H64_M_CAND,
    );
    let (m_opk, _) = mldsa65_keypair(H64_M_OWNER);
    let m_okh = key_hash(SCHEME_MLDSA_65, &m_opk);
    let stored_v = read_owner_pq_hash(v, mem.sload_registry());
    println!(
        "H64 step2: stranger onboard naming owner=V success={claimed}; ownerPqHash[V]={stored_v:?} (M key {m_okh}) equal={}",
        stored_v == Some(m_okh)
    );

    // (3) X onboards C; the vault must land at V
    let ok_x = relayed_onboard(
        &mut mem,
        chain_id,
        FREEZE_BLOCK + 1,
        m,
        x,
        c,
        H64_X_OWNER,
        H64_X_CAND,
    );
    let vault_c = read_vault(c, mem.sload_registry());
    println!(
        "H64 step3: X onboard C success={ok_x} vaults[C]={vault_c:?} == V {} code_len(V)={} ownerPqHash[V] still M's={}",
        vault_c == Some(v),
        mem.code_len(v),
        read_owner_pq_hash(v, mem.sload_registry()) == Some(m_okh)
    );
    assert!(ok_x, "X's genuine onboarding of C must succeed");
    assert_eq!(vault_c, Some(v), "X's vault must be the predicted address");

    // (4) V proposes C on 0x88 (vaultProposePQ) -> 0x88 owner of C = V (mocked)
    deploy_mock_0x88_with_legacy(&mut mem, c, v);
    (mem, chain_id, c, v, claimed)
}

#[test]
fn hunt_h64_stranger_preclaims_predicted_vault_and_revokes_candidate() {
    let (mut mem, chain_id, c, v, claimed) = hunt_h64_setup();
    let rec0 = read_candidate_record(c, mem.sload_registry());
    let active_kh = rec0.active.as_ref().expect("active").key_hash;
    let nonce = read_nonce(c, mem.sload_registry());

    // control: X's genuine owner key cannot revoke (ownerPqHash[V] is M's)
    let (x_opk, x_osk) = mldsa65_keypair(H64_X_OWNER);
    let d = digest_of(
        "XDC-PQ-V05-REVOKE-CAND",
        chain_id,
        c,
        nonce,
        active_kh.as_slice(),
    );
    let mut probe = mem.clone();
    let (rx, _) = exec_call(
        &mut probe,
        FREEZE_BLOCK + 10,
        Address::repeat_byte(0xc3),
        PQ_REGISTRY_A1_ADDRESS,
        encode_revoke_candidate(c, SCHEME_MLDSA_65, &x_opk, &mldsa65_sign(&x_osk, d)),
    );
    println!(
        "H64 revoke control: X's own owner key revoke success={}",
        rx.success
    );

    // (5) M revokes C with M's owner key
    let (m_opk, m_osk) = mldsa65_keypair(H64_M_OWNER);
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 10,
        Address::repeat_byte(0xc3),
        PQ_REGISTRY_A1_ADDRESS,
        encode_revoke_candidate(c, SCHEME_MLDSA_65, &m_opk, &mldsa65_sign(&m_osk, d)),
    );
    let rec = read_candidate_record(c, mem.sload_registry());
    println!(
        "H64 step5: revokeCandidatePQ(C) signed by stranger M success={} retired={} active_key_retired={}",
        r.success,
        rec.retired,
        xone_consensus::v2::pq_registry_a1::is_key_retired(active_kh, mem.sload_registry())
    );
    // The vault address cannot be told apart from a fresh owner address before it
    // is deployed, so the stranger's onboard may land; the vault deployment must then drop the
    // slot 1 key the stranger wrote for it.
    let _ = claimed;
    let (m_opk2, _) = mldsa65_keypair(H64_M_OWNER);
    let stored_after = read_owner_pq_hash(v, mem.sload_registry());
    println!(
        "H64 after deploy: ownerPqHash[V]={stored_after:?} (stranger onboard succeeded={claimed})"
    );
    assert_ne!(
        stored_after,
        Some(key_hash(SCHEME_MLDSA_65, &m_opk2)),
        "vault {v} still carries the stranger's pre-claimed owner key after deployment"
    );
    assert!(
        stored_after.is_none(),
        "vault {v} carries a slot 1 owner key after deployment: {stored_after:?}"
    );
    assert!(
        !r.success && !rec.retired,
        "stranger's key revoked newcomer candidate {c} through vault owner {v} (retired={})",
        rec.retired
    );
    assert!(
        rx.success,
        "X's genuine cold owner key must be able to revoke C"
    );
}

#[test]
fn hunt_h64_stranger_preclaims_predicted_vault_and_rotates_candidate_key() {
    let (mut mem, chain_id, c, v, claimed) = hunt_h64_setup();
    let nonce = read_nonce(c, mem.sload_registry());
    let (m_opk, m_osk) = mldsa65_keypair(H64_M_OWNER);
    let (new_pk, new_sk) = mldsa65_keypair(H64_M_NEWKEY);
    let new_kh = key_hash(SCHEME_MLDSA_65, &new_pk);
    let mut payload = Vec::new();
    payload.extend_from_slice(&w_u(u64::from(SCHEME_MLDSA_65)));
    payload.extend_from_slice(new_kh.as_slice());
    let d_rot = digest_of("XDC-PQ-V05-ROT-CAND", chain_id, c, nonce, &payload);
    let d_pop = digest_of("XDC-PQ-V05-POP-CAND", chain_id, c, nonce, &payload);

    // (6) M rotates C's candidate key to a key M controls
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 10,
        Address::repeat_byte(0xc3),
        PQ_REGISTRY_A1_ADDRESS,
        encode_rotate_candidate(
            c,
            SCHEME_MLDSA_65,
            &new_pk,
            &mldsa65_sign(&new_sk, d_pop),
            SCHEME_MLDSA_65,
            &m_opk,
            &mldsa65_sign(&m_osk, d_rot),
        ),
    );
    let rec = read_candidate_record(c, mem.sload_registry());
    let pending = rec.pending.clone();
    let pend_is_m = pending.as_ref().is_some_and(|p| p.key_hash == new_kh);
    let act_ep = pending.as_ref().map(|p| p.activation_epoch);
    let eff = act_ep.and_then(|e| rec.effective_at(e).map(|k| k.key_hash));
    println!(
        "H64 step6: rotateCandidatePQ(C) by stranger M success={} pending_is_M_key={pend_is_m} activation_epoch={act_ep:?} effective_key_at_activation={eff:?} (M new key {new_kh})",
        r.success
    );
    let _ = claimed;
    assert!(
        !r.success && !pend_is_m,
        "stranger rotated newcomer candidate {c}'s consensus key to its own key {new_kh} via vault owner {v}"
    );
    assert!(
        read_owner_pq_hash(v, mem.sload_registry()).is_none(),
        "vault {v} carries a slot 1 owner key after deployment"
    );
}
