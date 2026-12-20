#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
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
    read_exit_bridge_nonce, read_nonce, read_owner_nonce, read_owner_pq_hash, read_vault,
    PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG,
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

#[test]
fn newcomer_onboarding_deploys_create2_vault_and_vault_sweep_is_pq_authorised() {
    let (mut mem, chain_id) = setup_state();
    let owner = Address::repeat_byte(0x41);
    let candidate = Address::repeat_byte(0x42);
    let relayer = Address::repeat_byte(0x43);
    let sweep_to = Address::repeat_byte(0x44);
    for a in [relayer, owner] {
        mem.fund(a);
    }
    let (owner_pk, owner_sk) = mldsa65_keypair(0x51);
    let (cand_pk, cand_sk) = mldsa65_keypair(0x52);
    let owner_kh = key_hash(SCHEME_MLDSA_65, &owner_pk);
    let cand_kh = key_hash(SCHEME_MLDSA_65, &cand_pk);
    let payload = onboard_payload(owner, SCHEME_MLDSA_65, owner_kh, SCHEME_MLDSA_65, cand_kh);
    let d = digest_of(
        "XDC-PQ-V05-ONBOARD-NEWCOMER",
        chain_id,
        candidate,
        0,
        &payload,
    );
    let call = encode_onboard(
        owner,
        candidate,
        SCHEME_MLDSA_65,
        &owner_pk,
        &mldsa65_sign(&owner_sk, d),
        SCHEME_MLDSA_65,
        &cand_pk,
        &mldsa65_sign(&cand_sk, d),
    );

    // Pre-freeze: Stage-3 onboarding is not open yet.
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK - 1,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        call.clone(),
    );
    assert!(
        !r.success,
        "onboardPQNewcomer must revert before freezeBlock"
    );

    // Forged candidate PoP reverts.
    let bad = encode_onboard(
        owner,
        candidate,
        SCHEME_MLDSA_65,
        &owner_pk,
        &mldsa65_sign(&owner_sk, d),
        SCHEME_MLDSA_65,
        &cand_pk,
        &mldsa65_sign(
            &cand_sk,
            digest_of(
                "XDC-PQ-V05-ONBOARD-NEWCOMER",
                chain_id,
                candidate,
                7,
                &payload,
            ),
        ),
    );
    let (r, _) = exec_call(&mut mem, FREEZE_BLOCK, relayer, PQ_REGISTRY_A1_ADDRESS, bad);
    assert!(!r.success, "forged candidate PoP must revert");

    // At freezeBlock: onboarding without any ECDSA key succeeds.
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        call.clone(),
    );
    assert!(r.success, "onboardPQNewcomer must succeed at freezeBlock");
    let vault = read_vault(candidate, mem.sload_registry()).expect("slot 5 vault");
    let predicted = predict_vault_address(owner, candidate, owner_kh, 0).expect("predict");
    assert_eq!(vault, predicted, "slot 5 must equal the CREATE2 prediction");
    assert!(
        mem.code_len(vault) >= 5787,
        "vault runtime must be deployed"
    );
    assert_eq!(
        read_owner_pq_hash(owner, mem.sload_registry()),
        Some(owner_kh)
    );
    assert_eq!(read_nonce(candidate, mem.sload_registry()), 1);
    let rec = read_candidate_record(candidate, mem.sload_registry());
    assert_eq!(rec.active.map(|k| k.key_hash), Some(cand_kh));

    // Replay / second onboarding reverts.
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 1,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        call,
    );
    assert!(!r.success, "second onboarding must revert");

    // Fund the vault and sweep with the owner's PQ signature.
    let amount = U256::from(5_000u64);
    mem.accounts.entry(vault).or_default().balance = amount;
    let mut sweep_pre = Vec::new();
    sweep_pre.push(22);
    sweep_pre.extend_from_slice(b"XDC-PQ-V05-VAULT-SWEEP");
    sweep_pre.extend_from_slice(&chain_id.to_be_bytes());
    sweep_pre.extend_from_slice(vault.as_slice());
    sweep_pre.extend_from_slice(&w_u(0));
    sweep_pre.extend_from_slice(sweep_to.into_word().as_slice());
    let sd = keccak256(&sweep_pre);

    // Wrong destination binding: signature over another sweepTo.
    let mut wrong_pre = sweep_pre.clone();
    let l = wrong_pre.len();
    wrong_pre[l - 1] ^= 1;
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 2,
        relayer,
        vault,
        encode_sweep(
            SCHEME_MLDSA_65,
            &owner_pk,
            sweep_to,
            &mldsa65_sign(&owner_sk, keccak256(&wrong_pre)),
        ),
    );
    assert!(
        !r.success,
        "sweep signature bound to another destination must revert"
    );
    assert_eq!(mem.balance(vault), amount);

    let sweep_sig = mldsa65_sign(&owner_sk, sd);
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 3,
        relayer,
        vault,
        encode_sweep(SCHEME_MLDSA_65, &owner_pk, sweep_to, &sweep_sig),
    );
    assert!(r.success, "PQ-authorised vault sweep must succeed");
    assert_eq!(mem.balance(vault), U256::ZERO);
    assert_eq!(mem.balance(sweep_to), amount);

    // Replay of the consumed vault nonce reverts.
    mem.accounts.entry(vault).or_default().balance = amount;
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 4,
        relayer,
        vault,
        encode_sweep(SCHEME_MLDSA_65, &owner_pk, sweep_to, &sweep_sig),
    );
    assert!(!r.success, "replayed vault sweep must revert");

    // rotateOwnerPQ updates vault authority: the old owner key no longer sweeps.
    let (owner_pk2, owner_sk2) = mldsa65_keypair(0x53);
    let owner_kh2 = key_hash(SCHEME_MLDSA_65, &owner_pk2);
    let mut p2 = Vec::new();
    p2.extend_from_slice(&w_u(u64::from(SCHEME_MLDSA_65)));
    p2.extend_from_slice(owner_kh2.as_slice());
    let n_owner = read_owner_nonce(owner, mem.sload_registry());
    let d_rot = digest_of("XDC-PQ-V05-ROT-OWNER", chain_id, owner, n_owner, &p2);
    let d_pop = digest_of("XDC-PQ-V05-POP-OWNER", chain_id, owner, n_owner, &p2);
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 5,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        encode_rotate_owner(
            owner,
            SCHEME_MLDSA_65,
            &owner_pk,
            &mldsa65_sign(&owner_sk, d_rot),
            &owner_pk2,
            &mldsa65_sign(&owner_sk2, d_pop),
        ),
    );
    assert!(r.success, "rotateOwnerPQ must succeed");

    let mut pre1 = sweep_pre.clone();
    // vaultNonce is now 1
    let nonce_off = 1 + "XDC-PQ-V05-VAULT-SWEEP".len() + 8 + 20 + 31;
    pre1[nonce_off] = 1;
    let sd1 = keccak256(&pre1);
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 6,
        relayer,
        vault,
        encode_sweep(
            SCHEME_MLDSA_65,
            &owner_pk,
            sweep_to,
            &mldsa65_sign(&owner_sk, sd1),
        ),
    );
    assert!(!r.success, "retired owner key must not sweep the vault");
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 7,
        relayer,
        vault,
        encode_sweep(
            SCHEME_MLDSA_65,
            &owner_pk2,
            sweep_to,
            &mldsa65_sign(&owner_sk2, sd1),
        ),
    );
    assert!(r.success, "rotated owner key must sweep the vault");
    assert_eq!(mem.balance(sweep_to), amount * U256::from(2u64));
}

#[test]
fn exit_path2_records_intent_increments_slot9_and_builds_system_call() {
    let (mut mem, chain_id) = setup_state();
    let legacy = Address::repeat_byte(0x61);
    let candidate = Address::repeat_byte(0x62);
    let relayer = Address::repeat_byte(0x63);
    let sweep_to = Address::repeat_byte(0x64);
    mem.fund(legacy);
    mem.fund(relayer);
    // Read-only 0x88 mock: `candidate` is a 0x88 candidate owned by `legacy`.
    mem.deploy(VALIDATOR_0X88_ADDRESS, &MOCK_0X88_LOOKUP);
    mem.set_slot(
        VALIDATOR_0X88_ADDRESS,
        U256::from_be_slice(candidate.as_slice()),
        U256::from_be_slice(legacy.as_slice()),
    );

    // Pre-freeze ECDSA-authorised owner registration.
    let (pk, sk) = mldsa65_keypair(0x71);
    let kh = key_hash(SCHEME_MLDSA_65, &pk);
    let mut p = Vec::new();
    p.extend_from_slice(&w_u(u64::from(SCHEME_MLDSA_65)));
    p.extend_from_slice(kh.as_slice());
    let d = digest_of("XDC-PQ-V05-REG-OWNER", chain_id, legacy, 0, &p);
    let (r, _) = exec_call(
        &mut mem,
        100,
        legacy,
        PQ_REGISTRY_A1_ADDRESS,
        encode_register_owner(SCHEME_MLDSA_65, &pk, &mldsa65_sign(&sk, d)),
    );
    assert!(r.success, "pre-freeze registerOwnerPQ must succeed");

    let exit_payload = |action: u8, wb: u64, wi: u64| {
        let mut b = Vec::new();
        b.extend_from_slice(candidate.into_word().as_slice());
        b.extend_from_slice(&w_u(u64::from(action)));
        b.extend_from_slice(sweep_to.into_word().as_slice());
        b.extend_from_slice(&w_u(wb));
        b.extend_from_slice(&w_u(wi));
        b
    };

    // Before freeze: rejected.
    let d0 = digest_of(
        "XDC-PQ-V05-EXIT-PATH2",
        chain_id,
        legacy,
        0,
        &exit_payload(0, 0, 0),
    );
    let resign = encode_exit(
        legacy,
        candidate,
        0,
        sweep_to,
        0,
        0,
        SCHEME_MLDSA_65,
        &pk,
        &mldsa65_sign(&sk, d0),
    );
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK - 1,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        resign.clone(),
    );
    assert!(
        !r.success,
        "requestExitPath2 must revert before freezeBlock"
    );

    // After freeze: resign intent.
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 1,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        resign.clone(),
    );
    assert!(
        r.success,
        "requestExitPath2 resign must succeed after freeze"
    );
    assert_eq!(read_exit_bridge_nonce(legacy, mem.sload_registry()), 1);
    assert_eq!(r.logs.len(), 1, "one exit intent record");
    let log = &r.logs[0];
    let intent = decode_exit_path2_log(log.address, log.topics(), log.data.data.as_ref())
        .expect("exit log must decode");
    assert_eq!(intent.legacy_owner, legacy);
    assert_eq!(intent.candidate, candidate);
    assert_eq!(intent.nonce, 0);
    let call = exit_path2_system_call(&intent).expect("system call");
    assert_eq!(call.caller, legacy);
    assert_eq!(call.to, VALIDATOR_0X88_ADDRESS);
    assert_eq!(call.sweep_to, sweep_to);
    assert_eq!(&call.data[..4], &keccak256("resign(address)")[..4]);

    // Replay with consumed slot-9 nonce reverts.
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 2,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        resign,
    );
    assert!(!r.success, "replayed exit request must revert");
    assert_eq!(read_exit_bridge_nonce(legacy, mem.sload_registry()), 1);

    // Withdraw intent with nonce 1.
    let d1 = digest_of(
        "XDC-PQ-V05-EXIT-PATH2",
        chain_id,
        legacy,
        1,
        &exit_payload(1, 900, 2),
    );
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 3,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        encode_exit(
            legacy,
            candidate,
            1,
            sweep_to,
            900,
            2,
            SCHEME_MLDSA_65,
            &pk,
            &mldsa65_sign(&sk, d1),
        ),
    );
    assert!(r.success, "requestExitPath2 withdraw must succeed");
    assert_eq!(read_exit_bridge_nonce(legacy, mem.sload_registry()), 2);
    let log = &r.logs[0];
    let intent = decode_exit_path2_log(log.address, log.topics(), log.data.data.as_ref())
        .expect("exit log must decode");
    assert_eq!(intent.action, EXIT_ACTION_WITHDRAW);
    let call = exit_path2_system_call(&intent).expect("system call");
    assert_eq!(
        &call.data[..4],
        &keccak256("withdraw(uint256,uint256)")[..4]
    );
    assert_eq!(&call.data[4..36], &w_u(900));
    assert_eq!(&call.data[36..68], &w_u(2));

    // Unknown action and forged signature revert.
    let d2 = digest_of(
        "XDC-PQ-V05-EXIT-PATH2",
        chain_id,
        legacy,
        2,
        &exit_payload(2, 0, 0),
    );
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 4,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        encode_exit(
            legacy,
            candidate,
            2,
            sweep_to,
            0,
            0,
            SCHEME_MLDSA_65,
            &pk,
            &mldsa65_sign(&sk, d2),
        ),
    );
    assert!(!r.success, "unknown action must revert");
    let d3 = digest_of(
        "XDC-PQ-V05-EXIT-PATH2",
        chain_id,
        legacy,
        2,
        &exit_payload(0, 0, 0),
    );
    let mut forged = mldsa65_sign(&sk, d3);
    forged[10] ^= 1;
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 5,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        encode_exit(
            legacy,
            candidate,
            0,
            sweep_to,
            0,
            0,
            SCHEME_MLDSA_65,
            &pk,
            &forged,
        ),
    );
    assert!(!r.success, "forged exit signature must revert");
    assert_eq!(read_exit_bridge_nonce(legacy, mem.sload_registry()), 2);
}

// ---- onboardPQNewcomer binds neither the owner nor the candidate ----

/// Read-only mock 0x88 runtime: PUSH1 4 CALLDATALOAD SLOAD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN.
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

#[test]
fn xor_hunt_onboard_newcomer_rejects_existing_0x88_candidate() {
    let (mut mem, chain_id) = setup_state();
    let legit_owner = Address::repeat_byte(0x91);
    let cand = Address::repeat_byte(0x92); // a legacy candidate, owned on 0x88 by legit_owner
    let attacker = Address::repeat_byte(0x93);
    deploy_mock_0x88_with_legacy(&mut mem, cand, legit_owner);
    mem.fund(attacker);
    let ok = relayed_onboard(
        &mut mem,
        chain_id,
        FREEZE_BLOCK,
        attacker,
        attacker,
        cand,
        0xa1,
        0xa2,
    );
    assert!(
        !ok && read_candidate_record(cand, mem.sload_registry())
            .active
            .is_none(),
        "a stranger onboarded legacy 0x88 candidate {cand} (owned by {legit_owner}) with the stranger's ML-DSA key"
    );
}

#[test]
fn xor_hunt_onboard_newcomer_cannot_claim_legacy_owner_and_drive_exit_path2() {
    let (mut mem, chain_id) = setup_state();
    let v = Address::repeat_byte(0xb1); // legacy 0x88 owner who never registered owner_pq
    let victim = Address::repeat_byte(0xb2); // V's candidate on 0x88
    let attacker = Address::repeat_byte(0xb3);
    let fresh = Address::repeat_byte(0xb4);
    let loot = Address::repeat_byte(0xb5);
    deploy_mock_0x88_with_legacy(&mut mem, victim, v);
    mem.fund(attacker);
    let (opk, osk) = mldsa65_keypair(0xc1);
    // 1. The attacker onboards a fresh candidate, naming V as its owner.
    let r1 = relayed_onboard(
        &mut mem,
        chain_id,
        FREEZE_BLOCK,
        attacker,
        v,
        fresh,
        0xc1,
        0xc2,
    );
    // 2. The attacker's key then signs Exit Path 2 (resign) for V's real candidate.
    let mut ep = Vec::new();
    ep.extend_from_slice(victim.into_word().as_slice());
    ep.extend_from_slice(&w_u(0));
    ep.extend_from_slice(loot.into_word().as_slice());
    ep.extend_from_slice(&w_u(0));
    ep.extend_from_slice(&w_u(0));
    let de = digest_of("XDC-PQ-V05-EXIT-PATH2", chain_id, v, 0, &ep);
    let (r2, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 1,
        attacker,
        PQ_REGISTRY_A1_ADDRESS,
        encode_exit(
            v,
            victim,
            0,
            loot,
            0,
            0,
            SCHEME_MLDSA_65,
            &opk,
            &mldsa65_sign(&osk, de),
        ),
    );
    assert!(
        !(r1 && r2.success),
        "stranger set legacy owner {v}'s PQ key (owner_pq_hash = {:?}) and its Exit Path 2 resign of {victim} succeeded",
        read_owner_pq_hash(v, mem.sload_registry())
    );
    assert!(!r1, "onboarding that names a legacy 0x88 owner must revert");
    assert_eq!(read_owner_pq_hash(v, mem.sload_registry()), None);
    assert!(read_vault(fresh, mem.sload_registry()).is_none());
}

/// A genuine post-freeze newcomer (fresh owner and fresh candidate, both unknown to 0x88),
/// submitted by a relayer, still onboards and gets its CREATE2 vault.
#[test]
fn genuine_newcomer_unknown_to_0x88_still_onboards_via_relayer() {
    let (mut mem, chain_id) = setup_state();
    let owner = Address::repeat_byte(0xd1);
    let candidate = Address::repeat_byte(0xd2);
    let relayer = Address::repeat_byte(0xd3);
    let legacy_cand = Address::repeat_byte(0xd4);
    let legacy_owner = Address::repeat_byte(0xd5);
    // 0x88 knows an unrelated legacy pair only.
    deploy_mock_0x88_with_legacy(&mut mem, legacy_cand, legacy_owner);
    mem.fund(relayer);
    let ok = relayed_onboard(
        &mut mem,
        chain_id,
        FREEZE_BLOCK,
        relayer,
        owner,
        candidate,
        0xd6,
        0xd7,
    );
    assert!(ok, "genuine newcomer onboarding via relayer must succeed");
    let (opk, _) = mldsa65_keypair(0xd6);
    let okh = key_hash(SCHEME_MLDSA_65, &opk);
    assert_eq!(read_owner_pq_hash(owner, mem.sload_registry()), Some(okh));
    let vault = read_vault(candidate, mem.sload_registry()).expect("slot 5 vault");
    assert_eq!(
        vault,
        predict_vault_address(owner, candidate, okh, 0).expect("predict")
    );
}

/// Exit Path 2 for a candidate that 0x88 does not assign to `legacyOwner` reverts.
#[test]
fn exit_path2_rejects_candidate_not_owned_by_legacy_owner() {
    let (mut mem, chain_id) = setup_state();
    let legacy = Address::repeat_byte(0x61);
    let candidate = Address::repeat_byte(0x62);
    let other_owner = Address::repeat_byte(0x65);
    let relayer = Address::repeat_byte(0x63);
    let sweep_to = Address::repeat_byte(0x64);
    mem.fund(legacy);
    mem.fund(relayer);
    deploy_mock_0x88_with_legacy(&mut mem, candidate, other_owner);
    let (pk, sk) = mldsa65_keypair(0x71);
    let kh = key_hash(SCHEME_MLDSA_65, &pk);
    let mut p = Vec::new();
    p.extend_from_slice(&w_u(u64::from(SCHEME_MLDSA_65)));
    p.extend_from_slice(kh.as_slice());
    let d = digest_of("XDC-PQ-V05-REG-OWNER", chain_id, legacy, 0, &p);
    let (r, _) = exec_call(
        &mut mem,
        100,
        legacy,
        PQ_REGISTRY_A1_ADDRESS,
        encode_register_owner(SCHEME_MLDSA_65, &pk, &mldsa65_sign(&sk, d)),
    );
    assert!(r.success, "pre-freeze registerOwnerPQ must succeed");
    let mut ep = Vec::new();
    ep.extend_from_slice(candidate.into_word().as_slice());
    ep.extend_from_slice(&w_u(0));
    ep.extend_from_slice(sweep_to.into_word().as_slice());
    ep.extend_from_slice(&w_u(0));
    ep.extend_from_slice(&w_u(0));
    let de = digest_of("XDC-PQ-V05-EXIT-PATH2", chain_id, legacy, 0, &ep);
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK + 1,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        encode_exit(
            legacy,
            candidate,
            0,
            sweep_to,
            0,
            0,
            SCHEME_MLDSA_65,
            &pk,
            &mldsa65_sign(&sk, de),
        ),
    );
    assert!(
        !r.success,
        "Exit Path 2 for a candidate owned by another 0x88 owner must revert"
    );
    assert_eq!(read_exit_bridge_nonce(legacy, mem.sload_registry()), 0);
}

/// Mock 0x88 that mimics the Solidity 0.4.x XDCValidator getters:
/// `getCandidateOwner(candidate)` (36-byte calldata) returns storage[candidate], 0 if unset.
/// `ownerToCandidate(owner, i)` (68-byte calldata) returns storage[owner] when set, and
/// otherwise executes INVALID (0xfe), as the 0.4.x array bounds check does on an empty list.
/// Dispatch is by calldata size:
/// ```text
///   CALLDATASIZE PUSH1 0x44 EQ PUSH1 otc JUMPI
///   PUSH1 4 CALLDATALOAD SLOAD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
/// otc: JUMPDEST PUSH1 4 CALLDATALOAD SLOAD DUP1 ISZERO PUSH1 inv JUMPI
///   PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
/// inv: JUMPDEST INVALID
/// ```
const MOCK_0X88_LEGACY_INVALID: [u8; 39] = [
    0x36, 0x60, 0x44, 0x14, 0x60, 0x13, 0x57, 0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20,
    0x60, 0x00, 0xf3, 0x5b, 0x60, 0x04, 0x35, 0x54, 0x80, 0x15, 0x60, 0x25, 0x57, 0x60, 0x00, 0x52,
    0x60, 0x20, 0x60, 0x00, 0xf3, 0x5b, 0xfe,
];

/// Standard transaction gas limit used by the devnet tooling for registry writes.
const REALISTIC_TX_GAS: u64 = 15_000_000;

fn exec_call_gas(
    mem: &mut Mem,
    block_number: u64,
    caller: Address,
    to: Address,
    data: Vec<u8>,
    gas_limit: u64,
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
        gas_limit,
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

fn onboard_calldata(
    mem: &Mem,
    chain_id: u64,
    owner: Address,
    candidate: Address,
    owner_seed: u8,
    cand_seed: u8,
) -> (Vec<u8>, B256) {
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
    (
        encode_onboard(
            owner,
            candidate,
            SCHEME_MLDSA_65,
            &opk,
            &mldsa65_sign(&osk, d),
            SCHEME_MLDSA_65,
            &cpk,
            &mldsa65_sign(&csk, d),
        ),
        okh,
    )
}

/// Post-freeze onboardPQNewcomer for a genuine newcomer must succeed under a standard
/// transaction gas limit when 0x88 answers ownerToCandidate(owner, 0) with INVALID (0xfe),
/// as the real Solidity 0.4.x XDCValidator does for an owner with no candidates. A legacy owner
/// whose ownerToCandidate(owner, 0) returns a candidate is still rejected with the same 0x88.
#[test]
fn onboard_newcomer_succeeds_when_0x88_owner_to_candidate_executes_invalid() {
    let (mut mem, chain_id) = setup_state();
    let owner = Address::repeat_byte(0xe1);
    let candidate = Address::repeat_byte(0xe2);
    let relayer = Address::repeat_byte(0xe3);
    let legacy_owner = Address::repeat_byte(0xe4);
    let legacy_cand = Address::repeat_byte(0xe5);
    let fresh_cand = Address::repeat_byte(0xe6);
    mem.deploy(VALIDATOR_0X88_ADDRESS, &MOCK_0X88_LEGACY_INVALID);
    // 0x88 knows one unrelated legacy pair: getCandidateOwner(legacy_cand) = legacy_owner and
    // ownerToCandidate(legacy_owner, 0) = legacy_cand.
    mem.set_slot(
        VALIDATOR_0X88_ADDRESS,
        U256::from_be_slice(legacy_cand.as_slice()),
        U256::from_be_slice(legacy_owner.as_slice()),
    );
    mem.set_slot(
        VALIDATOR_0X88_ADDRESS,
        U256::from_be_slice(legacy_owner.as_slice()),
        U256::from_be_slice(legacy_cand.as_slice()),
    );
    mem.fund(relayer);

    let (call, okh) = onboard_calldata(&mem, chain_id, owner, candidate, 0xe7, 0xe8);
    let (r, _) = exec_call_gas(
        &mut mem,
        FREEZE_BLOCK,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        call,
        REALISTIC_TX_GAS,
    );
    assert!(
        r.success,
        "genuine newcomer onboarding must succeed with a {REALISTIC_TX_GAS} gas limit when 0x88 ownerToCandidate executes INVALID (gas_used {})",
        r.gas_used
    );
    assert!(
        r.gas_used < 5_000_000,
        "onboarding gas_used {} should stay bounded by the 50,000 gas 0x88 lookup cap",
        r.gas_used
    );
    assert_eq!(read_owner_pq_hash(owner, mem.sload_registry()), Some(okh));
    let vault = read_vault(candidate, mem.sload_registry()).expect("slot 5 vault");
    assert_eq!(
        vault,
        predict_vault_address(owner, candidate, okh, 0).expect("predict")
    );
    assert!(mem.code_len(vault) > 0, "vault runtime must be deployed");

    // A legacy 0x88 owner (ownerToCandidate returns a candidate) is still rejected.
    let (call, _) = onboard_calldata(&mem, chain_id, legacy_owner, fresh_cand, 0xe9, 0xea);
    let (r, _) = exec_call_gas(
        &mut mem,
        FREEZE_BLOCK + 1,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        call,
        REALISTIC_TX_GAS,
    );
    assert!(
        !r.success,
        "onboarding that names a legacy 0x88 owner must revert"
    );
    assert_eq!(read_owner_pq_hash(legacy_owner, mem.sload_registry()), None);
    assert!(read_vault(fresh_cand, mem.sload_registry()).is_none());

    // A legacy 0x88 candidate (getCandidateOwner returns its owner) is still rejected.
    let stranger = Address::repeat_byte(0xeb);
    let (call, _) = onboard_calldata(&mem, chain_id, stranger, legacy_cand, 0xec, 0xed);
    let (r, _) = exec_call_gas(
        &mut mem,
        FREEZE_BLOCK + 2,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        call,
        REALISTIC_TX_GAS,
    );
    assert!(!r.success, "onboarding a legacy 0x88 candidate must revert");
    assert!(read_vault(legacy_cand, mem.sload_registry()).is_none());
}

// ---- Owner PQ key pre-claimed for an owner with no 0x88 candidate yet ----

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

/// Variant A: a genuine newcomer onboards (owner X, candidate C) and gets vault V.
/// Before V proposes C on 0x88, a stranger M tries to onboard a throw-away candidate naming
/// owner = V with M's key, and then drive Exit Path 2 as V once V proposes C.
#[test]
fn hunt_h32_stranger_preclaims_vault_owner_key_and_exits_vault_stake() {
    let (mut mem, chain_id) = setup_state();
    let x = Address::repeat_byte(0xe1);
    let c = Address::repeat_byte(0xe2);
    let m = Address::repeat_byte(0xe3);
    let m_cand = Address::repeat_byte(0xe4);
    let loot = Address::repeat_byte(0xe5);
    deploy_mock_0x88_with_legacy(
        &mut mem,
        Address::repeat_byte(0xef),
        Address::repeat_byte(0xee),
    );
    mem.fund(m);

    assert!(relayed_onboard(
        &mut mem,
        chain_id,
        FREEZE_BLOCK,
        m,
        x,
        c,
        0xf1,
        0xf2
    ));
    let v = read_vault(c, mem.sload_registry()).expect("vault of C");

    let claimed = relayed_onboard(
        &mut mem,
        chain_id,
        FREEZE_BLOCK + 1,
        m,
        v,
        m_cand,
        0xf3,
        0xf4,
    );

    deploy_mock_0x88_with_legacy(&mut mem, c, v);

    let r0 = hunt_h32_exit(&mut mem, chain_id, FREEZE_BLOCK + 2, m, v, c, 0, loot, 0xf3);
    let r1 = hunt_h32_exit(&mut mem, chain_id, FREEZE_BLOCK + 3, m, v, c, 1, loot, 0xf3);

    assert!(
        !claimed,
        "a stranger set the owner PQ key of newcomer vault {v} (onboardPQNewcomer named owner = vault)"
    );
    assert!(
        !r0.success && !r1.success,
        "Exit Path 2 as vault {v} was authorised by the stranger's key (resign {}, withdraw->{loot} {})",
        r0.success,
        r1.success
    );
}

/// Variant B: M pre-claims ownerPqHash[X] via onboardPQNewcomer while X has no 0x88 candidate;
/// X later proposes C on 0x88; M's key must NOT authorise Exit Path 2 as X.
#[test]
fn hunt_h32_stranger_preclaims_future_0x88_owner_key_and_exits() {
    let (mut mem, chain_id) = setup_state();
    let x = Address::repeat_byte(0xa1);
    let c = Address::repeat_byte(0xa2);
    let m = Address::repeat_byte(0xa3);
    let m_cand = Address::repeat_byte(0xa4);
    let loot = Address::repeat_byte(0xa5);
    deploy_mock_0x88_with_legacy(
        &mut mem,
        Address::repeat_byte(0xaf),
        Address::repeat_byte(0xae),
    );
    mem.fund(m);
    let _claimed = relayed_onboard(&mut mem, chain_id, FREEZE_BLOCK, m, x, m_cand, 0xb1, 0xb2);
    deploy_mock_0x88_with_legacy(&mut mem, c, x);
    let r0 = hunt_h32_exit(&mut mem, chain_id, FREEZE_BLOCK + 2, m, x, c, 0, loot, 0xb1);
    let r1 = hunt_h32_exit(&mut mem, chain_id, FREEZE_BLOCK + 3, m, x, c, 1, loot, 0xb1);
    assert!(
        !r0.success && !r1.success,
        "Exit Path 2 as {x} for {c} authorised by a key a stranger registered (resign {}, withdraw {})",
        r0.success,
        r1.success
    );
}

// ---- HUNT H39/H40 BEGIN (real qnet 0x88 + 0x9b from qnet.json alloc) ----

const H3X_QNET_JSON: &str = include_str!("../../xone-chainspec/genesis/qnet.json");
/// qnet 0x88 minCandidateCap (storage slot 0x0b): 10,000,000 XDC.
fn h3x_min_cap() -> U256 {
    U256::from(10u64).pow(U256::from(25))
}

fn h3x_hex_u256(s: &str) -> U256 {
    let t = s.trim_start_matches("0x");
    let t = if t.len() % 2 == 1 {
        format!("0{t}")
    } else {
        t.to_string()
    };
    let b = alloy_primitives::hex::decode(&t).expect("hex");
    U256::from_be_slice(&b)
}

/// Mem with the REAL qnet 0x88 (XDCValidator 0.4.x) and 0x9b (PQRegistry) code, balance and
/// storage from qnet.json alloc (freeze 480, epoch 60, gap 30).
fn h3x_qnet_mem() -> (Mem, u64) {
    let g: serde_json::Value = serde_json::from_str(H3X_QNET_JSON).expect("qnet.json");
    let alloc = &g["alloc"];
    let mut mem = Mem::default();
    for (key, addr) in [
        (
            "0000000000000000000000000000000000000088",
            VALIDATOR_0X88_ADDRESS,
        ),
        (
            "000000000000000000000000000000000000009b",
            PQ_REGISTRY_A1_ADDRESS,
        ),
    ] {
        let e = &alloc[key];
        let code =
            alloy_primitives::hex::decode(e["code"].as_str().expect("code")).expect("code hex");
        mem.deploy(addr, &code);
        if addr == PQ_REGISTRY_A1_ADDRESS {
            // Run the pinned PQRegistry runtime of this build (the genesis copy can lag main),
            // keeping the qnet genesis balance and storage.
            let runtime = pq_registry_a1_runtime_bytes().expect("pinned runtime must decode");
            mem.deploy(addr, &runtime);
        }
        if let Some(b) = e["balance"].as_str() {
            mem.accounts.get_mut(&addr).expect("acct").balance = h3x_hex_u256(b);
        }
        if let Some(st) = e["storage"].as_object() {
            for (k, v) in st {
                mem.set_slot(
                    addr,
                    h3x_hex_u256(k),
                    h3x_hex_u256(v.as_str().expect("slot")),
                );
            }
        }
    }
    (mem, Network::Devnet.spec().chain_id)
}

fn h3x_fund_big(mem: &mut Mem, a: Address) {
    mem.accounts.insert(
        a,
        AccountView {
            balance: U256::from(10u64).pow(U256::from(26)),
            code_hash: KECCAK256_EMPTY,
            ..Default::default()
        },
    );
}

/// exec_call with a value.
fn h3x_call(
    mem: &mut Mem,
    block_number: u64,
    caller: Address,
    to: Address,
    value: U256,
    data: Vec<u8>,
) -> ExecResult {
    let spec = Network::Devnet.spec();
    let mut rules = xone_evm::spec::rules(&spec, block_number).expect("rules");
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
        value,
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

fn h3x_slot(mem: &Mem, a: Address, slot: U256) -> U256 {
    mem.storage.get(&(a, slot)).copied().unwrap_or(U256::ZERO)
}

/// 0x88 validatorsState[c] (slot 1 mapping): (owner, isCandidate, cap).
fn h3x_vstate(mem: &Mem, c: Address) -> (Address, bool, U256) {
    let mut pre = c.into_word().to_vec();
    pre.extend_from_slice(&w_u(1));
    let base = U256::from_be_bytes(keccak256(&pre).0);
    let w0 = h3x_slot(mem, VALIDATOR_0X88_ADDRESS, base).to_be_bytes::<32>();
    let owner = Address::from_slice(&w0[12..32]);
    let is_cand = w0[11] != 0;
    let cap = h3x_slot(mem, VALIDATOR_0X88_ADDRESS, base + U256::from(1));
    (owner, is_cand, cap)
}

/// 0x88 withdrawsState[o].blockNumbers (slot 0 mapping, array at base+1).
fn h3x_withdraw_blocks(mem: &Mem, o: Address) -> Vec<u64> {
    let mut pre = o.into_word().to_vec();
    pre.extend_from_slice(&w_u(0));
    let base = U256::from_be_bytes(keccak256(&pre).0);
    let arr = base + U256::from(1);
    let len = h3x_slot(mem, VALIDATOR_0X88_ADDRESS, arr).to::<u64>();
    let data = U256::from_be_bytes(keccak256(arr.to_be_bytes::<32>()).0);
    (0..len)
        .map(|i| h3x_slot(mem, VALIDATOR_0X88_ADDRESS, data + U256::from(i)).to::<u64>())
        .collect()
}

fn h3x_upload_kyc(kyc: &str) -> Vec<u8> {
    let mut out = selector("uploadKYC(string)").to_vec();
    out.extend_from_slice(&w_u(32));
    out.extend_from_slice(&pad32(kyc.as_bytes()));
    out
}

fn h3x_propose(c: Address) -> Vec<u8> {
    let mut out = selector("propose(address)").to_vec();
    out.extend_from_slice(c.into_word().as_slice());
    out
}

fn h3x_withdraw(wb: u64, wi: u64) -> Vec<u8> {
    let mut out = selector("withdraw(uint256,uint256)").to_vec();
    out.extend_from_slice(&w_u(wb));
    out.extend_from_slice(&w_u(wi));
    out
}

fn h3x_exit_payload(cand: Address, action: u8, sweep: Address, wb: u64, wi: u64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(cand.into_word().as_slice());
    b.extend_from_slice(&w_u(u64::from(action)));
    b.extend_from_slice(sweep.into_word().as_slice());
    b.extend_from_slice(&w_u(wb));
    b.extend_from_slice(&w_u(wi));
    b
}

fn h3x_register_owner(mem: &mut Mem, chain_id: u64, block: u64, who: Address, seed: u8) -> bool {
    let (pk, sk) = mldsa65_keypair(seed);
    let kh = key_hash(SCHEME_MLDSA_65, &pk);
    let mut p = Vec::new();
    p.extend_from_slice(&w_u(u64::from(SCHEME_MLDSA_65)));
    p.extend_from_slice(kh.as_slice());
    let n = read_owner_nonce(who, mem.sload_registry());
    let d = digest_of("XDC-PQ-V05-REG-OWNER", chain_id, who, n, &p);
    let r = h3x_call(
        mem,
        block,
        who,
        PQ_REGISTRY_A1_ADDRESS,
        U256::ZERO,
        encode_register_owner(SCHEME_MLDSA_65, &pk, &mldsa65_sign(&sk, d)),
    );
    r.success
}

/// requestExitPath2 signed by the owner key of `seed`; returns the result.
#[allow(clippy::too_many_arguments)]
fn h3x_request_exit(
    mem: &mut Mem,
    chain_id: u64,
    block: u64,
    relayer: Address,
    owner: Address,
    cand: Address,
    action: u8,
    sweep: Address,
    wb: u64,
    wi: u64,
    seed: u8,
) -> ExecResult {
    let (pk, sk) = mldsa65_keypair(seed);
    let n = read_exit_bridge_nonce(owner, mem.sload_registry());
    let d = digest_of(
        "XDC-PQ-V05-EXIT-PATH2",
        chain_id,
        owner,
        n,
        &h3x_exit_payload(cand, action, sweep, wb, wi),
    );
    h3x_call(
        mem,
        block,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        U256::ZERO,
        encode_exit(
            owner,
            cand,
            action,
            sweep,
            wb,
            wi,
            SCHEME_MLDSA_65,
            &pk,
            &mldsa65_sign(&sk, d),
        ),
    )
}

/// H39: after a legacy owner's Exit Path 2 resign, any KYC'd account re-proposes the resigned
/// candidate on the real qnet 0x88, which makes getCandidateOwner(L) = stranger; the owner's
/// Exit Path 2 withdraw (which on 0x88 depends only on withdrawsState[owner]) then reverts at
/// PQRegistry.sol:410 forever.
#[test]
fn hunt_h39_stranger_repropose_blocks_exit_path2_withdraw() {
    let (mut mem, chain_id) = h3x_qnet_mem();
    let o = Address::repeat_byte(0x39); // legacy owner
    let l = Address::repeat_byte(0x3a); // its only candidate
    let m = Address::repeat_byte(0x3b); // stranger
    let relayer = Address::repeat_byte(0x3c);
    let sweep = Address::repeat_byte(0x3d);
    h3x_fund_big(&mut mem, o);
    h3x_fund_big(&mut mem, m);
    h3x_fund_big(&mut mem, relayer);
    let cap = h3x_min_cap();

    // Pre-freeze (qnet freeze = 480): O proposes L on the real 0x88 and registers owner_pq.
    assert!(
        h3x_call(
            &mut mem,
            100,
            o,
            VALIDATOR_0X88_ADDRESS,
            U256::ZERO,
            h3x_upload_kyc("kyc-o")
        )
        .success
    );
    let r = h3x_call(
        &mut mem,
        101,
        o,
        VALIDATOR_0X88_ADDRESS,
        cap,
        h3x_propose(l),
    );
    assert!(r.success, "O propose(L) on qnet 0x88");
    assert!(
        h3x_register_owner(&mut mem, chain_id, 102, o, 0x91),
        "registerOwnerPQ(O) pre-freeze"
    );
    println!("H39 pre: vstate(L) = {:?}", h3x_vstate(&mem, l));

    // Stage 3: Exit Path 2 resign, executed as the deterministic system call (caller = O).
    let resign_block = 500u64;
    let r = h3x_request_exit(
        &mut mem,
        chain_id,
        resign_block,
        relayer,
        o,
        l,
        0,
        sweep,
        0,
        0,
        0x91,
    );
    assert!(r.success, "Exit Path 2 resign request");
    let log = &r.logs[0];
    let intent =
        decode_exit_path2_log(log.address, log.topics(), log.data.data.as_ref()).expect("log");
    let call = exit_path2_system_call(&intent).expect("syscall");
    let r = h3x_call(
        &mut mem,
        resign_block,
        call.caller,
        call.to,
        U256::ZERO,
        call.data.to_vec(),
    );
    assert!(r.success, "system call 0x88.resign(L) as O");
    let wbs = h3x_withdraw_blocks(&mem, o);
    println!(
        "H39 after resign: vstate(L) = {:?}, withdraw blocks of O = {wbs:?}",
        h3x_vstate(&mem, l)
    );
    assert_eq!(wbs.len(), 1);
    let wb = wbs[0];

    // Positive control: without the stranger, the same Exit Path 2 withdraw request succeeds.
    let mut pc = mem.clone();
    let rpc = h3x_request_exit(&mut pc, chain_id, wb, relayer, o, l, 1, sweep, wb, 0, 0x91);
    println!(
        "H39 positive control (no re-propose): Exit Path 2 withdraw request success = {}",
        rpc.success
    );
    assert!(rpc.success);

    // Stranger M (any ECDSA account; qnet has no tx-level freeze) re-proposes L.
    assert!(
        h3x_call(
            &mut mem,
            501,
            m,
            VALIDATOR_0X88_ADDRESS,
            U256::ZERO,
            h3x_upload_kyc("kyc-m")
        )
        .success
    );
    let r = h3x_call(
        &mut mem,
        502,
        m,
        VALIDATOR_0X88_ADDRESS,
        cap,
        h3x_propose(l),
    );
    println!(
        "H39 stranger propose(L) success = {}; vstate(L) = {:?}",
        r.success,
        h3x_vstate(&mem, l)
    );
    assert!(
        r.success,
        "precondition: real qnet 0x88 accepts re-proposal of a resigned candidate"
    );
    assert_eq!(h3x_vstate(&mem, l).0, m);

    // Control: O's stake is still withdrawable on 0x88 by O directly (withdraw takes no candidate).
    let mut ctl = mem.clone();
    let before = ctl.balance(o);
    let rc = h3x_call(
        &mut ctl,
        wb,
        o,
        VALIDATOR_0X88_ADDRESS,
        U256::ZERO,
        h3x_withdraw(wb, 0),
    );
    println!(
        "H39 control: direct 0x88.withdraw({wb},0) by O success = {}, O balance delta ~ {} wei",
        rc.success,
        ctl.balance(o).saturating_sub(before)
    );
    assert!(rc.success);

    // Exit Path 2 withdraw (the only exit once O's ECDSA is frozen) must still work.
    let r = h3x_request_exit(&mut mem, chain_id, wb, relayer, o, l, 1, sweep, wb, 0, 0x91);
    println!(
        "H39 Exit Path 2 withdraw request success = {} (exit nonce O = {})",
        r.success,
        read_exit_bridge_nonce(o, mem.sload_registry())
    );
    assert!(
        r.success,
        "legacy owner {o}'s Exit Path 2 withdraw of its own {cap} wei stake reverts because stranger {m} \
         re-proposed resigned candidate {l} (getCandidateOwner(L) = {:?}); PQRegistry.sol:410 gates withdraw on candidate ownership",
        h3x_vstate(&mem, l).0
    );
}
// ---- HUNT H39 END ----

fn h3x_vault_digest(chain_id: u64, vault: Address, tag: &str, nonce: u64, op_args: &[u8]) -> B256 {
    let mut pre = vec![u8::try_from(tag.len()).expect("tag")];
    pre.extend_from_slice(tag.as_bytes());
    pre.extend_from_slice(&chain_id.to_be_bytes());
    pre.extend_from_slice(vault.as_slice());
    pre.extend_from_slice(&w_u(nonce));
    pre.extend_from_slice(&w_u(96));
    pre.extend_from_slice(Address::ZERO.into_word().as_slice());
    pre.extend_from_slice(&pad32(op_args));
    keccak256(&pre)
}

/// selector(uint16, bytes pk, <word or dynamic>, bytes sig)
fn h3x_vault_call(
    sig: &str,
    scheme: u16,
    pk: &[u8],
    third: Result<[u8; 32], Vec<u8>>,
    osig: &[u8],
) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let mut out = selector(sig).to_vec();
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(128));
    let mut tail = pk_enc.clone();
    match third {
        Ok(word) => {
            out.extend_from_slice(&word);
        }
        Err(dyn_enc) => {
            out.extend_from_slice(&w_u(u64::try_from(128 + pk_enc.len()).expect("len")));
            tail.extend_from_slice(&dyn_enc);
        }
    }
    out.extend_from_slice(&w_u(u64::try_from(128 + tail.len()).expect("len")));
    out.extend_from_slice(&tail);
    out.extend_from_slice(&pad32(osig));
    out
}

fn h3x_revoke(cand: Address, scheme: u16, pk: &[u8], sig: &[u8]) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let mut out = selector("revokeCandidatePQ(address,uint16,bytes,bytes)").to_vec();
    out.extend_from_slice(cand.into_word().as_slice());
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(128));
    out.extend_from_slice(&w_u(u64::try_from(128 + pk_enc.len()).expect("len")));
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&pad32(sig));
    out
}

/// H40: a Stage-3 newcomer proposed through its vault has 0x88 owner = vault, and
/// ownerPqHash[vault] is never set, so the cold owner can never revoke its candidate
/// (PQRegistry.sol:297; rotate's owner branch at :253 is the same check).
#[test]
fn hunt_h40_newcomer_cold_owner_cannot_revoke_candidate() {
    let (mut mem, chain_id) = h3x_qnet_mem();
    let w = Address::repeat_byte(0x40); // newcomer cold owner (label)
    let c = Address::repeat_byte(0x41); // newcomer candidate
    let relayer = Address::repeat_byte(0x42);
    h3x_fund_big(&mut mem, relayer);
    let (opk, osk) = mldsa65_keypair(0x43);
    let (cpk, _) = mldsa65_keypair(0x44);
    let ckh = key_hash(SCHEME_MLDSA_65, &cpk);

    assert!(
        relayed_onboard(&mut mem, chain_id, 500, relayer, w, c, 0x43, 0x44),
        "onboard newcomer at 500 (post-freeze 480)"
    );
    let vault = read_vault(c, mem.sload_registry()).expect("vault");

    // vaultUploadKYCPQ (vault nonce 0)
    let mut kyc_args = w_u(32).to_vec();
    kyc_args.extend_from_slice(&pad32(b"kyc-w"));
    let d = h3x_vault_digest(chain_id, vault, "XDC-PQ-V05-VAULT-UPLOADKYC", 0, &kyc_args);
    let data = h3x_vault_call(
        "vaultUploadKYCPQ(uint16,bytes,string,bytes)",
        SCHEME_MLDSA_65,
        &opk,
        Err(pad32(b"kyc-w")),
        &mldsa65_sign(&osk, d),
    );
    assert!(
        h3x_call(&mut mem, 501, relayer, vault, U256::ZERO, data).success,
        "vaultUploadKYCPQ"
    );

    // vaultProposePQ with 10M XDC (vault nonce 1)
    let cap = h3x_min_cap();
    let mut prop_args = c.into_word().to_vec();
    prop_args.extend_from_slice(&cap.to_be_bytes::<32>());
    let d = h3x_vault_digest(chain_id, vault, "XDC-PQ-V05-VAULT-PROPOSE", 1, &prop_args);
    let data = h3x_vault_call(
        "vaultProposePQ(uint16,bytes,address,bytes)",
        SCHEME_MLDSA_65,
        &opk,
        Ok(c.into_word().0),
        &mldsa65_sign(&osk, d),
    );
    assert!(
        h3x_call(&mut mem, 502, relayer, vault, cap, data).success,
        "vaultProposePQ"
    );
    let vs = h3x_vstate(&mem, c);
    println!(
        "H40 vault = {vault}; vstate(C) = {vs:?}; ownerPqHash(W) = {:?}; ownerPqHash(vault) = {:?}",
        read_owner_pq_hash(w, mem.sload_registry()),
        read_owner_pq_hash(vault, mem.sload_registry())
    );
    assert_eq!(vs.0, vault);
    assert!(vs.1);

    // Cold owner W revokes its candidate with its registered owner key.
    let n = read_nonce(c, mem.sload_registry());
    let d = digest_of("XDC-PQ-V05-REVOKE-CAND", chain_id, c, n, ckh.as_slice());
    let revoke = h3x_revoke(c, SCHEME_MLDSA_65, &opk, &mldsa65_sign(&osk, d));
    // Positive control: the identical call succeeds once ownerPqHash[vault] holds W's key hash,
    // so the only cause of the failure below is the vault-vs-cold-owner lookup.
    let mut pc = mem.clone();
    let mut pre = vault.into_word().to_vec();
    pre.extend_from_slice(&w_u(1));
    let okh = key_hash(SCHEME_MLDSA_65, &opk);
    pc.set_slot(
        PQ_REGISTRY_A1_ADDRESS,
        U256::from_be_bytes(keccak256(&pre).0),
        U256::from_be_bytes(okh.0),
    );
    let rpc = h3x_call(
        &mut pc,
        503,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        U256::ZERO,
        revoke.clone(),
    );
    println!(
        "H40 positive control (ownerPqHash[vault] := W key): revoke success = {}",
        rpc.success
    );
    assert!(rpc.success);
    let r = h3x_call(
        &mut mem,
        503,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        U256::ZERO,
        revoke,
    );
    let rec = read_candidate_record(c, mem.sload_registry());
    println!(
        "H40 revoke by cold owner success = {}; retired = {}",
        r.success, rec.retired
    );
    assert!(
        r.success && rec.retired,
        "newcomer cold owner {w} (ownerPqHash set) cannot revoke its own candidate {c}: 0x88 owner is vault {vault}, \
         ownerPqHash[vault] = 0 -> OwnerNotRegistered (PQRegistry.sol:297)"
    );
}

// ---- HUNT H40 END ----
