#![cfg(feature = "pq-devnet")]
#![allow(dead_code, unused_imports)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! End-to-end EVM tests for the payable vaultProposePQ of the Stage-3 PQOwnerVault
//! deployed by onboardPQNewcomer on PQRegistry.sol Option A1 (devnet only): stake
//! forwarding to 0x88.propose(candidate), owner PQ signature, nonce and value binding,
//! and the re-pinned vault and registry bytecode.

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

const V88: Address = VALIDATOR_0X88_ADDRESS;

/// 0x88 recorder: slot 0 = caller, slot 1 = selector word, slot 2 = call count + 1.
const RECORDER: [u8; 21] = [
    0x33, 0x60, 0x00, 0x55, 0x60, 0x00, 0x35, 0x60, 0x01, 0x55, 0x60, 0x02, 0x54, 0x60, 0x01, 0x01,
    0x60, 0x02, 0x55, 0x00, 0x00,
];

fn deploy_recorder(mem: &mut Mem) {
    let code = Bytes::copy_from_slice(&RECORDER[..20]);
    let h = keccak256(&code);
    mem.code.insert(h, code);
    mem.accounts.insert(
        V88,
        AccountView {
            code_hash: h,
            ..Default::default()
        },
    );
}

fn vslot(mem: &Mem, vault: Address, k: u64) -> U256 {
    mem.storage
        .get(&(vault, U256::from(k)))
        .copied()
        .unwrap_or(U256::ZERO)
}
fn rslot(mem: &Mem, k: u64) -> U256 {
    mem.storage
        .get(&(V88, U256::from(k)))
        .copied()
        .unwrap_or(U256::ZERO)
}

fn word(b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    v.resize(v.len().div_ceil(32) * 32, 0);
    v
}

/// abi.encode(vaultNonce, opArgs, sweepTo)
fn enc3(nonce: u64, op_args: &[u8], sweep: Address) -> Vec<u8> {
    let args = word(op_args);
    let mut o = Vec::new();
    o.extend_from_slice(&w_u(nonce));
    o.extend_from_slice(&w_u(96));
    o.extend_from_slice(sweep.into_word().as_slice());
    o.extend_from_slice(&w_u(u64::try_from(op_args.len()).unwrap_or(u64::MAX)));
    o.extend_from_slice(&args);
    o
}

fn vault_digest(
    tag: &str,
    chain: u64,
    vault: Address,
    nonce: u64,
    op_args: &[u8],
    sweep: Address,
) -> B256 {
    let mut p = vec![u8::try_from(tag.len()).unwrap_or(u8::MAX)];
    p.extend_from_slice(tag.as_bytes());
    p.extend_from_slice(&chain.to_be_bytes());
    p.extend_from_slice(vault.as_slice());
    p.extend_from_slice(&enc3(nonce, op_args, sweep));
    keccak256(&p)
}

fn abi_addr(a: Address) -> Vec<u8> {
    a.into_word().to_vec()
}

/// Generic vault op call: (uint16 scheme, bytes pk, <static args>, bytes sig) or with a dynamic string.
fn encode_op(
    sig: &str,
    scheme: u16,
    pk: &[u8],
    mid: &[Vec<u8>],
    dyn_tail: Option<&[u8]>,
    sgn: &[u8],
) -> Vec<u8> {
    // head: scheme, pk offset, mids..., sig offset
    let pk_enc = pad32(pk);
    let sig_enc = pad32(sgn);
    let n_heads = 2 + mid.len() + usize::from(dyn_tail.is_some()) + 1;
    let head = n_heads * 32;
    let mut tails: Vec<Vec<u8>> = vec![pk_enc.clone()];
    let mut offs = vec![head];
    let mut cur = head + pk_enc.len();
    let mut mid_slots = Vec::new();
    for m in mid {
        mid_slots.push(m.clone());
    }
    let dyn_off_index;
    if let Some(d) = dyn_tail {
        dyn_off_index = Some(cur);
        let e = pad32(d);
        tails.push(e.clone());
        cur += e.len();
    } else {
        dyn_off_index = None;
    }
    offs.push(cur);
    tails.push(sig_enc);
    let mut out = selector(sig).to_vec();
    out.extend_from_slice(&w_u(u64::from(scheme)));
    out.extend_from_slice(&w_u(u64::try_from(offs[0]).unwrap_or(u64::MAX)));
    for m in mid_slots {
        out.extend_from_slice(&m);
    }
    if let Some(o) = dyn_off_index {
        out.extend_from_slice(&w_u(u64::try_from(o).unwrap_or(u64::MAX)));
    }
    out.extend_from_slice(&w_u(u64::try_from(offs[1]).unwrap_or(u64::MAX)));
    for t in tails {
        out.extend_from_slice(&t);
    }
    out
}

struct V {
    mem: Mem,
    chain: u64,
    vault: Address,
    candidate: Address,
    relayer: Address,
    pk: Vec<u8>,
    sk: ml_dsa_65::PrivateKey,
    other_pk: Vec<u8>,
    other_sk: ml_dsa_65::PrivateKey,
}

fn setup_vault() -> V {
    let (mut mem, chain) = setup_state();
    let owner = Address::repeat_byte(0x41);
    let candidate = Address::repeat_byte(0x42);
    let relayer = Address::repeat_byte(0x43);
    for a in [relayer, owner] {
        mem.fund(a);
    }
    let (pk, sk) = mldsa65_keypair(0x51);
    let (cpk, csk) = mldsa65_keypair(0x52);
    let (other_pk, other_sk) = mldsa65_keypair(0x53);
    let okh = key_hash(SCHEME_MLDSA_65, &pk);
    let ckh = key_hash(SCHEME_MLDSA_65, &cpk);
    let payload = onboard_payload(owner, SCHEME_MLDSA_65, okh, SCHEME_MLDSA_65, ckh);
    let d = digest_of("XDC-PQ-V05-ONBOARD-NEWCOMER", chain, candidate, 0, &payload);
    let call = encode_onboard(
        owner,
        candidate,
        SCHEME_MLDSA_65,
        &pk,
        &mldsa65_sign(&sk, d),
        SCHEME_MLDSA_65,
        &cpk,
        &mldsa65_sign(&csk, d),
    );
    let (r, _) = exec_call(
        &mut mem,
        FREEZE_BLOCK,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        call,
    );
    assert!(r.success, "onboard");
    let vault = read_vault(candidate, mem.sload_registry()).unwrap();
    deploy_recorder(&mut mem);
    mem.accounts.entry(vault).or_default().balance = U256::from(1_000u64);
    V {
        mem,
        chain,
        vault,
        candidate,
        relayer,
        pk,
        sk,
        other_pk,
        other_sk,
    }
}

/// 10,000,000 XDC in wei.
fn min_stake() -> U256 {
    U256::from(10_000_000u64) * U256::from(10u64).pow(U256::from(18))
}

const PROPOSE_SIG: &str = "vaultProposePQ(uint16,bytes,address,bytes)";
const PROPOSE_TAG: &str = "XDC-PQ-V05-VAULT-PROPOSE";
const OWNER: Address = Address::repeat_byte(0x41);

/// 0x88 recorder that accepts value: slot 0 = caller, slot 1 = selector word,
/// slot 2 = call count, slot 3 = value of the last call, slot 4 = first argument word.
const VALUE_RECORDER: [u8; 30] = [
    0x33, 0x60, 0x00, 0x55, // CALLER; PUSH1 0; SSTORE
    0x60, 0x00, 0x35, 0x60, 0x01, 0x55, // CALLDATALOAD(0); slot 1
    0x60, 0x02, 0x54, 0x60, 0x01, 0x01, 0x60, 0x02, 0x55, // slot 2 += 1
    0x34, 0x60, 0x03, 0x55, // CALLVALUE; slot 3
    0x60, 0x04, 0x35, 0x60, 0x04, 0x55, // CALLDATALOAD(4); slot 4
    0x00, // STOP
];

/// 0x88 mock that always reverts: PUSH1 0; PUSH1 0; REVERT.
const REVERTING: [u8; 5] = [0x60, 0x00, 0x60, 0x00, 0xfd];

fn set_code(mem: &mut Mem, a: Address, bytes: &[u8]) {
    let code = Bytes::copy_from_slice(bytes);
    let h = keccak256(&code);
    mem.code.insert(h, code);
    let e = mem.accounts.entry(a).or_default();
    e.code_hash = h;
}

fn big_fund(mem: &mut Mem, a: Address) {
    let e = mem.accounts.entry(a).or_default();
    if e.code_hash == B256::ZERO {
        e.code_hash = KECCAK256_EMPTY;
    }
    e.balance = U256::from(50_000_000u64) * U256::from(10u64).pow(U256::from(18));
}

/// Execute a vault call with the given value, returning success.
fn call_vault_value(v: &mut V, data: Vec<u8>, value: U256) -> bool {
    let spec = Network::Devnet.spec();
    let Ok(mut rules) = xone_evm::spec::rules(&spec, FREEZE_BLOCK + 10) else {
        panic!("devnet rules must build");
    };
    rules.pq_verify = true;
    rules.fee_to_owner = false;
    let block = XdcBlock {
        number: FREEZE_BLOCK + 10,
        timestamp: 1_700_000_000 + FREEZE_BLOCK + 10,
        gas_limit: 30_000_000,
        beneficiary: Address::repeat_byte(0xfe),
        base_fee: Some(1_000_000_000),
        ..Default::default()
    };
    let caller = v.relayer;
    let nonce = v.mem.accounts.get(&caller).map_or(0, |a| a.nonce);
    let tx = TxInput {
        caller,
        to: Some(v.vault),
        nonce,
        gas_limit: 15_000_000,
        gas_price: 1_000_000_000,
        value,
        data: Bytes::from(data),
        ..Default::default()
    };
    let res = match run_tx(&mut v.mem, &spec, rules, &block, None, [], &tx) {
        Ok(r) => r,
        Err(e) => panic!("EVM execution faulted: {e:?}"),
    };
    if res.0.success {
        v.mem.apply_diff(&res.1);
    }
    res.0.success
}

fn propose_args(target: Address, value: U256) -> Vec<u8> {
    let mut a = abi_addr(target);
    a.extend_from_slice(&value.to_be_bytes::<32>());
    a
}

fn propose_call(pk: &[u8], target: Address, sig: &[u8]) -> Vec<u8> {
    encode_op(
        PROPOSE_SIG,
        SCHEME_MLDSA_65,
        pk,
        &[abi_addr(target)],
        None,
        sig,
    )
}

fn signed_propose(
    v: &V,
    sk: &ml_dsa_65::PrivateKey,
    pk: &[u8],
    target: Address,
    nonce: u64,
    signed_value: U256,
) -> Vec<u8> {
    let d = vault_digest(
        PROPOSE_TAG,
        v.chain,
        v.vault,
        nonce,
        &propose_args(target, signed_value),
        Address::ZERO,
    );
    propose_call(pk, target, &mldsa65_sign(sk, d))
}

fn setup_propose() -> V {
    let mut v = setup_vault();
    let relayer = v.relayer;
    big_fund(&mut v.mem, relayer);
    set_code(&mut v.mem, V88, &VALUE_RECORDER);
    v
}

fn sel_word(sig: &str) -> U256 {
    let mut w = [0u8; 32];
    w[..4].copy_from_slice(&selector(sig));
    U256::from_be_bytes(w)
}

#[test]
fn vault_propose_forwards_msg_value_to_0x88_and_bumps_nonce() {
    let mut v = setup_propose();
    let vault = v.vault;
    let cand = v.candidate;
    let stake = min_stake();
    let vault_before = v.mem.balance(vault);
    let v88_before = v.mem.balance(V88);
    let call = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), cand, 0, stake);
    let ok = call_vault_value(&mut v, call.clone(), stake);
    assert!(ok, "valid vaultProposePQ must succeed");
    assert_eq!(vslot(&v.mem, vault, 0), U256::from(1u64), "nonce bumped");
    assert_eq!(rslot(&v.mem, 2), U256::from(1u64), "0x88 called once");
    assert_eq!(
        rslot(&v.mem, 0),
        U256::from_be_bytes(vault.into_word().0),
        "0x88 sees the vault as msg.sender"
    );
    assert_eq!(
        rslot(&v.mem, 1) >> 224,
        sel_word("propose(address)") >> 224,
        "forwarded selector is propose(address)"
    );
    assert_eq!(
        rslot(&v.mem, 4),
        U256::from_be_bytes(cand.into_word().0),
        "forwarded candidate"
    );
    assert_eq!(rslot(&v.mem, 3), stake, "0x88 received msg.value");
    assert_eq!(
        v.mem.balance(V88),
        v88_before + stake,
        "stake moved to 0x88"
    );
    assert_eq!(
        v.mem.balance(vault),
        vault_before,
        "only msg.value is forwarded; prior vault balance untouched"
    );

    // replay of the same signed call
    let ok = call_vault_value(&mut v, call, stake);
    assert!(!ok, "replay must revert");
    assert_eq!(vslot(&v.mem, vault, 0), U256::from(1u64));
    assert_eq!(
        rslot(&v.mem, 2),
        U256::from(1u64),
        "0x88 not called on replay"
    );
}

#[test]
fn vault_propose_above_minimum_forwards_full_value() {
    let mut v = setup_propose();
    let cand = v.candidate;
    let stake = min_stake() + U256::from(12345u64);
    let call = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), cand, 0, stake);
    let ok = call_vault_value(&mut v, call, stake);
    assert!(ok);
    assert_eq!(rslot(&v.mem, 3), stake);
    assert_eq!(v.mem.balance(V88), stake);
}

#[test]
fn vault_propose_rejects_bad_signature_wrong_key_and_wrong_nonce() {
    let mut v = setup_propose();
    let cand = v.candidate;
    let stake = min_stake();

    // wrong owner key
    let bad_key = signed_propose(&v, &v.other_sk.clone(), &v.other_pk.clone(), cand, 0, stake);
    let ok = call_vault_value(&mut v, bad_key, stake);
    assert!(!ok, "wrong key must revert");

    // owner key with a signature from another key
    let d = vault_digest(
        PROPOSE_TAG,
        v.chain,
        v.vault,
        0,
        &propose_args(cand, stake),
        Address::ZERO,
    );
    let forged = propose_call(&v.pk.clone(), cand, &mldsa65_sign(&v.other_sk.clone(), d));
    let ok = call_vault_value(&mut v, forged, stake);
    assert!(!ok, "forged signature must revert");

    // signature over a different nonce
    let bad_nonce = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), cand, 7, stake);
    let ok = call_vault_value(&mut v, bad_nonce, stake);
    assert!(!ok, "wrong nonce must revert");

    // signature under a different vault domain tag (vote) must not authorise propose
    let d_vote = vault_digest(
        "XDC-PQ-V05-VAULT-VOTE",
        v.chain,
        v.vault,
        0,
        &abi_addr(cand),
        Address::ZERO,
    );
    let cross = propose_call(&v.pk.clone(), cand, &mldsa65_sign(&v.sk.clone(), d_vote));
    let ok = call_vault_value(&mut v, cross, stake);
    assert!(!ok, "cross-operation signature must revert");

    assert_eq!(vslot(&v.mem, v.vault, 0), U256::ZERO, "nonce unchanged");
    assert_eq!(rslot(&v.mem, 2), U256::ZERO, "0x88 never called");
    assert_eq!(v.mem.balance(V88), U256::ZERO);
}

#[test]
fn vault_propose_rejects_low_value_and_value_mismatch() {
    let mut v = setup_propose();
    let cand = v.candidate;
    let stake = min_stake();

    // below the 10,000,000 XDC minimum, even with a correct signature
    let low = stake - U256::from(1u64);
    let call = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), cand, 0, low);
    let ok = call_vault_value(&mut v, call, low);
    assert!(!ok, "stake below minimum must revert");

    // zero value
    let call = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), cand, 0, U256::ZERO);
    let ok = call_vault_value(&mut v, call, U256::ZERO);
    assert!(!ok);

    // signature binds msg.value: signed for the minimum, relayed with minimum + 1
    let call = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), cand, 0, stake);
    let ok = call_vault_value(&mut v, call, stake + U256::from(1u64));
    assert!(!ok, "different relayed value must revert");

    assert_eq!(vslot(&v.mem, v.vault, 0), U256::ZERO);
    assert_eq!(rslot(&v.mem, 2), U256::ZERO);
    assert_eq!(v.mem.balance(V88), U256::ZERO);
}

#[test]
fn vault_propose_rejects_foreign_candidate() {
    let mut v = setup_propose();
    let stake = min_stake();
    let other = Address::repeat_byte(0x78);
    let call = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), other, 0, stake);
    let ok = call_vault_value(&mut v, call, stake);
    assert!(!ok, "candidate other than the vault's must revert");
    assert_eq!(vslot(&v.mem, v.vault, 0), U256::ZERO);
}

#[test]
fn vault_propose_reverts_whole_call_when_0x88_propose_fails() {
    let mut v = setup_propose();
    set_code(&mut v.mem, V88, &REVERTING);
    let vault = v.vault;
    let cand = v.candidate;
    let stake = min_stake();
    let vault_before = v.mem.balance(vault);
    let call = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), cand, 0, stake);
    let ok = call_vault_value(&mut v, call.clone(), stake);
    assert!(!ok, "failed 0x88.propose must revert the whole call");
    assert_eq!(vslot(&v.mem, vault, 0), U256::ZERO, "nonce rolled back");
    assert_eq!(
        v.mem.balance(vault),
        vault_before,
        "stake not kept in vault"
    );
    assert_eq!(v.mem.balance(V88), U256::ZERO);

    // once 0x88 accepts again, the same signature (same nonce) still works
    set_code(&mut v.mem, V88, &VALUE_RECORDER);
    let ok = call_vault_value(&mut v, call, stake);
    assert!(ok, "retry after 0x88 recovery succeeds");
    assert_eq!(v.mem.balance(V88), stake);
}

#[test]
fn vault_propose_follows_owner_key_rotation() {
    let mut v = setup_propose();
    let cand = v.candidate;
    let stake = min_stake();
    let (new_pk, new_sk) = mldsa65_keypair(0x54);
    let new_kh = key_hash(SCHEME_MLDSA_65, &new_pk);
    let mut payload = w_u(u64::from(SCHEME_MLDSA_65)).to_vec();
    payload.extend_from_slice(new_kh.as_slice());
    let owner_nonce = read_owner_nonce(OWNER, v.mem.sload_registry());
    let d_rot = digest_of(
        "XDC-PQ-V05-ROT-OWNER",
        v.chain,
        OWNER,
        owner_nonce,
        &payload,
    );
    let d_pop = digest_of(
        "XDC-PQ-V05-POP-OWNER",
        v.chain,
        OWNER,
        owner_nonce,
        &payload,
    );
    let rot = encode_rotate_owner(
        OWNER,
        SCHEME_MLDSA_65,
        &v.pk.clone(),
        &mldsa65_sign(&v.sk.clone(), d_rot),
        &new_pk,
        &mldsa65_sign(&new_sk, d_pop),
    );
    let relayer = v.relayer;
    let (r, _) = exec_call(
        &mut v.mem,
        FREEZE_BLOCK + 5,
        relayer,
        PQ_REGISTRY_A1_ADDRESS,
        rot,
    );
    assert!(r.success, "rotateOwnerPQ");
    assert_eq!(
        read_owner_pq_hash(OWNER, v.mem.sload_registry()),
        Some(new_kh)
    );

    // old key no longer authorises the vault
    let old = signed_propose(&v, &v.sk.clone(), &v.pk.clone(), cand, 0, stake);
    let ok = call_vault_value(&mut v, old, stake);
    assert!(!ok, "rotated-out owner key must revert");

    // new key authorises
    let new = signed_propose(&v, &new_sk, &new_pk, cand, 0, stake);
    let ok = call_vault_value(&mut v, new, stake);
    assert!(ok, "rotated-in owner key must succeed");
    assert_eq!(v.mem.balance(V88), stake);
}

#[test]
fn pinned_vault_and_registry_bytecode_match_propose_build() {
    use xone_consensus::v2::pq_exit_path2::{
        pq_owner_vault_init_bytes, pq_owner_vault_runtime_bytes, PQ_OWNER_VAULT_INIT_BYTES_LEN,
        PQ_OWNER_VAULT_RUNTIME_BYTES_LEN,
    };
    use xone_consensus::v2::pq_registry_a1::PQ_REGISTRY_A1_RUNTIME_BYTES_LEN;
    let init = pq_owner_vault_init_bytes().unwrap();
    let rt = pq_owner_vault_runtime_bytes().unwrap();
    let reg = pq_registry_a1_runtime_bytes().unwrap();
    assert_eq!(PQ_OWNER_VAULT_INIT_BYTES_LEN, 6208);
    assert_eq!(PQ_OWNER_VAULT_RUNTIME_BYTES_LEN, 5929);
    assert_eq!(PQ_REGISTRY_A1_RUNTIME_BYTES_LEN, 19102);
    assert_eq!(init.len(), PQ_OWNER_VAULT_INIT_BYTES_LEN);
    assert_eq!(rt.len(), PQ_OWNER_VAULT_RUNTIME_BYTES_LEN);
    assert_eq!(reg.len(), PQ_REGISTRY_A1_RUNTIME_BYTES_LEN);
    assert_eq!(
        keccak256(&init),
        "0x12760feb843b09c1f06e6e5b7e4dfb6f1a35795bc735efe2293919f13966346e"
            .parse::<B256>()
            .unwrap()
    );
    assert_eq!(
        keccak256(&rt),
        "0x1e99ce991e387849348c715a76691670b476d5cb5a86f10a964b280964a7a9ea"
            .parse::<B256>()
            .unwrap()
    );
    assert_eq!(
        keccak256(&reg),
        "0xeca256fd298e5f67bf718b914477cc3bb6e9a6acb440ed768e69a9bce928e263"
            .parse::<B256>()
            .unwrap()
    );
    // the registry embeds the vault runtime (CREATE2 in onboardPQNewcomer)
    assert!(
        reg.windows(rt.len()).any(|w| w == rt.as_slice()),
        "PQRegistry runtime must embed the pinned vault runtime"
    );
    let sel = selector(PROPOSE_SIG);
    assert!(
        rt.windows(5).any(|w| w[0] == 0x63 && w[1..] == sel[..]),
        "runtime dispatches vaultProposePQ"
    );
}
