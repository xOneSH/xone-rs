#![cfg(feature = "pq-devnet")]
#![allow(dead_code, unused_imports)]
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

fn call_vault(v: &mut V, data: Vec<u8>, value: u64) -> bool {
    let _ = value;
    let vault = v.vault;
    let relayer = v.relayer;
    let (r, _) = exec_call(&mut v.mem, FREEZE_BLOCK + 10, relayer, vault, data);
    r.success
}

fn sel_word(sig: &str) -> U256 {
    let mut w = [0u8; 32];
    w[..4].copy_from_slice(&selector(sig));
    U256::from_be_bytes(w)
}

#[test]
fn vault_ops_succeed_with_owner_sig_and_reject_bad_sig_and_replay() {
    let mut v = setup_vault();
    let zero = Address::ZERO;
    let cand = v.candidate;
    let target = Address::repeat_byte(0x77);
    let sweep = Address::repeat_byte(0x44);

    // (name, tag, opArgs, sweepTo, mid args, dyn, selector on 0x88)
    type Op = (
        &'static str,
        &'static str,
        Vec<u8>,
        Address,
        Vec<Vec<u8>>,
        Option<Vec<u8>>,
        &'static str,
    );
    let ops: Vec<Op> = vec![
        (
            "vaultResignPQ(uint16,bytes,address,bytes)",
            "XDC-PQ-V05-VAULT-RESIGN",
            abi_addr(cand),
            zero,
            vec![abi_addr(cand)],
            None,
            "resign(address)",
        ),
        (
            "vaultVotePQ(uint16,bytes,address,bytes)",
            "XDC-PQ-V05-VAULT-VOTE",
            abi_addr(target),
            zero,
            vec![abi_addr(target)],
            None,
            "vote(address)",
        ),
        (
            "vaultUnvotePQ(uint16,bytes,address,uint256,bytes)",
            "XDC-PQ-V05-VAULT-UNVOTE",
            {
                let mut a = abi_addr(target);
                a.extend_from_slice(&w_u(1_000));
                a
            },
            zero,
            vec![abi_addr(target), w_u(1_000).to_vec()],
            None,
            "unvote(address,uint256)",
        ),
        (
            "vaultUploadKYCPQ(uint16,bytes,string,bytes)",
            "XDC-PQ-V05-VAULT-UPLOADKYC",
            {
                let mut a = w_u(32).to_vec();
                a.extend_from_slice(&pad32(b"kyc-data"));
                a
            },
            zero,
            vec![],
            Some(b"kyc-data".to_vec()),
            "uploadKYC(string)",
        ),
        (
            "vaultWithdrawAndSweepPQ(uint16,bytes,uint64,uint64,address,bytes)",
            "XDC-PQ-V05-VAULT-WITHDRAW",
            {
                let mut a = w_u(5).to_vec();
                a.extend_from_slice(&w_u(6));
                a
            },
            sweep,
            vec![w_u(5).to_vec(), w_u(6).to_vec(), abi_addr(sweep)],
            None,
            "withdraw(uint256,uint256)",
        ),
    ];
    let mut nonce = 0u64;
    for (sig, tag, args, sw, mid, dyns, fwd) in ops {
        let vault = v.vault;
        let d = vault_digest(tag, v.chain, vault, nonce, &args, sw);
        let good = encode_op(
            sig,
            SCHEME_MLDSA_65,
            &v.pk.clone(),
            &mid,
            dyns.as_deref(),
            &mldsa65_sign(&v.sk.clone(), d),
        );
        // wrong key
        let bad_key = encode_op(
            sig,
            SCHEME_MLDSA_65,
            &v.other_pk.clone(),
            &mid,
            dyns.as_deref(),
            &mldsa65_sign(&v.other_sk.clone(), d),
        );
        assert!(
            !call_vault(&mut v, bad_key, 0),
            "{sig}: wrong key must revert"
        );
        // signature by the owner over a different nonce
        let d_bad = vault_digest(tag, v.chain, vault, nonce + 9, &args, sw);
        let bad_nonce = encode_op(
            sig,
            SCHEME_MLDSA_65,
            &v.pk.clone(),
            &mid,
            dyns.as_deref(),
            &mldsa65_sign(&v.sk.clone(), d_bad),
        );
        assert!(
            !call_vault(&mut v, bad_nonce, 0),
            "{sig}: wrong nonce must revert"
        );
        assert_eq!(
            vslot(&v.mem, vault, 0),
            U256::from(nonce),
            "{sig}: nonce unchanged"
        );
        let before = rslot(&v.mem, 2);
        assert!(
            call_vault(&mut v, good.clone(), 0),
            "{sig}: valid owner sig must succeed"
        );
        nonce += 1;
        assert_eq!(
            vslot(&v.mem, vault, 0),
            U256::from(nonce),
            "{sig}: nonce bumped"
        );
        assert_eq!(
            rslot(&v.mem, 2),
            before + U256::from(1u64),
            "{sig}: 0x88 called"
        );
        assert_eq!(
            rslot(&v.mem, 0),
            U256::from_be_bytes(vault.into_word().0),
            "{sig}: caller is vault"
        );
        assert_eq!(
            rslot(&v.mem, 1) >> 224,
            sel_word(fwd) >> 224,
            "{sig}: forwarded selector"
        );
        // replay of the same signed call
        assert!(!call_vault(&mut v, good, 0), "{sig}: replay must revert");
        assert_eq!(vslot(&v.mem, vault, 0), U256::from(nonce));
    }
    // withdraw-and-sweep moved the vault balance to sweepTo
    assert_eq!(v.mem.balance(sweep), U256::from(1_000u64));
}

// ---- vaultUnvotePQ against the real qnet 0x88 code ----

fn qnet_0x88_code() -> Vec<u8> {
    let g: serde_json::Value =
        serde_json::from_str(include_str!("../../xone-chainspec/genesis/qnet.json")).unwrap();
    let alloc = g["alloc"].as_object().unwrap();
    let (_, acct) = alloc
        .iter()
        .find(|(k, _)| {
            k.to_lowercase()
                .trim_start_matches("0x")
                .ends_with("0000000000000000000000000000000000000088")
        })
        .expect("qnet genesis has 0x88");
    let hex = acct["code"].as_str().unwrap().trim_start_matches("0x");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Accepts a call only when its selector is `unvote(address,uint256)`; otherwise reverts.
const UNVOTE_ONLY: [u8; 21] = [
    0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x02, 0xaa, 0x9b, 0xe2, 0x14, 0x60, 0x14, 0x57, 0x60,
    0x00, 0x60, 0x00, 0xfd, 0x5b,
];

fn qnet_0x88_has(code: &[u8], sig: &str) -> bool {
    let s = selector(sig);
    code.windows(5).any(|w| w[0] == 0x63 && w[1..] == s)
}

/// `vaultUnvotePQ(scheme, pk, target, cap, sig)` forwards `unvote(address,uint256)`, the unvote
/// the qnet 0x88 contract dispatches, and the signed `cap` is bound to the statement.
#[test]
fn hunt_h33_vault_unvote_reaches_the_qnet_0x88_contract() {
    let code = qnet_0x88_code();
    assert!(
        qnet_0x88_has(&code, "unvote(address,uint256)"),
        "sanity: real unvote is present"
    );
    assert!(
        !qnet_0x88_has(&code, "unvote(address)"),
        "sanity: qnet 0x88 has no unvote(address)"
    );

    let mut v = setup_vault();
    // 0x88 stand-in that accepts only `unvote(address,uint256)` (0x02aa9be2) and reverts on
    // any other selector, as the qnet 0x88 contract does (it has no fallback).
    v.mem.deploy(V88, &UNVOTE_ONLY);
    let target = Address::repeat_byte(0x77);
    let vault = v.vault;
    let cap = U256::from(1_000u64);
    let mut args = abi_addr(target);
    args.extend_from_slice(&cap.to_be_bytes::<32>());
    let d = vault_digest(
        "XDC-PQ-V05-VAULT-UNVOTE",
        v.chain,
        vault,
        0,
        &args,
        Address::ZERO,
    );
    let sig = "vaultUnvotePQ(uint16,bytes,address,uint256,bytes)";
    let call = encode_op(
        sig,
        SCHEME_MLDSA_65,
        &v.pk.clone(),
        &[abi_addr(target), cap.to_be_bytes::<32>().to_vec()],
        None,
        &mldsa65_sign(&v.sk.clone(), d),
    );
    // a signature over a different cap must not authorise this call
    let mut other_args = abi_addr(target);
    other_args.extend_from_slice(&(cap + U256::from(1u64)).to_be_bytes::<32>());
    let d_other = vault_digest(
        "XDC-PQ-V05-VAULT-UNVOTE",
        v.chain,
        vault,
        0,
        &other_args,
        Address::ZERO,
    );
    let wrong_cap = encode_op(
        sig,
        SCHEME_MLDSA_65,
        &v.pk.clone(),
        &[abi_addr(target), cap.to_be_bytes::<32>().to_vec()],
        None,
        &mldsa65_sign(&v.sk.clone(), d_other),
    );
    assert!(
        !call_vault(&mut v, wrong_cap, 0),
        "a signature over another cap must revert"
    );
    assert!(call_vault(&mut v, call, 0), "vaultUnvotePQ reaches 0x88");
    assert_eq!(vslot(&v.mem, vault, 0), U256::from(1u64), "nonce bumped");
}
