//! Devnet only (slice 2): the pinned runtime of the masternode PQ role-key registry
//! (`xone_primitives::pq_registry::PQ_ROLE_REGISTRY_RUNTIME_HEX`) run at 0x…5051 on a
//! `pq_devnet` chain spec, with proofs checked by STATICCALL to the ML-DSA-65 verify 0x0113.
//! Vectors of `docs/pq/proposals/validators-qc-tc.md`: V-B10 (rotation without the current-key
//! signature is rejected), V-B11 (rotation with it is accepted at the next epoch boundary, not
//! before), V-B12 (a revoked role cannot register again), V-B13 (one change per validator, role
//! and target epoch), and the key-specific revocation vectors R-1, R-3, R-5 to R-8 and R-10 of
//! section 3.1.1 (scenario S13 on the contract). The ECDSA key is the transaction sender. Run with
//! `--features pq-devnet`.

#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use revm::{
    context::TxEnv,
    context_interface::JournalTr,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    DatabaseCommit, DatabaseRef,
};
use xone_chainspec::{ChainSpec, Network};
use xone_evm::{
    handler::{build_evm, XdcHandler},
    spec::{XdcBlock, BASEFEE_OPCODE_WITHOUT_HEADER_FEE},
};
use xone_primitives::pq_registry::{
    read, revoke_calldata, revoke_message, role_message, KeyState, Role, CHANGE_TAG,
    PQ_ROLE_REGISTRY_ADDRESS as REG, PQ_ROLE_REGISTRY_RUNTIME_HEX,
};

// the contract's defaults with slots 0 and 1 empty
const EPOCH: u64 = 900;
const GAP: u64 = 450;
const ROLE: u8 = 1; // vote

fn target(n: u64) -> u64 {
    (n + GAP - 1) / EPOCH + 1
}

struct Key {
    sk: ml_dsa_65::PrivateKey,
    pk: Vec<u8>,
}

fn key(seed: u8) -> Key {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    Key {
        sk,
        pk: pk.into_bytes().to_vec(),
    }
}

struct Chain {
    spec: ChainSpec,
    db: CacheDB<EmptyDB>,
}

fn chain(pq_devnet: bool) -> Chain {
    let mut spec = Network::Devnet.spec();
    spec.set_pq_devnet(pq_devnet);
    let mut db = CacheDB::new(EmptyDB::default());
    let code = Bytecode::new_raw(hex::decode(PQ_ROLE_REGISTRY_RUNTIME_HEX).unwrap().into());
    db.insert_account_info(
        REG,
        AccountInfo {
            code_hash: code.hash_slow(),
            code: Some(code),
            nonce: 1,
            ..Default::default()
        },
    );
    Chain { spec, db }
}

/// `u8(len(tag)) || tag || u64be(chain_id) || abi.encode(registry, validator, role, op, target,
/// cur, next)`, the bytes both proofs sign (`PqRoleRegistry.sol`).
fn statement(
    c: &Chain,
    tag: &str,
    who: Address,
    op: u8,
    target: u64,
    cur: B256,
    next: B256,
) -> Vec<u8> {
    role_message(tag, c.spec.chain_id, who, ROLE, op, target, cur, next)
}

fn sign(k: &Key, m: &[u8]) -> Vec<u8> {
    k.sk.try_sign_with_seed(&[7; 32], m, &[]).unwrap().to_vec()
}

/// `sig(uint8 role, bytes...)` calldata.
fn abi(sig: &str, role: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut head = keccak256(sig.as_bytes())[..4].to_vec();
    head.extend_from_slice(B256::from(U256::from(role)).as_slice());
    let mut tail = vec![];
    for p in parts {
        let off = 32 * (1 + parts.len()) + tail.len();
        head.extend_from_slice(B256::from(U256::from(off)).as_slice());
        tail.extend_from_slice(B256::from(U256::from(p.len())).as_slice());
        tail.extend_from_slice(p);
        tail.resize(tail.len().next_multiple_of(32), 0);
    }
    [head, tail].concat()
}

/// Runs a call from `who` to the registry in block `n`; commits on success. `Err` is the revert
/// selector.
fn call(c: &mut Chain, who: Address, n: u64, data: Vec<u8>) -> Result<(), [u8; 4]> {
    let nonce = c.db.basic_ref(who).unwrap().map_or(0, |a| a.nonce);
    c.db.insert_account_info(
        who,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(24)),
            nonce,
            ..Default::default()
        },
    );
    let block = XdcBlock {
        number: n,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: Some(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        ..Default::default()
    };
    let mut evm = build_evm(c.db.clone(), &c.spec, &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: who,
        kind: TxKind::Call(REG),
        data: Bytes::from(data),
        gas_limit: 10_000_000,
        gas_price: u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        nonce,
        chain_id: None,
        ..Default::default()
    };
    let res = XdcHandler::default().run(&mut evm).unwrap();
    if res.is_success() {
        c.db.commit(evm.ctx.journaled_state.finalize());
        return Ok(());
    }
    let out = res.output().expect("a revert carries its data");
    Err(out[..4].try_into().unwrap())
}

fn err(name: &str) -> Result<(), [u8; 4]> {
    Err(keccak256(name.as_bytes())[..4].try_into().unwrap())
}

fn state(c: &Chain, who: Address, epoch: u64) -> KeyState {
    state_of(c, who, Role::Vote, epoch)
}

fn state_of(c: &Chain, who: Address, role: Role, epoch: u64) -> KeyState {
    read(who, role, epoch, |s| {
        c.db.storage_ref(REG, U256::from_be_bytes(s.0)).unwrap()
    })
}

fn active(c: &Chain, who: Address, epoch: u64) -> Option<Vec<u8>> {
    match state(c, who, epoch) {
        KeyState::Active(k) => Some(k.public_key.to_vec()),
        _ => None,
    }
}

fn register(c: &mut Chain, who: Address, n: u64, k: &Key) -> Result<(), [u8; 4]> {
    register_role(c, who, n, Role::Vote, k)
}

fn register_role(c: &mut Chain, who: Address, n: u64, role: Role, k: &Key) -> Result<(), [u8; 4]> {
    let r = u8::from(role);
    let st = role_message(
        "xone/pq-role-pop",
        c.spec.chain_id,
        who,
        r,
        0,
        target(n),
        B256::ZERO,
        keccak256(&k.pk),
    );
    let data = abi("register(uint8,bytes,bytes)", r, &[&k.pk, &sign(k, &st)]);
    call(c, who, n, data)
}

/// A rotation from `cur` to `new`; `auth` signs the current-key statement (`None`: zeros).
fn rotate(
    c: &mut Chain,
    who: Address,
    n: u64,
    cur: &Key,
    new: &Key,
    auth: Option<&Key>,
) -> Result<(), [u8; 4]> {
    let t = target(n);
    let pop = sign(
        new,
        &statement(
            c,
            "xone/pq-role-pop",
            who,
            1,
            t,
            keccak256(&cur.pk),
            keccak256(&new.pk),
        ),
    );
    let auth = auth.map_or(vec![0; 3309], |a| {
        sign(
            a,
            &statement(
                c,
                "xone/pq-role-change",
                who,
                1,
                t,
                keccak256(&cur.pk),
                keccak256(&new.pk),
            ),
        )
    });
    call(
        c,
        who,
        n,
        abi(
            "rotate(uint8,bytes,bytes,bytes)",
            ROLE,
            &[&new.pk, &pop, &auth],
        ),
    )
}

fn revoke(c: &mut Chain, who: Address, n: u64, cur: &Key) -> Result<(), [u8; 4]> {
    revoke_role(c, who, n, Role::Vote, cur)
}

/// A revocation of `role` signed by `cur`, with the calldata `xone pq revoke` sends.
fn revoke_role(c: &mut Chain, who: Address, n: u64, role: Role, cur: &Key) -> Result<(), [u8; 4]> {
    let r = u8::from(role);
    let st = revoke_message(c.spec.chain_id, who, r, target(n), &cur.pk);
    call(c, who, n, revoke_calldata(r, &sign(cur, &st)))
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

/// Registration with a proof is accepted and counts from its target epoch; a bad proof, a bad
/// role and a non-devnet row (no 0x0113) are refused.
#[test]
fn register_needs_a_proof_and_counts_from_the_next_boundary() {
    big_stack(|| {
        let v = Address::repeat_byte(0x11);
        let (a, b) = (key(1), key(2));
        let mut off = chain(false);
        assert_eq!(register(&mut off, v, 1_000, &a), err("BadProof()"));
        let mut c = chain(true);
        // proof by another key
        let st = statement(
            &c,
            "xone/pq-role-pop",
            v,
            0,
            target(1_000),
            B256::ZERO,
            keccak256(&a.pk),
        );
        let forged = abi(
            "register(uint8,bytes,bytes)",
            ROLE,
            &[&a.pk, &sign(&b, &st)],
        );
        assert_eq!(call(&mut c, v, 1_000, forged), err("BadProof()"));
        let bad_role = abi("register(uint8,bytes,bytes)", 4, &[&a.pk, &sign(&a, &st)]);
        assert_eq!(call(&mut c, v, 1_000, bad_role), err("BadRole()"));
        assert_eq!(register(&mut c, v, 1_000, &a), Ok(()));
        let t = target(1_000);
        assert_eq!(t, 2);
        assert_eq!(state(&c, v, t - 1), KeyState::Unregistered);
        assert_eq!(active(&c, v, t), Some(a.pk.clone()));
    });
}

/// V-B10 and V-B11: a rotation needs the current key's signature (the new-key proof and the
/// sender's ECDSA are not enough), and the new key counts from the next boundary, not before.
/// Another sender cannot change this validator's records (it has no current key of its own).
#[test]
fn v_b10_v_b11_rotation_needs_the_current_key() {
    big_stack(|| {
        let v = Address::repeat_byte(0x11);
        let (a, b, x) = (key(1), key(2), key(3));
        let mut c = chain(true);
        register(&mut c, v, 1_000, &a).unwrap();
        let n = 3_000;
        assert_eq!(rotate(&mut c, v, n, &a, &b, None), err("BadProof()"));
        assert_eq!(rotate(&mut c, v, n, &a, &b, Some(&x)), err("BadProof()"));
        assert_eq!(rotate(&mut c, v, n, &a, &b, Some(&b)), err("BadProof()"));
        assert_eq!(
            rotate(&mut c, Address::repeat_byte(0x22), n, &a, &b, Some(&a)),
            err("NoCurrentKey()")
        );
        assert_eq!(rotate(&mut c, v, n, &a, &b, Some(&a)), Ok(()));
        let t = target(n);
        assert_eq!(active(&c, v, t - 1), Some(a.pk.clone()));
        assert_eq!(active(&c, v, t), Some(b.pk.clone()));
    });
}

/// V-B12: after a revocation the role stays revoked: register and rotate both refuse it.
#[test]
fn v_b12_a_revoked_role_cannot_register_again() {
    big_stack(|| {
        let v = Address::repeat_byte(0x11);
        let (a, b) = (key(1), key(2));
        let mut c = chain(true);
        register(&mut c, v, 1_000, &a).unwrap();
        assert_eq!(revoke(&mut c, v, 3_000, &b), err("BadProof()"));
        assert_eq!(revoke(&mut c, v, 3_000, &a), Ok(()));
        let t = target(3_000);
        assert_eq!(active(&c, v, t - 1), Some(a.pk.clone()));
        assert_eq!(state(&c, v, t), KeyState::Revoked);
        assert_eq!(register(&mut c, v, 5_000, &b), err("AlreadyRegistered()"));
        assert_eq!(
            rotate(&mut c, v, 5_000, &a, &b, Some(&a)),
            err("NoCurrentKey()")
        );
        assert_eq!(state(&c, v, target(5_000)), KeyState::Revoked);
    });
}

/// V-B13: a second change of the same validator and role for the same target epoch is refused,
/// even from a later block of the same window; the next window accepts it. Another role is
/// independent.
#[test]
fn v_b13_one_change_per_target_epoch() {
    big_stack(|| {
        let v = Address::repeat_byte(0x11);
        let (a, b, d) = (key(1), key(2), key(4));
        let mut c = chain(true);
        register(&mut c, v, 1_000, &a).unwrap();
        // blocks 1_000 and 1_350 share target epoch 2 (gap block 1_350)
        assert_eq!((target(1_000), target(1_350), target(1_351)), (2, 2, 3));
        assert_eq!(
            rotate(&mut c, v, 1_350, &a, &b, Some(&a)),
            err("OneChangePerEpoch()")
        );
        assert_eq!(revoke(&mut c, v, 1_000, &a), err("OneChangePerEpoch()"));
        assert_eq!(rotate(&mut c, v, 1_351, &a, &b, Some(&a)), Ok(()));
        assert_eq!(
            rotate(&mut c, v, 1_352, &b, &d, Some(&b)),
            err("OneChangePerEpoch()")
        );
        assert_eq!(active(&c, v, 2), Some(a.pk.clone()));
        assert_eq!(active(&c, v, 3), Some(b.pk.clone()));
    });
}

fn is_active(st: KeyState, k: &Key) -> bool {
    matches!(st, KeyState::Active(r) if r.public_key.as_ref() == k.pk.as_slice())
}

/// R-1, R-3, R-7 (S13 on the contract): a revocation of one role key needs only the current key's
/// signature, no new-key proof. The key counts up to the target epoch and never from it. The other
/// roles of the validator and the other validators keep their keys, and the call writes no other
/// account, so the 0x88 candidate pool is untouched.
#[test]
fn r1_r3_r7_a_revocation_is_key_specific_and_counts_until_its_epoch() {
    big_stack(|| {
        let (v, w) = (Address::repeat_byte(0x11), Address::repeat_byte(0x22));
        let (a, b, d) = (key(1), key(2), key(4));
        let mut c = chain(true);
        register_role(&mut c, v, 1_000, Role::Vote, &a).unwrap();
        register_role(&mut c, v, 1_000, Role::Timeout, &b).unwrap();
        register_role(&mut c, w, 1_000, Role::Vote, &d).unwrap();
        let accounts = c.db.cache.accounts.len();
        assert_eq!(revoke_role(&mut c, v, 3_000, Role::Vote, &a), Ok(()));
        assert_eq!(c.db.cache.accounts.len(), accounts);
        let t = target(3_000);
        assert!(is_active(state(&c, v, t - 1), &a));
        for e in t..t + 32 {
            assert_eq!(state(&c, v, e), KeyState::Revoked, "epoch {e}");
            assert!(
                is_active(state_of(&c, v, Role::Timeout, e), &b),
                "epoch {e}"
            );
            assert!(is_active(state(&c, w, e), &d), "epoch {e}");
        }
    });
}

/// R-5, R-6: the revocation is signed by the current key over this chain, validator, role, op,
/// target epoch and current-key hash, and sent by the validator's ECDSA key. Another key, another
/// target epoch, the rotate op, another chain id or another sender is refused.
#[test]
fn r5_r6_a_revocation_needs_the_current_key_and_the_validator() {
    big_stack(|| {
        let (v, w) = (Address::repeat_byte(0x11), Address::repeat_byte(0x22));
        let (a, b) = (key(1), key(2));
        let mut c = chain(true);
        register(&mut c, v, 1_000, &a).unwrap();
        let n = 3_000;
        let t = target(n);
        let cur = keccak256(&a.pk);
        assert_eq!(revoke(&mut c, v, n, &b), err("BadProof()"));
        let chain_id = c.spec.chain_id;
        for (id, op, epoch) in [(chain_id, 2, t + 1), (chain_id, 1, t), (chain_id + 1, 2, t)] {
            let st = role_message(CHANGE_TAG, id, v, ROLE, op, epoch, cur, B256::ZERO);
            let data = revoke_calldata(ROLE, &sign(&a, &st));
            assert_eq!(
                call(&mut c, v, n, data),
                err("BadProof()"),
                "{id} {op} {epoch}"
            );
        }
        assert_eq!(revoke(&mut c, w, n, &a), err("NoCurrentKey()"));
        assert!(is_active(state(&c, v, t), &a));
        assert_eq!(revoke(&mut c, v, n, &a), Ok(()));
        assert_eq!(state(&c, v, t), KeyState::Revoked);
    });
}

/// R-8: a rotation and a revocation for one target epoch: the second is refused. In a later epoch
/// the new key revokes itself (the old key cannot), and the old key stays out.
#[test]
fn r8_rotation_then_revocation() {
    big_stack(|| {
        let v = Address::repeat_byte(0x11);
        let (a, b) = (key(1), key(2));
        let mut c = chain(true);
        register(&mut c, v, 100, &a).unwrap();
        assert_eq!(rotate(&mut c, v, 1_351, &a, &b, Some(&a)), Ok(()));
        assert_eq!(revoke(&mut c, v, 1_352, &b), err("OneChangePerEpoch()"));
        assert_eq!(revoke(&mut c, v, 1_352, &a), err("OneChangePerEpoch()"));
        assert_eq!(revoke(&mut c, v, 3_000, &a), err("BadProof()"));
        assert_eq!(revoke(&mut c, v, 3_000, &b), Ok(()));
        assert!(is_active(state(&c, v, 2), &a));
        assert!(is_active(state(&c, v, 3), &b));
        for e in target(3_000)..target(3_000) + 32 {
            assert_eq!(state(&c, v, e), KeyState::Revoked, "epoch {e}");
        }
    });
}

/// R-10: a revocation sent in the gap block of a window is in that window's snapshot; one sent a
/// block later takes effect one epoch later. A second revocation finds no current key, and the
/// role stays revoked.
#[test]
fn r10_a_revocation_after_the_gap_block_takes_effect_one_epoch_later() {
    big_stack(|| {
        let (v, x) = (Address::repeat_byte(0x11), Address::repeat_byte(0x33));
        let (a, b) = (key(1), key(2));
        let mut c = chain(true);
        register(&mut c, v, 100, &a).unwrap();
        register(&mut c, x, 100, &b).unwrap();
        // the gap block of epoch 2 is 2 * 900 - 450 = 1_350
        assert_eq!(revoke(&mut c, v, 1_350, &a), Ok(()));
        assert_eq!(revoke(&mut c, x, 1_351, &b), Ok(()));
        assert!(is_active(state(&c, v, 1), &a));
        assert_eq!(state(&c, v, 2), KeyState::Revoked);
        assert!(is_active(state(&c, x, 2), &b));
        assert_eq!(state(&c, x, 3), KeyState::Revoked);
        assert_eq!(revoke(&mut c, v, 3_000, &a), err("NoCurrentKey()"));
        assert_eq!(state(&c, v, target(3_000)), KeyState::Revoked);
    });
}
