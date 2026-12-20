#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! Vectors R-1 to R-9 (R-10 is not modelled) of `docs/pq/proposals/validators-qc-tc.md` section 3.1.1 (scenario S13 of
//! the migration plan): the registry model with a key-specific revocation. Pure model, lab
//! ECDSA test keys. The design is an option list and is not chosen.

#[allow(dead_code)]
#[path = "../src/key_revocation.rs"]
mod key_revocation;

use k256::ecdsa::SigningKey;
use key_revocation::*;

const EL: u64 = 900;
const V: Addr = [1; 20];

fn sk(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

/// Validator V: ECDSA key 9, vote key 1; the vote key is valid from epoch 0.
fn reg(mode: Mode) -> Registry {
    let mut r = Registry::new(EL);
    r.add_candidate(V, mode, pubkey(&sk(9)));
    r.register_first(V, Role::Vote, 1, pubkey(&sk(1)), 0)
        .unwrap();
    r
}

fn revoke(sign_with: &SigningKey, key: &SigningKey, cosign: bool, height: u64) -> Op {
    let eff = height / EL + 1;
    let msg = revoke_msg(&V, Role::Vote, &pubkey(key), eff);
    Op::Revoke {
        validator: V,
        role: Role::Vote,
        key: pubkey(key),
        current_sig: sign(sign_with, &msg),
        ecdsa_cosign: cosign.then(|| sign(&sk(9), &msg)),
    }
}

fn rotate(old: &SigningKey, new: &SigningKey, height: u64) -> Op {
    let eff = height / EL + 1;
    let msg = rotate_msg(&V, Role::Vote, &pubkey(old), &pubkey(new), eff);
    Op::Rotate {
        validator: V,
        role: Role::Vote,
        old_key: pubkey(old),
        new_key: pubkey(new),
        current_sig: sign(old, &msg),
        ecdsa_cosign: Some(sign(&sk(9), &msg)),
        new_key_proof: sign(new, &msg),
    }
}

fn vote(k: u8) -> Vec<(Addr, Vec<u8>)> {
    vec![(V, pubkey(&sk(k)))]
}

// R-1: the key counts before the effective epoch start and never after it.
#[test]
fn r1_counts_before_and_never_after() {
    let mut r = reg(Mode::Hybrid);
    // revoked at height 1000 (epoch 1): effective at epoch 2 start.
    r.apply(1000, &revoke(&sk(1), &sk(1), true, 1000)).unwrap();
    assert_eq!(r.entries[0].revoked_at, Some(2));
    assert!(
        r.check_qc(1, &vote(1)).is_ok(),
        "still counts in its own epoch"
    );
    for e in 2..10 {
        assert_eq!(
            r.check_qc(e, &vote(1)),
            Err(QcRefuse::RevokedKey),
            "epoch {e}"
        );
        assert!(r.signer_set(Role::Vote, e).is_empty());
    }
}

// R-2: the result does not depend on the order the inputs reach a node.
#[test]
fn r2_order_independent() {
    let a = Input {
        height: 100,
        index: 0,
        op: rotate(&sk(1), &sk(2), 100),
    };
    let b = Input {
        height: 1000,
        index: 3,
        op: revoke(&sk(2), &sk(2), true, 1000),
    };
    // b is for a key that exists only after a is applied.
    let c = Input {
        height: 1000,
        index: 1,
        op: revoke(&sk(2), &sk(2), true, 1000),
    };
    let orders: [[&Input; 3]; 6] = [
        [&a, &b, &c],
        [&a, &c, &b],
        [&b, &a, &c],
        [&b, &c, &a],
        [&c, &a, &b],
        [&c, &b, &a],
    ];
    let mut states = Vec::new();
    for o in orders {
        let mut r = reg(Mode::Hybrid);
        let inputs: Vec<Input> = o.iter().map(|i| (*i).clone()).collect();
        let res = r.apply_all(&inputs);
        states.push((r, res));
    }
    for s in &states[1..] {
        assert_eq!(s.0, states[0].0);
        assert_eq!(s.1, states[0].1);
    }
    // c (index 1) is applied first; b (index 3) then finds the key already revoked.
    assert_eq!(states[0].1[2], Err(Refuse::RevokedRole));
    assert_eq!(states[0].0.entries[1].revoked_at, Some(2));
}

// R-3: the candidate stays in the pool after a revocation.
#[test]
fn r3_candidate_stays() {
    let mut r = reg(Mode::Hybrid);
    r.apply(10, &revoke(&sk(1), &sk(1), true, 10)).unwrap();
    assert!(r.pool.contains(&V));
}

// R-4: the revoked role cannot fall back to first registration, also after resign and re-entry.
#[test]
fn r4_revoked_role_stays_revoked() {
    let mut r = reg(Mode::Hybrid);
    r.apply(10, &revoke(&sk(1), &sk(1), true, 10)).unwrap();
    assert_eq!(
        r.register_first(V, Role::Vote, 1, pubkey(&sk(3)), 5),
        Err(Refuse::RevokedRole)
    );
    r.resign(&V);
    r.add_candidate(V, Mode::Hybrid, pubkey(&sk(9)));
    assert_eq!(
        r.register_first(V, Role::Vote, 1, pubkey(&sk(3)), 9),
        Err(Refuse::RevokedRole)
    );
    // A rotation off the revoked key is refused too.
    assert_eq!(
        r.apply(2000, &rotate(&sk(1), &sk(3), 2000)),
        Err(Refuse::RevokedRole)
    );
    // Another role of the same validator is not affected.
    r.register_first(V, Role::Seal, 1, pubkey(&sk(4)), 9)
        .unwrap();
}

// R-5: a revocation without the current-key signature is refused.
#[test]
fn r5_needs_current_key_sig() {
    let mut r = reg(Mode::Classical);
    let op = revoke(&sk(7), &sk(1), false, 10); // signed by some other key
    assert_eq!(r.apply(10, &op), Err(Refuse::BadCurrentKeySig));
    assert_eq!(r.entries[0].revoked_at, None);
    // A signature over another effective epoch does not carry over.
    let Op::Revoke { current_sig, .. } = revoke(&sk(1), &sk(1), false, 10) else {
        unreachable!()
    };
    let mut op = revoke(&sk(7), &sk(1), false, 10);
    if let Op::Revoke { current_sig: s, .. } = &mut op {
        *s = current_sig;
    }
    assert_eq!(r.apply(2000, &op), Err(Refuse::BadCurrentKeySig));
}

// R-6: while hybrid, the ECDSA co-sign is needed too.
#[test]
fn r6_hybrid_needs_ecdsa_cosign() {
    let mut r = reg(Mode::Hybrid);
    assert_eq!(
        r.apply(10, &revoke(&sk(1), &sk(1), false, 10)),
        Err(Refuse::BadEcdsaCosign)
    );
    let msg = revoke_msg(&V, Role::Vote, &pubkey(&sk(1)), 1);
    let bad = Op::Revoke {
        validator: V,
        role: Role::Vote,
        key: pubkey(&sk(1)),
        current_sig: sign(&sk(1), &msg),
        ecdsa_cosign: Some(sign(&sk(8), &msg)), // not the validator's ECDSA key
    };
    assert_eq!(r.apply(10, &bad), Err(Refuse::BadEcdsaCosign));
    assert_eq!(r.entries[0].revoked_at, None);
    r.apply(10, &revoke(&sk(1), &sk(1), true, 10)).unwrap();
}

// R-7: a revocation needs no new-key proof; a rotation does.
#[test]
fn r7_revoke_needs_no_new_key_proof() {
    let mut r = reg(Mode::Hybrid);
    r.apply(10, &revoke(&sk(1), &sk(1), true, 10)).unwrap();
    let mut r = reg(Mode::Hybrid);
    let Op::Rotate {
        validator,
        role,
        old_key,
        new_key,
        current_sig,
        ecdsa_cosign,
        ..
    } = rotate(&sk(1), &sk(2), 10)
    else {
        unreachable!()
    };
    let op = Op::Rotate {
        validator,
        role,
        old_key,
        new_key,
        current_sig,
        ecdsa_cosign,
        new_key_proof: vec![0; 64],
    };
    assert_eq!(r.apply(10, &op), Err(Refuse::BadNewKeyProof));
}

// R-8: rotation and revocation in one epoch: the second change is refused; the new key counts
// from the next epoch start, the old key stops there.
#[test]
fn r8_rotation_then_revocation() {
    let mut r = reg(Mode::Hybrid);
    r.apply(10, &rotate(&sk(1), &sk(2), 10)).unwrap();
    assert_eq!(
        r.apply(20, &revoke(&sk(2), &sk(2), true, 20)),
        Err(Refuse::SecondChangeInEpoch)
    );
    assert!(r.check_qc(0, &vote(1)).is_ok());
    assert_eq!(r.check_qc(0, &vote(2)), Err(QcRefuse::UnknownKey));
    assert!(r.check_qc(1, &vote(2)).is_ok());
    assert_eq!(r.check_qc(1, &vote(1)), Err(QcRefuse::UnknownKey));
    // In a later epoch the new key can be revoked; the old key stays out.
    r.apply(1000, &revoke(&sk(2), &sk(2), true, 1000)).unwrap();
    assert_eq!(r.check_qc(2, &vote(2)), Err(QcRefuse::RevokedKey));
    assert_eq!(r.check_qc(2, &vote(1)), Err(QcRefuse::UnknownKey));
}

// R-9: resign leaves the entries alone; the pool changes, the revocation record stays.
#[test]
fn r9_resign_keeps_revocation_record() {
    let mut r = reg(Mode::Hybrid);
    r.apply(10, &revoke(&sk(1), &sk(1), true, 10)).unwrap();
    r.resign(&V);
    assert!(!r.pool.contains(&V));
    assert_eq!(r.entries[0].revoked_at, Some(1));
    assert_eq!(r.check_qc(1, &vote(1)), Err(QcRefuse::RevokedKey));
}

// A revocation of a key that is not registered is refused.
#[test]
fn unknown_key_refused() {
    let mut r = reg(Mode::Classical);
    assert_eq!(
        r.apply(10, &revoke(&sk(5), &sk(5), false, 10)),
        Err(Refuse::NoSuchKey)
    );
}

// A retired key cannot authorise a later change.
#[test]
fn retired_key_cannot_change() {
    let mut r = reg(Mode::Hybrid);
    r.apply(10, &rotate(&sk(1), &sk(2), 10)).unwrap();
    assert_eq!(
        r.apply(1000, &rotate(&sk(1), &sk(3), 1000)),
        Err(Refuse::NoSuchKey)
    );
    assert_eq!(
        r.apply(1000, &revoke(&sk(1), &sk(1), true, 1000)),
        Err(Refuse::NoSuchKey)
    );
    assert_eq!(r.signer_set(Role::Vote, 5).len(), 1);
}
