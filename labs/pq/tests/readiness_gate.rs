#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! Vectors V-R1..V-R4 of the proposed PQ readiness gate, plus the exact-minimum boundary and a
//! determinism check. Lab model only; the node does not implement the gate.

#[allow(dead_code)]
#[path = "../src/readiness_gate.rs"]
mod readiness_gate;

use alloy_primitives::Address;
use readiness_gate::*;
use xone_consensus::v2::masternodes::calc;

const ML_DSA_65: u16 = 0x0002;

fn addr(n: u8) -> Address {
    Address::repeat_byte(n)
}

fn pool(n: u8) -> Vec<Address> {
    (1..=n).map(addr).collect()
}

fn reg(from: u64) -> Registration {
    Registration {
        alg: ML_DSA_65,
        valid_from_epoch: from,
    }
}

fn registry(members: &[u8], from: u64) -> Registry {
    members.iter().map(|&n| (addr(n), reg(from))).collect()
}

/// V-R1: all registered, the set equals today's calc.
#[test]
fn v_r1_all_registered_equals_today() {
    let p = pool(6);
    let pen = [addr(3)];
    let r = registry(&[1, 2, 3, 4, 5, 6], 0);
    match evaluate(&p, &r, 10, 6, &pen, 5, &MinRule::default()) {
        Outcome::Hybrid { set, dropped } => {
            assert_eq!(set, calc(&p, &pen, 5));
            assert!(dropped.is_empty());
        }
        o => panic!("{o:?}"),
    }
}

/// V-R2: two unregistered are left out and not penalised.
#[test]
fn v_r2_unregistered_dropped_not_penalised() {
    let p = pool(6);
    let r = registry(&[1, 2, 4, 5], 0);
    let pen: [Address; 0] = [];
    match evaluate(&p, &r, 10, 6, &pen, 6, &MinRule::default()) {
        Outcome::Hybrid { set, dropped } => {
            assert_eq!(set, vec![addr(1), addr(2), addr(4), addr(5)]);
            assert_eq!(dropped, vec![addr(3), addr(6)]);
            // The penalty list is an input and is not extended: calc over the filtered pool
            // with the same (empty) penalties gives the set.
            assert_eq!(set, calc(&[addr(1), addr(2), addr(4), addr(5)], &pen, 6));
        }
        o => panic!("{o:?}"),
    }
}

/// V-R3: below the minimum, deferred with today's set, and the check repeats at the next switch.
#[test]
fn v_r3_below_minimum_defers_and_repeats() {
    let p = pool(9);
    let r = registry(&[1, 2, 3, 4, 5], 0); // 5 < ceil(2/3 x 9) = 6
    let pen = [addr(9)];
    let rule = MinRule::default();
    for epoch in [10, 11] {
        match evaluate(&p, &r, epoch, 9, &pen, 9, &rule) {
            Outcome::Deferred {
                registered,
                required,
                fallback,
            } => {
                assert_eq!((registered, required), (5, 6));
                assert_eq!(fallback, calc(&p, &pen, 9));
            }
            o => panic!("{o:?}"),
        }
    }
    // The next switch with enough registered members starts hybrid.
    let r = registry(&[1, 2, 3, 4, 5, 6], 0);
    assert!(matches!(
        evaluate(&p, &r, 12, 9, &pen, 9, &rule),
        Outcome::Hybrid { .. }
    ));
}

/// V-R4: a member registers later and rejoins from the next switch.
#[test]
fn v_r4_late_registration_rejoins_next_switch() {
    let p = pool(5);
    let mut r = registry(&[1, 2, 3, 4], 0);
    let rule = MinRule::default();
    let set_at = |r: &Registry, epoch| match evaluate(&p, r, epoch, 5, &[], 5, &rule) {
        Outcome::Hybrid { set, .. } => set,
        o => panic!("{o:?}"),
    };
    assert_eq!(set_at(&r, 10), vec![addr(1), addr(2), addr(3), addr(4)]);
    // Registered during epoch 10, valid from epoch 11.
    r.insert(addr(5), reg(11));
    assert_eq!(set_at(&r, 10), vec![addr(1), addr(2), addr(3), addr(4)]);
    assert_eq!(set_at(&r, 11), p);
}

/// Exact minimum: required is enough, one less defers. Also the rule values.
#[test]
fn boundary_exact_minimum() {
    let rule = MinRule::default();
    assert_eq!(rule.required(0), 4);
    assert_eq!(rule.required(6), 4);
    assert_eq!(rule.required(7), 5); // ceil(14/3)
    assert_eq!(rule.required(9), 6);
    let p = pool(9);
    let at = |n: u8| {
        evaluate(
            &p,
            &registry(&(1..=n).collect::<Vec<_>>(), 0),
            5,
            9,
            &[],
            9,
            &rule,
        )
    };
    assert!(matches!(at(6), Outcome::Hybrid { .. }));
    assert!(matches!(at(5), Outcome::Deferred { .. }));
}

/// Registered members count before penalties and before the max cut.
#[test]
fn registered_counted_before_penalties_and_max() {
    let p = pool(6);
    let r = registry(&[1, 2, 3, 4], 0);
    let pen = [addr(1), addr(2), addr(3)];
    match evaluate(&p, &r, 5, 6, &pen, 2, &MinRule::default()) {
        Outcome::Hybrid { set, .. } => assert_eq!(set, vec![addr(4)]),
        o => panic!("{o:?}"),
    }
}

/// The same inputs give the same outcome and the same text, whatever the registry insert order.
#[test]
fn determinism() {
    let p = pool(8);
    let fwd = registry(&[1, 2, 3, 4, 5, 6], 3);
    let mut rev = Registry::new();
    for n in [6u8, 5, 4, 3, 2, 1] {
        rev.insert(addr(n), reg(3));
    }
    let rule = MinRule::default();
    let a = evaluate(&p, &fwd, 4, 8, &[addr(2)], 8, &rule);
    assert_eq!(a, evaluate(&p, &rev, 4, 8, &[addr(2)], 8, &rule));
    assert_eq!(a, evaluate(&p, &fwd, 4, 8, &[addr(2)], 8, &rule));
    assert_eq!(
        render_status(&p, &fwd, 4, 8, &rule),
        render_status(&p, &rev, 4, 8, &rule)
    );
}

#[test]
fn status_table_text() {
    let p = pool(5);
    let mut r = registry(&[1, 2, 3, 4], 12);
    r.remove(&addr(3));
    let t = render_status(&p, &r, 12, 5, &MinRule::default());
    assert!(t.contains("0x0101010101010101010101010101010101010101  yes         0x0002  12"));
    assert!(t.contains("0x0303030303030303030303030303030303030303  no          -       -"));
    assert!(t.ends_with("minimum: 4 needed (proposed, owner to pick), 3 registered -> hybrid deferred, check repeats at epoch 13\n"));
}
