#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! #443, ADR-011: an account deleted and created again in one block, over three blocks. The provider's
//! root after each block equals the root of a state built from the live accounts alone, the flat table
//! holds no slot of an old incarnation, a side view over the head diff reads none either, and unwinding
//! restores every earlier block's root and slots.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256, U256};
use xone_state::{
    trie::flat_root, Account, FlatRead, FlatWrite, MemFlat, StateDiff, StateProvider, StateRead,
};

const A: Address = Address::repeat_byte(0xa1);
const B: Address = Address::repeat_byte(0xb2);

fn s(i: u8) -> B256 {
    B256::with_last_byte(i)
}

fn acc(nonce: u64) -> Account {
    Account {
        nonce,
        ..Account::default()
    }
}

/// The state a block leaves, built from scratch: the reference for the provider's root.
fn fresh(accounts: &[(Address, Account)], slots: &[(Address, u8, u64)]) -> B256 {
    let mut f = MemFlat::default();
    for (a, x) in accounts {
        f.set_hashed_account(keccak256(a), Some(x.clone()));
    }
    for (a, k, v) in slots {
        f.set_hashed_slot(keccak256(a), keccak256(s(*k)), U256::from(*v));
    }
    flat_root(&f)
}

fn diff(
    accounts: &[(Address, Option<Account>)],
    slots: &[(Address, u8, u64)],
    wiped: &[Address],
) -> StateDiff {
    StateDiff {
        accounts: accounts.iter().cloned().collect(),
        storage: slots
            .iter()
            .map(|(a, k, v)| ((*a, s(*k)), U256::from(*v)))
            .collect::<BTreeMap<_, _>>(),
        wiped: wiped.iter().copied().collect(),
    }
}

#[test]
fn an_account_recreated_in_two_blocks_keeps_nothing_of_its_old_incarnations() {
    let mut p = StateProvider::new(MemFlat::default(), 0, B256::ZERO, 16);
    let h = |n: u8| B256::repeat_byte(n);
    // block 1: A with three slots, B with one
    let d1 = diff(
        &[(A, Some(acc(1))), (B, Some(acc(1)))],
        &[(A, 1, 11), (A, 2, 22), (A, 3, 33), (B, 1, 5)],
        &[],
    );
    // block 2: A deleted and created again (nonce 1), it writes slot 2 and a new slot 4
    let d2 = diff(&[(A, Some(acc(1)))], &[(A, 2, 99), (A, 4, 44)], &[A]);
    // block 3: A again, writing only slot 5
    let d3 = diff(&[(A, Some(acc(2)))], &[(A, 5, 55)], &[A]);
    let roots = [
        fresh(&[], &[]),
        fresh(
            &[(A, acc(1)), (B, acc(1))],
            &[(A, 1, 11), (A, 2, 22), (A, 3, 33), (B, 1, 5)],
        ),
        fresh(
            &[(A, acc(1)), (B, acc(1))],
            &[(A, 2, 99), (A, 4, 44), (B, 1, 5)],
        ),
        fresh(&[(A, acc(2)), (B, acc(1))], &[(A, 5, 55), (B, 1, 5)]),
    ];
    let mut parent = B256::ZERO;
    for (i, d) in [&d1, &d2, &d3].into_iter().enumerate() {
        let n = u8::try_from(i + 1).unwrap();
        // the root the diff would give, before it is written
        assert_eq!(
            p.at(parent).unwrap().root_with(d).unwrap(),
            roots[i + 1],
            "block {n}, root_with"
        );
        p.commit_block(h(n), parent, d).unwrap();
        parent = h(n);
        assert_eq!(p.root(), roots[i + 1], "block {n}, provider root");
        assert_eq!(flat_root(p.flat()), roots[i + 1], "block {n}, flat root");
    }
    // the flat table: no slot of an old incarnation
    fn at(p: &StateProvider<MemFlat>, a: Address, k: u8) -> U256 {
        p.flat().hashed_storage(keccak256(a), keccak256(s(k)))
    }
    for k in [1, 2, 3, 4] {
        assert_eq!(
            at(&p, A, k),
            U256::ZERO,
            "slot {k} of the first two incarnations"
        );
    }
    assert_eq!(at(&p, A, 5), U256::from(55u64));
    assert_eq!(
        at(&p, B, 1),
        U256::from(5u64),
        "an untouched account keeps its slot"
    );

    // a side view over a diff that recreates A reads none of the head's slots
    let d4 = diff(&[(A, Some(acc(3)))], &[(A, 6, 66)], &[A]);
    let side = B256::repeat_byte(9);
    p.insert_side(side, parent, d4).unwrap();
    let v = p.at(side).unwrap();
    assert_eq!(v.storage(A, s(5)), U256::ZERO);
    assert_eq!(v.storage(A, s(6)), U256::from(66u64));
    assert_eq!(v.storage(B, s(1)), U256::from(5u64));

    // unwind block by block: every earlier root and slot is back
    for n in (0..3u64).rev() {
        p.unwind_to(n).unwrap();
        assert_eq!(
            p.root(),
            roots[usize::try_from(n).unwrap()],
            "after unwind to {n}"
        );
        assert_eq!(flat_root(p.flat()), roots[usize::try_from(n).unwrap()]);
    }
    assert_eq!(at(&p, A, 1), U256::ZERO);
    assert_eq!(p.flat().hashed_account(keccak256(A)), None);
}
