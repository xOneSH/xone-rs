#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! Pins for the V1 turn rules of `v1::turn` (cargo-mutants sweep, #2439).

use alloy_primitives::Address;
use xone_consensus::{
    v1::turn::{authorize, check_difficulty, difficulty, hop, in_turn, out_of_turn_wait},
    verify::HeaderError,
};

fn a(n: u8) -> Address {
    Address::repeat_byte(n)
}

fn list() -> Vec<Address> {
    vec![a(1), a(2), a(3), a(4)]
}

#[test]
fn hop_covers_the_three_orderings() {
    assert_eq!(hop(4, 0, 3), 2);
    assert_eq!(hop(4, 3, 0), 0);
    assert_eq!(hop(4, 1, 1), 3);
    assert_eq!(hop(5, 3, 1), 2);
    assert_eq!(hop(5, 1, 3), 1);
}

#[test]
fn in_turn_is_the_next_masternode_and_wraps() {
    let l = list();
    assert!(in_turn(&l, 5, Some(a(1)), a(2)).unwrap());
    assert!(!in_turn(&l, 5, Some(a(1)), a(3)).unwrap());
    assert!(!in_turn(&l, 5, Some(a(1)), a(1)).unwrap());
    assert!(in_turn(&l, 5, Some(a(4)), a(1)).unwrap());
    assert!(!in_turn(&l, 5, Some(a(4)), a(2)).unwrap());
    // a signer outside the list is never in turn
    assert!(!in_turn(&l, 5, Some(a(1)), a(9)).unwrap());
    // a parent creator outside the list: position -1, so the first masternode is in turn
    assert!(in_turn(&l, 5, Some(a(9)), a(1)).unwrap());
    // genesis parent: position -1, whatever creator is given
    assert!(in_turn(&l, 0, None, a(1)).unwrap());
    assert!(!in_turn(&l, 0, None, a(2)).unwrap());
}

#[test]
fn positions_errors() {
    assert!(matches!(
        in_turn(&[], 5, Some(a(1)), a(1)),
        Err(HeaderError::MissingMasternodes)
    ));
    assert!(matches!(
        in_turn(&list(), 5, None, a(1)),
        Err(HeaderError::MissingParentCreator)
    ));
}

#[test]
fn difficulty_is_len_minus_hop() {
    let l = list();
    assert_eq!(difficulty(&l, 5, Some(a(1)), a(2)).unwrap(), 4);
    assert_eq!(difficulty(&l, 5, Some(a(1)), a(3)).unwrap(), 3);
    assert_eq!(difficulty(&l, 5, Some(a(1)), a(4)).unwrap(), 2);
    assert_eq!(difficulty(&l, 5, Some(a(1)), a(1)).unwrap(), 1);
    assert_eq!(difficulty(&l, 5, Some(a(4)), a(1)).unwrap(), 4);
    assert_eq!(difficulty(&l, 5, Some(a(3)), a(1)).unwrap(), 3);
}

#[test]
fn check_difficulty_compares() {
    assert!(check_difficulty(3, 3).is_ok());
    assert!(matches!(
        check_difficulty(3, 4),
        Err(HeaderError::InvalidDifficulty { have: 3, want: 4 })
    ));
}

#[test]
fn out_of_turn_wait_is_ten_per_hop_and_twenty_from_the_checkpoint() {
    // epoch 900, parent 890: 10 blocks to the checkpoint
    assert_eq!(out_of_turn_wait(3, 890, 900).unwrap(), 30);
    assert_eq!(out_of_turn_wait(9, 890, 900).unwrap(), 90);
    assert_eq!(out_of_turn_wait(10, 890, 900).unwrap(), 200);
    assert_eq!(out_of_turn_wait(11, 890, 900).unwrap(), 220);
    assert_eq!(out_of_turn_wait(0, 890, 900).unwrap(), 0);
    // parent on a checkpoint: a whole epoch to the next one
    assert_eq!(out_of_turn_wait(2, 900, 900).unwrap(), 20);
    assert_eq!(out_of_turn_wait(1, 1, 900).unwrap(), 10);
    assert!(matches!(
        out_of_turn_wait(1, 5, 0),
        Err(HeaderError::ZeroEpoch)
    ));
}

#[test]
fn authorize_rules() {
    let l = list();
    let signers = [a(1)];
    // unknown creator
    assert!(matches!(
        authorize(a(9), &signers, &l, None, 5, 900),
        Err(HeaderError::Unauthorized(_))
    ));
    // in signers only, or in masternodes only: allowed
    assert!(authorize(a(1), &signers, &[], None, 5, 900).is_ok());
    assert!(authorize(a(2), &[], &l, None, 5, 900).is_ok());
    // same creator as the parent, outside a checkpoint, more than one masternode
    assert!(matches!(
        authorize(a(2), &[], &l, Some(a(2)), 5, 900),
        Err(HeaderError::Unauthorized(_))
    ));
    // checkpoint: allowed
    assert!(authorize(a(2), &[], &l, Some(a(2)), 900, 900).is_ok());
    // a single masternode may follow itself
    assert!(authorize(a(2), &[], &[a(2)], Some(a(2)), 5, 900).is_ok());
    // two masternodes: the repeat rule applies
    assert!(authorize(a(2), &[], &[a(2), a(3)], Some(a(2)), 5, 900).is_err());
    assert!(matches!(
        authorize(a(2), &[], &l, None, 5, 0),
        Err(HeaderError::ZeroEpoch)
    ));
}
