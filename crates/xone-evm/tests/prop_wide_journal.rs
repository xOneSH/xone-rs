#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! Invariant 26: a credit that takes a wide balance above the legal bound (2^264-1) is never
//! wrapped. The journal sets `fault` and leaves the true balance as it was; below the bound the credit is
//! exact and sets no fault. The start sits within `2^64` of the bound so both sides are searched.

use alloy_primitives::{Address, U256};
use proptest::prelude::*;
use revm::{context_interface::journaled_state::JournalTr, database::EmptyDB};
use xone_evm::journal::WideJournal;
use xone_primitives::{WideBalance, WideBalanceError};

/// `2^264 - 1 - gap` for `gap < 2^64`.
fn near_bound(gap: u64) -> WideBalance {
    let mut b = vec![0xff_u8; 33];
    b[25..].copy_from_slice(&(u64::MAX - gap).to_be_bytes());
    WideBalance::from_be_bytes(&b)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn a_credit_above_the_legal_bound_faults_and_never_wraps(gap in any::<u64>(), credit in any::<u64>()) {
        let a = Address::repeat_byte(7);
        let start = near_bound(gap);
        let mut j = WideJournal::new(EmptyDB::default());
        j.load_account(a).unwrap();
        j.side.insert(a, start.clone());
        j.balance_incr(a, U256::from(credit)).unwrap();
        let after = j.true_balance(a).unwrap();
        if credit <= gap {
            prop_assert!(j.fault.is_none());
            prop_assert_eq!(after, start.checked_add(U256::from(credit)).unwrap());
        } else {
            prop_assert_eq!(j.fault, Some(WideBalanceError::AboveBound));
            prop_assert_eq!(after, start);
        }
    }
}
