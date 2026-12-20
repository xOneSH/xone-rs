#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! Invariant 32: the V2 leader of a round is `masternodes[round % epoch % len]`, and a round at
//! or below the highest proposal this node signed is never proposed again. `v2_turn` is checked against that
//! rule for any round, epoch, list and signed round (the replay test in `producer_schedule.rs` covers real blocks).

use alloy_primitives::{Address, B256};
use proptest::prelude::*;
use xone_builder::producer::schedule::{self, Skip};
use xone_consensus::{
    unit::{Sealer, UnitError},
    v2::safety::{Intent, Kind},
};
use xone_primitives::Signature;

struct Mined(Address, u64);
impl Sealer for Mined {
    fn address(&self) -> Address {
        self.0
    }
    fn signed_up_to(&self, _: Kind) -> u64 {
        self.1
    }
    fn sign(&mut self, _: Intent) -> Result<Signature, UnitError> {
        unreachable!()
    }
    fn cosign_v1(&mut self, _: u64, _: B256) -> Result<Signature, UnitError> {
        unreachable!()
    }
    fn sign_tx(&mut self, _: &B256) -> Result<Signature, UnitError> {
        unreachable!()
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn v2_turn_follows_the_leader_rule_and_never_repeats_a_round(
        n in 1usize..30,
        epoch in 1u64..2000,
        round in any::<u64>(),
        far in any::<u64>(),
        near in proptest::option::of(-2i64..=2),
        me_ix in 0usize..40,
    ) {
        let list: Vec<Address> = (0..n).map(|i| Address::repeat_byte(i as u8 + 1)).collect();
        let me = if me_ix < n { list[me_ix] } else { Address::repeat_byte(0xee) };
        // half the cases sit on the boundary: the round equals or neighbours the signed one
        let highest = near.map_or(far, |d| round.saturating_add_signed(d));
        let got = schedule::v2_turn(&Mined(me, highest), round, epoch, &list);
        let leader = list[usize::try_from(round % epoch % n as u64).unwrap()];
        let want = if round <= highest {
            Err(Skip::AlreadyMined { round, highest })
        } else if me_ix >= n {
            Err(Skip::NotMasternode)
        } else if leader == me {
            Ok(())
        } else {
            Err(Skip::NotLeader { leader })
        };
        prop_assert_eq!(got, want);
    }
}
