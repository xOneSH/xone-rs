//! Property (signer safety): the anti-equivocation record only moves up.
//!
//! 1. Every transition (`observe_tc`, `observe_qc`, `sight`, an allowed `decide`, `join`) returns
//!    a record that `dominates` the input, at any `seq` including u64::MAX (an old
//!    `seq += 1` wrapped or panicked; since fixed).
//! 2. Importing a document whose signing history is at or above ours is accepted whatever its
//!    network observations (highest TC, highest QC, lock QC) say, or a same-round timeout over a
//!    new digest, and the result dominates ours
//!    (an old import let a lower observation veto it; since fixed).

use alloy_primitives::{Address, B256};
use proptest::prelude::*;
use xone_consensus::v2::interchange::{export, import};
use xone_consensus::v2::safety::{decide, BlockRef, Intent, Kind, SafetyRecord, Slot};
use xone_primitives::Durability;

const ID: Address = Address::repeat_byte(0x11);
const GENESIS: B256 = B256::repeat_byte(0x22);
/// Rounds stay well inside the interchange watermark bound.
const R: u64 = 1 << 40;

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::Vote),
        Just(Kind::Timeout),
        Just(Kind::Propose),
        Just(Kind::SealV1)
    ]
}

fn block_ref() -> impl Strategy<Value = BlockRef> {
    (any::<[u8; 32]>(), 0..R, 0..R).prop_map(|(h, round, number)| BlockRef {
        hash: B256::from(h),
        round,
        number,
    })
}

fn seq() -> impl Strategy<Value = u64> {
    prop_oneof![0..R, (u64::MAX - 4)..=u64::MAX]
}

fn record() -> impl Strategy<Value = SafetyRecord> {
    (
        seq(),
        0..R,
        proptest::array::uniform4((0..R, any::<[u8; 32]>())),
        proptest::option::of(block_ref()),
        block_ref(),
        0..R,
    )
        .prop_map(|(seq, hvr, slots, lock_qc, highest_qc, highest_tc)| {
            let mut r = SafetyRecord::new(ID);
            r.seq = seq;
            r.highest_voted_round = hvr;
            r.signed = slots.map(|(round, d)| Slot {
                round,
                digest: B256::from(d),
            });
            r.lock_qc = lock_qc;
            r.highest_qc = highest_qc;
            r.highest_tc = highest_tc;
            r
        })
}

#[derive(Debug, Clone)]
enum Op {
    Tc(u64),
    Qc(BlockRef, Option<BlockRef>),
    Sight(Kind, u64, B256),
    Decide(Kind, u64, B256, u64, bool),
    Join(Box<SafetyRecord>),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0..R).prop_map(Op::Tc),
        (block_ref(), proptest::option::of(block_ref())).prop_map(|(q, l)| Op::Qc(q, l)),
        (kind(), 0..R, any::<[u8; 32]>()).prop_map(|(k, r, d)| Op::Sight(k, r, B256::from(d))),
        (kind(), 0..R, any::<[u8; 32]>(), 0..R, any::<bool>())
            .prop_map(|(k, r, d, q, e)| Op::Decide(k, r, B256::from(d), q, e)),
        record().prop_map(|r| Op::Join(Box::new(r))),
    ]
}

fn apply(rec: &SafetyRecord, op: &Op) -> SafetyRecord {
    let mut r = rec.clone();
    match op {
        Op::Tc(t) => {
            r.observe_tc(*t);
        }
        Op::Qc(q, l) => {
            r.observe_qc(*q, *l);
        }
        Op::Sight(k, round, d) => {
            r.sight(*k, *round, *d);
        }
        Op::Decide(k, round, d, q, e) => {
            let i = if *k == Kind::Vote {
                Intent::vote(*round, *d, *q, *e)
            } else {
                Intent::new(*k, *round, *d)
            };
            if let Ok(next) = decide(&r, &i, Durability::Durable) {
                r = next;
            }
        }
        Op::Join(o) => r = r.join(o),
    }
    r
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn every_transition_dominates_its_input(start in record(), ops in prop::collection::vec(op(), 1..16)) {
        let mut rec = start;
        for op in &ops {
            let next = apply(&rec, op);
            prop_assert!(next.dominates(&rec), "{:?}\n  {:?}\n->{:?}", op, rec, next);
            rec = next;
        }
    }

    #[test]
    fn a_doc_at_or_above_our_signing_history_imports_whatever_its_observations(
        have in record(),
        raise in proptest::array::uniform4(proptest::option::of((1..R, any::<[u8; 32]>()))),
        lower_tc in any::<bool>(),
        lower_qc in any::<bool>(),
        same_round_timeout in proptest::option::of((any::<[u8; 32]>(), any::<bool>())),
    ) {
        let mut have = have;
        have.seq %= R; // watermark bound applies to documents
        have.signed[1].round = have.signed[1].round.max(1);
        let mut doc = have.clone();
        for (s, up) in doc.signed.iter_mut().zip(raise) {
            if let Some((by, d)) = up {
                *s = Slot { round: s.round + by, digest: B256::from(d) };
            }
        }
        if let Some((d, newer)) = same_round_timeout {
            // the same timeout round signed again over a new digest: merged, not a conflict
            doc.signed[1] = Slot { round: have.signed[1].round, digest: B256::from(d) };
            if newer { doc.seq = have.seq + 1; }
        }
        doc.highest_voted_round = doc.highest_voted_round.max(doc.signed[0].round);
        if lower_tc { doc.highest_tc /= 2; }
        if lower_qc && have.highest_qc.round > 0 {
            // a strictly lower QC is a different observation, not a conflicting one
            doc.highest_qc = BlockRef { hash: B256::repeat_byte(9), round: have.highest_qc.round - 1, number: 1 };
            doc.lock_qc = None;
        }
        let got = import(GENESIS, Some(&have), &export(GENESIS, &doc), None);
        prop_assert!(got.is_ok(), "{:?}", got);
        let got = got.unwrap();
        prop_assert!(got.dominates(&have));
        for i in 0..4 {
            prop_assert!(got.signed[i].round >= doc.signed[i].round);
        }
    }
}
