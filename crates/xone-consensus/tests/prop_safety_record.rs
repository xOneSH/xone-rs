//! Property group P4: the signer safety record is monotone.
//! Every transition dominates its input (seq included, no wrap), import never lowers signing
//! history and never vetoes a lower observation, and `decide` authorises at most one digest per
//! (kind, round) except a re-signed timeout. Decode and import repair a record with
//! `highest_voted_round` below its signed vote, so generated records keep that invariant.

use alloy_primitives::{Address, B256};
use proptest::prelude::*;
use std::collections::HashMap;
use xone_consensus::v2::interchange::{export, import};
use xone_consensus::v2::safety::{decide, BlockRef, Intent, Kind, SafetyRecord, Slot};
use xone_db::Durability;

const ID: Address = Address::repeat_byte(0x11);

/// Small rounds collide often; full-range rounds reach the `u64::MAX` edge.
fn round() -> BoxedStrategy<u64> {
    prop_oneof![3 => 0u64..8, 1 => any::<u64>(), 1 => (u64::MAX - 4)..=u64::MAX].boxed()
}

fn digest() -> impl Strategy<Value = B256> {
    (0u8..3).prop_map(B256::with_last_byte)
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::Vote),
        Just(Kind::Timeout),
        Just(Kind::Propose),
        Just(Kind::SealV1)
    ]
}

fn block_ref(r: BoxedStrategy<u64>) -> impl Strategy<Value = BlockRef> {
    (digest(), r.clone(), r).prop_map(|(hash, round, number)| BlockRef {
        hash,
        round,
        number,
    })
}

/// A record from any source: seq near 0 or near `u64::MAX`, rounds from `r`, never a voted round
/// below its signed vote (decode repairs that, so it would not round-trip).
fn record(r: BoxedStrategy<u64>) -> impl Strategy<Value = SafetyRecord> {
    let slot = (r.clone(), digest())
        .prop_map(|(round, digest)| Slot { round, digest })
        .boxed();
    (
        prop_oneof![0u64..4, (u64::MAX - 3)..=u64::MAX],
        r.clone(),
        [slot.clone(), slot.clone(), slot.clone(), slot],
        proptest::option::of(block_ref(r.clone())),
        block_ref(r.clone()),
        r,
    )
        .prop_map(
            |(seq, highest_voted_round, signed, lock_qc, highest_qc, highest_tc)| SafetyRecord {
                identity: ID,
                seq,
                highest_voted_round: highest_voted_round.max(signed[0].round),
                signed,
                lock_qc,
                highest_qc,
                highest_tc,
            },
        )
}

#[derive(Clone, Debug)]
enum Op {
    Decide(Kind, u64, B256, u64, bool),
    Sight(Kind, u64, B256),
    Qc(BlockRef, Option<BlockRef>),
    Tc(u64),
    Join(Box<SafetyRecord>),
    /// Encode then decode (the on-disk and backup-restore path).
    Reload,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (kind(), round(), digest(), round(), any::<bool>())
            .prop_map(|(k, r, d, q, e)| Op::Decide(k, r, d, q, e)),
        2 => (kind(), round(), digest()).prop_map(|(k, r, d)| Op::Sight(k, r, d)),
        1 => (block_ref(round()), proptest::option::of(block_ref(round())))
            .prop_map(|(q, l)| Op::Qc(q, l)),
        1 => round().prop_map(Op::Tc),
        1 => record(round()).prop_map(|r| Op::Join(Box::new(r))),
        1 => Just(Op::Reload),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, ..ProptestConfig::default() })]

    #[test]
    fn every_transition_dominates_and_one_digest_per_kind_round(
        start in record(round()),
        ops in proptest::collection::vec(op(), 1..24),
    ) {
        let mut rec = start;
        let mut signed: HashMap<(u8, u64), B256> = HashMap::new();
        for op in ops {
            let before = rec.clone();
            match op {
                Op::Decide(k, r, d, q, e) => {
                    let i = if k == Kind::Vote { Intent::vote(r, d, q, e) } else { Intent::new(k, r, d) };
                    if let Ok(next) = decide(&rec, &i, Durability::Durable) {
                        #[allow(clippy::as_conversions)] // fieldless enum discriminant
                        let key = (k as u8, r);
                        if let Some(prev) = signed.insert(key, d) {
                            prop_assert!(prev == d || k == Kind::Timeout, "second {k:?} digest at round {r}");
                        }
                        rec = next;
                    }
                }
                Op::Sight(k, r, d) => { rec.sight(k, r, d); }
                Op::Qc(q, l) => { rec.observe_qc(q, l); }
                Op::Tc(r) => { rec.observe_tc(r); }
                Op::Join(o) => {
                    let j = rec.join(&o);
                    // Every field of `o` but seq: a join that adds nothing keeps `self.seq`
                    // even when `o.seq` is higher (seq is a write count, not a clock).
                    let o_fields = SafetyRecord { seq: j.seq, ..*o };
                    prop_assert!(j.dominates(&o_fields), "join lowers the other record");
                    rec = j;
                }
                Op::Reload => {
                    rec = SafetyRecord::decode(&rec.encode()).expect("own encoding decodes");
                    prop_assert_eq!(&rec, &before);
                }
            }
            prop_assert!(rec.dominates(&before), "{before:?} -> {rec:?}");
        }
    }

    /// Import keeps everything the local record holds, and a document that only lowers the
    /// network observations (TC, QC, lock) is accepted, not vetoed.
    #[test]
    fn import_never_lowers_and_never_vetoes_lower_observations(
        have in record((0u64..64).boxed()),
        other in record((0u64..64).boxed()),
        tc in 0u64..64,
        qc in 0u64..64,
    ) {
        let g = B256::repeat_byte(0xab);
        if let Ok(got) = import(g, Some(&have), &export(g, &other), None) {
            prop_assert!(got.dominates(&have), "{have:?} -> {got:?}");
        }
        let mut have = have;
        have.seq &= 0xffff; // a document carries seq <= 2^48
        let mut lower = have.clone();
        lower.highest_tc = tc.min(have.highest_tc);
        if qc < have.highest_qc.round {
            lower.highest_qc.round = qc;
        }
        lower.lock_qc = None;
        let got = import(g, Some(&have), &export(g, &lower), None);
        prop_assert_eq!(got, Ok(have));
    }
}
