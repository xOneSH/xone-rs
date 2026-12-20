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
use xone_primitives::Durability;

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

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, ..ProptestConfig::default() })]

    /// No new timeout below a voted round, for a record from every source: a raw record whose
    /// `highest_voted_round` is below its signed vote (as an older record may have it), its
    /// encode/decode reload, and its interchange import. A same-round timeout with a new digest
    /// is a new timeout too. The bound is taken from the raw record, not the repaired one.
    #[test]
    fn no_new_timeout_below_a_voted_round(
        raw in (record((0u64..16).boxed()), 0u64..16).prop_map(|(mut r, h)| {
            r.highest_voted_round = h;
            r.seq &= 0xffff; // a document carries seq <= 2^48
            r
        }),
        source in 0u8..3,
        timeouts in proptest::collection::vec((0u64..16, digest()), 1..8),
    ) {
        let g = B256::repeat_byte(0xab);
        let mut rec = match source {
            0 => raw.clone(),
            1 => SafetyRecord::decode(&raw.encode()).expect("own encoding decodes"),
            _ => match import(g, None, &export(g, &raw), None) {
                Ok(r) => r,
                Err(_) => return Ok(()),
            },
        };
        let bound = raw.highest_voted_round.max(raw.signed[0].round);
        for (r, d) in timeouts {
            if let Ok(next) = decide(&rec, &Intent::new(Kind::Timeout, r, d), Durability::Durable) {
                prop_assert!(next == rec || r >= bound, "timeout {r} below voted round {bound}: {rec:?}");
                rec = next;
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, ..ProptestConfig::default() })]

    /// A timeout at a round, then a timeout at the same round with another digest (the gap
    /// moved), is a new timeout: it signs, it raises `seq`, and it keeps the vote bound. A second
    /// digest of any other kind at the same round is still refused.
    #[test]
    fn a_gap_change_signs_a_second_timeout_digest_at_the_same_round(
        start in record((0u64..16).boxed()),
        up in 0u64..8,
        a in digest(),
        step in 1u8..3,
    ) {
        let b = B256::with_last_byte((a[31] + step) % 3);
        let bound = start.highest_voted_round.max(start.signed[0].round);
        let r = bound.max(1) + up;
        let d = Durability::Durable;
        let Ok(t1) = decide(&start, &Intent::new(Kind::Timeout, r, a), d) else { return Ok(()); };
        let t2 = decide(&t1, &Intent::new(Kind::Timeout, r, b), d);
        prop_assert!(t2.is_ok(), "gap change refused: {t1:?} -> {t2:?}");
        let t2 = t2.unwrap();
        prop_assert_eq!(t2.signed[1], Slot { round: r, digest: b });
        prop_assert!(t2.seq >= t1.seq);
        prop_assert!(t2.seq > t1.seq || t1.seq == u64::MAX);
        prop_assert_eq!(t2.highest_voted_round, t1.highest_voted_round);
        // a proposal is not re-signed at the same round with another digest
        if let Ok(p) = decide(&t2, &Intent::new(Kind::Propose, r, a), d) {
            prop_assert!(
                decide(&p, &Intent::new(Kind::Propose, r, b), d).is_err(),
                "second proposal digest at round {r}"
            );
        }
    }

    /// A timeout never raises `highest_voted_round`, so a late proposal for the same round
    /// is still voted, once. Round `r` is above every voted round of the record.
    #[test]
    fn a_late_proposal_is_voted_after_a_timeout_of_the_same_round(
        start in record((0u64..16).boxed()),
        up in 1u64..8,
        t in digest(),
        v in digest(),
        qc in 0u64..32,
    ) {
        let mut start = start;
        start.lock_qc = None;
        start.signed[1] = Slot { round: 0, digest: B256::ZERO };
        start.signed[0].round = start.signed[0].round.min(start.highest_voted_round);
        let r = start.highest_voted_round.max(start.signed[0].round) + up;
        let d = Durability::Durable;
        let t1 = decide(&start, &Intent::new(Kind::Timeout, r, t), d);
        prop_assert!(t1.is_ok(), "{start:?} -> {t1:?}");
        let t1 = t1.unwrap();
        prop_assert_eq!(t1.highest_voted_round, start.highest_voted_round);
        let v1 = decide(&t1, &Intent::vote(r, v, qc, true), d);
        prop_assert!(v1.is_ok(), "late proposal refused after a same-round timeout: {t1:?} -> {v1:?}");
        let v1 = v1.unwrap();
        prop_assert_eq!(v1.highest_voted_round, r);
        let other = B256::with_last_byte(v.0[31].wrapping_add(1));
        prop_assert!(decide(&v1, &Intent::vote(r, other, qc, true), d).is_err());
    }
}

/// One call into the ADR-010 fence: wall time passes, then `credit` runs, or a sighting restarts it.
#[derive(Clone, Debug)]
enum FenceStep {
    Credit {
        dt_ms: u64,
        peers: usize,
        heard_ago_ms: Option<u64>,
    },
    Sighted,
}

fn fence_step() -> impl Strategy<Value = FenceStep> {
    prop_oneof![
        8 => (0u64..9_000, 0usize..6, proptest::option::of(0u64..12_000)).prop_map(
            |(dt_ms, peers, heard_ago_ms)| FenceStep::Credit { dt_ms, peers, heard_ago_ms }
        ),
        1 => Just(FenceStep::Sighted),
    ]
}

/// Length in ms of the union of `[s, e)` intervals clipped to `[lo, hi)`.
fn union_ms(mut iv: Vec<(u64, u64)>, lo: u64, hi: u64) -> u64 {
    iv.sort_unstable();
    let (mut total, mut end) = (0, lo);
    for (s, e) in iv {
        let (s, e) = (s.max(end).max(lo), e.min(hi));
        if e > s {
            total += e - s;
            end = e;
        }
    }
    total
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, ..ProptestConfig::default() })]

    /// The fence counts only wall time with at least `FENCE_MIN_PEERS` peers and gossip no older
    /// than `FENCE_GOSSIP_FRESH`: the seconds credited since the last sighting
    /// never exceed the length of the union of `[heard, heard + fresh]` windows (taken from calls
    /// with enough peers) inside the armed period, `left` falls by exactly that, and a sighting
    /// restarts the full window.
    #[test]
    fn fence_credits_only_peered_fresh_gossip_time(
        quiet in 1u32..40,
        steps in proptest::collection::vec(fence_step(), 1..40),
    ) {
        use std::time::{Duration, Instant};
        use xone_consensus::v2::safety::{Fence, FENCE_GOSSIP_FRESH, FENCE_MIN_PEERS};
        let base = Instant::now() + Duration::from_secs(3600);
        let at = |ms: u64| base + Duration::from_millis(ms);
        let fresh = u64::try_from(FENCE_GOSSIP_FRESH.as_millis()).unwrap();
        let mut f = Fence::start(quiet);
        let (mut now, mut arm, mut credited) = (0u64, None::<u64>, 0u64);
        let mut windows: Vec<(u64, u64)> = Vec::new();
        for s in steps {
            match s {
                FenceStep::Sighted => {
                    f.sighted();
                    (arm, credited) = (None, 0);
                    windows.clear();
                    prop_assert_eq!(f.left(), quiet);
                }
                FenceStep::Credit { dt_ms, peers, heard_ago_ms } => {
                    now += dt_ms;
                    let heard = heard_ago_ms.map(|a| now.saturating_sub(a));
                    arm.get_or_insert(now);
                    if let (Some(h), true) = (heard, peers >= FENCE_MIN_PEERS) {
                        windows.push((h, h + fresh));
                    }
                    let before = f.left();
                    let got = f.credit(at(now), peers, heard.map(at));
                    credited += u64::from(got);
                    prop_assert_eq!(f.left(), quiet.saturating_sub(u32::try_from(credited).unwrap_or(u32::MAX)).min(before));
                    let cap = union_ms(windows.clone(), arm.unwrap(), now) / 1000;
                    prop_assert!(
                        credited <= cap,
                        "credited {}s, only {}s had peers and fresh gossip", credited, cap
                    );
                }
            }
        }
    }
}
