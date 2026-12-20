//! x100 invariant audit: property searches over the V2 safety record (ADR-010).
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
use alloy_primitives::{Address, B256};
use proptest::prelude::*;
use xone_consensus::v2::interchange;
use xone_consensus::v2::safety::{decide, BlockRef, Intent, Kind, SafetyRecord};
use xone_primitives::Durability;

#[derive(Clone, Debug)]
enum Op {
    Decide(Kind, u64, u8, u64, bool),
    Sight(Kind, u64, u8),
    Qc(u64, Option<u64>),
    Tc(u64),
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::Vote),
        Just(Kind::Timeout),
        Just(Kind::Propose),
        Just(Kind::SealV1)
    ]
}
fn op() -> impl Strategy<Value = Op> {
    let r = 0u64..12;
    prop_oneof![
        4 => (kind(), r.clone(), 0u8..3, r.clone(), any::<bool>())
            .prop_map(|(k, r, d, q, e)| Op::Decide(k, r, d, q, e)),
        1 => (kind(), r.clone(), 0u8..3).prop_map(|(k, r, d)| Op::Sight(k, r, d)),
        1 => (r.clone(), proptest::option::of(r.clone())).prop_map(|(a, b)| Op::Qc(a, b)),
        1 => r.prop_map(Op::Tc),
    ]
}
fn d(n: u8) -> B256 {
    B256::repeat_byte(n + 1)
}
fn br(round: u64) -> BlockRef {
    BlockRef {
        hash: B256::repeat_byte(u8::try_from(round).unwrap_or(u8::MAX)),
        round,
        number: round,
    }
}
fn id() -> Address {
    Address::repeat_byte(0x11)
}
fn intent(k: Kind, r: u64, dg: u8, q: u64, e: bool) -> Intent {
    if k == Kind::Vote {
        Intent::vote(r, d(dg), q, e)
    } else {
        Intent::new(k, r, d(dg))
    }
}
fn run(ops: Vec<Op>) -> SafetyRecord {
    let mut rec = SafetyRecord::new(id());
    for o in ops {
        match o {
            Op::Decide(k, r, dg, q, e) => {
                if let Ok(n) = decide(&rec, &intent(k, r, dg, q, e), Durability::Durable) {
                    rec = n;
                }
            }
            Op::Sight(k, r, dg) => {
                rec.sight(k, r, d(dg));
            }
            Op::Qc(a, b) => {
                rec.observe_qc(br(a), b.map(br));
            }
            Op::Tc(r) => {
                rec.observe_tc(r);
            }
        }
    }
    rec
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 20_000, ..ProptestConfig::default() })]

    /// ADR-010 s.3: every transition only raises; encode/decode is exact; at most one digest
    /// per (vote|propose|seal, round) is ever authorised; no vote below a signed timeout; no
    /// timeout below a signed vote.
    #[test]
    fn record_transitions(ops in proptest::collection::vec(op(), 1..40)) {
        let mut rec = SafetyRecord::new(id());
        let mut signed: Vec<(Kind, u64, B256)> = Vec::new();
        for o in ops {
            let old = rec.clone();
            match o {
                Op::Decide(k, r, dg, q, e) => {
                    if let Ok(n) = decide(&rec, &intent(k, r, dg, q, e), Durability::Durable) {
                        if n == rec { continue; } // retry of a signature already made or sighted
                        if k != Kind::Timeout {
                            prop_assert!(!signed.iter().any(|&(k2, r2, d2)| k2 == k && r2 == r && d2 != d(dg)),
                                "two digests for {k:?} round {r}");
                        }
                        let max = |kk| signed.iter().filter(|s| s.0 == kk).map(|s| s.1).max().unwrap_or(0);
                        if k == Kind::Vote {
                            prop_assert!(r >= max(Kind::Timeout), "vote {r} below signed timeout");
                        }
                        if k == Kind::Timeout {
                            prop_assert!(r >= max(Kind::Vote), "timeout {r} below signed vote");
                        }
                        signed.push((k, r, d(dg)));
                        rec = n;
                    }
                }
                Op::Sight(k, r, dg) => { if rec.sight(k, r, d(dg)) { signed.push((k, r, d(dg))); } }
                Op::Qc(a, b) => { rec.observe_qc(br(a), b.map(br)); }
                Op::Tc(r) => { rec.observe_tc(r); }
            }
            prop_assert!(rec.dominates(&old), "lowered: {old:?} -> {rec:?}");
            prop_assert!(rec.highest_voted_round >= rec.signed[0].round, "hvr below vote slot: {rec:?}");
            prop_assert_eq!(SafetyRecord::decode(&rec.encode()).unwrap(), rec.clone());
        }
    }

    /// Join is "the record that holds everything either holds", seq included.
    #[test]
    fn join_is_upper_bound(a_ops in proptest::collection::vec(op(), 0..20), b_ops in proptest::collection::vec(op(), 0..20)) {
        let (a, b) = (run(a_ops), run(b_ops));
        let j = a.join(&b);
        prop_assert!(j.dominates(&a) && j.dominates(&b), "a={a:?}\nb={b:?}\nj={j:?}");
    }

    /// interchange.rs:4-5: import never lowers the local record, and export -> import is exact.
    #[test]
    fn import_never_lowers(a_ops in proptest::collection::vec(op(), 0..20), b_ops in proptest::collection::vec(op(), 0..20)) {
        let (have, other) = (run(a_ops), run(b_ops));
        let g = B256::repeat_byte(0xab);
        prop_assert_eq!(interchange::import(g, None, &interchange::export(g, &have), None).unwrap(), have.clone());
        if let Ok(n) = interchange::import(g, Some(&have), &interchange::export(g, &other), None) {
            prop_assert!(n.dominates(&have));
        }
    }
}

/// The same-round timeout re-sign must not skip the "no timeout below a voted round" rule.
#[test]
fn timeout_resign_below_own_vote() {
    let mut r = SafetyRecord::new(id());
    for i in [
        Intent::new(Kind::Timeout, 4, d(0)),
        Intent::vote(5, d(0), 0, false),
    ] {
        r = decide(&r, &i, Durability::Durable).unwrap();
    }
    let x = decide(
        &r,
        &Intent::new(Kind::Timeout, 4, d(1)),
        Durability::Durable,
    );
    assert!(
        x.is_err(),
        "fresh timeout digest at round 4 after vote 5: {x:?}"
    );
    // A same-round re-sign at the voted round stays allowed.
    let r = decide(
        &r,
        &Intent::new(Kind::Timeout, 5, d(0)),
        Durability::Durable,
    )
    .unwrap();
    decide(
        &r,
        &Intent::new(Kind::Timeout, 5, d(1)),
        Durability::Durable,
    )
    .unwrap();
}

fn import_json(existing: Option<&SafetyRecord>, hvr: Option<u64>, vote: u64) -> SafetyRecord {
    let g = B256::repeat_byte(0xab);
    let hvr = hvr.map_or(String::new(), |h| format!(r#""highest_voted_round":{h},"#));
    let json = format!(
        r#"{{"metadata":{{"interchange_format_version":"xdc-1","genesis_hash":"{g}"}},
            "data":[{{"identity":"{}",{hvr}"signed_votes":[{{"round":{vote},"signing_root":"{}"}}]}}]}}"#,
        id(),
        d(0)
    );
    let doc = interchange::parse(json.as_bytes()).unwrap();
    interchange::import(g, existing, &doc, None).unwrap()
}

/// A document without `highest_voted_round` but with a vote at 100 still imports, and
/// no timeout below 100 is authorised afterwards.
#[test]
fn imported_doc_lets_timeout_go_below_signed_vote() {
    let rec = import_json(None, None, 100);
    let r = decide(
        &rec,
        &Intent::new(Kind::Timeout, 50, d(1)),
        Durability::Durable,
    );
    assert!(
        r.is_err(),
        "timeout at 50 authorised after a signed vote at 100: {r:?}"
    );
    decide(
        &rec,
        &Intent::new(Kind::Timeout, 100, d(1)),
        Durability::Durable,
    )
    .unwrap();
}

/// The same hole over an existing record (`hvr 10, vote 10`, document `hvr 10, vote 100`).
#[test]
fn import_over_existing_keeps_timeout_above_signed_vote() {
    let have = decide(
        &SafetyRecord::new(id()),
        &Intent::vote(10, d(0), 0, false),
        Durability::Durable,
    )
    .unwrap();
    let rec = import_json(Some(&have), Some(10), 100);
    let r = decide(
        &rec,
        &Intent::new(Kind::Timeout, 50, d(1)),
        Durability::Durable,
    );
    assert!(
        r.is_err(),
        "timeout at 50 after an imported vote at 100: {r:?}"
    );
}

/// A stored record with `hvr 0` and a vote at 10 (written by an older import) is repaired
/// at decode, and `decide` refuses a timeout below the vote even on an unrepaired record.
#[test]
fn decoded_record_keeps_timeout_above_signed_vote() {
    let mut old = SafetyRecord::new(id());
    old.signed[0].round = 10;
    old.signed[0].digest = d(0);
    let rec = SafetyRecord::decode(&old.encode()).unwrap();
    assert_eq!(rec.highest_voted_round, 10, "repaired at load");
    for r in [&old, &rec] {
        let x = decide(r, &Intent::new(Kind::Timeout, 5, d(1)), Durability::Durable);
        assert!(x.is_err(), "timeout at 5 after a stored vote at 10: {x:?}");
    }
}
