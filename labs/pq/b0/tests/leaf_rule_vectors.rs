//! The shared leaf-rule vectors (`spec/pq/vectors/leaf_rule.tsv`) against this crate's rule.
//! Every lab check of the leaf rule reads that one file, so two copies of the rule cannot drift.
//! Needs only the library: no candidate key is built.

use pq_lab_b0::*;
use std::path::PathBuf;

const ROWS: usize = 84;

struct Row {
    line: usize,
    round: u64,
    r_f: u64,
    slot: u64,
    expected: Result<u32, String>,
}

fn rows() -> Vec<Row> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../spec/pq/vectors/leaf_rule.tsv");
    let text = std::fs::read_to_string(&path).expect("leaf_rule.tsv");
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.starts_with('#') && !l.is_empty())
        .map(|(i, l)| {
            let c: Vec<&str> = l.split('\t').collect();
            assert_eq!(c.len(), 4, "line {}: four columns", i + 1);
            let num = |s: &str| s.parse::<u64>().expect("number");
            Row {
                line: i + 1,
                round: num(c[0]),
                r_f: num(c[1]),
                slot: num(c[2]),
                expected: match c[3].strip_prefix("reject:") {
                    Some(why) => Err(why.to_string()),
                    None => Ok(u32::try_from(num(c[3])).expect("leaf fits u32")),
                },
            }
        })
        .collect()
}

fn rule(r_f: u64) -> LeafRule {
    LeafRule { r_f, ..RULE3 }
}

#[test]
fn every_row_matches_the_rule() {
    let rows = rows();
    assert_eq!(rows.len(), ROWS, "the file must hold exactly {ROWS} rows");
    for r in &rows {
        let got = rule(r.r_f)
            .leaf_for_slot(r.round, r.slot)
            .map_err(|e| format!("{e:?}"));
        assert_eq!(
            got, r.expected,
            "line {}: round {} r_f {} slot {}",
            r.line, r.round, r.r_f, r.slot
        );
    }
}

#[test]
fn the_file_covers_every_reason_and_every_slot() {
    let rows = rows();
    for why in ["BeforeOrigin", "UnassignedSlot", "Overflow", "PastLastLeaf"] {
        assert!(
            rows.iter().any(|r| r.expected == Err(why.to_string())),
            "no row rejects with {why}"
        );
    }
    for slot in 0..3 {
        assert!(
            rows.iter().any(|r| r.slot == slot && r.expected.is_ok()),
            "no accepted row for slot {slot}"
        );
    }
    assert!(
        rows.iter().any(|r| r.expected == Ok(u32::MAX)),
        "the last leaf of the tree is not covered"
    );
}

/// The slot (0 vote, 1 timeout, 2 seal) and the trailer code (1, 2, 3) are different numbers.
/// The map from kind to slot is pinned here. Feeding the code where a slot is expected gives
/// another leaf (code 1 the timeout leaf for a vote, code 2 the seal leaf for a timeout) or is
/// refused (code 3), and so differs from the right leaf for every kind: a caller that swaps them
/// fails here and on the vectors.
#[test]
fn trailer_code_is_not_a_slot() {
    let expected_slot = |kind: Kind| match kind {
        Kind::Vote => 0,
        Kind::Timeout => 1,
        Kind::Seal => 2,
        Kind::Pop => unreachable!("not a consensus kind"),
    };
    let rule = RULE3;
    for kind in Kind::ALL {
        let slot = rule.slot(kind, 0);
        assert_eq!(slot, expected_slot(kind), "{kind:?}: slot map");
        for gap in [1, 450, 451, 900, 1350] {
            assert_eq!(
                rule.slot(kind, gap),
                slot,
                "{kind:?}: slot depends on gap {gap}"
            );
        }
        assert_ne!(u64::from(kind.code()), slot, "{kind:?}: code equals slot");
        for round in R_F..R_F + 50 {
            let right = rule.leaf_for_slot(round, slot);
            let swapped = rule.leaf_for_slot(round, u64::from(kind.code()));
            assert!(right.is_ok(), "{kind:?} round {round}");
            assert_ne!(swapped, right, "{kind:?} round {round}: code taken as slot");
        }
    }
    assert_eq!(
        rule.leaf_for_slot(R_F, u64::from(Kind::Seal.code())),
        Err(LeafError::UnassignedSlot),
        "code 3 as a slot is refused"
    );
    // The open stride-4 rule keeps the same slot for a vote (0) and puts the seal at 3; its
    // timeout slot (1 or 2) is checked with the gap vectors.
    assert_eq!(RULE4.slot(Kind::Vote, 0), 0);
    assert_eq!(RULE4.slot(Kind::Seal, 0), 3);
    assert!([1, 2].contains(&RULE4.slot(Kind::Timeout, 0)));
}

/// At stride 4 the slot add is the last checked step that can overflow. For
/// `d = (u64::MAX - 3) / 4` the multiply gives `u64::MAX - 3`, the add-one gives `u64::MAX - 2`,
/// and slot 3 would pass `u64::MAX`. A wrapping add sends it to leaf 0, the proof-of-possession
/// leaf, which the `u32` cast accepts. It must be refused, and no slot may give leaf 0.
#[test]
fn stride_4_slot_add_never_wraps_to_leaf_0() {
    let d = (u64::MAX - 3) / 4;
    let round = RULE4.r_f + d;
    for slot in 0..RULE4.stride {
        let got = RULE4.leaf_for_slot(round, slot);
        assert_ne!(got, Ok(0), "slot {slot}: leaf 0 is the proof of possession");
        let want = if slot < 3 {
            Err(LeafError::PastLastLeaf)
        } else {
            Err(LeafError::Overflow)
        };
        assert_eq!(got, want, "slot {slot} at d = {d}");
    }
    // One round earlier the slot add still fits and the leaf is past the last one, not wrapped.
    assert_eq!(
        RULE4.leaf_for_slot(round - 1, 3),
        Err(LeafError::PastLastLeaf)
    );
}
