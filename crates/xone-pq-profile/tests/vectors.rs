//! The node's typed message and leaf rule against the lab's known-answer files. The lab files
//! are read in place, so the node code and the lab cannot drift.

use std::path::PathBuf;
use xone_pq_profile::msg::{Intent, Kind, LeafError, LeafRule};

const TYPED_MESSAGE: &str = "labs/pq/b0/testdata/typed_message.tsv";
const LEAF_RULE: &str = "spec/pq/vectors/leaf_rule.tsv";

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The lab's `base_intent`: chain `0x007a69b0`, genesis `0x11..`, fork `0xb0b00001`, profile 1,
/// 900-block epochs with the default lab chain at round 1791 (epoch 1, gap block 0), key-set
/// version 1, key-set hash `0x22..`, payload `0x33..` (zero for a timeout).
fn lab_intent(kind: Kind) -> Intent {
    Intent {
        kind,
        chain_id: 0x007a_69b0,
        genesis: [0x11; 32],
        fork_id: 0xb0b0_0001,
        profile_id: 1,
        round: 1791,
        epoch: 1,
        gap: 0,
        keyset_version: 1,
        keyset_hash: [0x22; 32],
        payload: if kind == Kind::Timeout {
            [0; 32]
        } else {
            [0x33; 32]
        },
    }
}

fn row_intent(name: &str) -> Option<Intent> {
    let vote = lab_intent(Kind::Vote);
    Some(match name {
        "Vote-r1001" => vote,
        "Timeout-r1001" => lab_intent(Kind::Timeout),
        "Seal-r1001" => lab_intent(Kind::Seal),
        "Vote-chain+1" => Intent {
            chain_id: vote.chain_id + 1,
            ..vote
        },
        "Vote-genesis^1" => Intent {
            genesis: [0x10; 32],
            ..vote
        },
        "Vote-fork+1" => Intent {
            fork_id: vote.fork_id + 1,
            ..vote
        },
        _ => return None,
    })
}

#[test]
fn typed_message_vectors_match_shared_file() {
    let text = read(TYPED_MESSAGE);
    let mut seen = 0;
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (name, want) = line.split_once('\t').expect("name and hex");
        // a row whose inputs this test does not know is the lab's alone
        let Some(intent) = row_intent(name) else {
            continue;
        };
        assert_eq!(hex(&intent.msg36()), want, "row {name}");
        seen += 1;
    }
    assert_eq!(seen, 6, "the six rows of the lab file on this base");
}

#[test]
fn leaf_rule_vectors_match_shared_file() {
    let text = read(LEAF_RULE);
    let mut rows = 0;
    for (i, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
    {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 4, "line {}: four columns", i + 1);
        let num = |s: &str| s.parse::<u64>().expect("number");
        let (round, origin_round, slot) = (num(c[0]), num(c[1]), num(c[2]));
        let rule = LeafRule {
            origin_round,
            stride: 3,
            epoch_len: 900,
            gap_len: 450,
        };
        let got = rule.leaf_for_slot(round, slot);
        let want = match c[3].strip_prefix("reject:") {
            Some("BeforeOrigin") => Err(LeafError::BeforeOrigin),
            Some("UnassignedSlot") => Err(LeafError::UnassignedSlot),
            Some("Overflow") => Err(LeafError::Overflow),
            Some("PastLastLeaf") => Err(LeafError::PastLastLeaf),
            Some(other) => panic!("line {}: unknown reason {other}", i + 1),
            None => Ok(u32::try_from(num(c[3])).expect("leaf fits u32")),
        };
        assert_eq!(
            got,
            want,
            "line {}: round {round} origin {origin_round} slot {slot}",
            i + 1
        );
        rows += 1;
    }
    assert_eq!(rows, 84, "the file holds 84 rows");
}

/// The slot of a kind (0, 1, 2) is not its trailer code (1, 2, 3).
#[test]
fn slot_is_not_the_trailer_code() {
    let rule = LeafRule {
        origin_round: 1790,
        stride: 3,
        epoch_len: 900,
        gap_len: 450,
    };
    for (kind, slot) in [(Kind::Vote, 0), (Kind::Timeout, 1), (Kind::Seal, 2)] {
        assert_eq!(rule.slot(kind, 0), slot, "{kind:?}");
        assert_eq!(u64::from(kind.code()), slot + 1);
    }
    // stride 4: seal is slot 3, and the timeout slot follows the parity of the gap index
    let r4 = LeafRule { stride: 4, ..rule };
    assert_eq!(r4.slot(Kind::Seal, 0), 3);
    assert_eq!(
        (r4.slot(Kind::Timeout, 0), r4.slot(Kind::Timeout, 450)),
        (1, 2)
    );
    assert!(
        r4.slot(Kind::Timeout, u64::MAX) <= 2,
        "no overflow on any gap"
    );
}
