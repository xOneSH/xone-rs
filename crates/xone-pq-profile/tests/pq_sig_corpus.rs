//! The node's runner of the shared corpus `conformance/pq-sig/mldsa65.tsv`: every row's
//! post-quantum verdict through `PqPair::verify` (`ml-dsa`, the trailer check included) and through
//! `fips204`, against the row's expected verdict. The B0 lab runs the same file with the hybrid rule
//! (`labs/pq/b0/tests/mldsa65.rs`). The context column must be this crate's tag of the row's kind.
//! The leanXMSS file `conformance/pq-sig/leanxmss.tsv` runs through `PqPair::verify` and this
//! crate's leaf rule; the B0 lab writes it (`labs/pq/b0/tests/leanxmss.rs`).
#![allow(clippy::expect_used, clippy::indexing_slicing)] // test code: a panic is the failure signal

use fips204::ml_dsa_65 as f;
use fips204::traits::{SerDes, Verifier as _};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use xone_pq_profile::msg::{trailer_ok, Kind, LeafRule, Msg36};
use xone_pq_profile::pair::{PqPair, MLDSA65_PUB_KEY_SIZE, MLDSA65_SIG_SIZE};

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/pq-sig/mldsa65.tsv"
);

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn kind(name: &str) -> Kind {
    match name {
        "vote" => Kind::Vote,
        "timeout" => Kind::Timeout,
        "seal" => Kind::Seal,
        other => panic!("unknown kind {other}"),
    }
}

/// The second implementation, with the same trailer rule as `PqPair::verify`.
fn fips204_verdict(pk: &[u8], m: &Msg36, k: Kind, sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; MLDSA65_PUB_KEY_SIZE]>::try_from(pk),
        <&[u8; MLDSA65_SIG_SIZE]>::try_from(sig),
    ) else {
        return false;
    };
    trailer_ok(m, k) && f::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(m, sig, k.tag()))
}

#[test]
fn every_corpus_row_has_its_expected_pq_verdict_in_both_libraries() {
    let text = std::fs::read_to_string(CORPUS).expect("conformance/pq-sig/mldsa65.tsv");
    let (mut rows, mut accept) = (0, 0);
    for l in text.lines().filter(|l| !l.starts_with('#')) {
        let c: Vec<&str> = l.split('\t').collect();
        assert_eq!(c.len(), 10, "{l:.40}");
        let k = kind(c[1]);
        assert_eq!(
            unhex(c[2]),
            k.tag(),
            "{}: the context is not the kind's tag",
            c[0]
        );
        let pk = unhex(c[4]);
        let m: Msg36 = unhex(c[5]).try_into().expect("36-byte message");
        let item = unhex(c[6]);
        let pq = item.get(65..).unwrap_or(&[]);
        let ours = PqPair::EcdsaMlDsa65.verify(&pk, &m, k, pq);
        assert!(ours.is_none_or(|carried| carried.is_none()), "{}", c[0]);
        let ours = ours.is_some();
        assert_eq!(
            ours,
            fips204_verdict(&pk, &m, k, pq),
            "{}: libraries disagree",
            c[0]
        );
        assert_eq!(ours, c[7] == "accept", "{}: not the expected verdict", c[0]);
        rows += 1;
        accept += usize::from(ours);
    }
    // the committed corpus: 24 rows, 7 whose post-quantum half verifies (19 hybrid rejects, 5 accepts)
    assert_eq!((rows, accept), (24, 7));
}

// ---- leanXMSS: conformance/pq-sig/leanxmss.tsv ----

const LEAN_CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/pq-sig/leanxmss.tsv"
);

/// The lab's stride-3 rule: first round 1790, 900-block epochs, 450-block gap (`labs/pq/b0` `RULE3`).
const RULE: LeafRule = LeafRule {
    origin_round: 1790,
    stride: 3,
    epoch_len: 900,
    gap_len: 450,
};

/// The leanXMSS primitive alone at the pin, with the conversions of `PqPair::verify`: the `prim`
/// column, which an independent verifier of the primitive answers too.
fn lean_prim(pk: &[u8], m: &Msg36, sig: &[u8]) -> Option<u32> {
    let pk = LeanXmssPublicKey::from_bytes(pk.try_into().ok()?);
    let sig = LeanXmssSignature::from_bytes(sig.try_into().ok()?);
    lean_xmss::verify(&pk, m, &sig).then_some(sig.leaf_index())
}

#[test]
fn every_leanxmss_corpus_row_has_its_expected_verdicts_on_the_node_path() {
    let text = std::fs::read_to_string(LEAN_CORPUS).expect("conformance/pq-sig/leanxmss.tsv");
    let mut n = [0usize; 4];
    for l in text.lines().filter(|l| !l.starts_with('#')) {
        let c: Vec<&str> = l.split('\t').collect();
        assert_eq!(c.len(), 12, "{l:.40}");
        let k = kind(c[1]);
        let round: u64 = c[2].parse().expect("round");
        // the node's leaf rule gives the corpus's leaf (stride 3: the gap does not pick the slot)
        let leaf = RULE.leaf_for_slot(round, RULE.slot(k, 0)).ok();
        assert_eq!(
            leaf.map_or_else(|| "-".to_string(), |x| x.to_string()),
            c[7],
            "{}: the node's leaf rule is not the corpus's",
            c[0]
        );
        let pk = unhex(c[4]);
        let m: Msg36 = unhex(c[5]).try_into().expect("36-byte message");
        let item = unhex(c[6]);
        let pq = item.get(65..).unwrap_or(&[]);
        let prim = lean_prim(&pk, &m, pq);
        let ours = PqPair::EcdsaLeanXmss.verify(&pk, &m, k, pq);
        assert_eq!(
            ours,
            trailer_ok(&m, k).then_some(prim).flatten().map(Some),
            "{}",
            c[0]
        );
        let pq_ok = ours.flatten().is_some_and(|carried| Some(carried) == leaf);
        assert_eq!(
            prim.is_some(),
            c[8] == "accept",
            "{}: primitive verdict",
            c[0]
        );
        assert_eq!(pq_ok, c[9] == "accept", "{}: profile verdict", c[0]);
        n[0] += 1;
        n[1] += usize::from(prim.is_some());
        n[2] += usize::from(pq_ok);
        n[3] += usize::from(c[10] == "accept");
    }
    // the committed corpus: 21 rows; 9 whose primitive verifies, 5 whose profile half passes, 3 hybrid accepts
    assert_eq!(n, [21, 9, 5, 3]);
}
