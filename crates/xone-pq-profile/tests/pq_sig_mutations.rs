//! G1: fixed one-bit edits of the shared corpus `conformance/pq-sig/mldsa65.tsv`, the
//! stable-toolchain twin of the nightly profile differential fuzz target (a lab target). Each row whose
//! post-quantum half verifies is edited one bit at a time: every byte of the hint field (indices,
//! zero padding and counts), every 64th byte of c-tilde and z, the key, the typed message, the kind,
//! and a cut or longer signature. Each edit goes through the node's `PqPair::verify` (`ml-dsa`) and
//! through `fips204` with the same trailer rule. The two must agree and must refuse the edit.
#![allow(clippy::expect_used, clippy::indexing_slicing)] // test code: a panic is the failure signal

use fips204::ml_dsa_65 as f;
use fips204::traits::{SerDes, Verifier as _};
use xone_pq_profile::msg::{trailer_ok, Kind, Msg36};
use xone_pq_profile::pair::{PqPair, MLDSA65_PUB_KEY_SIZE, MLDSA65_SIG_SIZE};

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/pq-sig/mldsa65.tsv"
);
/// omega + k of ML-DSA-65 (FIPS 204 Table 1): the hint field, the last bytes of a signature.
const HINT: usize = 55 + 6;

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

fn fips204_verdict(pk: &[u8], m: &Msg36, k: Kind, sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; MLDSA65_PUB_KEY_SIZE]>::try_from(pk),
        <&[u8; MLDSA65_SIG_SIZE]>::try_from(sig),
    ) else {
        return false;
    };
    trailer_ok(m, k) && f::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(m, sig, k.tag()))
}

fn flip(b: &[u8], at: usize) -> Vec<u8> {
    let mut b = b.to_vec();
    b[at] ^= 1;
    b
}

#[test]
fn one_bit_edits_of_every_valid_row_are_refused_by_both_verifiers() {
    let text = std::fs::read_to_string(CORPUS).expect("conformance/pq-sig/mldsa65.tsv");
    let (mut rows, mut edits) = (0, 0);
    for l in text.lines().filter(|l| !l.starts_with('#')) {
        let c: Vec<&str> = l.split('\t').collect();
        let (k, pk) = (kind(c[1]), unhex(c[4]));
        let m: Msg36 = unhex(c[5]).try_into().expect("36-byte message");
        let item = unhex(c[6]);
        let sig = item.get(65..).unwrap_or(&[]);
        if PqPair::EcdsaMlDsa65.verify(&pk, &m, k, sig).is_none() {
            continue;
        }
        let n = sig.len();
        let mut cases: Vec<(Vec<u8>, Msg36, Kind, Vec<u8>)> = (0..n - HINT)
            .step_by(64)
            .chain(n - HINT..n)
            .map(|at| (pk.clone(), m, k, flip(sig, at)))
            .collect();
        for at in [0, 31, 32, MLDSA65_PUB_KEY_SIZE - 1] {
            cases.push((flip(&pk, at), m, k, sig.to_vec()));
        }
        for at in [0, 31, 32, 35] {
            let edited: Msg36 = flip(&m, at).try_into().expect("36 bytes");
            cases.push((pk.clone(), edited, k, sig.to_vec()));
        }
        for other in Kind::ALL.into_iter().filter(|o| *o != k) {
            cases.push((pk.clone(), m, other, sig.to_vec()));
        }
        cases.push((pk.clone(), m, k, sig[..n - 1].to_vec()));
        cases.push((pk.clone(), m, k, [sig, &[0]].concat()));
        for (i, (p, mm, kk, s)) in cases.iter().enumerate() {
            let ours = PqPair::EcdsaMlDsa65.verify(p, mm, *kk, s).is_some();
            assert_eq!(
                ours,
                fips204_verdict(p, mm, *kk, s),
                "{} edit {i}: ml-dsa and fips204 disagree",
                c[0]
            );
            assert!(!ours, "{} edit {i}: an edited signature verified", c[0]);
        }
        rows += 1;
        edits += cases.len();
    }
    // 7 rows whose post-quantum half verifies; per row 51 + 61 signature, 4 key, 4 message, 2 kind
    // and 2 length edits
    assert_eq!((rows, edits), (7, 7 * 124));
}
