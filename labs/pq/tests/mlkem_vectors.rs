//! ML-KEM-768 (reserved id `0x0005`) against the C2SP Wycheproof vectors (Apache-2.0,
//! `testdata/wycheproof-mlkem/`), on `fips203` 0.5.0 (the lab's ML-KEM) and on aws-lc-rs (the
//! ML-KEM the TLS path ships). FIPS 203 section 7.2 (encapsulation key modulus check), 7.3
//! (decapsulation key hash check) and Algorithm 18 (implicit rejection) are the rows that fail
//! when an implementation is wrong but self-consistent.
//!
//! `PQ_LAB_WYCHEPROOF_MLKEM_TSV=all.tsv cargo test -p pq-lab --test mlkem_vectors` runs every case
//! (`testdata/wycheproof-mlkem/subset.py --all`).

mod mlkem_common;
use mlkem_common::*;

struct Row {
    kind: String,
    tc: String,
    valid: bool,
    flags: String,
    comment: String,
    seed: Vec<u8>,
    m: Vec<u8>,
    ek: Vec<u8>,
    dk: Vec<u8>,
    c: Vec<u8>,
    k: Vec<u8>,
}

fn rows() -> Vec<Row> {
    let text = match std::env::var("PQ_LAB_WYCHEPROOF_MLKEM_TSV") {
        Ok(p) => std::fs::read_to_string(p).expect("PQ_LAB_WYCHEPROOF_MLKEM_TSV"),
        Err(_) => include_str!("../testdata/wycheproof-mlkem/mlkem_768.tsv").to_string(),
    };
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 11, "row {l:.60}");
            Row {
                kind: f[0].into(),
                tc: f[1].into(),
                valid: f[2] == "valid",
                flags: f[3].into(),
                comment: f[4].into(),
                seed: hex(f[5]),
                m: hex(f[6]),
                ek: hex(f[7]),
                dk: hex(f[8]),
                c: hex(f[9]),
                k: hex(f[10]),
            }
        })
        .collect()
}

fn name(r: &Row) -> String {
    format!("{} tc{} [{}] {}", r.kind, r.tc, r.flags, r.comment)
}

#[test]
fn the_subset_covers_every_kind() {
    let rows = rows();
    for kind in ["keygen", "encaps", "decaps", "seed"] {
        assert!(rows.iter().any(|r| r.kind == kind && r.valid), "{kind}");
    }
    assert!(rows.iter().any(|r| r.flags.contains("ModulusOverflow")));
    assert!(rows
        .iter()
        .any(|r| r.flags.contains("InvalidDecapsulationKey")));
    assert!(rows.iter().any(|r| r.flags.contains("MalleableCiphertext")));
}

/// keyGen from `d || z` gives the listed `ek` and `dk`.
#[test]
fn keygen_from_the_seed_gives_the_listed_keys() {
    for r in rows().iter().filter(|r| r.kind == "keygen") {
        let (ek, dk) = keygen(&r.seed).unwrap_or_else(|| panic!("{}", name(r)));
        assert_eq!(ek, r.ek, "{}", name(r));
        assert_eq!(dk, r.dk, "{}", name(r));
        assert!(ek_accepted(&ek) && dk_accepted(&dk), "{}", name(r));
    }
}

/// Encapsulation with the fixed `m` gives the listed `c` and `K`; an `ek` with a coefficient at
/// or above q, or of the wrong length, is refused at parse (section 7.2), by `fips203` and by
/// aws-lc-rs.
#[test]
fn encapsulation_matches_and_a_bad_encapsulation_key_is_refused() {
    for r in rows().iter().filter(|r| r.kind == "encaps") {
        if r.valid {
            let (c, k) = encaps(&r.ek, &r.m).unwrap_or_else(|| panic!("{}", name(r)));
            assert_eq!((c, k), (r.c.clone(), r.k.clone()), "{}", name(r));
            assert!(aws_ek_accepted(&r.ek), "aws-lc-rs refuses {}", name(r));
        } else {
            assert!(!ek_accepted(&r.ek), "fips203 accepts {}", name(r));
            assert!(encaps(&r.ek, &r.m).is_none(), "{}", name(r));
            assert!(!aws_ek_accepted(&r.ek), "aws-lc-rs accepts {}", name(r));
        }
    }
}

/// Decapsulation from a stored `dk`: the listed `K` for a valid key, including a ciphertext that
/// implicit rejection answers; a key of the wrong length or with a wrong embedded `H(ek)` is
/// refused at parse (section 7.3), a ciphertext of the wrong length too.
#[test]
fn decapsulation_matches_and_a_bad_key_or_ciphertext_is_refused() {
    for r in rows().iter().filter(|r| r.kind == "decaps") {
        if r.valid {
            assert_eq!(
                decaps(&r.dk, &r.c),
                Dec::Key(r.k.clone()),
                "fips203 {}",
                name(r)
            );
            assert_eq!(
                aws_decaps(&r.dk, &r.c),
                Dec::Key(r.k.clone()),
                "aws {}",
                name(r)
            );
        } else {
            assert_eq!(decaps(&r.dk, &r.c), Dec::Refused, "fips203 {}", name(r));
            // aws-lc-rs imports a key by its size only; it must not return the listed (empty) secret
            assert!(
                !matches!(aws_decaps(&r.dk, &r.c), Dec::Key(k) if k == r.k),
                "aws {}",
                name(r)
            );
        }
    }
}

/// From the seed: decapsulation of `c` gives `K` (a modified `c` gives the implicit-rejection
/// secret, which the file lists as valid); a bad seed, key or ciphertext length is refused.
#[test]
fn decapsulation_from_the_seed_matches_implicit_rejection_included() {
    for r in rows().iter().filter(|r| r.kind == "seed") {
        let keys = keygen(&r.seed);
        if r.valid {
            let (ek, dk) = keys.unwrap_or_else(|| panic!("{}", name(r)));
            assert_eq!(ek, r.ek, "{}", name(r));
            assert_eq!(
                decaps(&dk, &r.c),
                Dec::Key(r.k.clone()),
                "fips203 {}",
                name(r)
            );
            assert_eq!(
                aws_decaps(&dk, &r.c),
                Dec::Key(r.k.clone()),
                "aws {}",
                name(r)
            );
        } else {
            let refused = keys.is_none_or(|(_, dk)| decaps(&dk, &r.c) == Dec::Refused);
            assert!(refused, "{}", name(r));
        }
    }
}

/// aws-lc-rs encapsulates with its own randomness: `fips203` decapsulates the result of the keys of
/// every keyGen row, and of a pair aws-lc-rs generates itself.
#[test]
fn aws_lc_rs_encapsulation_decapsulates_on_fips203() {
    for r in rows().iter().filter(|r| r.kind == "keygen") {
        assert!(aws_encaps_then_fips_decaps(&r.ek, &r.dk), "{}", name(r));
    }
    assert!(aws_generated_pair_agrees());
}
