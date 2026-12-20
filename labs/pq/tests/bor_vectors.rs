//! Bor precompile vectors (`testdata/bor-2516/`) against the lab verifiers.
//!
//! ML-DSA-65 rows (`pk || sig || msg`, empty context, 1 or 0) go through the lab precompile
//! `MLDSA65` and through `fips204`: both must give the 1/0 the file states. The SLH-DSA-SHA2-128s
//! rows have no lab precompile (SHA2-128s is id 0x0004), so they run through `fips205`, the lab's
//! only SLH-DSA implementation, plus tamper checks. Full file: see `testdata/bor-2516/README.md`.

#[allow(dead_code)]
#[path = "../src/precompile.rs"]
mod precompile;

use fips204::ml_dsa_65 as f65;
use fips204::traits::{SerDes, Verifier};
use fips205::slh_dsa_sha2_128s as slh;
use fips205::traits::SerDes as _;

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s.trim()).expect("hex")
}

fn rows(env: &str, committed: &'static str) -> Vec<(String, bool, Vec<u8>)> {
    let text = std::env::var(env)
        .ok()
        .map(|p| std::fs::read_to_string(p).expect("read vector file"))
        .unwrap_or_else(|| committed.to_string());
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let mut c = l.split('\t');
            let (name, exp, input) = (c.next().unwrap(), c.next().unwrap(), c.next().unwrap());
            (name.to_string(), exp == "1", hex(input))
        })
        .collect()
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

fn fips204_65(input: &[u8]) -> bool {
    if input.len() < f65::PK_LEN + f65::SIG_LEN {
        return false;
    }
    let (pk, rest) = input.split_at(f65::PK_LEN);
    let (sig, msg) = rest.split_at(f65::SIG_LEN);
    let sig: [u8; f65::SIG_LEN] = sig.try_into().unwrap();
    <[u8; f65::PK_LEN]>::try_from(pk)
        .ok()
        .and_then(|pk| f65::PublicKey::try_from_bytes(pk).ok())
        .is_some_and(|pk| pk.verify(msg, &sig, &[]))
}

#[test]
fn bor_mldsa65_vectors_match_on_both_implementations() {
    big_stack(|| {
        let rows = rows(
            "PQ_LAB_BOR_MLDSA_TSV",
            include_str!("../testdata/bor-2516/mldsa65.tsv"),
        );
        assert!(rows.len() >= 20, "{} rows", rows.len());
        let mut ones = 0;
        for (name, want, input) in &rows {
            let lab = precompile::MLDSA65.run(input);
            let want_word = if *want { precompile::ONE } else { [0; 32] };
            assert_eq!(lab, want_word, "lab MLDSA65 differs from Bor on {name}");
            assert_eq!(
                fips204_65(input),
                *want,
                "fips204 differs from Bor on {name}"
            );
            ones += *want as usize;
        }
        assert!(
            ones >= 10 && ones < rows.len(),
            "{ones} valid of {}",
            rows.len()
        );
    });
}

#[test]
fn bor_mldsa65_short_and_truncated_inputs_give_zero() {
    big_stack(|| {
        let rows = rows(
            "PQ_LAB_BOR_MLDSA_TSV",
            include_str!("../testdata/bor-2516/mldsa65.tsv"),
        );
        let (_, _, valid) = rows.iter().find(|r| r.1).unwrap();
        let prefix = f65::PK_LEN + f65::SIG_LEN;
        for cut in [0, 1, f65::PK_LEN, prefix - 1] {
            assert_eq!(precompile::MLDSA65.run(&valid[..cut]), [0; 32], "cut {cut}");
        }
        // One flipped bit in the message, in the signature and in the key.
        for at in [f65::PK_LEN - 1, f65::PK_LEN + 5, prefix] {
            if at < valid.len() {
                let mut bad = valid.clone();
                bad[at] ^= 1;
                assert_eq!(precompile::MLDSA65.run(&bad), [0; 32], "flip {at}");
                assert!(!fips204_65(&bad), "fips204 flip {at}");
            }
        }
    });
}

#[test]
fn bor_slhdsa_sha2_128s_vectors_verify_and_reject_tampering() {
    let rows = rows(
        "PQ_LAB_BOR_SLH_TSV",
        include_str!("../testdata/bor-2516/slhdsa-sha2-128s.tsv"),
    );
    assert!(rows.len() >= 8, "{} rows", rows.len());
    let verify = |input: &[u8]| {
        if input.len() < slh::PK_LEN + slh::SIG_LEN {
            return false;
        }
        let (pk, rest) = input.split_at(slh::PK_LEN);
        let (sig, msg) = rest.split_at(slh::SIG_LEN);
        let sig: [u8; slh::SIG_LEN] = sig.try_into().unwrap();
        <[u8; slh::PK_LEN]>::try_from(pk)
            .ok()
            .and_then(|pk| slh::PublicKey::try_from_bytes(pk).ok())
            .is_some_and(|pk| fips205::traits::Verifier::verify(&pk, msg, &sig, &[]))
    };
    for (name, want, input) in &rows {
        assert_eq!(verify(input), *want, "fips205 differs from Bor on {name}");
        if *want {
            // The same input with a bit flipped in the message, the signature and the key must fail.
            let msg_at = slh::PK_LEN + slh::SIG_LEN;
            for at in [0, slh::PK_LEN + 3, slh::PK_LEN + slh::SIG_LEN - 1, msg_at]
                .into_iter()
                .filter(|a| *a < input.len())
            {
                let mut bad = input.clone();
                bad[at] ^= 1;
                assert!(!verify(&bad), "{name}: flip at {at} still verifies");
            }
            assert!(!verify(&input[..msg_at - 1]), "{name}: truncated");
        }
    }
}
