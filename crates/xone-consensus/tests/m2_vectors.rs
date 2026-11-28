#![allow(clippy::unwrap_used)] // test code: a panic is the failure report

//! `v1::m2` against `conformance/vectors/m2/vectors.json`, written by geth-XDC's own functions
//! (`conformance/vectors/m2/README.md`): every decrypted value and every `validators` field.

use alloy_primitives::{hex, B256};
use serde::Deserialize;
use xone_consensus::v1::m2;

#[derive(Deserialize)]
struct Mn {
    secrets: Option<Vec<String>>,
    opening: String,
    value: i64,
}

#[derive(Deserialize)]
struct Case {
    masternodes: Vec<Mn>,
    validators: String,
}

fn b256(s: &str) -> B256 {
    B256::from_slice(&hex::decode(s).unwrap())
}

#[test]
fn geth_vectors() {
    let path = format!(
        "{}/../../conformance/vectors/m2/vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let cases: Vec<Case> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(cases.len() > 30);
    for (i, c) in cases.iter().enumerate() {
        let input: Vec<(Vec<B256>, B256)> = c
            .masternodes
            .iter()
            .map(|m| {
                let s = m.secrets.iter().flatten().map(|s| b256(s)).collect();
                (s, b256(&m.opening))
            })
            .collect();
        for (j, (m, (s, o))) in c.masternodes.iter().zip(&input).enumerate() {
            assert_eq!(
                m2::decrypt_randomize(s, o),
                m.value,
                "case {i} masternode {j}"
            );
        }
        assert_eq!(
            hex::encode(m2::validators(&input)),
            c.validators,
            "case {i}"
        );
    }
}
