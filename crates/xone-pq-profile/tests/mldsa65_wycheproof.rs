//! Every ML-DSA-65 verify case of Wycheproof, with its context (G1), through both verifiers:
//! `ml-dsa` 0.1.2 decoded and called as `PqPair::verify` calls it, and `fips204` 0.5.0. Each must
//! return the case's result; a skipped case fails the count. File and pin:
//! `conformance/pq-sig/wycheproof/README.md`. The lab precompile test runs only the empty-context
//! cases (`labs/pq/src/precompile.rs`); the node always verifies with a context.
#![allow(clippy::expect_used, clippy::indexing_slicing)] // test code: a panic is the failure signal

use fips204::ml_dsa_65 as f;
use fips204::traits::{SerDes, Verifier as _};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use serde_json::Value;

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/pq-sig/wycheproof/mldsa_65_verify_test.json"
);

fn hex(v: &Value, key: &str) -> Vec<u8> {
    let s = v[key].as_str().unwrap_or_else(|| panic!("missing {key}"));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The decode and verify calls of `PqPair::verify_raw` for ML-DSA-65, with any message and context. A copy, not a
/// call: `verify_raw` is crate-private and takes a 36-byte message, and Wycheproof messages have any
/// length. `pq_sig_corpus.rs` runs the real call on the shared corpus.
fn ml_dsa_verify(pk: &[u8], m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(pk),
        EncodedSignature::<MlDsa65>::try_from(sig),
    ) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk);
    ml_dsa::Signature::<MlDsa65>::decode(&sig).is_some_and(|s| vk.verify_with_context(m, ctx, &s))
}

fn fips_verify(pk: &[u8], m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; f::PK_LEN]>::try_from(pk),
        <[u8; f::SIG_LEN]>::try_from(sig),
    ) else {
        return false;
    };
    f::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(m, &sig, ctx))
}

#[test]
fn wycheproof_mldsa65_verify_every_case_in_both_verifiers() {
    let doc: Value =
        serde_json::from_slice(&std::fs::read(FILE).expect("read vector file")).expect("json");
    assert_eq!(doc["algorithm"], "ML-DSA-65");
    let (mut n, mut valid, mut with_ctx) = (0, 0, 0);
    for g in doc["testGroups"].as_array().expect("groups") {
        let pk = hex(g, "publicKey");
        for t in g["tests"].as_array().expect("tests") {
            let id = format!("tc {} {}", t["tcId"], t["flags"]);
            let (m, sig) = (hex(t, "msg"), hex(t, "sig"));
            let ctx = if t["ctx"].is_null() {
                Vec::new()
            } else {
                hex(t, "ctx")
            };
            let want = match t["result"].as_str() {
                Some("valid") => true,
                Some("invalid") => false,
                other => panic!("{id}: result {other:?} has no verdict"),
            };
            assert_eq!(ml_dsa_verify(&pk, &m, &ctx, &sig), want, "ml-dsa {id}");
            assert_eq!(fips_verify(&pk, &m, &ctx, &sig), want, "fips204 {id}");
            n += 1;
            valid += usize::from(want);
            with_ctx += usize::from(!ctx.is_empty());
        }
    }
    assert_eq!(doc["numberOfTests"], n);
    assert_eq!(
        (n, valid, with_ctx),
        (210, 79, 7),
        "a skipped case is a failure"
    );
}
