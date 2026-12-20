//! NIST ACVP ML-DSA-65 keyGen, sigGen and sigVer vectors through BOTH providers: `ml-dsa`
//! 0.1.2 (the node's provider) and `fips204` 0.5.0. Vectors: `conformance/pq-sig/acvp/`, pinned to
//! usnistgov/ACVP-Server `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (digests in each file).
//!
//! Run: the external pure interface, the one `keys.rs` uses (seed and expanded keys, deterministic
//! and supplied `rnd`, nonempty contexts). NOT run, with the reason:
//! - HashML-DSA (`preHash` groups): the lab signer never prehashes, and `ml-dsa` 0.1.2 has no
//!   prehash API. The vectors stay in the files.
//! - `internal` interface and `externalMu`: `fips204` has no internal or mu API. `ml-dsa` has one,
//!   but it is not the xOne path, so only the `externalMu = false` signer is used, as a helper to
//!   inject `rnd`.
//! - `ml-dsa` with an expanded secret key: `from_expanded` is deprecated and may panic on a bad key.
//! - `ml-dsa` skEncode of the keyGen secret key: only `to_expanded` (deprecated) gives it.
//!
//! A public-vector pass is not formal validation and not F8/F9.
#![allow(clippy::expect_used, clippy::indexing_slicing)] // test code: a panic is the failure signal

use fips204::ml_dsa_65 as f;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, SigningKey};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!(
        "{}/../../conformance/pq-sig/acvp/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(&path).expect("read vector file")).expect("json")
}

fn hex(v: &Value, key: &str) -> Vec<u8> {
    let s = v[key].as_str().unwrap_or_else(|| panic!("missing {key}"));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn arr32(b: &[u8]) -> [u8; 32] {
    b.try_into().expect("32 bytes")
}

/// `(group, case)` pairs of every group for which `keep` is true; `want` cases must be found.
fn cases(doc: &Value, keep: impl Fn(&Value) -> bool, want: usize) -> Vec<(Value, Value)> {
    let mut out = Vec::new();
    for g in doc["testGroups"].as_array().expect("groups") {
        assert_eq!(g["parameterSet"], "ML-DSA-65");
        if keep(g) {
            for t in g["tests"].as_array().expect("tests") {
                out.push((g.clone(), t.clone()));
            }
        }
    }
    assert_eq!(out.len(), want, "case count: a skip is a failure");
    out
}

fn ml_dsa_pk(pk: &[u8]) -> Option<ml_dsa::VerifyingKey<MlDsa65>> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pk).ok()?;
    Some(ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc))
}

fn ml_dsa_verify(pk: &[u8], m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Some(vk), Ok(enc)) = (ml_dsa_pk(pk), EncodedSignature::<MlDsa65>::try_from(sig)) else {
        return false;
    };
    ml_dsa::Signature::<MlDsa65>::decode(&enc).is_some_and(|s| vk.verify_with_context(m, ctx, &s))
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
fn acvp_mldsa65_keygen_both_providers() {
    let doc = load("mldsa65-keygen.json");
    for (_, t) in cases(&doc, |_| true, 25) {
        let id = &t["tcId"];
        let seed = arr32(&hex(&t, "seed"));
        let (pk, sk) = f::KG::keygen_from_seed(&seed);
        assert_eq!(pk.into_bytes().to_vec(), hex(&t, "pk"), "fips204 pk {id}");
        assert_eq!(sk.into_bytes().to_vec(), hex(&t, "sk"), "fips204 sk {id}");
        let key = SigningKey::<MlDsa65>::from_seed(&seed.into());
        let pk = key.expanded_key().verifying_key().encode();
        assert_eq!(pk.as_slice(), hex(&t, "pk"), "ml-dsa pk {id}");
    }
}

/// sigGen, external pure: groups 5 and 7 are deterministic, groups 29 and 31 supply `rnd`.
/// Groups 5 and 29 use a seed, 7 and 31 an expanded key (`fips204` only).
#[test]
fn acvp_mldsa65_siggen_external_pure_both_providers() {
    let doc = load("mldsa65-siggen.json");
    let keep = |g: &Value| g["signatureInterface"] == "external" && g["preHash"] == "pure";
    let mut ml_dsa_run = 0;
    for (g, t) in cases(&doc, keep, 60) {
        let id = format!("tg{} tc{}", g["tgId"], t["tcId"]);
        let (m, ctx, want) = (hex(&t, "message"), hex(&t, "context"), hex(&t, "signature"));
        let rnd = if g["deterministic"] == true {
            [0u8; 32]
        } else {
            arr32(&hex(&t, "rnd"))
        };
        let sk = if g["keyFormat"] == "seed" {
            let seed = arr32(&hex(&t, "seed"));
            // ml-dsa: Sign_internal over M' = 0x00 || len(ctx) || ctx || M with the supplied rnd.
            let esk = ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
            let hdr: &[u8] = &[0, u8::try_from(ctx.len()).expect("ctx <= 255")];
            let sig = esk.sign_internal(&[hdr, &ctx, &m], &rnd.into());
            assert_eq!(sig.encode().as_slice(), want, "ml-dsa {id}");
            if g["deterministic"] == true {
                let det = esk.sign_deterministic(&m, &ctx).expect("sign");
                assert_eq!(det.encode().as_slice(), want, "ml-dsa det {id}");
            }
            ml_dsa_run += 1;
            f::KG::keygen_from_seed(&seed).1
        } else {
            f::PrivateKey::try_from_bytes(hex(&t, "sk").try_into().expect("sk len"))
                .expect("expanded key")
        };
        let sig = sk.try_sign_with_seed(&rnd, &m, &ctx).expect("sign");
        assert_eq!(sig.to_vec(), want, "fips204 {id}");
        // Both providers verify the NIST signature.
        let pk = sk.get_public_key().into_bytes();
        assert!(fips_verify(&pk, &m, &ctx, &want), "fips204 verify {id}");
        assert!(ml_dsa_verify(&pk, &m, &ctx, &want), "ml-dsa verify {id}");
    }
    assert_eq!(ml_dsa_run, 30, "ml-dsa ran the seed groups");
}

/// sigVer, external pure (group 3): accept and reject outcomes, both providers.
#[test]
fn acvp_mldsa65_sigver_external_pure_both_providers() {
    let doc = load("mldsa65-sigver.json");
    let keep = |g: &Value| g["signatureInterface"] == "external" && g["preHash"] == "pure";
    let (mut accept, mut reject) = (0, 0);
    for (g, t) in cases(&doc, keep, 15) {
        let id = format!("tg{} tc{}", g["tgId"], t["tcId"]);
        let want = t["testPassed"].as_bool().expect("testPassed");
        let (pk, m, ctx, sig) = (
            hex(&t, "pk"),
            hex(&t, "message"),
            hex(&t, "context"),
            hex(&t, "signature"),
        );
        assert_eq!(fips_verify(&pk, &m, &ctx, &sig), want, "fips204 {id}");
        assert_eq!(ml_dsa_verify(&pk, &m, &ctx, &sig), want, "ml-dsa {id}");
        if want {
            accept += 1;
        } else {
            reject += 1;
        }
    }
    assert!(accept > 0 && reject > 0, "both outcomes covered");
}
