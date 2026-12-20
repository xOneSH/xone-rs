//! Cross-client vector for the FN-DSA profile used on chain 5053.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use alloy_primitives::hex;
use fn_dsa::{
    compute_mu, hashed_vrfykey_from_vrfykey, DomainContext, VerifyingKey, VerifyingKey512,
    HASH_ID_RAW,
};
use serde_json::Value;
use xone_pq_profile::{msg::Kind, pair::PqPair};

#[test]
fn committed_falcon512_vector_verifies() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../spec/pq/vectors/profile-falcon512.json"
    ))
    .unwrap();
    let bytes = |key: &str| hex::decode(fixture[key].as_str().unwrap()).unwrap();
    let pk = bytes("pk");
    let m: [u8; 36] = bytes("msg36").try_into().unwrap();
    let context = bytes("context");
    let sig = bytes("sig");

    assert_eq!(fixture["kind"], "vote");
    assert_eq!(context, Kind::Vote.tag());
    assert_eq!(sig.len(), 666);
    assert_eq!(sig[0], 0x29);
    assert_eq!(
        PqPair::EcdsaFalcon512.verify(&pk, &m, Kind::Vote, &sig),
        Some(None)
    );
    assert_eq!(
        PqPair::EcdsaFalcon512.verify(&pk, &m, Kind::Seal, &sig),
        None
    );

    let ctx = DomainContext(&context);
    let mu = compute_mu(&hashed_vrfykey_from_vrfykey(&pk), &ctx, &HASH_ID_RAW, &m);
    assert_eq!(mu.as_slice(), bytes("mu"));
    let mut native_sig = sig;
    native_sig[0] = 0x39;
    let verifier = VerifyingKey512::decode(&pk).expect("fixture key decodes");
    assert!(verifier.verify(&native_sig, &ctx, &HASH_ID_RAW, &m));
}
