//! Cross-client vectors of the Falcon-1024 profile pair (ecdsa+falcon1024, scheme row 0x000a). The
//! committed fixture spec/pq/vectors/profile-falcon1024.json carries typed messages, Rust-signed vote,
//! timeout and seal signatures and a proof of possession, for the Go clients (go-ethereum XDC and
//! XDPoSChain) to verify. A signature is randomized, so the fixture is written once (the ignored test
//! below, with XONE_WRITE_FALCON1024_VECTORS=1) and then only checked: every message re-derives, every
//! signature verifies, and a flipped byte or another kind is refused.
#![allow(clippy::expect_used, clippy::unwrap_used)] // test helper functions

use alloy_primitives::hex;
use serde_json::{json, Value};
use std::path::PathBuf;
use xone_pq_profile::keys::{Falcon1024Key, PqSigningKey};
use xone_pq_profile::msg::{Intent, Kind};
use xone_pq_profile::pair::PqPair;
use xone_pq_profile::pop::{pop_msg36, sign_pop, verify_pop};

/// The byte-pattern seed of the fixture key: a public test key, never a validator key.
const SEED: [u8; 32] = [0x63; 32];
const CHAIN_ID: u64 = 5061;
const PROFILE_ID: u32 = 1;
const OWNER: [u8; 20] = [0xaa; 20];

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/pq/vectors/profile-falcon1024.json")
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Vote => "vote",
        Kind::Timeout => "timeout",
        Kind::Seal => "seal",
    }
}

fn kind_of(s: &str) -> Kind {
    match s {
        "vote" => Kind::Vote,
        "timeout" => Kind::Timeout,
        "seal" => Kind::Seal,
        _ => panic!("kind {s}"),
    }
}

fn intent(kind: Kind, round: u64) -> Intent {
    Intent {
        kind,
        chain_id: CHAIN_ID,
        genesis: [0x11; 32],
        fork_id: 1,
        profile_id: PROFILE_ID,
        round,
        epoch: 1,
        gap: 450,
        keyset_version: 1,
        keyset_hash: [0x22; 32],
        payload: if kind == Kind::Timeout {
            [0; 32]
        } else {
            [0x33; 32]
        },
    }
}

fn intent_json(i: &Intent) -> Value {
    json!({
        "kind": kind_name(i.kind),
        "chainId": i.chain_id,
        "genesis": hex::encode(i.genesis),
        "forkId": i.fork_id,
        "profileId": i.profile_id,
        "round": i.round,
        "epoch": i.epoch,
        "gap": i.gap,
        "keysetVersion": i.keyset_version,
        "keysetHash": hex::encode(i.keyset_hash),
        "payload": hex::encode(i.payload),
    })
}

fn b(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

/// Writes the fixture. Run once: cargo test -p xone-pq-profile --test falcon1024_vectors -- --ignored
/// with XONE_WRITE_FALCON1024_VECTORS=1 set at build time (no runtime environment read).
#[test]
#[ignore = "writes spec/pq/vectors/profile-falcon1024.json; set XONE_WRITE_FALCON1024_VECTORS=1"]
fn write_falcon1024_vectors() {
    if option_env!("XONE_WRITE_FALCON1024_VECTORS") != Some("1") {
        return;
    }
    let k = Falcon1024Key::from_seed(&SEED);
    let pk = k.public_key();
    let p = PqPair::EcdsaFalcon1024;
    let mut messages = Vec::new();
    let mut sigs = Vec::new();
    for (kind, round) in [(Kind::Vote, 7), (Kind::Timeout, 8), (Kind::Seal, 9)] {
        let i = intent(kind, round);
        let m = i.msg36();
        messages.push(json!({
            "intent": intent_json(&i),
            "preimage": hex::encode(i.preimage()),
            "msg36": hex::encode(m),
        }));
        let sig = k.sign(0, &m, kind).unwrap();
        assert_eq!(p.verify(&pk, &m, kind, &sig), Some(None));
        sigs.push(
            json!({ "kind": kind_name(kind), "msg36": hex::encode(m), "sig": hex::encode(&sig) }),
        );
    }
    let pop = sign_pop(&k, CHAIN_ID, PROFILE_ID, &OWNER).unwrap();
    assert!(verify_pop(p, CHAIN_ID, PROFILE_ID, &OWNER, &pk, &pop));
    let v = json!({
        "source": "xOneSH/xone-rs crates/xone-pq-profile tests/falcon1024_vectors.rs (fn-dsa =0.4.0, degree 1024)",
        "pair": "ecdsa+falcon1024",
        "schemeId": 10,
        "seed": hex::encode(SEED),
        "messages": messages,
        "falcon1024": {
            "pk": hex::encode(&pk),
            "popChainId": CHAIN_ID,
            "popProfileId": PROFILE_ID,
            "popOwner": hex::encode(OWNER),
            "popMsg36": hex::encode(pop_msg36(CHAIN_ID, PROFILE_ID, &OWNER, &pk)),
            "pop": hex::encode(&pop),
            "sigs": sigs,
        },
    });
    std::fs::write(path(), serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// The committed fixture: the key re-derives from its seed, every message re-derives from its intent,
/// every signature and the proof verify, and tampering or another kind is refused.
#[test]
fn committed_falcon1024_vectors_verify() {
    let v: Value = serde_json::from_slice(&std::fs::read(path()).expect("fixture")).unwrap();
    let f = &v["falcon1024"];
    let pk = b(&f["pk"]);
    assert_eq!((pk.len(), pk[0]), (1_793, 0x0a));
    assert_eq!(pk, Falcon1024Key::from_seed(&SEED).public_key());
    let p = PqPair::EcdsaFalcon1024;
    for (row, (kind, round)) in v["messages"].as_array().unwrap().iter().zip([
        (Kind::Vote, 7),
        (Kind::Timeout, 8),
        (Kind::Seal, 9),
    ]) {
        let i = intent(kind, round);
        assert_eq!(row["intent"], intent_json(&i));
        assert_eq!(b(&row["preimage"]), i.preimage());
        assert_eq!(b(&row["msg36"]), i.msg36());
    }
    let sigs = f["sigs"].as_array().unwrap();
    assert_eq!(sigs.len(), 3);
    for s in sigs {
        let kind = kind_of(s["kind"].as_str().unwrap());
        let m: [u8; 36] = b(&s["msg36"]).try_into().unwrap();
        let sig = b(&s["sig"]);
        assert_eq!((sig.len(), sig[0]), (1_280, 0x2a));
        assert_eq!(p.verify(&pk, &m, kind, &sig), Some(None), "{kind:?}");
        let mut bad = sig.clone();
        bad[700] ^= 1;
        assert_eq!(p.verify(&pk, &m, kind, &bad), None);
        for other in Kind::ALL.into_iter().filter(|o| *o != kind) {
            let mut forged = m;
            forged[35] = other.code();
            assert_eq!(p.verify(&pk, &forged, other, &sig), None);
        }
        assert_eq!(PqPair::EcdsaFalcon512.verify(&pk, &m, kind, &sig), None);
    }
    let owner: [u8; 20] = b(&f["popOwner"]).try_into().unwrap();
    let chain = f["popChainId"].as_u64().unwrap();
    let profile = u32::try_from(f["popProfileId"].as_u64().unwrap()).unwrap();
    assert_eq!(b(&f["popMsg36"]), pop_msg36(chain, profile, &owner, &pk));
    let pop = b(&f["pop"]);
    assert_eq!(pop.len(), 1_280);
    assert!(verify_pop(p, chain, profile, &owner, &pk, &pop));
    assert!(!verify_pop(p, chain + 1, profile, &owner, &pk, &pop));
}
