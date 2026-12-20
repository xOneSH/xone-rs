//! The `xonePqProfileLab` genesis row: parse and refusals. Nothing reads the profile yet.
//! The keys are real keys of fixed test seeds; each row carries its leaf-0 proof of possession.
#![cfg(feature = "pq-profiles-lab")]
#![allow(clippy::unwrap_used)] // test helper functions

use serde_json::{json, Value};
use xone_chainspec::{
    ChainSpec, Error, LeafRule, Network, PqKeyRow, PqPair, PqProfile, RosterCheck, SwitchCommittee,
    TimeoutForm, PQ_PROFILE_KEY,
};

const CUSTOM_CHAIN_ID: u64 = 9762;
const PROFILE_ID: u32 = 7;

fn net2040() -> Value {
    serde_json::from_str(Network::Net2040.genesis_json()).unwrap()
}

fn load(v: &Value) -> Result<ChainSpec, Error> {
    ChainSpec::from_genesis_json(&v.to_string())
}

fn hex(bytes: &[u8]) -> String {
    format!(
        "0x{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// Public key and a proof of possession of the key of seed `i` for `owner`, on `chain_id` and
/// `profile_id`. Cached: signatures are randomised, and a leanXMSS key hashes every leaf of its
/// range once, so one call per input keeps a profile and its digest stable inside a test.
fn proof(
    pair: PqPair,
    i: u8,
    owner: [u8; 20],
    chain_id: u64,
    profile_id: u32,
) -> (Vec<u8>, Vec<u8>) {
    use xone_pq_profile::keys::{FalconKey, LeanKey, MlDsaKey, PqSigningKey};
    // a 65-leaf key takes a few milliseconds; no cache (no global state in this crate)
    let key: Box<dyn PqSigningKey> = match pair {
        PqPair::EcdsaLeanXmss => Box::new(LeanKey::pruned(&[i; 32], 0, 64).unwrap()),
        PqPair::EcdsaLeanXmss160 => {
            Box::new(xone_pq_profile::keys::LeanKey160::pruned(&[i; 32], 0, 64).unwrap())
        }
        PqPair::EcdsaMlDsa65 => Box::new(MlDsaKey::from_seed(&[i; 32])),
        PqPair::EcdsaFalcon512 => Box::new(FalconKey::from_seed(&[i; 32])),
        PqPair::EcdsaFalcon1024 => {
            Box::new(xone_pq_profile::keys::Falcon1024Key::from_seed(&[i; 32]))
        }
    };
    let pop = xone_pq_profile::pop::sign_pop(&*key, chain_id, profile_id, &owner).unwrap();
    (key.public_key(), pop)
}

fn keys(pair: PqPair, n: u8) -> Vec<Value> {
    (1..=n)
        .map(|i| {
            let (pk, pop) = proof(pair, i, [i; 20], CUSTOM_CHAIN_ID, PROFILE_ID);
            let mut row = json!({
                "address": hex(&[i; 20]),
                "publicKey": hex(&pk),
                "pop": hex(&pop),
            });
            if pair.stateful() {
                row["leaves"] = json!([1, 64]);
            }
            row
        })
        .collect()
}

fn digest(keys: &[Value]) -> String {
    let rows: Vec<PqKeyRow> = keys
        .iter()
        .map(|k| serde_json::from_value(k.clone()).unwrap())
        .collect();
    format!("{:?}", PqProfile::compute_keyset_hash(&rows))
}

fn profile(pair: &str, keys: Vec<Value>) -> Value {
    json!({
        "profileId": PROFILE_ID,
        "forkId": 11,
        "pair": pair,
        "timeoutForm": "withGap",
        "leafRule": {"kind": "fixed", "originRound": 1790, "stride": 3},
        "switchCommittee": "headView",
        "rosterCheck": "setOnly",
        "missingInputs": "pendingNotCounted",
        "keysetVersion": 1,
        "keysetHash": digest(&keys),
        "keys": keys,
    })
}

fn lean() -> Value {
    profile("ecdsa+leanxmss", keys(PqPair::EcdsaLeanXmss, 3))
}

fn mldsa() -> Value {
    profile("ecdsa+mldsa65", keys(PqPair::EcdsaMlDsa65, 3))
}

fn falcon() -> Value {
    profile("ecdsa+falcon512", keys(PqPair::EcdsaFalcon512, 3))
}

fn genesis(profile: Value) -> Value {
    let mut g = net2040();
    g["config"]["chainId"] = CUSTOM_CHAIN_ID.into();
    g["config"][PQ_PROFILE_KEY] = profile;
    g
}

/// The refusal names the profile key and carries `needle`.
fn refused(g: &Value, needle: &str) {
    match load(g) {
        Err(Error::InvalidValue { field, value }) => {
            assert_eq!(field, PQ_PROFILE_KEY, "{value}");
            assert!(value.contains(needle), "wanted `{needle}` in `{value}`");
        }
        other => panic!("wanted a refusal with `{needle}`, got {other:?}"),
    }
}

/// A chain PQ policy row beside the profile row names the same pair, ML-DSA-65; the profile
/// is the lab form of the policy's consensus pair. A different pair is refused under the policy key.
#[test]
fn a_policy_beside_the_profile_names_the_same_pair() {
    let policy = |g: &Value| {
        let spec = ChainSpec::from_genesis_json(&g.to_string()).unwrap();
        let e = spec.xdpos.epoch;
        let r = (spec.xdpos.v2.as_ref().unwrap().switch_block / e + 1) * e;
        json!({
            "version": 1,
            "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
            "accounts": { "schemes": [2], "mode": "hybrid" },
            "minCategory": 3,
            "activation": { "registration": r, "hybrid": r + 2 * e }
        })
    };
    let mut g = genesis(mldsa());
    g["config"][xone_chainspec::PQ_POLICY_KEY] = policy(&g);
    let spec = load(&g).unwrap();
    assert_eq!(spec.pq_profile().unwrap().pair, PqPair::EcdsaMlDsa65);
    assert_eq!(
        spec.pq_policy().unwrap().consensus.pair,
        xone_chainspec::PolicyPair::EcdsaMlDsa65
    );
    let mut g = genesis(lean());
    g["config"][xone_chainspec::PQ_POLICY_KEY] = policy(&g);
    match load(&g) {
        Err(Error::InvalidValue { field, value }) => {
            assert_eq!(field, xone_chainspec::PQ_POLICY_KEY);
            assert!(
                value.contains("differs from the xonePqProfileLab pair"),
                "{value}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn both_pairs_load_and_every_value_is_read() {
    let spec = load(&genesis(lean())).unwrap();
    let p = spec.pq_profile().unwrap();
    assert_eq!((p.profile_id, p.fork_id, p.keyset_version), (7, 11, 1));
    assert_eq!(p.pair, PqPair::EcdsaLeanXmss);
    assert_eq!(p.timeout_form, TimeoutForm::WithGap);
    assert_eq!(
        p.leaf_rule,
        LeafRule::Fixed {
            origin_round: 1790,
            stride: 3
        }
    );
    assert_eq!(p.switch_committee, SwitchCommittee::HeadView);
    assert_eq!(p.roster, RosterCheck::SetOnly);
    assert_eq!(p.keys.len(), 3);
    assert_eq!(p.keys[0].leaves, Some((1, 64)));
    let spec = load(&genesis(mldsa())).unwrap();
    let p = spec.pq_profile().unwrap();
    assert_eq!(p.pair, PqPair::EcdsaMlDsa65);
    assert_eq!(p.keys[0].leaves, None);
    // the other values of each parameter parse
    let mut v = lean();
    v["timeoutForm"] = "roundOnly".into();
    v["switchCommittee"] = "fromRound".into();
    v["leafRule"]["stride"] = 4.into();
    let spec = load(&genesis(v)).unwrap();
    let p = spec.pq_profile().unwrap();
    assert_eq!(p.timeout_form, TimeoutForm::RoundOnly);
    assert_eq!(p.switch_committee, SwitchCommittee::FromRound);
}

#[test]
fn built_in_networks_and_plain_genesis_files_have_no_profile() {
    for n in Network::ALL {
        assert!(n.spec().pq_profile().is_none(), "{n:?}");
    }
    assert!(load(&net2040()).unwrap().pq_profile().is_none());
}

#[test]
fn profile_row_refused_on_chain_ids_50_and_51() {
    for id in [50u64, 51] {
        let mut g = genesis(lean());
        g["config"]["chainId"] = id.into();
        refused(&g, &format!("chain id {id}"));
    }
}

#[test]
fn profile_row_refused_on_every_builtin_network() {
    // the built-in genesis files carry no fork table, so a complete custom genesis takes each
    // network's chain id (QNet's 5051 included)
    for n in Network::ALL {
        let mut g = genesis(lean());
        g["config"]["chainId"] = n.spec().chain_id.into();
        refused(&g, "built-in network");
    }
}

#[test]
fn profile_row_refused_with_pq_devnet_rows() {
    for (key, v) in [
        ("pqDevnet", Value::Bool(false)),
        ("pqBlock", Value::Null),
        ("pqConsensusBlock", Value::Null),
        ("pqTxBlock", Value::Null),
    ] {
        let mut g = genesis(lean());
        g["config"][key] = v;
        refused(&g, key);
    }
}

#[test]
fn refused_on_ethereum_and_subnet_genesis() {
    let mut g = genesis(lean());
    g["config"]["xoneRules"] = "ethereum".into();
    refused(&g, "Ethereum rules");
    // an Ethereum genesis without an XDPoS section takes the other loader path
    g["config"].as_object_mut().unwrap().remove("XDPoS");
    refused(&g, "Ethereum rules");
    let mut g = genesis(lean());
    g["config"]["XDPoS"]["networkName"] = "xdc-subnet".into();
    refused(&g, "subnet");
}

#[test]
fn every_field_required() {
    for field in [
        "profileId",
        "forkId",
        "pair",
        "timeoutForm",
        "leafRule",
        "switchCommittee",
        "rosterCheck",
        "missingInputs",
        "keysetVersion",
        "keysetHash",
        "keys",
    ] {
        let mut v = lean();
        v.as_object_mut().unwrap().remove(field);
        refused(&genesis(v), &format!("missing field `{field}`"));
    }
    for field in ["kind", "originRound", "stride"] {
        let mut v = lean();
        v["leafRule"].as_object_mut().unwrap().remove(field);
        let g = genesis(v);
        match load(&g) {
            Err(Error::InvalidValue { field: f, .. }) => assert_eq!(f, PQ_PROFILE_KEY, "{field}"),
            other => panic!("{field}: {other:?}"),
        }
    }
    for field in ["address", "publicKey"] {
        let mut v = lean();
        v["keys"][0].as_object_mut().unwrap().remove(field);
        refused(
            &genesis(v),
            &format!(
                "missing field `{}`",
                if field == "address" {
                    "address"
                } else {
                    "publicKey"
                }
            ),
        );
    }
    // no field is invented: an unknown one is refused, and so is a null profile
    let mut v = lean();
    v["extra"] = 1.into();
    refused(&genesis(v), "unknown field");
    refused(&genesis(Value::Null), "");
}

#[test]
fn carried_counter_and_exact_order_refused_until_specified() {
    let mut v = lean();
    v["leafRule"] = json!({"kind": "carriedCounter"});
    refused(&genesis(v), "not specified yet");
    let mut v = lean();
    v["rosterCheck"] = "exactOrder".into();
    refused(&genesis(v), "not specified yet");
}

#[test]
fn leaf_stride_must_be_three_or_four() {
    for stride in [0u64, 1, 2, 5] {
        let mut v = lean();
        v["leafRule"]["stride"] = stride.into();
        refused(&genesis(v), "stride");
    }
}

#[test]
fn keyset_hash_mismatch_refused() {
    let mut v = lean();
    v["keysetHash"] = hex(&[0u8; 32]).into();
    refused(&genesis(v), "does not match the keys");
    // a changed key with the old digest
    let mut v = lean();
    v["keys"][1]["publicKey"] = hex(&[0xee; 36]).into();
    refused(&genesis(v), "does not match the keys");
    // a changed leaf range with the old digest
    let mut v = lean();
    v["keys"][0]["leaves"] = json!([1, 65]);
    refused(&genesis(v), "does not match the keys");
    // order is part of the digest
    let mut v = lean();
    v["keys"].as_array_mut().unwrap().swap(0, 1);
    refused(&genesis(v), "does not match the keys");
}

/// The digest is keccak256 of `address || u16 pk_len || pk || u32 lo || u32 hi || u16 pop_len ||
/// pop`, rows in file order. Built here by hand, not through the crate's function.
#[test]
fn keyset_hash_is_pinned() {
    let field = |row: &Value, k: &str| -> Vec<u8> {
        let h = row[k].as_str().unwrap().trim_start_matches("0x");
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    };
    let by_hand = |rows: &[Value], leaves: (u32, u32)| {
        let mut bytes = Vec::new();
        for row in rows {
            let (pk, pop) = (field(row, "publicKey"), field(row, "pop"));
            bytes.extend_from_slice(&field(row, "address"));
            bytes.extend_from_slice(&u16::try_from(pk.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(&pk);
            bytes.extend_from_slice(&leaves.0.to_be_bytes());
            bytes.extend_from_slice(&leaves.1.to_be_bytes());
            bytes.extend_from_slice(&u16::try_from(pop.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(&pop);
        }
        format!("{:?}", alloy_primitives::keccak256(&bytes))
    };
    assert_eq!(
        lean()["keysetHash"],
        by_hand(&keys(PqPair::EcdsaLeanXmss, 3), (1, 64))
    );
    // an ML-DSA row hashes both leaves as zero
    let one = keys(PqPair::EcdsaMlDsa65, 1);
    assert_eq!(digest(&one), by_hand(&one, (0, 0)));
    // the proof is part of the digest
    let mut other = one.clone();
    other[0]["pop"] = hex(&[0u8; 3_309]).into();
    assert_ne!(digest(&one), digest(&other));
}

#[test]
fn duplicate_address_refused() {
    let mut ks = keys(PqPair::EcdsaLeanXmss, 3);
    ks[2]["address"] = ks[0]["address"].clone();
    refused(&genesis(profile("ecdsa+leanxmss", ks)), "duplicate address");
}

#[test]
fn empty_key_table_refused() {
    refused(&genesis(profile("ecdsa+leanxmss", vec![])), "keys is empty");
}

#[test]
fn leaves_shape_matches_pair() {
    // leanXMSS without leaves
    let mut ks = keys(PqPair::EcdsaLeanXmss, 2);
    ks[1].as_object_mut().unwrap().remove("leaves");
    refused(
        &genesis(profile("ecdsa+leanxmss", ks)),
        "leaves is required",
    );
    // ML-DSA-65 with leaves
    let mut ks = keys(PqPair::EcdsaMlDsa65, 2);
    ks[0]["leaves"] = json!([1, 2]);
    refused(
        &genesis(profile("ecdsa+mldsa65", ks)),
        "leaves must be absent",
    );
    // an inverted range
    let mut ks = keys(PqPair::EcdsaLeanXmss, 2);
    ks[0]["leaves"] = json!([9, 8]);
    refused(&genesis(profile("ecdsa+leanxmss", ks)), "is above");
    // a key of the wrong length for the pair
    let mut ks = keys(PqPair::EcdsaLeanXmss, 2);
    ks[0]["publicKey"] = hex(&[1u8; 32]).into();
    refused(
        &genesis(profile("ecdsa+leanxmss", ks)),
        "public key is 32 bytes",
    );
    let ks = keys(PqPair::EcdsaLeanXmss, 2);
    refused(
        &genesis(profile("ecdsa+mldsa65", ks)),
        "public key is 36 bytes",
    );
}

#[test]
fn a_chainspec_table_genesis_cannot_carry_the_row() {
    let mut spec = Network::Net2040.spec();
    let g = genesis(lean());
    let json = g.to_string();
    let genesis = xone_chainspec::Genesis::from_json(&json).unwrap();
    let r = spec.read_pq_rows_from_genesis(&json, &genesis);
    assert!(
        matches!(&r, Err(Error::InvalidValue { field, .. }) if *field == PQ_PROFILE_KEY),
        "{r:?}"
    );
}

/// The sizes the genesis validation uses are literals in this crate (it holds no library). This pins
/// them; `xone-pq-profile` checks the same numbers against the library constants.
#[test]
fn pair_sizes_are_pinned() {
    use xone_chainspec::PqPair;
    assert_eq!(PqPair::EcdsaLeanXmss.sizes(), (36, 1_894));
    assert_eq!(PqPair::EcdsaMlDsa65.sizes(), (1_952, 3_309));
    assert_eq!(PqPair::EcdsaFalcon512.sizes(), (897, 666));
    assert_eq!(
        PqPair::EcdsaFalcon512.sizes(),
        xone_pq_profile::pair::PqPair::EcdsaFalcon512.sizes()
    );
    assert_eq!(PqPair::EcdsaFalcon1024.sizes(), (1_793, 1_280));
    assert_eq!(
        PqPair::EcdsaFalcon1024.sizes(),
        xone_pq_profile::pair::PqPair::EcdsaFalcon1024.sizes()
    );
}

/// Every pair of the row (the name keeps the two-pair history of these tests).
fn both() -> [(&'static str, PqPair); 4] {
    [
        ("ecdsa+leanxmss", PqPair::EcdsaLeanXmss),
        ("ecdsa+mldsa65", PqPair::EcdsaMlDsa65),
        ("ecdsa+falcon512", PqPair::EcdsaFalcon512),
        ("ecdsa+falcon1024", PqPair::EcdsaFalcon1024),
    ]
}

/// The Falcon-512 row loads with 897-byte keys and no leaves; a key of another length, or leaves, is
/// refused; its Hello tag is not the tag of the other pairs; a chain PQ policy cannot name it.
#[test]
fn falcon512_row_loads_and_refuses_wrong_keys() {
    let spec = load(&genesis(falcon())).unwrap();
    let p = spec.pq_profile().unwrap();
    assert_eq!(p.pair, PqPair::EcdsaFalcon512);
    assert_eq!(p.keys.len(), 3);
    assert_eq!(p.keys[0].leaves, None);
    let mut ks = keys(PqPair::EcdsaFalcon512, 2);
    ks[0]["publicKey"] = hex(&[9u8; 896]).into();
    refused(
        &genesis(profile("ecdsa+falcon512", ks)),
        "public key is 896 bytes",
    );
    refused(
        &genesis(profile("ecdsa+falcon512", keys(PqPair::EcdsaMlDsa65, 2))),
        "public key is 1952 bytes",
    );
    refused(
        &genesis(profile("ecdsa+mldsa65", keys(PqPair::EcdsaFalcon512, 2))),
        "public key is 897 bytes",
    );
    let mut ks = keys(PqPair::EcdsaFalcon512, 2);
    ks[0]["leaves"] = json!([1, 2]);
    refused(
        &genesis(profile("ecdsa+falcon512", ks)),
        "leaves must be absent",
    );
    // the pair byte of the tag differs: the same keys under another pair name would not load, so compare
    // the loaded rows of the three pairs. A Falcon-512 proof of possession is randomized (each
    // signature draws fresh bytes), so each call of `falcon()` makes other `pop` bytes, another keyset
    // hash and so another tag. The tag is a function of one row: load the same row twice.
    let tag = |p: &Value| load(&genesis(p.clone())).unwrap().pq_profile_tag().unwrap();
    let row = falcon();
    let f = tag(&row);
    assert_eq!(f, tag(&row));
    assert_ne!(f, tag(&mldsa()));
    assert_ne!(f, tag(&lean()));
    // the chain PQ policy has no Falcon consensus pair (`ecdsa+falcon512` is refused there)
    let mut g = genesis(falcon());
    let e = load(&g).unwrap().xdpos.epoch;
    g["config"][xone_chainspec::PQ_POLICY_KEY] = json!({
        "version": 1,
        "consensus": { "pair": "ecdsa+falcon512", "mode": "hybrid", "aggregate": "none" },
        "accounts": { "schemes": [9], "mode": "hybrid" },
        "minCategory": 1,
        "activation": { "registration": 2 * e, "hybrid": 4 * e }
    });
    assert!(load(&g).is_err());
}

#[test]
fn a_row_without_a_pop_is_refused() {
    for (name, pair) in both() {
        let mut ks = keys(pair, 3);
        ks[1].as_object_mut().unwrap().remove("pop");
        refused(&genesis(profile(name, ks)), "keys[1]: pop is required");
    }
}

#[test]
fn a_pop_for_another_address_chain_profile_or_key_is_refused() {
    for (name, pair) in both() {
        let (pk1, _) = proof(pair, 1, [1; 20], CUSTOM_CHAIN_ID, PROFILE_ID);
        let cases: [(&str, [u8; 20], u64, u32, u8); 4] = [
            ("address", [0x77; 20], CUSTOM_CHAIN_ID, PROFILE_ID, 1),
            ("chain id", [1; 20], CUSTOM_CHAIN_ID + 1, PROFILE_ID, 1),
            ("profile id", [1; 20], CUSTOM_CHAIN_ID, PROFILE_ID + 1, 1),
            // the proof of key 2 on the row of key 1
            ("key", [1; 20], CUSTOM_CHAIN_ID, PROFILE_ID, 2),
        ];
        for (what, owner, chain, prof, seed) in cases {
            let mut ks = keys(pair, 2);
            let (_, pop) = proof(pair, seed, owner, chain, prof);
            ks[0]["pop"] = hex(&pop).into();
            assert_eq!(ks[0]["publicKey"], hex(&pk1), "{what}");
            refused(
                &genesis(profile(name, ks)),
                "keys[0]: pop is not a valid proof",
            );
        }
        // wrong length and empty
        for bad in [vec![], vec![1u8; 10]] {
            let mut ks = keys(pair, 2);
            ks[1]["pop"] = hex(&bad).into();
            refused(
                &genesis(profile(name, ks)),
                "keys[1]: pop is not a valid proof",
            );
        }
    }
}

/// The Hello tag changes with every field that changes what a signature means or who signs, and
/// only with those: the same row gives the same tag, and a chain without a row has none.
#[test]
fn profile_tag_follows_every_signing_field() {
    let tag = |p: Value| load(&genesis(p)).unwrap().pq_profile_tag().unwrap();
    let base = tag(lean());
    assert_eq!(base, tag(lean()));
    assert_ne!(base, tag(mldsa()));
    let changed = |key: &str, v: Value| {
        let mut p = lean();
        p[key] = v;
        p
    };
    let mut loaded = 0;
    for (key, v) in [
        ("forkId", json!(12)),
        ("timeoutForm", json!("roundOnly")),
        (
            "leafRule",
            json!({"kind": "fixed", "originRound": 1791, "stride": 3}),
        ),
        (
            "leafRule",
            json!({"kind": "fixed", "originRound": 1790, "stride": 4}),
        ),
        ("switchCommittee", json!("fromRound")),
        ("rosterCheck", json!("exactOrder")),
        ("keysetVersion", json!(2)),
    ] {
        // a value the loader refuses never reaches a peer; count the ones it takes
        if let Ok(spec) = load(&genesis(changed(key, v.clone()))) {
            assert_ne!(spec.pq_profile_tag().unwrap(), base, "{key} {v}");
            loaded += 1;
        }
    }
    assert!(loaded >= 5, "only {loaded} variants loaded");
    // other keys: the keyset hash moves, so the tag does
    let other = profile("ecdsa+leanxmss", keys(PqPair::EcdsaLeanXmss, 4));
    assert_ne!(tag(other), base);
    assert_eq!(load(&net2040()).unwrap().pq_profile_tag(), None);
}

// ------------------------------------------------------------------ key-set rotation

/// Rows of leanXMSS keys of seeds `seeds` (address `[i; 20]` per seed `i`), each key over leaves
/// `0..=hi` and its row over `1..=hi`.
fn lean_rows(seeds: &[u8], hi: u32) -> Vec<Value> {
    use xone_pq_profile::keys::{LeanKey, PqSigningKey};
    seeds
        .iter()
        .enumerate()
        .map(|(n, &i)| {
            let owner = [u8::try_from(n + 1).unwrap(); 20];
            let key = LeanKey::pruned(&[i; 32], 0, hi).unwrap();
            let pop =
                xone_pq_profile::pop::sign_pop(&key, CUSTOM_CHAIN_ID, PROFILE_ID, &owner).unwrap();
            json!({
                "address": hex(&owner),
                "publicKey": hex(&key.public_key()),
                "pop": hex(&pop),
                "leaves": [1, hi],
            })
        })
        .collect()
}

/// A leanXMSS profile (origin round 1790, stride 3) whose key set 2 (`next`) takes over at
/// `from_epoch`, with `origin` as its own origin round.
fn rotated(old: Vec<Value>, next: Vec<Value>, version: u32, from_epoch: u64, origin: u64) -> Value {
    let mut p = profile("ecdsa+leanxmss", old);
    p["nextKeysets"] = json!([{
        "keysetVersion": version,
        "fromEpoch": from_epoch,
        "keysetHash": digest(&next),
        "originRound": origin,
        "keys": next,
    }]);
    p
}

/// Rule by rule (`docs/pq/proposals/leanxmss-key-rotation.md` section 3.3): with the switch at the
/// third V2 epoch (round 2700 at epoch 900), the old range must sign to round 3599 (leaf 5430 from
/// origin 1790), the new range starts at or before the leaf of round 2700 and signs to round 4500
/// (leaf 5403 from its own origin 2700).
#[test]
fn next_key_sets_follow_the_rotation_rules() {
    let base = load(&genesis(lean())).unwrap();
    let (sw, epoch) = (
        base.xdpos.v2.as_ref().unwrap().switch_epoch,
        base.xdpos.epoch,
    );
    assert_eq!(epoch, 900);
    let e = sw + 3;
    let old = lean_rows(&[1, 2, 3], 5_430);
    let new = lean_rows(&[11, 12, 13], 5_403);

    // accepted: each epoch has one key set, and the row's tag covers the rotation
    let spec = load(&genesis(rotated(old.clone(), new.clone(), 2, e, 2_700))).unwrap();
    let p = spec.pq_profile().unwrap();
    assert_eq!(p.keyset_at(e - 1).keyset_version, 1);
    assert_eq!(p.keyset_at(e).keyset_version, 2);
    assert_eq!(p.keyset_at(u64::MAX).keyset_version, 2);
    assert_eq!(p.keysets().count(), 2);
    let plain = load(&genesis(profile("ecdsa+leanxmss", old.clone()))).unwrap();
    assert_ne!(p.tag(), plain.pq_profile().unwrap().tag());
    assert!(plain.pq_profile().unwrap().next_keysets.is_empty());

    // the version counts up by one
    refused(
        &genesis(rotated(old.clone(), new.clone(), 3, e, 2_700)),
        "keysetVersion 3",
    );
    // the switch epoch is after the set before it
    refused(
        &genesis(rotated(old.clone(), new.clone(), 2, sw, 2_700)),
        "is not after",
    );
    // the same addresses
    refused(
        &genesis(rotated(old.clone(), new[..2].to_vec(), 2, e, 2_700)),
        "addresses differ",
    );
    // no key used before
    refused(
        &genesis(rotated(old.clone(), old.clone(), 2, e, 2_700)),
        "used before",
    );
    // the old range reaches one epoch past the switch round
    let short_old = lean_rows(&[1, 2, 3], 3_000);
    refused(
        &genesis(rotated(short_old, new.clone(), 2, e, 2_700)),
        "ends before round 3599",
    );
    // the new count starts at or before the switch round
    refused(
        &genesis(rotated(old.clone(), new.clone(), 2, e, 2_701)),
        "no leaf for the switch round",
    );
    // the new range signs two epochs past the switch round
    let short_new = lean_rows(&[11, 12, 13], 3_000);
    refused(
        &genesis(rotated(old.clone(), short_new, 2, e, 2_700)),
        "two epochs after the switch",
    );
    // the digest of a later key set is checked like the genesis one
    let mut g = genesis(rotated(old, new, 2, e, 2_700));
    g["config"][PQ_PROFILE_KEY]["nextKeysets"][0]["keysetHash"] = hex(&[0u8; 32]).into();
    refused(&g, "nextKeysets[0].keysetHash");
}

/// The Falcon-1024 row loads with 1,793-byte keys and no leaves; a Falcon-512 key, or leaves, is refused;
/// its Hello tag is not the tag of the other pairs; a chain PQ policy cannot name it.
#[test]
fn falcon1024_row_loads_and_refuses_wrong_keys() {
    let f1024 = || profile("ecdsa+falcon1024", keys(PqPair::EcdsaFalcon1024, 3));
    let spec = load(&genesis(f1024())).unwrap();
    let p = spec.pq_profile().unwrap();
    assert_eq!(p.pair, PqPair::EcdsaFalcon1024);
    assert_eq!(p.keys.len(), 3);
    assert_eq!(p.keys[0].leaves, None);
    refused(
        &genesis(profile("ecdsa+falcon1024", keys(PqPair::EcdsaFalcon512, 2))),
        "public key is 897 bytes",
    );
    refused(
        &genesis(profile("ecdsa+falcon512", keys(PqPair::EcdsaFalcon1024, 2))),
        "public key is 1793 bytes",
    );
    let mut ks = keys(PqPair::EcdsaFalcon1024, 2);
    ks[0]["leaves"] = json!([1, 2]);
    refused(
        &genesis(profile("ecdsa+falcon1024", ks)),
        "leaves must be absent",
    );
    let tag = |p: &Value| load(&genesis(p.clone())).unwrap().pq_profile_tag().unwrap();
    let row = f1024();
    let t = tag(&row);
    assert_eq!(t, tag(&row));
    assert_ne!(t, tag(&falcon()));
    assert_ne!(t, tag(&mldsa()));
    assert_ne!(t, tag(&lean()));
    let mut g = genesis(f1024());
    let e = load(&g).unwrap().xdpos.epoch;
    g["config"][xone_chainspec::PQ_POLICY_KEY] = json!({
        "version": 1,
        "consensus": { "pair": "ecdsa+falcon1024", "mode": "hybrid", "aggregate": "none" },
        "accounts": { "schemes": [10], "mode": "hybrid" },
        "minCategory": 1,
        "activation": { "registration": 2 * e, "hybrid": 4 * e }
    });
    assert!(load(&g).is_err());
}
