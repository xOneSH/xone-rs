//! The `xonePqPolicy` genesis row at load: a build with a PQ feature reads and checks it, a
//! build without one refuses it, chain ids 50 and 51 refuse it in every build, an unknown `xonePq`
//! row stops the load, and `ChainSpec::check_pq_policy_json` runs the same check in every build.
#![allow(clippy::unwrap_used)] // test helper functions

use serde_json::{json, Value};
use xone_chainspec::{ChainSpec, Error, Genesis, Network, PqPolicy, PQ_POLICY_KEY};

const CUSTOM_CHAIN_ID: u64 = 9933;
const PQ_BUILD: bool = cfg!(any(feature = "pq-devnet", feature = "pq-profiles-lab"));

fn net2040() -> Value {
    let mut g: Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    g["config"]["chainId"] = CUSTOM_CHAIN_ID.into();
    g
}

/// `(registration, hybrid)`: the first epoch start above the V2 switch block, and two epochs later.
fn heights(g: &Value) -> (u64, u64) {
    let spec = ChainSpec::from_genesis_json(&g.to_string()).unwrap();
    let e = spec.xdpos.epoch;
    let s = spec.xdpos.v2.as_ref().unwrap().switch_block;
    let r = (s / e + 1) * e;
    (r, r + 2 * e)
}

fn row(g: &Value, schemes: &[u16]) -> Value {
    let (r, h) = heights(g);
    json!({
        "version": 1,
        "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
        "accounts": { "schemes": schemes, "mode": "hybrid" },
        "minCategory": 3,
        "activation": { "registration": r, "hybrid": h, "pqOnly": null }
    })
}

fn with_row(mut g: Value, key: &str, row: Value) -> Value {
    g["config"][key] = row;
    g
}

fn load(g: &Value) -> Result<ChainSpec, Error> {
    ChainSpec::from_genesis_json(&g.to_string())
}

/// The refusal names `field` and carries `needle`.
fn refused(r: Result<ChainSpec, Error>, field: &str, needle: &str) {
    match r {
        Err(Error::InvalidValue { field: f, value }) => {
            assert_eq!(f, field, "{value}");
            assert!(value.contains(needle), "wanted `{needle}` in `{value}`");
        }
        other => panic!("wanted a refusal with `{needle}`, got {other:?}"),
    }
}

/// A build with a PQ feature reads the row; one without refuses it, even null.
#[test]
fn the_row_loads_only_in_a_build_that_can_enforce_it() {
    let base = net2040();
    assert!(load(&base).unwrap().pq_policy().is_none());
    let g = with_row(base.clone(), PQ_POLICY_KEY, row(&base, &[2, 3]));
    if PQ_BUILD {
        let spec = load(&g).unwrap();
        let p = spec.pq_policy().unwrap();
        assert_eq!(p.accounts.schemes, [2, 3]);
        assert!(p.allows_account(2) && p.allows_account(3));
        assert!(!p.allows_account(8) && !p.allows_account(9));
        let ctx = xone_chainspec::PolicyContext {
            chain_id: CUSTOM_CHAIN_ID,
            epoch: spec.xdpos.epoch,
            v2_switch: spec.xdpos.v2.as_ref().map(|v| v.switch_block),
        };
        let direct = PqPolicy::from_value(&row(&base, &[2, 3]), ctx).unwrap();
        assert_eq!(p.policy_hash(), direct.policy_hash());
        // the genesis hash does not depend on the row
        assert_eq!(spec.genesis_hash, load(&base).unwrap().genesis_hash);
    } else {
        refused(
            load(&g),
            PQ_POLICY_KEY,
            "neither the pq-devnet nor the pq-profiles-lab feature",
        );
        refused(
            load(&with_row(base.clone(), PQ_POLICY_KEY, Value::Null)),
            PQ_POLICY_KEY,
            "cannot enforce it",
        );
    }
}

/// Mainnet and Apothem refuse the row in every build, with or without a PQ feature.
#[test]
fn mainnet_and_apothem_refuse_the_row_in_every_build() {
    // a genesis on chain id 50 or 51 (the Mainnet and Apothem ids) is refused at load and by the
    // check, whatever the row says and whether or not the build has a PQ feature
    for id in [50u64, 51] {
        let mut g = net2040();
        g["config"]["chainId"] = id.into();
        let r = row(&g, &[2]);
        g["config"][PQ_POLICY_KEY] = r;
        refused(
            load(&g),
            PQ_POLICY_KEY,
            &format!("not allowed on chain id {id}"),
        );
        assert!(matches!(
            ChainSpec::check_pq_policy_json(&g.to_string()),
            Err(Error::InvalidValue { field, value }) if field == PQ_POLICY_KEY && value.contains(&format!("not allowed on chain id {id}"))
        ));
        g["config"][PQ_POLICY_KEY] = json!("anything");
        refused(load(&g), PQ_POLICY_KEY, "not allowed on chain id");
    }
    // the built-in Mainnet and Apothem specs carry no row
    assert!(Network::Mainnet.spec().pq_policy().is_none());
    assert!(Network::Apothem.spec().pq_policy().is_none());
    assert!(Network::Qnet.spec().pq_policy().is_none());
}

/// A later `xonePq` row this build does not know stops the load instead of being skipped.
#[test]
fn an_unknown_xone_pq_row_is_refused_in_every_build() {
    let base = net2040();
    for key in ["xonePqPolicyV2", "xonePqForkPlan", "XONEPQPOLICYFORK"] {
        let g = with_row(base.clone(), key, row(&base, &[2]));
        refused(load(&g), "config", key);
    }
    // keys that only look alike are not this build's business
    let g = with_row(base.clone(), "xonePolicy", json!(1));
    assert!(load(&g).is_ok());
}

/// The key is matched without regard to case, as every other config key is.
#[test]
fn the_key_is_case_folded() {
    let base = net2040();
    let g = with_row(base.clone(), "XonePqPolicy", row(&base, &[2]));
    if PQ_BUILD {
        assert!(load(&g).unwrap().pq_policy().is_some());
    } else {
        refused(load(&g), PQ_POLICY_KEY, "cannot enforce it");
    }
}

/// A genesis paired with a `--chainspec` table never carries the row.
#[test]
fn a_genesis_paired_with_a_fork_table_refuses_the_row() {
    let base = net2040();
    let g = with_row(base.clone(), PQ_POLICY_KEY, row(&base, &[2]));
    let json = g.to_string();
    let genesis = Genesis::from_json(&json).unwrap();
    let mut spec = Network::Net2040.spec();
    refused(
        spec.read_pq_rows_from_genesis(&json, &genesis)
            .map(|()| spec.clone()),
        PQ_POLICY_KEY,
        "--chainspec",
    );
    let g = with_row(base, "xonePqPolicyV2", json!({}));
    let json = g.to_string();
    let mut spec = Network::Net2040.spec();
    refused(
        spec.read_pq_rows_from_genesis(&json, &Genesis::from_json(&json).unwrap())
            .map(|()| spec.clone()),
        "config",
        "xonePqPolicyV2",
    );
}

/// Under Ethereum rules the row is refused.
#[test]
fn an_ethereum_rules_genesis_refuses_the_row() {
    let mut base = net2040();
    base["config"]["xoneRules"] = json!("ethereum");
    let r = row(&net2040(), &[2]);
    let g = with_row(base, PQ_POLICY_KEY, r);
    refused(load(&g), PQ_POLICY_KEY, "Ethereum rules");
}

/// `check_pq_policy_json` runs the start-up check in every build: a valid row gives its hash, an id
/// the build does not know or a broken rule is the start-up error.
#[test]
fn the_check_runs_the_start_up_rules_in_every_build() {
    let base = net2040();
    assert_eq!(
        ChainSpec::check_pq_policy_json(&base.to_string()).unwrap(),
        None
    );
    let g = with_row(base.clone(), PQ_POLICY_KEY, row(&base, &[2, 3]));
    let p = ChainSpec::check_pq_policy_json(&g.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(p.accounts.schemes, [2, 3]);
    if PQ_BUILD {
        assert_eq!(
            load(&g).unwrap().pq_policy().unwrap().policy_hash(),
            p.policy_hash()
        );
    }
    let missing = with_row(base.clone(), PQ_POLICY_KEY, row(&base, &[2, 0x17]));
    for r in [
        ChainSpec::check_pq_policy_json(&missing.to_string()).map(|_| ()),
        load(&missing).map(drop),
    ] {
        match r {
            Err(Error::InvalidValue { field, value }) => {
                assert_eq!(field, PQ_POLICY_KEY);
                assert!(
                    value.contains("0x0017") || (!PQ_BUILD && value.contains("cannot enforce")),
                    "{value}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
    let mut late = row(&base, &[2]);
    late["activation"]["hybrid"] = late["activation"]["registration"].clone();
    let g = with_row(base.clone(), PQ_POLICY_KEY, late);
    assert!(matches!(
        ChainSpec::check_pq_policy_json(&g.to_string()),
        Err(Error::InvalidValue { value, .. }) if value.contains("at least two epochs")
    ));
    let g = with_row(base.clone(), PQ_POLICY_KEY, row(&base, &[2, 6]));
    assert!(matches!(
        ChainSpec::check_pq_policy_json(&g.to_string()),
        Err(Error::InvalidValue { value, .. }) if value.contains("stateful")
    ));
}

/// The ML-DSA-87 consensus pair: an `ecdsa+mldsa87` row with `minCategory 5` passes the start-up check (the
/// `xone pq policy-check` path) and, in a PQ build, sets the hybrid consensus id to `0x0003`; under
/// `minCategory 5` the ML-DSA-65 pair and account id `0x0002` are refused. Without a row the
/// consensus id stays ML-DSA-65.
#[test]
fn the_mldsa87_pair_row_is_accepted_at_category_5() {
    let base = net2040();
    assert_eq!(load(&base).unwrap().pq_consensus_id(), 0x0002);
    let mut r = row(&base, &[3]);
    r["consensus"]["pair"] = json!("ecdsa+mldsa87");
    r["minCategory"] = json!(5);
    let g = with_row(base.clone(), PQ_POLICY_KEY, r.clone());
    let p = ChainSpec::check_pq_policy_json(&g.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(p.consensus.pair, xone_chainspec::PolicyPair::EcdsaMlDsa87);
    if PQ_BUILD {
        let spec = load(&g).unwrap();
        assert_eq!(spec.pq_consensus_id(), 0x0003);
        assert_eq!(spec.pq_policy().unwrap().policy_hash(), p.policy_hash());
        let ml65 = with_row(base.clone(), PQ_POLICY_KEY, row(&base, &[3]));
        assert_eq!(load(&ml65).unwrap().pq_consensus_id(), 0x0002);
    }
    let mut low = r.clone();
    low["consensus"]["pair"] = json!("ecdsa+mldsa65");
    let g = with_row(base.clone(), PQ_POLICY_KEY, low);
    assert!(matches!(
        ChainSpec::check_pq_policy_json(&g.to_string()),
        Err(Error::InvalidValue { value, .. })
            if value.contains("consensus.pair") && value.contains("below minCategory 5")
    ));
    let mut two = r;
    two["accounts"]["schemes"] = json!([2, 3]);
    let g = with_row(base, PQ_POLICY_KEY, two);
    assert!(matches!(
        ChainSpec::check_pq_policy_json(&g.to_string()),
        Err(Error::InvalidValue { value, .. })
            if value.contains("accounts.schemes") && value.contains("0x0002")
    ));
}
