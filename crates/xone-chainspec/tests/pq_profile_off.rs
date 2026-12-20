//! Without the `pq-profiles-lab` feature a genesis that carries the profile row is refused,
//! so a chain cannot start under a profile its nodes cannot read.
#![cfg(not(feature = "pq-profiles-lab"))]
#![allow(clippy::unwrap_used)] // test helper functions

use serde_json::Value;
use xone_chainspec::{ChainSpec, Error, Network, PQ_PROFILE_KEY};

#[test]
fn profile_row_refused_without_feature() {
    let mut g: Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    g["config"]["chainId"] = 9762u64.into();
    assert!(ChainSpec::from_genesis_json(&g.to_string()).is_ok());
    // any value is refused, even null: the row is never ignored
    for v in [serde_json::json!({"profileId": 1}), Value::Null] {
        g["config"][PQ_PROFILE_KEY] = v;
        let r = ChainSpec::from_genesis_json(&g.to_string());
        assert!(
            matches!(&r, Err(Error::InvalidValue { field, value })
                if *field == PQ_PROFILE_KEY && value.contains("no pq-profiles-lab feature")),
            "{r:?}"
        );
    }
}
