#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // integration test
//! `V2Config` at every switch round of 50, 51 and net2040, at `r - 1`, `r` and `r + 1`, against
//! the `allConfigs` map the exporter took from geth-XDC (`V2.Config(round)`: the entry with the
//! largest switch round not above `round`). Two networks stay independent in one process.

use serde_json::Value;
use xone_chainspec::Network;

fn exported(key: &str) -> Vec<(u64, Value)> {
    let all: Value = serde_json::from_str(include_str!("../generated/forks.json")).unwrap();
    let cfgs = all["networks"][key]["xdpos"]["v2"]["allConfigs"]
        .as_object()
        .expect("allConfigs");
    let mut v: Vec<(u64, Value)> = cfgs
        .iter()
        .map(|(k, c)| (k.parse().unwrap(), c.clone()))
        .collect();
    v.sort_by_key(|x| x.0);
    v
}

fn geth_config(list: &[(u64, Value)], round: u64) -> &Value {
    &list.iter().rev().find(|(r, _)| *r <= round).unwrap().1
}

fn check(net: Network, chain: &str, key: &str) {
    let spec = net.spec();
    let v2 = spec.xdpos.v2.as_ref().expect("v2");
    let list = exported(key);
    assert_eq!(v2.configs.len(), list.len(), "{chain}");
    for (r, _) in &list {
        for round in [r.saturating_sub(1), *r, r + 1] {
            let want = geth_config(&list, round);
            let have = v2.config_at_round(round).unwrap();
            let ctx = format!("chain {chain} round {round}");
            assert_eq!(
                have.mine_period,
                want["minePeriod"].as_u64().unwrap(),
                "{ctx}"
            );
            assert_eq!(
                have.timeout_period,
                want["timeoutPeriod"].as_u64().unwrap(),
                "{ctx}"
            );
            assert_eq!(
                have.timeout_sync_threshold,
                want["timeoutSyncThreshold"].as_u64().unwrap(),
                "{ctx}"
            );
            assert_eq!(
                have.max_masternodes,
                want["maxMasternodes"].as_u64().unwrap(),
                "{ctx}"
            );
            assert_eq!(
                have.cert_threshold,
                want["certificateThreshold"].as_f64().unwrap(),
                "{ctx}"
            );
        }
    }
}

#[test]
fn v2_config_at_every_switch_round_equals_geth_for_50_51_and_net2040() {
    check(Network::Mainnet, "50", "mainnet");
    check(Network::Apothem, "51", "apothem");
    check(Network::Net2040, "2040", "net2040");
}

#[test]
fn two_networks_in_one_process_do_not_share_config() {
    let (a, b) = (Network::Mainnet.spec(), Network::Apothem.spec());
    assert_ne!(a.chain_id, b.chain_id);
    let av = a.xdpos.v2.as_ref().unwrap();
    let bv = b.xdpos.v2.as_ref().unwrap();
    assert_ne!(av.switch_block, bv.switch_block);
    // asking one network does not change the answer of the other
    let before = bv.config_at_round(900_000).cloned();
    let _ = av.config_at_round(900_000);
    assert_eq!(bv.config_at_round(900_000).cloned(), before);
    assert_eq!(Network::Mainnet.spec().chain_id, a.chain_id);
}
