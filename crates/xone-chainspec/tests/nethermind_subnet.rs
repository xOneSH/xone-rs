#![allow(clippy::unwrap_used)]

use serde_json::{json, Value};
use xone_chainspec::{is_nethermind_subnet, load_nethermind_subnet, Error, Network};

fn extra(n: usize) -> String {
    let mut e = vec![0u8; 32];
    for i in 0..n {
        e.extend_from_slice(&[0u8; 19]);
        e.push(u8::try_from(i + 1).unwrap());
    }
    e.extend_from_slice(&[0u8; 65]);
    format!("0x{}", alloy_primitives::hex::encode(e))
}

/// Public Nethermind.Xdc README example (chain id 63473) at eeea280167c1,
/// with a real extraData in place of the documentation ellipsis.
fn example(chain_id: u64) -> Value {
    json!({
        "name": "xdpos-chain",
        "engine": {
            "XDPoSSubnet": {
                "params": {
                    "epoch": 90,
                    "gap": 45,
                    "reward": 2,
                    "switchBlock": 0,
                    "switchEpoch": 0,
                    "foundationWalletAddr": "0xe03629a8664f947f1bea4bced2ce5475e801ac94",
                    "v2Configs": [
                        {
                            "switchRound": 0,
                            "maxMasternodes": 108,
                            "certificateThreshold": 0.667,
                            "timeoutSyncThreshold": 3,
                            "timeoutPeriod": 10,
                            "minePeriod": 1
                        }
                    ]
                }
            }
        },
        "params": { "chainId": chain_id },
        "genesis": {
            "difficulty": "0x1",
            "gasLimit": "0x47b760",
            "timestamp": "0x6a9368ff",
            "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "extraData": extra(4)
        },
        "accounts": {
            "0000000000000000000000000000000000000088": { "balance": "0x1" }
        },
        "nodes": []
    })
}

#[test]
fn a_nethermind_63473_chainspec_loads_as_a_subnet() {
    let raw = example(63473).to_string();
    assert!(is_nethermind_subnet(&raw));
    let (spec, genesis) = load_nethermind_subnet(&raw).unwrap();
    assert!(spec.xdpos.subnet);
    assert_eq!(spec.xdpos.network_name, "xdpos-chain");
    assert_eq!(spec.chain_id, 63473);
    assert_eq!(spec.xdpos.epoch, 90);
    assert_eq!(spec.xdpos.gap, 45);
    assert_eq!(spec.xdpos.reward, 2);
    assert_eq!(spec.xdpos.period, 1);
    let cfg0 = spec.xdpos.v2.as_ref().unwrap().config_at_round(0).unwrap();
    assert_eq!(cfg0.mine_period, 1);
    assert_eq!(cfg0.max_masternodes, 108);
    let h = genesis.to_header(&spec).unwrap();
    assert!(h.is_subnet_layout());
    assert_eq!(h.hash(), spec.genesis_hash);
}

#[test]
fn nethermind_subnet_chainspecs_for_mainnet_and_apothem_are_refused() {
    for id in [50u64, 51] {
        let raw = example(id).to_string();
        let r = load_nethermind_subnet(&raw);
        assert!(
            matches!(&r, Err(Error::InvalidValue { field, .. }) if *field == "XDPoS.networkName"),
            "chain {id}: {r:?}"
        );
    }
}

#[test]
fn official_geth_genesis_and_built_in_networks_are_unchanged() {
    assert!(!is_nethermind_subnet(Network::Net2040.genesis_json()));
    assert!(!is_nethermind_subnet(Network::Mainnet.genesis_json()));
    for net in [Network::Mainnet, Network::Apothem, Network::Net2040] {
        let spec = net.spec();
        assert!(!spec.xdpos.subnet, "{}", net.name());
        let g = net.genesis().unwrap();
        assert_eq!(g.hash(&spec).unwrap(), spec.genesis_hash, "{}", net.name());
        assert!(!g.to_header(&spec).unwrap().is_subnet_layout());
    }
}

#[test]
fn load_custom_accepts_a_nethermind_subnet_file() {
    let spec = xone_chainspec::load_custom(&example(63473).to_string()).unwrap();
    assert!(spec.xdpos.subnet);
    assert_eq!(spec.chain_id, 63473);
}
