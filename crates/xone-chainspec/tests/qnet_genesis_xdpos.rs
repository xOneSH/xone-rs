#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test
//! QNet 5051: the `config.XDPoS` section of the published `genesis/qnet.json` (read by geth-XDC
//! style clients) must equal the `xdpos` values of `genesis/qnet-forks.json` (read by xOneRS).
//! A client with the old section (reward 5000, timeout 60, no round-50,000 config) forks at the
//! first tiered reward (round 50,400). The XDPoS section is not part of the genesis hash.

use alloy_primitives::b256;
use serde_json::Value;
use xone_chainspec::Network;

fn num(v: &Value) -> u64 {
    // `switchBlock` is a string in the fork table and a number in the genesis file.
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .expect("number")
}

#[test]
fn qnet_genesis_xdpos_equals_fork_table() {
    let g: Value = serde_json::from_str(include_str!("../genesis/qnet.json")).unwrap();
    let f: Value = serde_json::from_str(include_str!("../genesis/qnet-forks.json")).unwrap();
    let (g, f) = (&g["config"]["XDPoS"], &f["networks"]["dev"]["xdpos"]);
    for k in [
        "period",
        "epoch",
        "reward",
        "rewardCheckpoint",
        "gap",
        "foudationWalletAddr",
    ] {
        assert!(!f[k].is_null(), "fork table lacks {k}");
        assert_eq!(g[k], f[k], "XDPoS.{k}");
    }
    let (gv, fv) = (&g["v2"], &f["v2"]);
    assert_eq!(
        num(&gv["switchBlock"]),
        num(&fv["switchBlock"]),
        "v2.switchBlock"
    );
    assert_eq!(gv["SwitchEpoch"], fv["switchEpoch"], "v2.switchEpoch");
    let (ga, fa) = (
        gv["allConfigs"].as_object().unwrap(),
        fv["allConfigs"].as_object().unwrap(),
    );
    assert_eq!(
        ga.keys().collect::<Vec<_>>(),
        fa.keys().collect::<Vec<_>>(),
        "allConfigs rounds"
    );
    for (round, fc) in fa {
        for (k, fval) in fc.as_object().unwrap() {
            assert_eq!(&ga[round][k], fval, "allConfigs[{round}].{k}");
        }
        assert_eq!(&ga[round], fc, "allConfigs[{round}]");
    }
    // `v2.config` is geth's CurrentConfig at genesis: the round-0 entry.
    assert_eq!(gv["config"], fa["0"], "v2.config");
    assert_eq!(
        fa.keys().collect::<Vec<_>>(),
        ["0", "1800"],
        "round 0, and the Apothem tiered config from round 1800 (block 2700)"
    );
}

#[test]
fn qnet_genesis_hash_is_the_canonical_reset_genesis() {
    let n = Network::Qnet;
    let spec = n.spec();
    assert_eq!(
        n.genesis().unwrap().hash(&spec).unwrap(),
        b256!("71de95836cf737a797ee11a96001a81140b74b4956ea12ce563c10505117fe8a")
    );
    if cfg!(feature = "pq-devnet") {
        assert_eq!(spec.time_fork("bogota"), Some(1_765_148_583));
        assert!(spec.frame_fee_burn);
        assert_eq!(
            spec.pq_v05_stage4_block,
            xone_chainspec::ForkBlock::At(8100)
        );
        assert_eq!(
            spec.pq_registry_upgrade_block,
            xone_chainspec::ForkBlock::At(5400)
        );
    }
}

#[test]
fn qnet_pq_registry_upgrade_runtime_is_pinned() {
    let pinned = include_str!("../../xone-consensus/contracts/PQRegistry.bin-runtime")
        .trim()
        .trim_start_matches("0x");
    let bytes = alloy_primitives::hex::decode(pinned).expect("valid hex runtime");
    assert_eq!(
        bytes.len(),
        19_102,
        "pinned PQRegistry.bin-runtime byte size"
    );
    assert_eq!(
        alloy_primitives::keccak256(&bytes),
        b256!("eca256fd298e5f67bf718b914477cc3bb6e9a6acb440ed768e69a9bce928e263")
    );
}
