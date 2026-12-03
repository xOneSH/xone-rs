//! `ChainSpec::from_genesis_json`: the `config` block of a genesis file as a chain spec.
#![allow(clippy::unwrap_used)] // test helper functions

use serde_json::Value;
use xone_chainspec::{ChainSpec, Error, ForkBlock, Genesis, Network};

fn net2040() -> Value {
    serde_json::from_str(Network::Net2040.genesis_json()).unwrap()
}

fn load(v: &Value) -> Result<ChainSpec, Error> {
    ChainSpec::from_genesis_json(&v.to_string())
}

#[test]
fn net2040_genesis_file_is_the_built_in_spec() {
    let spec = ChainSpec::from_genesis_json(Network::Net2040.genesis_json()).unwrap();
    assert_eq!(spec, Network::Net2040.spec());
    // hash read from the net2040 archive, `eth_getBlockByNumber(0)`
    assert_eq!(
        format!("{:?}", spec.genesis_hash),
        "0x8d8ff2e9d8369b7b4af5a84eb010e2b1a358eefa9f971985435d538dda235714"
    );
    assert_eq!(spec.chain_id, 2040);
    assert_eq!(
        spec.tip_fixed_reward,
        ForkBlock::At(16_200),
        "legacy key tipUpgradeRewardBlock"
    );
    assert_eq!(spec.tip_epoch_halving, ForkBlock::At(999_999_999));
    assert_eq!(spec.tip_proportional_reward, ForkBlock::Never);
    assert_eq!(spec.amsterdam, ForkBlock::At(21_600));
}

#[test]
fn bad_xdpos_parameters_are_refused_at_load() {
    let refused = |key: &str, v: Value, field: &str| {
        let mut g = net2040();
        let mut at = &mut g["config"]["XDPoS"];
        for k in key.split('.') {
            at = &mut at[k];
        }
        *at = v;
        let r = load(&g);
        assert!(
            matches!(&r, Err(Error::InvalidValue { field: f, .. }) if *f == field),
            "{key}: {r:?}"
        );
    };
    refused("epoch", 0.into(), "XDPoS.epoch");
    let epoch = net2040()["config"]["XDPoS"]["epoch"].as_u64().unwrap();
    refused("gap", (epoch + 1).into(), "XDPoS.gap");
    refused("v2.switchBlock", (epoch + 1).into(), "XDPoS.v2.switchBlock");
    assert!(load(&net2040()).is_ok());
}

#[test]
fn a_zero_foundation_wallet_is_refused_at_load() {
    let mut g = net2040();
    g["config"]["XDPoS"]["foudationWalletAddr"] =
        "0x0000000000000000000000000000000000000000".into();
    assert!(
        matches!(load(&g), Err(Error::InvalidValue { field, .. }) if field == "XDPoS.foudationWalletAddr")
    );
    g["config"]["XDPoS"]["foudationWalletAddr"] =
        "0x0000000000000000000000000000000000000068".into();
    assert!(load(&g).is_ok());
}

#[test]
fn a_required_row_that_is_absent_is_a_typed_error() {
    for key in [
        "tipTRC21FeeBlock",
        "gas50xBlock",
        "tipSigningBlock",
        "londonBlock",
    ] {
        let mut g = net2040();
        g["config"].as_object_mut().unwrap().remove(key);
        assert!(
            matches!(load(&g), Err(Error::MissingFork(k)) if k == key),
            "{key}"
        );
        g["config"][key] = Value::Null;
        assert!(
            matches!(load(&g), Err(Error::MissingFork(k)) if k == key),
            "{key} null"
        );
    }
}

#[test]
fn an_optional_row_that_is_absent_is_never() {
    let mut g = net2040();
    for key in ["pragueBlock", "osakaBlock", "amsterdamBlock", "cancunBlock"] {
        g["config"].as_object_mut().unwrap().remove(key);
    }
    let s = load(&g).unwrap();
    assert_eq!(
        (s.prague, s.osaka, s.amsterdam, s.cancun),
        (
            ForkBlock::Never,
            ForkBlock::Never,
            ForkBlock::Never,
            ForkBlock::Never
        )
    );
}

#[test]
fn other_config_errors_are_typed() {
    let mut g = net2040();
    g["config"]["definitelyUnknownBlock"] = 5.into();
    assert!(matches!(load(&g), Err(Error::UnmodelledFork(k)) if k == "definitelyUnknownBlock"));

    g["config"]
        .as_object_mut()
        .unwrap()
        .remove("definitelyUnknownBlock");
    g["config"]["daoForkBlock"] = 5.into();
    assert!(matches!(load(&g), Err(Error::UnmodelledFork(k)) if k == "daoForkBlock"));

    let mut g = net2040();
    g["config"]["tipFixedRewardBlock"] = 17_000.into();
    assert!(matches!(
        load(&g),
        Err(Error::InvalidValue {
            field: "config block",
            ..
        })
    ));
    g["config"]["tipFixedRewardBlock"] = 16_200.into();
    assert!(load(&g).is_ok(), "both keys with the same value");

    let mut g = net2040();
    g["config"]["londonBlock"] = "0x10".into();
    assert!(matches!(
        load(&g),
        Err(Error::InvalidValue {
            field: "config block",
            ..
        })
    ));

    let mut g = net2040();
    g["config"].as_object_mut().unwrap().remove("XDPoS");
    assert!(matches!(load(&g), Err(Error::MissingConfig("XDPoS"))));

    let mut g = net2040();
    g["config"]["XDPoS"]["v2"]
        .as_object_mut()
        .unwrap()
        .remove("allConfigs");
    assert!(matches!(load(&g), Err(Error::Json(_))));

    let mut g = net2040();
    g["config"]["XDPoS"]["SkipV1Validation"] = true.into();
    assert!(matches!(load(&g), Err(Error::Unsupported(_))));

    let mut g = net2040();
    g["config"].as_object_mut().unwrap().remove("chainId");
    assert!(matches!(load(&g), Err(Error::MissingConfig("chainId"))));
}

/// Rename key `from` of `obj` to `to`, keeping its value.
fn rename(obj: &mut Value, from: &str, to: &str) {
    let m = obj.as_object_mut().unwrap();
    let v = m.remove(from).unwrap();
    m.insert(to.into(), v);
}

/// keys are matched without regard to case, as Go's decoder does: a mis-cased `alloc` keeps
/// its accounts (same genesis hash) and mis-cased XDPoS keys load to the same spec.
#[test]
fn genesis_keys_match_without_regard_to_case() {
    let want = load(&net2040()).unwrap();
    let mut g = net2040();
    rename(&mut g, "alloc", "Alloc");
    rename(&mut g, "extraData", "ExtraData");
    rename(&mut g["config"], "XDPoS", "xdpos");
    rename(&mut g["config"], "berlinBlock", "BerlinBlock");
    rename(&mut g["config"]["xdpos"], "epoch", "Epoch");
    rename(
        &mut g["config"]["xdpos"]["v2"],
        "switchEpoch",
        "SwitchEpoch",
    );
    rename(
        &mut g["config"]["xdpos"]["v2"]["allConfigs"]["0"],
        "minePeriod",
        "MinePeriod",
    );
    rename(
        &mut g["config"]["xdpos"]["v2"]["allConfigs"]["0"]["expTimeoutConfig"],
        "base",
        "Base",
    );
    let got = load(&g).unwrap();
    assert_eq!(got, want);
    assert_eq!(
        xone_chainspec::Genesis::from_json(&g.to_string())
            .unwrap()
            .state_root(),
        xone_chainspec::Genesis::from_json(Network::Net2040.genesis_json())
            .unwrap()
            .state_root()
    );
    // a key and its case variant together are refused, not silently dropped
    let mut g = net2040();
    g["Alloc"] = serde_json::json!({});
    assert!(matches!(
        load(&g),
        Err(Error::InvalidValue {
            field: "genesis key",
            ..
        })
    ));
}

/// an XDPoS genesis that the heuristic sends to Ethereum rules is named, with the reason.
#[test]
fn an_xdpos_genesis_under_ethereum_rules_names_the_reason() {
    let g = net2040();
    assert_eq!(
        ChainSpec::xdpos_genesis_ethereum_reason(&g.to_string()),
        None
    );
    let mut g2 = g.clone();
    g2["config"]["shanghaiTime"] = serde_json::json!(0);
    assert!(load(&g2).unwrap().ethereum_rules);
    assert_eq!(
        ChainSpec::xdpos_genesis_ethereum_reason(&g2.to_string()).as_deref(),
        Some("config sets `shanghaiTime`")
    );
    let mut g3 = g.clone();
    g3["extraData"] = serde_json::json!(format!("0x{}", "00".repeat(40)));
    assert!(ChainSpec::xdpos_genesis_ethereum_reason(&g3.to_string())
        .unwrap()
        .contains("extraData is 40 bytes"));
}

/// alloc storage keys and values shorter than 32 bytes are left-padded, as geth.
#[test]
fn short_alloc_storage_is_left_padded() {
    let mut short = net2040();
    let mut long = net2040();
    let addr = "0x00000000000000000000000000000000000000aa";
    short["alloc"][addr] =
        serde_json::json!({"balance": "0x1", "storage": {"0x22": "0x1", "0x0100": "0xff"}});
    long["alloc"][addr] = serde_json::json!({"balance": "0x1", "storage": {
        format!("0x{:064x}", 0x22): format!("0x{:064x}", 1),
        format!("0x{:064x}", 0x100): format!("0x{:064x}", 0xff),
    }});
    let root = |g: &Value| {
        xone_chainspec::Genesis::from_json(&g.to_string())
            .unwrap()
            .state_root()
    };
    assert_eq!(root(&short), root(&long));
    // more than 32 bytes, or one slot twice, is refused
    let mut bad = net2040();
    bad["alloc"][addr] = serde_json::json!({"storage": {format!("0x{}", "1".repeat(65)): "0x1"}});
    assert!(xone_chainspec::Genesis::from_json(&bad.to_string()).is_err());
    let mut twice = net2040();
    twice["alloc"][addr] = serde_json::json!({"storage": {"0x01": "0x1", "0x0001": "0x2"}});
    assert!(xone_chainspec::Genesis::from_json(&twice.to_string()).is_err());
}

/// One address in two spellings is refused, not merged by key sort order.
#[test]
fn alloc_address_given_twice_is_refused() {
    let hex = "00000000000000000000000000000000000000aa";
    for other in [
        format!("xdc{hex}"),
        hex.to_string(),
        format!("0x{}", hex.to_uppercase()),
    ] {
        let mut g = net2040();
        g["alloc"][format!("0x{hex}")] = serde_json::json!({"balance": "0x1"});
        g["alloc"][other.as_str()] = serde_json::json!({"balance": "0x2"});
        let err = xone_chainspec::Genesis::from_json(&g.to_string()).unwrap_err();
        assert!(err.to_string().contains("given twice"), "{other}: {err}");
    }
}

/// `config.xoneRules` names the rule set and wins over the shape of the file; without it the
/// shape decides exactly as before.
#[test]
fn the_explicit_rules_key_decides_and_its_absence_keeps_the_heuristic() {
    let g = net2040();
    let base = load(&g).unwrap();
    assert!(!base.ethereum_rules);

    // absent: unchanged heuristic (a marker key gives Ethereum rules)
    let mut marker = g.clone();
    marker["config"]["shanghaiTime"] = serde_json::json!(0);
    assert!(load(&marker).unwrap().ethereum_rules);

    // "xdc" keeps an XDPoS genesis on XDC rules despite the marker key, and the unmodelled-fork
    // error stays in force
    let mut xdc = marker.clone();
    xdc["config"]["xoneRules"] = serde_json::json!("xdc");
    let spec = load(&xdc).unwrap();
    assert!(!spec.ethereum_rules);
    assert_eq!(spec.genesis_hash, base.genesis_hash);
    assert_eq!(
        ChainSpec::xdpos_genesis_ethereum_reason(&xdc.to_string()),
        None
    );
    let mut typo = xdc.clone();
    typo["config"]["daoForkBlock"] = serde_json::json!(0);
    assert!(matches!(load(&typo), Err(Error::UnmodelledFork(k)) if k == "daoForkBlock"));

    // "ethereum" switches a full-length XDPoS genesis without any marker key, and says so
    let mut eth = g.clone();
    eth["config"]["xoneRules"] = serde_json::json!("ethereum");
    assert!(load(&eth).unwrap().ethereum_rules);
    assert_eq!(
        ChainSpec::xdpos_genesis_ethereum_reason(&eth.to_string()).as_deref(),
        Some("config sets `xoneRules: ethereum`")
    );

    // the key matches without regard to case, as the other config keys
    let mut cased = g.clone();
    cased["config"]["XoneRules"] = serde_json::json!("Ethereum");
    assert!(load(&cased).unwrap().ethereum_rules);

    // any other value is a typed error, never a silent default
    for bad in [
        serde_json::json!("eth"),
        serde_json::json!(1),
        serde_json::json!(null),
    ] {
        let mut b = g.clone();
        b["config"]["xoneRules"] = bad;
        assert!(matches!(
            load(&b),
            Err(Error::InvalidValue {
                field: "xoneRules",
                ..
            })
        ));
    }
}

/// F-2026-19601, geth xdc.24 `V2.BALSealBlock`: a setting of the V2 section, unset by default. Unset it
/// never binds the block access list hash; set, from that block on (`V2.IsBALSeal`: `number >= block`).
#[test]
fn audit_f19601_bal_seal_block_is_unset_by_default_and_binds_from_its_block() {
    use alloy_primitives::B256;
    use xone_primitives::Header;
    let spec = load(&net2040()).unwrap();
    let v2 = spec.xdpos.v2.as_ref().unwrap();
    assert_eq!(v2.bal_seal_block, None);
    assert!(Network::ALL.iter().all(|n| n
        .spec()
        .xdpos
        .v2
        .as_ref()
        .is_none_or(|v| v.bal_seal_block.is_none())));
    assert!(!v2.is_bal_seal(0) && !v2.is_bal_seal(u64::MAX));

    let mut g = net2040();
    g["config"]["XDPoS"]["v2"]["balSealBlock"] = 1_000_000u64.into();
    let spec = load(&g).unwrap();
    let v2 = spec.xdpos.v2.as_ref().unwrap();
    assert_eq!(v2.bal_seal_block, Some(1_000_000));
    assert!(!v2.is_bal_seal(999_999) && v2.is_bal_seal(1_000_000) && v2.is_bal_seal(1_000_001));

    // the digest of a header that carries the field: the old one before the block, the bound one from it
    let mut h = Header {
        extra_data: vec![2u8; 12].into(),
        base_fee: Some(alloy_primitives::U256::from(1u64)),
        block_access_list_hash: Some(B256::repeat_byte(0xba)),
        ..Header::default()
    };
    h.number = 999_999;
    assert_eq!(spec.v2_sig_hash(&h), h.v2_sig_hash());
    h.number = 1_000_000;
    assert_eq!(spec.v2_sig_hash(&h), h.v2_sig_hash_with(true));
    assert_ne!(spec.v2_sig_hash(&h), h.v2_sig_hash());
    h.number = 1_000_001;
    let a = spec.v2_sig_hash(&h);
    h.block_access_list_hash = Some(B256::repeat_byte(0xbb));
    assert_ne!(spec.v2_sig_hash(&h), a, "bound: the field is in the seal");
    // unset: the field is never in the seal
    let mut base = net2040();
    base["config"]["XDPoS"]["v2"]
        .as_object_mut()
        .unwrap()
        .remove("balSealBlock");
    let unset = load(&base).unwrap();
    let b = unset.v2_sig_hash(&h);
    h.block_access_list_hash = Some(B256::repeat_byte(0xba));
    assert_eq!(unset.v2_sig_hash(&h), b);

    // a value that is not a block number is refused
    g["config"]["XDPoS"]["v2"]["balSealBlock"] = "soon".into();
    assert!(load(&g).is_err());
}

#[test]
fn a_non_empty_network_name_selects_subnet_mode() {
    let mut g = net2040();
    g["config"]["XDPoS"]["networkName"] = "xdc-subnet".into();
    let spec = load(&g).unwrap();
    assert!(spec.xdpos.subnet);
    assert_eq!(spec.xdpos.network_name, "xdc-subnet");
    assert!(spec.xdpos.is_subnet_epoch_switch(0));
    assert!(spec.xdpos.is_subnet_epoch_switch(spec.xdpos.epoch));
    assert!(!spec.xdpos.is_subnet_epoch_switch(1));
    assert_eq!(
        spec.xdpos.subnet_epoch_of(spec.xdpos.epoch * 2 + 3),
        Some(2)
    );
    let h = Genesis::from_json(&g.to_string())
        .unwrap()
        .to_header(&spec)
        .unwrap();
    assert!(h.subnet_layout);
    assert!(!h.ethereum_layout);
    assert_ne!(
        spec.genesis_hash,
        Network::Net2040.spec().genesis_hash,
        "subnet genesis hash uses the official list tail, not the packed XDC tail"
    );
}

#[test]
fn mainnet_and_apothem_chain_ids_refuse_subnet_mode() {
    for id in [50u64, 51] {
        let mut g = net2040();
        g["config"]["chainId"] = id.into();
        g["config"]["XDPoS"]["networkName"] = "xdc-subnet".into();
        let r = load(&g);
        assert!(
            matches!(&r, Err(Error::InvalidValue { field, .. }) if *field == "XDPoS.networkName"),
            "chain {id}: {r:?}"
        );
    }
}

#[test]
fn built_in_networks_are_not_subnets_and_keep_their_genesis_hashes() {
    for net in [
        Network::Mainnet,
        Network::Apothem,
        Network::Devnet,
        Network::Devnet551,
        Network::Net2040,
    ] {
        let spec = net.spec();
        assert!(!spec.xdpos.subnet, "{}", net.name());
        assert!(spec.xdpos.network_name.is_empty(), "{}", net.name());
        assert!(!spec.xdpos.is_subnet_epoch_switch(0));
        assert_eq!(spec.xdpos.subnet_epoch_of(0), None);
        let g = net.genesis().unwrap();
        assert_eq!(g.hash(&spec).unwrap(), spec.genesis_hash, "{}", net.name());
        assert!(!g.to_header(&spec).unwrap().subnet_layout);
    }
}

#[test]
fn official_style_subnet_genesis_loads() {
    // Puppeth writes a slim V2 config, early EVM ladder only, networkName, denom
    // and top-level nextValidators (XinFinOrg/XDC-Subnet at 5f9d76693293).
    let mut g = net2040();
    g["config"]["chainId"] = 63473.into();
    let cfg = g["config"].as_object_mut().unwrap();
    for key in [
        "istanbulBlock",
        "berlinBlock",
        "londonBlock",
        "tip2019Block",
        "tipSigningBlock",
        "tipRandomizeBlock",
        "tipNoHalvingMNRewardBlock",
        "tipXDCXBlock",
        "tipXDCXCancellationFeeBlock",
        "tipTRC21FeeBlock",
        "gas50xBlock",
        "tipXDCXMinerDisableBlock",
        "tipXDCXReceiverDisableBlock",
        "pragueBlock",
        "osakaBlock",
        "amsterdamBlock",
        "cancunBlock",
        "shanghaiBlock",
        "mergeBlock",
    ] {
        cfg.remove(key);
    }
    g["config"]["XDPoS"]["networkName"] = "xdc-subnet".into();
    g["config"]["XDPoS"]["denom"] = "sdc".into();
    let v2cfg = g["config"]["XDPoS"]["v2"]["allConfigs"]["0"]
        .as_object_mut()
        .unwrap();
    for key in [
        "maxMasternodes",
        "maxProtectorNodes",
        "maxObserverNodes",
        "masternodeReward",
        "protectorReward",
        "observerReward",
        "minimumMinerBlockPerEpoch",
        "limitPenaltyEpoch",
        "minimumSigningTx",
        "expTimeoutConfig",
    ] {
        v2cfg.remove(key);
    }
    g["nextValidators"] = serde_json::json!(["0x0000000000000000000000000000000000000068"]);
    let genesis = xone_chainspec::Genesis::from_json(&g.to_string()).unwrap();
    assert_eq!(genesis.next_validators.len(), 1);
    let spec = load(&g).unwrap();
    assert!(spec.xdpos.subnet);
    assert_eq!(spec.xdpos.network_name, "xdc-subnet");
    assert_eq!(spec.chain_id, 63473);
    assert_eq!(spec.istanbul, ForkBlock::Never);
    assert_eq!(spec.london, ForkBlock::Never);
    assert_eq!(spec.tip_signing, ForkBlock::Never);
    let cfg0 = spec.xdpos.v2.as_ref().unwrap().config_at_round(0).unwrap();
    assert_eq!(cfg0.max_masternodes, 108);
    assert_eq!(cfg0.max_protector_nodes, 0);
    let h = genesis.to_header(&spec).unwrap();
    assert!(h.subnet_layout);
    assert!(h.validators.is_empty());
    assert!(h.next_validators.is_empty());
    assert!(h.penalties.is_empty());
    assert_eq!(h.hash(), spec.genesis_hash);
}

/// the genesis `conformance/devnet/genesis.sh` writes (steps 1-3, no tool run) is a
/// post-Merge Ethereum genesis with Prague at time 0 and the deposit contract at 0x4242..42.
#[test]
fn devnet_1494_genesis_script_output_loads() {
    let dir = std::env::temp_dir().join(format!("xone-devnet-1494-{}", std::process::id()));
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/devnet/genesis.sh"
    );
    let st = std::process::Command::new("bash")
        .arg(script)
        .env("RUN", &dir)
        .env("ROOT", &dir)
        .env("GENESIS_TIME", "1800000000")
        .env_remove("RUN_GENESIS_TOOL")
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(3), "stops at the ungranted tool step");
    let json = std::fs::read_to_string(dir.join("genesis.json")).unwrap();
    let spec = ChainSpec::from_genesis_json(&json).unwrap();
    assert!(spec.ethereum_rules);
    assert_eq!(spec.chain_id, 3_151_908);
    assert!(spec.is_shanghai_at(0, 0) && spec.is_cancun_at(0, 0) && spec.is_prague_at(0, 0));
    assert!(!spec.is_osaka_at(0, u64::MAX / 2));
    let g = Genesis::from_json(&json).unwrap();
    let dep: alloy_primitives::Address = "0x4242424242424242424242424242424242424242"
        .parse()
        .unwrap();
    assert!(g.alloc.get(&dep).is_some_and(|a| a.code.len() > 1000));
    g.to_header(&spec).unwrap();
    println!("devnet genesis hash {:?}", spec.genesis_hash);
    assert_eq!(
        format!("{:?}", spec.genesis_hash),
        "0x0a3376d3aaf6249d2d53b175d5d4de8b03af5a292eb7a14ab41501dbf23fa13d"
    );
    assert_eq!(std::fs::metadata(dir.join("jwt.hex")).unwrap().len(), 64);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn smc_keys_are_read_or_refused_never_dropped() {
    let a = "0x1111111111111111111111111111111111111111";
    let mut g = net2040();
    assert_eq!(load(&g).unwrap().trc21_issuer, None);
    g["config"]["trc21IssuerSMC"] = a.into();
    assert_eq!(load(&g).unwrap().trc21_issuer, Some(a.parse().unwrap()));
    g["config"]["trc21IssuerSMC"] = "nope".into();
    assert!(matches!(load(&g), Err(Error::InvalidValue { .. })));
    for key in [
        "xdcxListingSMC",
        "relayerRegistrationSMC",
        "lendingRegistrationSMC",
    ] {
        let mut g = net2040();
        g["config"][key] = a.into();
        assert!(matches!(load(&g), Err(Error::InvalidValue { .. })), "{key}");
    }
}

/// geth-XDC main (fce9eb4e1, Hacken F-2026-19608) adds `XDPoS.v2.roundSkipTCBlock`, after
/// which a header that skips rounds must carry a timeout certificate. xOne does not implement that
/// rule yet, so a genesis that schedules it is refused at load instead of followed under the old
/// rule (a silent split). Unset, as on every shipped network, both clients use the old rule.
#[test]
fn a_genesis_that_schedules_round_skip_tc_is_refused() {
    let mut g = net2040();
    g["config"]["XDPoS"]["v2"]["roundSkipTCBlock"] = 100.into();
    assert!(load(&g).is_err());
    assert!(load(&net2040()).is_ok());
}

/// The xOne-only canonical-v3 rows on the built-in networks, pinned to the
/// reference geth-XDC release (v1.17.10-xdc.27): `coinbaseOwnerPerTxBlock` is Apothem's
/// TIPUpgradePenalty block (83,600,000) and never elsewhere; `wideBalanceFixBlock` is never
/// everywhere. A genesis that does not name a row keeps that value; a custom genesis sets it by block.
#[test]
fn canonical_v3_rows_are_pinned_on_every_built_in_network_and_set_by_a_custom_genesis() {
    use xone_chainspec::{COINBASE_OWNER_PER_TX_KEY, WIDE_BALANCE_FIX_KEY};
    for n in Network::ALL {
        let s = n.spec();
        assert_eq!(s.wide_balance_fix, ForkBlock::Never, "{n:?}");
        let per_tx = if matches!(n, Network::Apothem) {
            ForkBlock::At(83_600_000)
        } else {
            ForkBlock::Never
        };
        assert_eq!(s.coinbase_owner_per_tx, per_tx, "{n:?}");
    }
    let apothem = Network::Apothem.spec();
    assert_eq!(apothem.coinbase_owner_per_tx, apothem.tip_upgrade_penalty);
    assert_eq!(
        xone_chainspec::APOTHEM_COINBASE_OWNER_PER_TX,
        ForkBlock::At(83_600_000)
    );
    // a chain-id-51 genesis that does not name the row gets the Apothem value; null and a block override it
    let mut g = net2040();
    g["config"]["chainId"] = 51u64.into();
    assert_eq!(
        load(&g).unwrap().coinbase_owner_per_tx,
        ForkBlock::At(83_600_000)
    );
    g["config"][COINBASE_OWNER_PER_TX_KEY] = Value::Null;
    assert_eq!(load(&g).unwrap().coinbase_owner_per_tx, ForkBlock::Never);
    g["config"][COINBASE_OWNER_PER_TX_KEY] = 5u64.into();
    assert_eq!(load(&g).unwrap().coinbase_owner_per_tx, ForkBlock::At(5));
    let spec = load(&net2040()).unwrap();
    assert_eq!(
        (spec.wide_balance_fix, spec.coinbase_owner_per_tx),
        (ForkBlock::Never, ForkBlock::Never)
    );
    let mut g = net2040();
    g["config"][WIDE_BALANCE_FIX_KEY] = 7u64.into();
    g["config"][COINBASE_OWNER_PER_TX_KEY] = 9u64.into();
    let spec = load(&g).unwrap();
    assert_eq!(spec.wide_balance_fix, ForkBlock::At(7));
    assert_eq!(spec.coinbase_owner_per_tx, ForkBlock::At(9));
    g["config"][WIDE_BALANCE_FIX_KEY] = "x".into();
    assert!(load(&g).is_err());
}
