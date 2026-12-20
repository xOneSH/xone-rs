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
fn an_xdc_genesis_refuses_eip8116_time() {
    let mut g = net2040();
    g["config"]["eip8116Time"] = 1.into();
    let r = load(&g);
    assert!(
        matches!(&r, Err(Error::InvalidValue { field, .. }) if *field == "eip8116Time"),
        "{r:?}"
    );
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
    let h = Genesis::from_json(&g.to_string())
        .unwrap()
        .to_header(&spec)
        .unwrap();
    assert!(h.is_subnet_layout());
    assert!(!h.is_ethereum_layout());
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
        let g = net.genesis().unwrap();
        assert_eq!(g.hash(&spec).unwrap(), spec.genesis_hash, "{}", net.name());
        assert!(!g.to_header(&spec).unwrap().is_subnet_layout());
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
    assert!(h.is_subnet_layout());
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
        assert_eq!(s.eip7997_factory, None, "{n:?}");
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
    // a chain-id-51 genesis that does not name the row gets the Apothem value; naming it is refused
    let mut g = net2040();
    g["config"]["chainId"] = 51u64.into();
    assert_eq!(
        load(&g).unwrap().coinbase_owner_per_tx,
        ForkBlock::At(83_600_000)
    );
    // a custom chain id: null and a block set the row
    let mut g = net2040();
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

/// `receiptGasFixBlock`: never on every built-in network (QNet 5051 included) and when a custom
/// genesis leaves it out or sets null; a block sets it.
#[test]
fn receipt_gas_fix_row_is_never_unless_a_custom_genesis_names_a_block() {
    use xone_chainspec::RECEIPT_GAS_FIX_KEY;
    for n in Network::ALL {
        assert_eq!(n.spec().receipt_gas_fix, ForkBlock::Never, "{n:?}");
    }
    let mut g = net2040();
    assert_eq!(load(&g).unwrap().receipt_gas_fix, ForkBlock::Never);
    g["config"][RECEIPT_GAS_FIX_KEY] = Value::Null;
    assert_eq!(load(&g).unwrap().receipt_gas_fix, ForkBlock::Never);
    g["config"][RECEIPT_GAS_FIX_KEY] = 70_000u64.into();
    let s = load(&g).unwrap();
    assert_eq!(s.receipt_gas_fix, ForkBlock::At(70_000));
    assert!(!s.receipt_gas_fix.is_active(69_999) && s.receipt_gas_fix.is_active(70_000));
    g["config"][RECEIPT_GAS_FIX_KEY] = "x".into();
    assert!(load(&g).is_err());
}

/// `eip7997FactoryBlock`: absent, the EIP-7997 install follows Amsterdam (geth-XDC); null never
/// installs (a devnet recorded before geth-XDC took the install); a block moves it.
#[test]
fn eip7997_factory_row_follows_amsterdam_unless_a_custom_genesis_names_it() {
    use xone_chainspec::EIP7997_FACTORY_KEY;
    let mut g = net2040();
    g["config"]["amsterdamBlock"] = 10u64.into();
    let s = load(&g).unwrap();
    assert_eq!(s.eip7997_factory, None);
    assert!(!s.is_eip7997_install_at(9) && s.is_eip7997_install_at(10));
    g["config"][EIP7997_FACTORY_KEY] = Value::Null;
    let s = load(&g).unwrap();
    assert!(!s.is_eip7997_install_at(10) && !s.is_eip7997_install_at(u64::MAX - 1));
    g["config"][EIP7997_FACTORY_KEY] = 12u64.into();
    let s = load(&g).unwrap();
    assert!(!s.is_eip7997_install_at(10) && s.is_eip7997_install_at(12));
    g["config"][EIP7997_FACTORY_KEY] = "x".into();
    assert!(load(&g).is_err());
}

/// The four xOne-only rows are refused in a custom genesis on chain ids 50 and 51 (any value, even
/// null), and `eip7997FactoryBlock` is null or a block at or after `amsterdamBlock`.
#[test]
fn xone_rows_are_refused_on_built_in_chain_ids_and_the_factory_needs_amsterdam() {
    use xone_chainspec::{
        COINBASE_OWNER_PER_TX_KEY, EIP7997_FACTORY_KEY, RECEIPT_GAS_FIX_KEY, WIDE_BALANCE_FIX_KEY,
    };
    for id in [50u64, 51] {
        for key in [
            WIDE_BALANCE_FIX_KEY,
            COINBASE_OWNER_PER_TX_KEY,
            EIP7997_FACTORY_KEY,
            RECEIPT_GAS_FIX_KEY,
        ] {
            for v in [Value::Null, 5u64.into()] {
                let mut g = net2040();
                g["config"]["chainId"] = id.into();
                g["config"]["amsterdamBlock"] = 1u64.into();
                g["config"][key] = v;
                assert!(load(&g).is_err(), "{id} {key}");
            }
        }
    }
    let mut g = net2040();
    assert!(load(&g).is_ok());
    // Amsterdam unscheduled: a block is refused, null is accepted
    g["config"][EIP7997_FACTORY_KEY] = 5u64.into();
    assert!(load(&g).is_err());
    g["config"][EIP7997_FACTORY_KEY] = Value::Null;
    assert!(load(&g).is_ok());
    g["config"]["amsterdamBlock"] = 10u64.into();
    g["config"][EIP7997_FACTORY_KEY] = 9u64.into();
    assert!(load(&g).is_err());
    g["config"][EIP7997_FACTORY_KEY] = 10u64.into();
    assert!(load(&g).is_ok());
}

/// `pqDevnet`: false on every built-in network but QNet (its PQ rows) and by default; a custom genesis on another
/// chain id sets it with a JSON bool; chain ids 50 and 51 cannot name it.
#[test]
fn pq_devnet_flag_is_off_on_named_networks_and_set_only_by_a_custom_genesis() {
    use xone_chainspec::PQ_DEVNET_KEY;
    for n in Network::ALL {
        // QNet has its PQ rows (read in a pq-devnet build only); every other network has none
        let want = n == Network::Qnet && cfg!(feature = "pq-devnet");
        assert_eq!(n.spec().pq_devnet(), want, "{n:?}");
    }
    assert!(!load(&net2040()).unwrap().pq_devnet());
    let mut g = net2040();
    g["config"][PQ_DEVNET_KEY] = true.into();
    assert!(load(&g).unwrap().pq_devnet());
    g["config"][PQ_DEVNET_KEY] = false.into();
    assert!(!load(&g).unwrap().pq_devnet());
    for v in [Value::Null, 1u64.into(), "true".into()] {
        g["config"][PQ_DEVNET_KEY] = v;
        assert!(load(&g).is_err());
    }
    for id in [50u64, 51] {
        let mut g = net2040();
        g["config"]["chainId"] = id.into();
        g["config"][PQ_DEVNET_KEY] = false.into();
        assert!(load(&g).is_err(), "{id}");
    }
}

/// A 5052-style genesis (`pqDevnet: true` on its own chain id) keeps net2040's genesis hash and
/// state root (`config` is not hashed) and maps to both PQ rows at block 0; `false` maps to never.
#[test]
fn pq_devnet_genesis_keeps_its_hash_and_maps_to_both_rows_at_zero() {
    use xone_chainspec::PQ_DEVNET_KEY;
    let base = load(&net2040()).unwrap();
    let mut g = net2040();
    g["config"]["chainId"] = 5052u64.into();
    g["config"][PQ_DEVNET_KEY] = true.into();
    let spec = load(&g).unwrap();
    assert_eq!(
        format!("{:?}", spec.genesis_hash),
        "0x8d8ff2e9d8369b7b4af5a84eb010e2b1a358eefa9f971985435d538dda235714"
    );
    assert_eq!(spec.genesis_state_root, base.genesis_state_root);
    assert_eq!(
        (spec.pq_block, spec.pq_consensus_block),
        (ForkBlock::At(0), ForkBlock::At(0))
    );
    assert!(spec.is_pq_consensus_gap(0));
    g["config"][PQ_DEVNET_KEY] = false.into();
    let spec = load(&g).unwrap();
    assert_eq!(
        (spec.pq_block, spec.pq_consensus_block),
        (ForkBlock::Never, ForkBlock::Never)
    );
    for n in Network::ALL {
        let s = n.spec();
        let want = if n == Network::Qnet && cfg!(feature = "pq-devnet") {
            (ForkBlock::At(5400), ForkBlock::At(6300))
        } else {
            (ForkBlock::Never, ForkBlock::Never)
        };
        assert_eq!((s.pq_block, s.pq_consensus_block), want, "{n:?}");
    }
}

/// net2040 on chain id 5052 with its V2 switch at 900 and the given PQ rows.
fn pq_rows(block: Value, consensus: Value) -> Value {
    use xone_chainspec::{PQ_BLOCK_KEY, PQ_CONSENSUS_BLOCK_KEY};
    let mut g = net2040();
    g["config"]["chainId"] = 5052u64.into();
    g["config"]["XDPoS"]["v2"]["switchBlock"] = 900u64.into();
    g["config"][PQ_BLOCK_KEY] = block;
    g["config"][PQ_CONSENSUS_BLOCK_KEY] = consensus;
    g
}

/// The rows are refused beside `pqDevnet`, on chain ids 50 and 51, and (when scheduled) in a build
/// without the `pq-devnet` feature; null rows are never and load anywhere.
#[test]
fn pq_rows_are_refused_with_pq_devnet_on_public_chains_and_without_the_feature() {
    use xone_chainspec::PQ_DEVNET_KEY;
    for flag in [true, false] {
        let mut g = pq_rows(1800u64.into(), 2700u64.into());
        g["config"][PQ_DEVNET_KEY] = flag.into();
        assert!(load(&g).is_err(), "pqDevnet {flag} with rows");
    }
    for id in [50u64, 51] {
        let mut g = pq_rows(Value::Null, Value::Null);
        g["config"]["chainId"] = id.into();
        assert!(load(&g).is_err(), "chain id {id}");
    }
    let never = load(&pq_rows(Value::Null, Value::Null)).unwrap();
    assert!(!never.pq_devnet());
    let scheduled = load(&pq_rows(1800u64.into(), 2700u64.into()));
    assert_eq!(
        scheduled.is_ok(),
        cfg!(feature = "pq-devnet"),
        "{scheduled:?}"
    );
}

/// `pqBlock <= pqConsensusBlock` (never is last), and `pqConsensusBlock` a multiple of the epoch
/// above the V2 switch block (900 here).
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_rows_keep_their_order_and_the_consensus_row_is_an_epoch_switch_after_v2() {
    let ok = load(&pq_rows(1800u64.into(), 2700u64.into())).unwrap();
    assert_eq!(ok.pq_block, ForkBlock::At(1800));
    assert_eq!(ok.pq_consensus_block, ForkBlock::At(2700));
    assert!(!ok.is_pq_consensus_gap(1350) && ok.is_pq_consensus_gap(2250));
    assert!(
        load(&pq_rows(1800u64.into(), Value::Null)).is_ok(),
        "precompiles only"
    );
    assert!(
        load(&pq_rows(2700u64.into(), 2700u64.into())).is_ok(),
        "same block"
    );
    for (b, c) in [
        (Value::from(2701u64), Value::from(2700u64)),
        (Value::Null, 2700u64.into()),
        (1800u64.into(), 2650u64.into()),
        (0u64.into(), 900u64.into()),
        (0u64.into(), 0u64.into()),
        (1800u64.into(), "2700".into()),
    ] {
        assert!(load(&pq_rows(b.clone(), c.clone())).is_err(), "{b} {c}");
    }
}

/// What this build does with a fork row it does not know (as a build older than a row meets it). From a genesis
/// alone, a `config` key ending in `Block` that is not a modelled row is refused (`UnmodelledFork`); any other
/// unknown key is not read. Beside a fork table (`--chainspec`) only the PQ keys of the genesis are read, so an
/// unknown row there, `Block` or not, leaves the table's spec as it was.
#[test]
fn an_unknown_row_is_refused_from_a_genesis_alone_and_not_read_beside_a_fork_table() {
    let with = |key: &str, v: Value| {
        let mut g = net2040();
        g["config"][key] = v;
        g
    };
    let row = with("pqLaterBlock", 1800u64.into());
    assert!(matches!(load(&row), Err(Error::UnmodelledFork(k)) if k == "pqLaterBlock"));
    let flag = with("pqLater", true.into());
    assert_eq!(load(&flag).unwrap(), Network::Net2040.spec());
    for g in [row, flag] {
        let json = g.to_string();
        let mut spec = Network::Net2040.spec();
        spec.read_pq_rows_from_genesis(&json, &Genesis::from_json(&json).unwrap())
            .unwrap();
        assert_eq!(spec, Network::Net2040.spec(), "{}", g["config"]);
    }
}

/// `pqTxBlock` sits beside the explicit PQ rows and beside `pqDevnet` (it is not one of the pair
/// `pqDevnet` excludes), must be after `pqBlock`, and is refused on chain ids 50 and 51, on Ethereum
/// rules and (when scheduled) without the `pq-devnet` feature; null is never.
#[test]
fn pq_tx_block_sits_beside_the_pq_rows_after_pq_block() {
    use xone_chainspec::{PQ_DEVNET_KEY, PQ_TX_BLOCK_KEY};
    let with = |mut g: Value, t: Value| {
        g["config"][PQ_TX_BLOCK_KEY] = t;
        load(&g)
    };
    let rows = || pq_rows(1801u64.into(), 2700u64.into());
    let never = with(pq_rows(Value::Null, Value::Null), Value::Null).unwrap();
    assert_eq!(never.pq_tx_block, ForkBlock::Never);
    for id in [50u64, 51] {
        let mut g = pq_rows(Value::Null, Value::Null);
        g["config"]["chainId"] = id.into();
        assert!(with(g, Value::Null).is_err(), "chain id {id}");
    }
    let mut eth = pq_rows(Value::Null, Value::Null);
    eth["config"]["xoneRules"] = "ethereum".into();
    assert!(with(eth.clone(), Value::Null).is_ok());
    assert!(with(eth, 2801u64.into()).is_err(), "Ethereum rules");
    let scheduled = with(rows(), 2801u64.into());
    assert_eq!(
        scheduled.is_ok(),
        cfg!(feature = "pq-devnet"),
        "{scheduled:?}"
    );
    if !cfg!(feature = "pq-devnet") {
        return;
    }
    assert_eq!(scheduled.unwrap().pq_tx_block, ForkBlock::At(2801));
    let mut legacy = net2040();
    legacy["config"]["chainId"] = 5052u64.into();
    legacy["config"][PQ_DEVNET_KEY] = true.into();
    let spec = with(legacy.clone(), 1u64.into()).unwrap();
    assert_eq!(
        (spec.pq_block, spec.pq_tx_block),
        (ForkBlock::At(0), ForkBlock::At(1))
    );
    assert!(with(legacy.clone(), 0u64.into()).is_err(), "at pqBlock 0");
    legacy["config"][PQ_DEVNET_KEY] = false.into();
    assert!(with(legacy, 1u64.into()).is_err(), "pqBlock never");
    for t in [
        Value::from(1801u64),
        1800u64.into(),
        0u64.into(),
        "2801".into(),
        (-1i64).into(),
    ] {
        assert!(with(rows(), t.clone()).is_err(), "{t}");
    }
    assert!(
        with(pq_rows(Value::Null, Value::Null), 2801u64.into()).is_err(),
        "no pqBlock"
    );
}

/// `pqBackupSwitchBlock` (the SLH-DSA kill switch): null or absent is never; scheduled, it
/// needs the `pq-devnet` feature and is a multiple of the epoch after `pqConsensusBlock`; it is
/// refused on chain ids 50 and 51 (null too), on Ethereum rules and on a non-number, and no built-in
/// network has it (QNet 5051 included).
#[test]
fn pq_backup_switch_block_is_an_opt_in_epoch_row_after_the_consensus_row() {
    use xone_chainspec::PQ_BACKUP_SWITCH_BLOCK_KEY as KEY;
    let with = |mut g: Value, v: Value| {
        g["config"][KEY] = v;
        load(&g)
    };
    let rows = || pq_rows(1800u64.into(), 2700u64.into());
    for n in Network::ALL {
        let spec = n.spec();
        assert_eq!(spec.pq_backup_switch_block, ForkBlock::Never, "{n:?}");
        assert!(!spec.is_pq_backup_epoch(u64::MAX), "{n:?}");
    }
    let never = with(pq_rows(Value::Null, Value::Null), Value::Null).unwrap();
    assert_eq!(never.pq_backup_switch_block, ForkBlock::Never);
    for id in [50u64, 51] {
        for v in [Value::Null, 3600u64.into()] {
            let mut g = net2040();
            g["config"]["chainId"] = id.into();
            match with(g, v.clone()) {
                Err(Error::InvalidValue { field, value }) => {
                    assert_eq!(field, KEY, "chain id {id} {v}");
                    assert!(value.contains(&format!("chain id {id}")), "{value}");
                }
                other => panic!("chain id {id} {v}: {other:?}"),
            }
        }
    }
    let mut eth = pq_rows(Value::Null, Value::Null);
    eth["config"]["xoneRules"] = "ethereum".into();
    assert!(with(eth.clone(), Value::Null).is_ok());
    assert!(with(eth, 3600u64.into()).is_err(), "Ethereum rules");
    let scheduled = with(rows(), 3600u64.into());
    assert_eq!(
        scheduled.is_ok(),
        cfg!(feature = "pq-devnet"),
        "{scheduled:?}"
    );
    if !cfg!(feature = "pq-devnet") {
        return;
    }
    let spec = scheduled.unwrap();
    assert_eq!(spec.pq_backup_switch_block, ForkBlock::At(3600));
    assert!(!spec.is_pq_backup_epoch(2700) && spec.is_pq_backup_epoch(3600));
    let mut rest = spec.clone();
    rest.pq_backup_switch_block = ForkBlock::Never;
    assert_eq!(
        rest,
        with(rows(), Value::Null).unwrap(),
        "the row changes nothing else"
    );
    for v in [
        Value::from(2700u64),
        1800u64.into(),
        3601u64.into(),
        0u64.into(),
        "3600".into(),
        (-1i64).into(),
    ] {
        assert!(with(rows(), v.clone()).is_err(), "{v}");
    }
    assert!(
        with(pq_rows(1800u64.into(), Value::Null), 3600u64.into()).is_err(),
        "no pqConsensusBlock"
    );
}

/// `pqReadinessBlock` and its optional `pqReadinessRule`: absent or null is none, a rule needs
/// the row, the row is a multiple of the epoch at or after `pqConsensusBlock`, and it is refused on
/// chain ids 50 and 51, on Ethereum rules and without the `pq-devnet` feature. No built-in network
/// has it.
#[test]
fn pq_readiness_is_a_devnet_row_at_or_after_the_consensus_row() {
    use serde_json::json;
    use xone_chainspec::{
        PqReadiness, PQ_READINESS_BLOCK_KEY as KEY, PQ_READINESS_RULE_KEY as RULE,
    };
    for n in Network::ALL {
        if let Ok(spec) = n.try_spec() {
            assert_eq!(spec.pq_readiness, None, "{n:?}");
        }
    }
    let with = |mut g: Value, b: Value, rule: Option<Value>| {
        g["config"][KEY] = b;
        if let Some(r) = rule {
            g["config"][RULE] = r;
        }
        load(&g)
    };
    let rows = || pq_rows(1800u64.into(), 2700u64.into());
    let none = || pq_rows(Value::Null, Value::Null);
    assert_eq!(with(none(), Value::Null, None).unwrap().pq_readiness, None);
    assert!(
        matches!(with(none(), Value::Null, Some(json!({"floor": 4}))),
            Err(Error::InvalidValue { field, .. }) if field == RULE),
        "a rule without the row"
    );
    // each refusal is reached on its own: the error names it, not a later check
    for id in [50u64, 51] {
        let mut g = net2040();
        g["config"]["chainId"] = id.into();
        let got = with(g, 3600u64.into(), None);
        assert!(
            matches!(&got, Err(Error::InvalidValue { field, value })
                if *field == KEY && value.contains(&format!("not allowed on chain id {id}"))),
            "chain id {id}: {got:?}"
        );
    }
    let mut eth = pq_rows(Value::Null, Value::Null);
    eth["config"]["xoneRules"] = "ethereum".into();
    let got = with(eth, 3600u64.into(), None);
    assert!(
        matches!(&got, Err(Error::InvalidValue { field, value })
            if *field == KEY && value.contains("Ethereum rules")),
        "Ethereum rules: {got:?}"
    );
    if !cfg!(feature = "pq-devnet") {
        let no_feature = with(none(), 3600u64.into(), None);
        assert!(
            matches!(&no_feature, Err(Error::InvalidValue { field, value })
                if *field == KEY && value.contains("no pq-devnet feature")),
            "{no_feature:?}"
        );
        return;
    }
    let spec = with(rows(), 3600u64.into(), None).unwrap();
    assert_eq!(
        spec.pq_readiness,
        Some(PqReadiness {
            block: 3600,
            min_registered: None,
            floor: 4,
            last_start_block: None,
        })
    );
    assert!(spec.pq_readiness_at_gap(2700).is_none() && spec.pq_readiness_at_gap(3150).is_some());
    let rule = json!({"minRegistered": 88, "floor": 73, "lastStartBlock": 9000});
    assert_eq!(
        with(rows(), 2700u64.into(), Some(rule))
            .unwrap()
            .pq_readiness,
        Some(PqReadiness {
            block: 2700,
            min_registered: Some(88),
            floor: 73,
            last_start_block: Some(9000),
        })
    );
    for (b, rule) in [
        (Value::from(1800u64), None),
        (3000u64.into(), None),
        ("3600".into(), None),
        (3600u64.into(), Some(json!({"floor": 0}))),
        (3600u64.into(), Some(json!({"lastStartBlock": 2700}))),
        (3600u64.into(), Some(json!({"lastStartBlock": 4000}))),
        (3600u64.into(), Some(json!({"minimum": 4}))),
    ] {
        assert!(
            with(rows(), b.clone(), rule.clone()).is_err(),
            "{b} {rule:?}"
        );
    }
    assert!(
        with(pq_rows(1800u64.into(), Value::Null), 3600u64.into(), None).is_err(),
        "no pqConsensusBlock"
    );
}

/// On chain ids 50 and 51 a genesis with `pqTxBlock` alone (no other PQ key, so the pair's
/// own refusal cannot fire) is refused by the `pqTxBlock` check, null or scheduled.
#[test]
fn pq_tx_block_alone_is_refused_on_chain_ids_50_and_51() {
    use xone_chainspec::{PQ_BLOCK_KEY, PQ_CONSENSUS_BLOCK_KEY, PQ_DEVNET_KEY, PQ_TX_BLOCK_KEY};
    for id in [50u64, 51] {
        for t in [Value::Null, 2801u64.into()] {
            let mut g = net2040();
            g["config"]["chainId"] = id.into();
            assert!(load(&g).is_ok(), "chain id {id} without the row");
            g["config"][PQ_TX_BLOCK_KEY] = t.clone();
            for k in [PQ_DEVNET_KEY, PQ_BLOCK_KEY, PQ_CONSENSUS_BLOCK_KEY] {
                assert!(g["config"].get(k).is_none());
            }
            match load(&g) {
                Err(Error::InvalidValue { field, value }) => {
                    assert_eq!(field, PQ_TX_BLOCK_KEY, "chain id {id} {t}");
                    assert!(value.contains(&format!("chain id {id}")), "{value}");
                }
                other => panic!("chain id {id} {t}: {other:?}"),
            }
        }
    }
}

/// `restrictedEcrecoverBlock` (XDC EIP-8151): null or absent is never, a block at or after
/// `pragueBlock` is the row, and it is refused before Prague, on chain ids 50 and 51 (null too),
/// on Ethereum rules and on a non-number. No built-in network has it.
#[test]
fn restricted_ecrecover_block_is_a_devnet_row_at_or_after_prague() {
    use xone_chainspec::{EthereumNetwork, RESTRICTED_ECRECOVER_KEY as KEY};
    let with = |mut g: Value, v: Value| {
        g["config"][KEY] = v;
        load(&g)
    };
    let prague = net2040()["config"]["pragueBlock"].as_u64().unwrap();
    assert_eq!(
        load(&net2040()).unwrap().restricted_ecrecover,
        ForkBlock::Never
    );
    assert_eq!(
        with(net2040(), Value::Null).unwrap().restricted_ecrecover,
        ForkBlock::Never
    );
    for n in [prague, prague + 1] {
        let spec = with(net2040(), n.into()).unwrap();
        assert_eq!(spec.restricted_ecrecover, ForkBlock::At(n));
        let mut rest = spec.clone();
        rest.restricted_ecrecover = ForkBlock::Never;
        assert_eq!(
            rest,
            Network::Net2040.spec(),
            "the row changes nothing else"
        );
    }
    let refused = |g: Value, v: Value, why: &str| match with(g, v.clone()) {
        Err(Error::InvalidValue { field, value }) => {
            assert_eq!(field, KEY, "{v}");
            assert!(value.contains(why), "{v}: {value}");
        }
        other => panic!("{v}: {other:?}"),
    };
    refused(net2040(), (prague - 1).into(), "pragueBlock");
    refused(net2040(), 0u64.into(), "pragueBlock");
    refused(net2040(), "18000".into(), "18000");
    refused(net2040(), (-1i64).into(), "-1");
    for id in [50u64, 51] {
        for v in [Value::Null, prague.into()] {
            let mut g = net2040();
            g["config"]["chainId"] = id.into();
            refused(g, v, &format!("chain id {id}"));
        }
    }
    let mut eth = net2040();
    eth["config"]["xoneRules"] = "ethereum".into();
    assert!(with(eth.clone(), Value::Null).is_ok());
    refused(eth, prague.into(), "Ethereum rules");
    let pure: Value = serde_json::from_str(EthereumNetwork::Hoodi.genesis_json()).unwrap();
    assert!(with(pure.clone(), Value::Null).is_ok());
    refused(pure, 0u64.into(), "Ethereum rules");
    for net in Network::ALL {
        assert_eq!(net.spec().restricted_ecrecover, ForkBlock::Never, "{net:?}");
    }
    for net in EthereumNetwork::ALL {
        assert_eq!(
            net.spec().unwrap().restricted_ecrecover,
            ForkBlock::Never,
            "{net:?}"
        );
    }
}

/// `setSelfDelegateBlock` (XDC EIP-7851): null or absent is never, a block at or after
/// `pragueBlock` is the row, and it is refused before Prague, on chain ids 50 and 51 (null too),
/// on Ethereum rules and on a non-number. It is independent of `restrictedEcrecoverBlock`. No
/// built-in network has it.
#[test]
fn set_self_delegate_block_is_a_devnet_row_at_or_after_prague() {
    use xone_chainspec::{EthereumNetwork, RESTRICTED_ECRECOVER_KEY, SET_SELF_DELEGATE_KEY as KEY};
    let with = |mut g: Value, v: Value| {
        g["config"][KEY] = v;
        load(&g)
    };
    let prague = net2040()["config"]["pragueBlock"].as_u64().unwrap();
    assert_eq!(
        load(&net2040()).unwrap().set_self_delegate,
        ForkBlock::Never
    );
    assert_eq!(
        with(net2040(), Value::Null).unwrap().set_self_delegate,
        ForkBlock::Never
    );
    for n in [prague, prague + 1] {
        let spec = with(net2040(), n.into()).unwrap();
        assert_eq!(spec.set_self_delegate, ForkBlock::At(n));
        assert!(!spec.set_self_delegate.is_active(n - 1));
        assert!(spec.set_self_delegate.is_active(n));
        assert_eq!(spec.restricted_ecrecover, ForkBlock::Never);
        let mut rest = spec.clone();
        rest.set_self_delegate = ForkBlock::Never;
        assert_eq!(
            rest,
            Network::Net2040.spec(),
            "the row changes nothing else"
        );
    }
    // beside the EIP-8151 row, each keeps its own block
    let mut both = net2040();
    both["config"][RESTRICTED_ECRECOVER_KEY] = (prague + 2).into();
    let spec = with(both, prague.into()).unwrap();
    assert_eq!(spec.set_self_delegate, ForkBlock::At(prague));
    assert_eq!(spec.restricted_ecrecover, ForkBlock::At(prague + 2));
    let refused = |g: Value, v: Value, why: &str| match with(g, v.clone()) {
        Err(Error::InvalidValue { field, value }) => {
            assert_eq!(field, KEY, "{v}");
            assert!(value.contains(why), "{v}: {value}");
        }
        other => panic!("{v}: {other:?}"),
    };
    refused(net2040(), (prague - 1).into(), "pragueBlock");
    refused(net2040(), 0u64.into(), "pragueBlock");
    refused(net2040(), "18000".into(), "18000");
    refused(net2040(), (-1i64).into(), "-1");
    for id in [50u64, 51] {
        for v in [Value::Null, prague.into()] {
            let mut g = net2040();
            g["config"]["chainId"] = id.into();
            refused(g, v, &format!("chain id {id}"));
        }
    }
    let mut eth = net2040();
    eth["config"]["xoneRules"] = "ethereum".into();
    assert!(with(eth.clone(), Value::Null).is_ok());
    refused(eth, prague.into(), "Ethereum rules");
    let pure: Value = serde_json::from_str(EthereumNetwork::Hoodi.genesis_json()).unwrap();
    assert!(with(pure.clone(), Value::Null).is_ok());
    refused(pure, 0u64.into(), "Ethereum rules");
    for net in Network::ALL {
        assert_eq!(net.spec().set_self_delegate, ForkBlock::Never, "{net:?}");
    }
    for net in EthereumNetwork::ALL {
        assert_eq!(
            net.spec().unwrap().set_self_delegate,
            ForkBlock::Never,
            "{net:?}"
        );
    }
}

/// `pqStrictBlock` (L3): null or absent is never; scheduled, it must be a multiple of the
/// epoch at or after `pqConsensusBlock`, in a `pq-devnet` build, off chain ids 50 and 51 and off
/// Ethereum rules.
#[test]
fn pq_strict_block_follows_pq_consensus_block_on_an_epoch() {
    use xone_chainspec::PQ_STRICT_BLOCK_KEY;
    let with = |mut g: Value, v: Value| {
        g["config"][PQ_STRICT_BLOCK_KEY] = v;
        load(&g)
    };
    let rows = || pq_rows(1801u64.into(), 2700u64.into());
    if !cfg!(feature = "pq-devnet") {
        // without the feature the PQ rows themselves are refused, the strict row with them
        assert!(load(&rows()).is_err());
        assert!(with(rows(), 3600u64.into()).is_err());
        return;
    }
    assert_eq!(load(&rows()).unwrap().pq_strict_block, ForkBlock::Never);
    assert_eq!(
        with(rows(), Value::Null).unwrap().pq_strict_block,
        ForkBlock::Never
    );
    assert_eq!(
        with(rows(), 3600u64.into()).unwrap().pq_strict_block,
        ForkBlock::At(3600)
    );
    // the key is matched in any case, as Go's decoder matches it
    let mut g = rows();
    g["config"]["PQSTRICTBLOCK"] = 3600u64.into();
    assert_eq!(load(&g).unwrap().pq_strict_block, ForkBlock::At(3600));
    assert_eq!(
        with(rows(), 2700u64.into()).unwrap().pq_strict_block,
        ForkBlock::At(2700)
    );
    for v in [
        Value::from(1800u64),
        3601u64.into(),
        "3600".into(),
        (-1i64).into(),
    ] {
        assert!(with(rows(), v.clone()).is_err(), "{v}");
    }
    assert!(
        with(pq_rows(1801u64.into(), Value::Null), 3600u64.into()).is_err(),
        "no pqConsensusBlock"
    );
    for id in [50u64, 51] {
        let mut g = rows();
        g["config"]["chainId"] = id.into();
        assert!(with(g, Value::Null).is_err(), "chain id {id}");
    }
    let mut eth = rows();
    eth["config"]["xoneRules"] = "ethereum".into();
    assert!(with(eth, 3600u64.into()).is_err(), "Ethereum rules");
}

/// An XDC (XDPoS) genesis takes `bogotaTime`, and only it of the Ethereum time keys; no
/// built-in network sets it, so they never reach Bogota.
#[test]
fn bogota_time_is_read_from_an_xdc_genesis_and_set_by_no_built_in_network() {
    for n in Network::ALL {
        let s = n.spec();
        if n == Network::Qnet && cfg!(feature = "pq-devnet") {
            assert_eq!(s.time_fork("bogota"), Some(1_765_148_583), "{n:?}");
            assert!(s.is_bogota_at(0, 1_765_148_583), "{n:?}");
        } else {
            assert!(s.time_fork("bogota").is_none(), "{n:?}");
            assert!(!s.is_bogota_at(0, u64::MAX), "{n:?}");
        }
    }
    let mut g = net2040();
    assert!(load(&g).unwrap().time_fork("bogota").is_none());
    g["config"]["bogotaTime"] = 1_000u64.into();
    let s = load(&g).unwrap();
    assert!(!s.ethereum_rules);
    assert!(!s.is_bogota_at(1, 999) && s.is_bogota_at(1, 1_000));
    assert!(!s.is_shanghai_at(1, u64::MAX) && !s.is_cancun_at(1, u64::MAX));
    assert_eq!(s.genesis_hash, load(&net2040()).unwrap().genesis_hash);
}

/// `xdcFrameFeeRule` picks the fee rule of a frame transaction on an XDC genesis with
/// `bogotaTime`: `"coinbase"` (the default, the fee goes where XDC sends every fee) or `"burn"`
/// (Ethereum's). It is refused without `bogotaTime`, with any other value, and on chain ids 50 and
/// 51; no built-in network burns. An Ethereum genesis always burns and refuses the key. The key
/// matches without regard to case.
#[test]
fn xdc_frame_fee_rule_is_a_genesis_choice_next_to_bogota_time() {
    for n in Network::ALL {
        assert_eq!(
            n.spec().frame_fee_burn,
            n == Network::Qnet && cfg!(feature = "pq-devnet"),
            "{n:?}"
        );
    }
    let rule = |v: Option<Value>, bogota: bool| {
        let mut g = net2040();
        if bogota {
            g["config"]["bogotaTime"] = 1_000u64.into();
        }
        if let Some(v) = v {
            g["config"][xone_chainspec::XDC_FRAME_FEE_RULE_KEY] = v;
        }
        load(&g).map(|s| s.frame_fee_burn)
    };
    assert!(!rule(None, true).unwrap());
    assert!(!rule(Some("coinbase".into()), true).unwrap());
    assert!(rule(Some("burn".into()), true).unwrap());
    assert!(rule(Some("burn".into()), false).is_err(), "no bogotaTime");
    assert!(rule(Some("Burn".into()), true).is_err());
    assert!(rule(Some(1u64.into()), true).is_err());
    // the key is not a header field: the genesis hash is the same under either rule
    let mut a = net2040();
    a["config"]["bogotaTime"] = 1_000u64.into();
    let mut b = a.clone();
    b["config"][xone_chainspec::XDC_FRAME_FEE_RULE_KEY] = "burn".into();
    assert_eq!(
        load(&a).unwrap().genesis_hash,
        load(&b).unwrap().genesis_hash
    );
    // chain ids 50 and 51 never take it
    for id in [50u64, 51] {
        let mut g = b.clone();
        g["config"]["chainId"] = id.into();
        let r = load(&g);
        assert!(
            matches!(&r, Err(Error::InvalidValue { field, .. }) if *field == xone_chainspec::XDC_FRAME_FEE_RULE_KEY),
            "chain {id}: {r:?}"
        );
    }
    // the key matches without regard to case, as the other config keys; two spellings are refused
    let mut cased = a.clone();
    cased["config"]["XDCFrameFeeRule"] = "burn".into();
    assert!(load(&cased).unwrap().frame_fee_burn);
    let mut twice = b.clone();
    twice["config"]["xdcframefeerule"] = "coinbase".into();
    assert!(load(&twice).is_err());
    // an Ethereum genesis always burns: the key is refused there, with or without an XDPoS table
    use xone_chainspec::EthereumNetwork;
    let refused = |g: &Value| {
        let r = load(g);
        assert!(
            matches!(&r, Err(Error::InvalidValue { field, value }) if *field == xone_chainspec::XDC_FRAME_FEE_RULE_KEY && value.contains("Ethereum rules")),
            "{r:?}"
        );
    };
    let mut eth = b.clone();
    eth["config"]["xoneRules"] = "ethereum".into();
    refused(&eth);
    let pure: Value = serde_json::from_str(EthereumNetwork::Hoodi.genesis_json()).unwrap();
    assert!(load(&pure).is_ok());
    for v in ["burn", "coinbase"] {
        let mut g = pure.clone();
        g["config"][xone_chainspec::XDC_FRAME_FEE_RULE_KEY] = v.into();
        refused(&g);
    }
}

/// `xoneLeanSphincsSet` selects the leanSPHINCS set of the EIP-8141 verifier: absent or `"144"` is
/// hegota-devnet-0's, `"160"` the 160-bit set. It needs `bogotaTime`, is refused on chain ids 50 and 51
/// and for any other value, and leaves the genesis hash as it is. No built-in network sets it.
#[test]
fn lean_sphincs_set_is_a_genesis_choice_next_to_bogota_time() {
    for n in Network::ALL {
        assert!(!n.spec().lean_sphincs_160, "{n:?}");
    }
    let set = |v: Option<Value>, bogota: bool| {
        let mut g = net2040();
        if bogota {
            g["config"]["bogotaTime"] = 1_000u64.into();
        }
        if let Some(v) = v {
            g["config"][xone_chainspec::LEAN_SPHINCS_SET_KEY] = v;
        }
        load(&g).map(|s| s.lean_sphincs_160)
    };
    assert!(!set(None, true).unwrap());
    assert!(!set(Some("144".into()), true).unwrap());
    assert!(set(Some("160".into()), true).unwrap());
    assert!(set(Some("160".into()), false).is_err(), "no bogotaTime");
    assert!(set(Some("192".into()), true).is_err());
    assert!(set(Some(160u64.into()), true).is_err());
    let mut a = net2040();
    a["config"]["bogotaTime"] = 1_000u64.into();
    let mut b = a.clone();
    b["config"][xone_chainspec::LEAN_SPHINCS_SET_KEY] = "160".into();
    assert_eq!(
        load(&a).unwrap().genesis_hash,
        load(&b).unwrap().genesis_hash
    );
    for id in [50u64, 51] {
        let mut g = b.clone();
        g["config"]["chainId"] = id.into();
        let r = load(&g);
        assert!(
            matches!(&r, Err(Error::InvalidValue { field, .. }) if *field == xone_chainspec::LEAN_SPHINCS_SET_KEY),
            "chain {id}: {r:?}"
        );
    }
}

/// `pqFixedVerifyBlock`: null or absent is never; scheduled, it needs the `pq-devnet` feature and a
/// scheduled `pqTxBlock`, and is at or after it. Refused on chain ids 50 and 51 (null too), on Ethereum
/// rules, on a non-number, below `pqTxBlock` and without `pqTxBlock`. A `pqTxBlock` with `pqBlock` never is
/// refused whatever the row says. No built-in network has it.
#[test]
fn pq_fixed_verify_block_needs_pq_tx_block_and_is_at_or_after_it() {
    use xone_chainspec::{PQ_FIXED_VERIFY_BLOCK_KEY as KEY, PQ_TX_BLOCK_KEY};
    let with = |mut g: Value, tx: Option<Value>, fixed: Option<Value>| {
        if let Some(tx) = tx {
            g["config"][PQ_TX_BLOCK_KEY] = tx;
        }
        if let Some(fixed) = fixed {
            g["config"][KEY] = fixed;
        }
        load(&g)
    };
    let rows = || pq_rows(1801u64.into(), 2700u64.into());
    for n in Network::ALL {
        let want = if n == Network::Qnet && cfg!(feature = "pq-devnet") {
            ForkBlock::At(5400)
        } else {
            ForkBlock::Never
        };
        assert_eq!(n.spec().pq_fixed_verify_block, want, "{n:?}");
    }
    for id in [50u64, 51] {
        for v in [Value::Null, 2801u64.into()] {
            let mut g = net2040();
            g["config"]["chainId"] = id.into();
            match with(g, None, Some(v.clone())) {
                Err(Error::InvalidValue { field, value }) => {
                    assert_eq!(field, KEY, "chain id {id} {v}");
                    assert!(value.contains(&format!("chain id {id}")), "{value}");
                }
                other => panic!("chain id {id} {v}: {other:?}"),
            }
        }
    }
    let mut eth = pq_rows(Value::Null, Value::Null);
    eth["config"]["xoneRules"] = "ethereum".into();
    assert!(with(eth.clone(), None, Some(Value::Null)).is_ok());
    assert!(
        with(eth, None, Some(2801u64.into())).is_err(),
        "Ethereum rules"
    );
    // null and absent are never
    let absent = with(rows(), Some(1802u64.into()), None);
    let null = with(rows(), Some(1802u64.into()), Some(Value::Null));
    assert_eq!(absent.is_ok(), cfg!(feature = "pq-devnet"), "{absent:?}");
    let scheduled = with(rows(), Some(1802u64.into()), Some(1802u64.into()));
    assert_eq!(
        scheduled.is_ok(),
        cfg!(feature = "pq-devnet"),
        "{scheduled:?}"
    );
    if !cfg!(feature = "pq-devnet") {
        return;
    }
    assert_eq!(absent.unwrap().pq_fixed_verify_block, ForkBlock::Never);
    assert_eq!(null.unwrap().pq_fixed_verify_block, ForkBlock::Never);
    let nulls = with(pq_rows(Value::Null, Value::Null), None, Some(Value::Null)).unwrap();
    assert_eq!(nulls.pq_fixed_verify_block, ForkBlock::Never);
    // at pqTxBlock, after it, far after it
    for (tx, fixed) in [
        (1802u64, 1802u64),
        (1802, 1803),
        (1802, 2801),
        (1802, 1_000_000),
    ] {
        let spec = with(rows(), Some(tx.into()), Some(fixed.into())).unwrap();
        assert_eq!(
            (spec.pq_tx_block, spec.pq_fixed_verify_block),
            (ForkBlock::At(tx), ForkBlock::At(fixed))
        );
    }
    // before pqTxBlock, at pqBlock, at 0, not a block number
    for fixed in [
        Value::from(1801u64),
        1800u64.into(),
        0u64.into(),
        "1802".into(),
        (-1i64).into(),
        1802.5.into(),
        true.into(),
    ] {
        match with(rows(), Some(1802u64.into()), Some(fixed.clone())) {
            Err(Error::InvalidValue { field, .. }) => assert_eq!(field, KEY, "{fixed}"),
            other => panic!("{fixed}: {other:?}"),
        }
    }
    // the row works without pqTxBlock (decoupled from Type 0x50 for v0.5 chains like 5051)
    for tx in [None, Some(Value::Null)] {
        let spec = with(rows(), tx.clone(), Some(2801u64.into())).unwrap();
        assert_eq!(spec.pq_tx_block, ForkBlock::Never, "{tx:?}");
        assert_eq!(spec.pq_fixed_verify_block, ForkBlock::At(2801), "{tx:?}");
    }
    // pqTxBlock needs pqBlock before it, so no spec has the row without the PQ precompiles
    for fixed in [None, Some(Value::from(2801u64))] {
        match with(
            pq_rows(Value::Null, Value::Null),
            Some(1802u64.into()),
            fixed,
        ) {
            Err(Error::InvalidValue { field, .. }) => assert_eq!(field, PQ_TX_BLOCK_KEY),
            other => panic!("pqBlock never: {other:?}"),
        }
    }
    // the legacy pqDevnet switch (pqBlock 0): the row at or after pqTxBlock 1
    let mut legacy = net2040();
    legacy["config"]["chainId"] = 5052u64.into();
    legacy["config"]["pqDevnet"] = true.into();
    let spec = with(legacy.clone(), Some(1u64.into()), Some(1u64.into())).unwrap();
    assert_eq!(spec.pq_fixed_verify_block, ForkBlock::At(1));
    assert!(with(legacy, Some(2u64.into()), Some(1u64.into())).is_err());
}

/// A genesis paired with an external private fork table (`--chainspec`) forwards `bogotaTime`,
/// `xdcFrameFeeRule`, and `xoneLeanSphincsSet` with the same rules as `from_genesis_json`,
/// whether or not `PQ_DEVNET_ROWS` keys are also present, ignores other Ethereum time keys, and
/// leaves the genesis block 0 hash unchanged.
#[test]
fn bogota_rows_are_forwarded_from_a_genesis_paired_with_a_fork_table() {
    let base_genesis = Genesis::from_json(&net2040().to_string()).unwrap();
    let base_hash = base_genesis.hash(&Network::Net2040.spec()).unwrap();

    // Forwarded without any PQ_DEVNET_ROWS present.
    let mut g = net2040();
    g["config"]["bogotaTime"] = 1_000u64.into();
    g["config"][xone_chainspec::XDC_FRAME_FEE_RULE_KEY] = "burn".into();
    g["config"][xone_chainspec::LEAN_SPHINCS_SET_KEY] = "160".into();
    let json = g.to_string();
    let genesis = Genesis::from_json(&json).unwrap();
    let mut spec = Network::Net2040.spec();
    spec.read_pq_rows_from_genesis(&json, &genesis).unwrap();
    assert!(!spec.is_bogota_at(1, 999) && spec.is_bogota_at(1, 1_000));
    assert!(spec.frame_fee_burn);
    assert!(spec.lean_sphincs_160);
    assert_eq!(genesis.hash(&spec).unwrap(), base_hash);

    // Case-insensitive keys are folded identically to `from_genesis_json`.
    let mut cased = net2040();
    cased["config"]["BogotaTime"] = 2_000u64.into();
    cased["config"]["XDCFrameFeeRule"] = "coinbase".into();
    cased["config"]["XoneLeanSphincsSet"] = "144".into();
    let cased_json = cased.to_string();
    let cased_genesis = Genesis::from_json(&cased_json).unwrap();
    let mut cased_spec = Network::Net2040.spec();
    cased_spec
        .read_pq_rows_from_genesis(&cased_json, &cased_genesis)
        .unwrap();
    assert!(!cased_spec.is_bogota_at(1, 1_999) && cased_spec.is_bogota_at(1, 2_000));
    assert!(!cased_spec.frame_fee_burn);
    assert!(!cased_spec.lean_sphincs_160);
    assert_eq!(cased_genesis.hash(&cased_spec).unwrap(), base_hash);

    // `xdcFrameFeeRule` and `xoneLeanSphincsSet` are still refused without `bogotaTime`.
    for (key, val) in [
        (xone_chainspec::XDC_FRAME_FEE_RULE_KEY, "burn"),
        (xone_chainspec::LEAN_SPHINCS_SET_KEY, "160"),
    ] {
        let mut bad = net2040();
        bad["config"][key] = val.into();
        let bad_json = bad.to_string();
        let bad_genesis = Genesis::from_json(&bad_json).unwrap();
        let mut bad_spec = Network::Net2040.spec();
        let err = bad_spec
            .read_pq_rows_from_genesis(&bad_json, &bad_genesis)
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidValue { field, .. } if field == key),
            "{key}: {err:?}"
        );
    }

    // Chain ids 50 and 51 refuse `xdcFrameFeeRule` and `xoneLeanSphincsSet` even with `bogotaTime`.
    for id in [Network::Mainnet, Network::Apothem] {
        let mut bad = net2040();
        bad["config"]["bogotaTime"] = 1_000u64.into();
        bad["config"][xone_chainspec::XDC_FRAME_FEE_RULE_KEY] = "burn".into();
        let bad_json = bad.to_string();
        let bad_genesis = Genesis::from_json(&bad_json).unwrap();
        let mut bad_spec = id.spec();
        let err = bad_spec
            .read_pq_rows_from_genesis(&bad_json, &bad_genesis)
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidValue { field, .. } if field == xone_chainspec::XDC_FRAME_FEE_RULE_KEY),
            "{id:?}: {err:?}"
        );
    }
}

#[test]
fn hunt_h72_other_xone_rows_are_forwarded_from_a_genesis_paired_with_a_fork_table() {
    let mut g = net2040();
    g["config"]["pragueBlock"] = 1u64.into();
    g["config"]["osakaBlock"] = 2u64.into();
    g["config"]["amsterdamBlock"] = 3u64.into();
    g["config"]["receiptGasFixBlock"] = 77u64.into();
    g["config"]["wideBalanceFixBlock"] = 78u64.into();
    g["config"]["coinbaseOwnerPerTxBlock"] = 79u64.into();
    g["config"]["eip7997FactoryBlock"] = 80u64.into();
    g["config"]["restrictedEcrecoverBlock"] = 81u64.into();
    g["config"]["setSelfDelegateBlock"] = 82u64.into();
    let json = g.to_string();
    let genesis = Genesis::from_json(&json).unwrap();
    let alone = ChainSpec::from_genesis_json(&json).unwrap();

    let mut paired = Network::Net2040.spec();
    paired.prague = ForkBlock::At(1);
    paired.osaka = ForkBlock::At(2);
    paired.amsterdam = ForkBlock::At(3);
    paired.read_pq_rows_from_genesis(&json, &genesis).unwrap();

    assert_eq!(paired.receipt_gas_fix, ForkBlock::At(77));
    assert_eq!(paired.wide_balance_fix, ForkBlock::At(78));
    assert_eq!(paired.coinbase_owner_per_tx, ForkBlock::At(79));
    assert_eq!(paired.eip7997_factory, Some(ForkBlock::At(80)));
    assert_eq!(paired.restricted_ecrecover, ForkBlock::At(81));
    assert_eq!(paired.set_self_delegate, ForkBlock::At(82));
    assert_eq!(paired.receipt_gas_fix, alone.receipt_gas_fix);
    assert_eq!(paired.wide_balance_fix, alone.wide_balance_fix);
    assert_eq!(paired.coinbase_owner_per_tx, alone.coinbase_owner_per_tx);
    assert_eq!(paired.eip7997_factory, alone.eip7997_factory);
    assert_eq!(paired.restricted_ecrecover, alone.restricted_ecrecover);
    assert_eq!(paired.set_self_delegate, alone.set_self_delegate);

    for net in [Network::Mainnet, Network::Apothem] {
        let mut bad = net2040();
        bad["config"]["receiptGasFixBlock"] = 77u64.into();
        let bad_json = bad.to_string();
        let bad_genesis = Genesis::from_json(&bad_json).unwrap();
        let mut bad_spec = net.spec();
        let err = bad_spec
            .read_pq_rows_from_genesis(&bad_json, &bad_genesis)
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidValue { field, .. } if field == xone_chainspec::RECEIPT_GAS_FIX_KEY),
            "{net:?}: {err:?}"
        );
    }
}
