#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `xone network init`: the generated files load, list every masternode, and the
//! genesis bytes depend only on the inputs.

use alloy_primitives::Address;
use xone_node::{
    dev::{chain_with, Upgrades},
    netgen::{init, node_dir, Plan},
    Config,
};

#[test]
fn same_masternodes_give_the_same_genesis_bytes() {
    let v = [
        Address::repeat_byte(1),
        Address::repeat_byte(2),
        Address::repeat_byte(3),
    ];
    let a = chain_with(&v, 2, 4242, Upgrades::Devnet).unwrap();
    assert_eq!(chain_with(&v, 2, 4242, Upgrades::Devnet).unwrap(), a);
    assert_ne!(
        chain_with(&v[..2], 2, 4242, Upgrades::Devnet).unwrap().0,
        a.0
    );
    let g: serde_json::Value = serde_json::from_str(&a.0).unwrap();
    let extra = g["extraData"].as_str().unwrap();
    assert_eq!(extra.len(), 2 + 2 * (32 + 3 * 20 + 65));
    for x in v {
        assert!(extra.contains(&alloy_primitives::hex::encode(x)));
    }
    assert_eq!(g["config"]["chainId"], 4242);
    assert!(chain_with(&[], 2, 4242, Upgrades::Devnet).is_err());
}

#[test]
fn init_writes_a_loadable_network() {
    let out = std::env::temp_dir().join(format!("xone-netgen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = Plan {
        masternodes: 3,
        period: 2,
        chain_id: 4242,
        base_port: 31000,
        switch_block: None,
        upgrades: xone_node::dev::Upgrades::Devnet,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let made = init(&out, &plan).unwrap();
    assert_eq!(made.masternodes.len(), 3);
    assert_eq!(made.enodes.len(), 3);
    assert!(made.genesis_hash.starts_with("0x"));
    let genesis = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let spec = xone_chainspec::load_custom(&table).unwrap();
    let g = xone_chainspec::Genesis::from_json(&genesis).unwrap();
    assert_eq!(g.hash(&spec).unwrap().to_string(), made.genesis_hash);
    for k in 1..=3 {
        let d = node_dir(&out, k);
        let c =
            Config::from_toml(&std::fs::read_to_string(d.join("config.toml")).unwrap()).unwrap();
        assert_eq!(c.p2p.port, 31000 + u16::try_from(k - 1).unwrap());
        // a private network restarts after all its signers stopped (ADR-010 section 16)
        assert!(c.mining.cold_start);
        assert_eq!(
            c.override_genesis.as_deref(),
            Some(out.canonicalize().unwrap().join("genesis.json").as_path())
        );
        let peers: Vec<String> = serde_json::from_str(
            &std::fs::read_to_string(c.datadir.join("static-nodes.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(peers.len(), 2);
        assert!(!peers.contains(&made.enodes[k - 1]));
        // the node key is the one its enode names
        let nk = xone_node::services::net::load_or_create_key(&c.datadir).unwrap();
        let id = alloy_primitives::hex::encode(xone_net::rlpx::peer_id(&nk));
        assert!(made.enodes[k - 1].contains(&id));
        // the validator key belongs to masternode k
        let vk = std::fs::read_to_string(d.join("validator.key")).unwrap();
        let vk = secp256k1::SecretKey::from_secret_bytes(
            alloy_primitives::hex::decode(vk.trim())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(xone_node::netgen::address_of(&vk), made.masternodes[k - 1]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(d.join("validator.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
    }
    // never over an existing network
    assert!(init(&out, &plan).is_err());
    let _ = std::fs::remove_dir_all(&out);
}

/// `--v2`: the chain starts in V2 and its genesis block is the first epoch switch. Without that switch a node
/// had no epoch to build the first V2 block on ("epoch switch of the parent of block 0 is not available").
#[test]
fn v2_network_starts_with_the_genesis_as_epoch_switch() {
    let out = std::env::temp_dir().join(format!("xone-netgen-v2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = Plan {
        masternodes: 4,
        period: 2,
        chain_id: 4242,
        base_port: 31100,
        switch_block: Some(0),
        upgrades: xone_node::dev::Upgrades::Devnet,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let made = init(&out, &plan).unwrap();
    let genesis = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let spec = xone_chainspec::load_custom(&table).unwrap();
    assert_eq!(spec.xdpos.v2.as_ref().unwrap().switch_block, 0);
    let g = xone_chainspec::Genesis::from_json(&genesis).unwrap();
    assert_eq!(g.hash(&spec).unwrap().to_string(), made.genesis_hash);
    let core = xone_node::services::core::Core::open(spec, &g, &out.join("core"), 0).unwrap();
    let h = core.hist.read();
    let w = h
        .switch_of(0)
        .expect("the genesis block is an epoch switch");
    assert_eq!(w.number, 0);
    assert_eq!(h.switch_masternodes(w).len(), 4);
    drop(h);
    let _ = std::fs::remove_dir_all(&out);
}

/// `--upgrades mainnet`: every mainnet upgrade at a real block is scheduled, in mainnet order, and
/// nothing mainnet lacks; the default profile is the pinned devnet schedule.
#[test]
fn mainnet_upgrades_follow_mainnet_order() {
    let v = [Address::repeat_byte(1)];
    let row = |u| {
        let (_, t) = chain_with(&v, 2, 4242, u).unwrap();
        let t: serde_json::Value = serde_json::from_str(&t).unwrap();
        xone_chainspec::load_custom(&t.to_string()).unwrap();
        t["networks"]["dev"].clone()
    };
    let b =
        |n: &serde_json::Value, k: &str| n["blocks"][k].as_str().map(|s| s.parse::<u64>().unwrap());
    let n = row(Upgrades::Mainnet);
    // mainnet order: tip2019 < tipSigning < tipRandomize < tipIncreaseMasternodes < XDCx group
    // < London group (with Shanghai) < gas50x < XDCx receiver off < EIP-1559 < Cancun
    let order = [
        "tip2019Block",
        "tipSigningBlock",
        "tipRandomizeBlock",
        "tipIncreaseMasternodesBlock",
        "tipXDCXBlock",
        "shanghaiBlock",
        "gas50xBlock",
        "tipXDCXReceiverDisableBlock",
        "eip1559Block",
        "cancunBlock",
    ];
    let at: Vec<u64> = order.iter().map(|k| b(&n, k).unwrap()).collect();
    assert_eq!(at, (1..=10).map(|k| k * 100).collect::<Vec<_>>());
    assert_eq!(b(&n, "londonBlock"), b(&n, "shanghaiBlock"));
    assert_eq!(b(&n, "denylistBlock"), b(&n, "tipXDCXBlock"));
    assert_eq!(b(&n, "pragueBlock"), None);
    assert_eq!(b(&n, "tipUpgradePenaltyBlock"), None);
    assert_eq!(b(&n, "amsterdamBlock"), None);
    assert_eq!(n["effective"]["tipRandomize"], "300");
    assert_eq!(n["effective"]["tipXDCXReceiverDisable"], "800");
    assert_eq!(n["effective"]["istanbul"], "500");
    assert_eq!(n["xdpos"]["reward"], 5000);
    assert_eq!(n["xdpos"]["v2"]["allConfigs"]["0"]["timeoutPeriod"], 60);
    let all = row(Upgrades::All);
    assert_eq!(b(&all, "pragueBlock"), Some(1100));
    assert_eq!(b(&all, "osakaBlock"), Some(1200));
    let d = row(Upgrades::Devnet);
    assert_eq!(b(&d, "pragueBlock"), Some(50_000));
    assert_eq!(b(&d, "shanghaiBlock"), None);
}

/// With no `--upgrades`, `network init` runs the `all` schedule; `devnet` stays selectable and unchanged.
#[test]
fn default_upgrades_is_all_and_devnet_is_explicit() {
    assert_eq!(Upgrades::default(), Upgrades::All);
    assert_eq!("devnet".parse::<Upgrades>(), Ok(Upgrades::Devnet));
    let out = std::env::temp_dir().join(format!("xone-netgen-default-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = |upgrades| Plan {
        masternodes: 1,
        period: 2,
        chain_id: 4242,
        base_port: 31200,
        switch_block: Some(0),
        upgrades,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let rows = |p: &Plan| {
        init(&out, p).unwrap();
        let f: serde_json::Value =
            serde_json::from_slice(&std::fs::read(out.join("forks.json")).unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&out);
        f["networks"]["dev"]["blocks"].to_string()
    };
    let all = rows(&plan(Upgrades::default()));
    assert_eq!(all, rows(&plan(Upgrades::All)));
    assert_ne!(all, rows(&plan(Upgrades::Devnet)));
    assert!(all.contains("1100") && all.contains("1200"));
}

fn pq_plan(masternodes: usize) -> Plan {
    Plan {
        masternodes,
        period: 2,
        chain_id: 5052,
        base_port: 31400,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq: true,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    }
}

/// `--pq` needs a `pq-devnet` build.
#[cfg(not(feature = "pq-devnet"))]
#[test]
fn pq_is_refused_without_the_pq_devnet_feature() {
    let out = std::env::temp_dir().join(format!("xone-netgen-nopq-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let e = init(&out, &pq_plan(2)).err().unwrap();
    assert!(e.contains("pq-devnet"), "{e}");
    let _ = std::fs::remove_dir_all(&out);
}

/// `--upgrades private-latest --pq` puts `pqBlock` 1801 and `pqConsensusBlock` 2700 in the genesis
/// `config`, writes a keystore per masternode and role that opens with the generated password, prefills the
/// registry with the same public keys from the hybrid epoch on, and names the seal key in each node config.
#[cfg(feature = "pq-devnet")]
#[test]
fn private_latest_pq_writes_the_keys_the_registry_and_the_rows() {
    use alloy_primitives::{B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::hybrid::PqKey;
    use xone_primitives::pq_registry::{self as reg, KeyState, Role};
    let out = std::env::temp_dir().join(format!("xone-netgen-pq-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let mut wrong = pq_plan(2);
    wrong.upgrades = Upgrades::All;
    assert!(init(&out, &wrong).is_err(), "--pq needs private-latest");
    let made = init(&out, &pq_plan(2)).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    // as a node reads them: the fork table (`--chainspec`), the PQ rows from the genesis file
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    spec.read_pq_rows_from_genesis(&json, &xone_chainspec::Genesis::from_json(&json).unwrap())
        .unwrap();
    spec.check_pq_rows().unwrap();
    assert_eq!(spec.pq_block, ForkBlock::At(1801));
    assert_eq!(spec.pq_consensus_block, ForkBlock::At(2700));
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    let storage =
        &g["alloc"][alloy_primitives::hex::encode(reg::PQ_ROLE_REGISTRY_ADDRESS)]["storage"];
    let sload = |s: B256| {
        storage[s.to_string()]
            .as_str()
            .map_or(U256::ZERO, |v| v.parse().unwrap())
    };
    assert_eq!(sload(B256::ZERO), U256::from(900), "epoch slot");
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    let hybrid = reg::epoch_index(2700, 900);
    for a in &made.masternodes {
        let stem = alloy_primitives::hex::encode(a.as_slice());
        for (name, role) in [
            ("seal", Role::Seal),
            ("vote", Role::Vote),
            ("timeout", Role::Timeout),
        ] {
            let key = PqKey::open(&out.join(format!("pq/{stem}-{name}.json")), &pw).unwrap();
            match reg::read(*a, role, hybrid, sload) {
                KeyState::Active(k) => assert_eq!(k.public_key, key.public_key(), "{a} {name}"),
                other => panic!("{a} {name}: {other:?}"),
            }
            assert_eq!(
                reg::read(*a, role, hybrid - 1, sload),
                KeyState::Unregistered
            );
        }
    }
    let cfg = std::fs::read_to_string(node_dir(&out, 1).join("config.toml")).unwrap();
    assert!(
        cfg.contains("-seal.json") && cfg.contains("pq/password"),
        "{cfg}"
    );
    std::fs::remove_dir_all(&out).unwrap();
}

/// `--pq --pq-pair mldsa87`: ML-DSA-87 role keys (id 3, 2,592-byte public keys) in the
/// keystores and the registry, the `ecdsa+mldsa87` policy row in a genesis that stands alone (the
/// fork blocks in its `config`, no `chainspec` in the node configs), the same genesis hash as the
/// table, and a key set that `PqKeys` accepts for that chain and refuses for an ML-DSA-65 one.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_pair_mldsa87_writes_id_3_keys_and_the_policy_row() {
    use alloy_primitives::{B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::hybrid::{PqKey, PqKeys, ML_DSA_87};
    use xone_primitives::pq_registry::{self as reg, KeyState, Role};
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().to_path_buf();
    let mut plan = pq_plan(2);
    plan.chain_id = 5057;
    plan.pq_mldsa87 = true;
    let made = init(&out, &plan).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    assert_eq!(spec.pq_consensus_id(), ML_DSA_87);
    assert_eq!(
        spec.pq_policy().unwrap().consensus.pair,
        xone_chainspec::PolicyPair::EcdsaMlDsa87
    );
    assert_eq!(spec.pq_block, ForkBlock::At(1801));
    assert_eq!(spec.pq_consensus_block, ForkBlock::At(2700));
    assert_eq!(
        spec.genesis_hash,
        made.genesis_hash.parse::<B256>().unwrap()
    );
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    let storage =
        &g["alloc"][alloy_primitives::hex::encode(reg::PQ_ROLE_REGISTRY_ADDRESS)]["storage"];
    let sload = |s: B256| {
        storage[s.to_string()]
            .as_str()
            .map_or(U256::ZERO, |v| v.parse().unwrap())
    };
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    let hybrid = reg::epoch_index(2700, 900);
    let a = made.masternodes[0];
    let stem = alloy_primitives::hex::encode(a.as_slice());
    let open = |name: &str| PqKey::open(&out.join(format!("pq/{stem}-{name}.json")), &pw).unwrap();
    for (name, role) in [
        ("seal", Role::Seal),
        ("vote", Role::Vote),
        ("timeout", Role::Timeout),
    ] {
        let key = open(name);
        assert_eq!(key.id(), ML_DSA_87);
        assert_eq!(key.public_key().len(), 2_592);
        match reg::read(a, role, hybrid, sload) {
            KeyState::Active(k) => {
                assert_eq!(k.alg_id, ML_DSA_87);
                assert_eq!(k.public_key, key.public_key(), "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    assert!(PqKeys::new(&spec, open("vote"), open("timeout"), open("seal")).is_some());
    let mut row: serde_json::Value =
        serde_json::from_str(xone_node::netgen::MLDSA87_POLICY_ROW).unwrap();
    row["consensus"]["pair"] = "ecdsa+mldsa65".into();
    row["minCategory"] = 3.into();
    let mut g65 = g.clone();
    g65["config"][xone_chainspec::PQ_POLICY_KEY] = row;
    let ml65 = xone_chainspec::ChainSpec::from_genesis_json(&g65.to_string()).unwrap();
    assert_eq!(ml65.pq_consensus_id(), 0x0002);
    assert!(PqKeys::new(&ml65, open("vote"), open("timeout"), open("seal")).is_none());
    let cfg = std::fs::read_to_string(node_dir(&out, 1).join("config.toml")).unwrap();
    assert!(
        cfg.contains("-seal.json") && !cfg.contains("forks.json"),
        "{cfg}"
    );
}

/// `--keys DIR` (the 5051 devnet layout): four masternodes on chain id 5051 take the
/// validator keys of `v<i>/validator.key` and, with `--pq`, the ML-DSA-65 sets of
/// `pq/<address>-<role>.json` under `password`, opened as the node opens them, whose public keys
/// fill the genesis registry; the same files on an ML-DSA-87 plan are refused by PQ id, and a fifth
/// set beside four masternodes is refused.
#[test]
fn keys_dir_gives_the_validators_and_pq_sets() {
    use alloy_primitives::hex;
    let root = std::env::temp_dir().join(format!("xone-netgen-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let keys = root.join("keys");
    let secret = |i: u8| [0x40 + i; 32];
    let mut want = vec![];
    for i in 0..4u8 {
        let d = keys.join(format!("v{i}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("validator.key"),
            format!("{}\n", hex::encode(secret(i))),
        )
        .unwrap();
        want.push(xone_node::netgen::address_of(
            &secp256k1::SecretKey::from_secret_bytes(secret(i)).unwrap(),
        ));
    }
    let pq = cfg!(feature = "pq-devnet");
    #[cfg(feature = "pq-devnet")]
    let pks = {
        use std::os::unix::fs::PermissionsExt;
        use xone_consensus::v2::hybrid::{PqKey, ML_DSA_65};
        std::fs::create_dir_all(keys.join("pq")).unwrap();
        std::fs::write(keys.join("password"), "lab-password\n").unwrap();
        // a password file must be owner-only, as the node reads it
        std::fs::set_permissions(
            keys.join("password"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let pass = xone_signer::local_keystore::read_password_file(&keys.join("password")).unwrap();
        let mut pks = vec![];
        for (i, a) in want.iter().enumerate() {
            for (r, role) in ["seal", "vote", "timeout"].iter().enumerate() {
                let seed = [u8::try_from(3 * i + r).unwrap(); 32];
                let pk = PqKey::from_seed(&seed).public_key();
                let body = xone_signer::pq_keystore::encrypt(
                    ML_DSA_65,
                    &seed,
                    &pk,
                    &pass,
                    xone_signer::keystore_dir::Kdf::Light,
                )
                .unwrap();
                let f = keys
                    .join("pq")
                    .join(format!("{}-{role}.json", hex::encode(a)));
                std::fs::write(&f, body).unwrap();
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
                pks.push((*a, r, pk));
            }
        }
        pks
    };
    let plan = |out_keys| Plan {
        masternodes: 4,
        period: 2,
        chain_id: 5051,
        base_port: 31400,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq,
        pq_mldsa87: false,
        keys: Some(out_keys),
        faucet: Some(
            xone_node::netgen::parse_faucet("xdcfafafafafafafafafafafafafafafafafafafafa:5")
                .unwrap(),
        ),
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let out = root.join("net");
    let made = init(&out, &plan(keys.clone())).unwrap();
    assert_eq!(made.masternodes, want);
    let g = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let s = xone_chainspec::load_custom(&std::fs::read_to_string(out.join("forks.json")).unwrap())
        .unwrap();
    assert_eq!(s.chain_id, 5051);
    let alloc: serde_json::Value = serde_json::from_str(&g).unwrap();
    assert_eq!(
        alloc["alloc"]["fa".repeat(20)]["balance"],
        serde_json::json!("0x5"),
        "--faucet"
    );
    for k in 1..=4 {
        let d = node_dir(&out, k);
        let got = std::fs::read_to_string(d.join("validator.key")).unwrap();
        assert_eq!(got, hex::encode(secret(u8::try_from(k - 1).unwrap())));
    }
    #[cfg(feature = "pq-devnet")]
    {
        use xone_primitives::pq_registry::{self as reg, KeyState, Role, PQ_ROLE_REGISTRY_ADDRESS};
        let genesis: serde_json::Value = serde_json::from_str(&g).unwrap();
        assert_eq!(genesis["config"]["pqBlock"], serde_json::json!(1801));
        let st = &genesis["alloc"][hex::encode(PQ_ROLE_REGISTRY_ADDRESS)]["storage"];
        let sload = |slot: alloy_primitives::B256| {
            st[slot.to_string()]
                .as_str()
                .map_or(alloy_primitives::U256::ZERO, |v| v.parse().unwrap())
        };
        let hybrid = reg::epoch_index(2700, 900);
        for (a, r, pk) in &pks {
            let role = [Role::Seal, Role::Vote, Role::Timeout][*r];
            match reg::read(*a, role, hybrid, sload) {
                KeyState::Active(rec) => assert_eq!(&rec.public_key, pk, "{a} {role:?}"),
                other => panic!("{a} {role:?}: {other:?}"),
            }
        }
        // the given files are copied as they are, the password with them
        for a in &want {
            for role in ["seal", "vote", "timeout"] {
                let name = format!("{}-{role}.json", hex::encode(a));
                assert_eq!(
                    std::fs::read(out.join("pq").join(&name)).unwrap(),
                    std::fs::read(keys.join("pq").join(&name)).unwrap(),
                    "{name}"
                );
            }
        }
        assert_eq!(
            std::fs::read(out.join("pq/password")).unwrap(),
            std::fs::read(keys.join("password")).unwrap()
        );
    }
    // the PQ id of each given file is checked: the ML-DSA-65 files on an ML-DSA-87 plan are refused
    #[cfg(feature = "pq-devnet")]
    {
        let mut p87 = plan(keys.clone());
        p87.pq_mldsa87 = true;
        let e = init(&root.join("net87"), &p87).err().unwrap();
        assert!(e.contains("not the --pq-pair id 0x0003"), "{e}");
    }
    // a fifth key set: --masternodes would leave it out
    std::fs::create_dir_all(keys.join("v4")).unwrap();
    let e = init(&root.join("net2"), &plan(keys.clone())).err().unwrap();
    assert!(e.contains("more key sets"), "{e}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The differences between two genesis files as paths: `+path` only in `ours`, `-path` only in
/// mainnet, `~path` in both with another value. An account's storage and code count as one value each,
/// numbers and `xdc` addresses are compared by value.
fn genesis_diff(mainnet: &serde_json::Value, ours: &serde_json::Value) -> Vec<String> {
    use serde_json::Value;
    fn norm(v: &Value) -> Value {
        match v {
            Value::Object(m) => Value::Object(
                m.iter()
                    .map(|(k, v)| {
                        let k = k.to_lowercase();
                        let k = k.strip_prefix("0x").unwrap_or(&k).to_owned();
                        (k, norm(v))
                    })
                    .collect(),
            ),
            Value::String(s) if s.len() <= 66 => {
                let t = s.to_lowercase();
                let t = t
                    .strip_prefix("xdc")
                    .map_or(t.clone(), |r| format!("0x{r}"));
                match t
                    .strip_prefix("0x")
                    .map(|h| alloy_primitives::U256::from_str_radix(h, 16))
                {
                    Some(Ok(n)) => Value::String(format!("{n:#x}")),
                    _ => Value::String(t),
                }
            }
            Value::Number(n) => Value::String(format!(
                "{:#x}",
                alloy_primitives::U256::from(n.as_u64().unwrap_or_default())
            )),
            v => v.clone(),
        }
    }
    fn walk(path: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
        let leaf = path.ends_with(".storage") || path.ends_with(".code");
        match (a, b) {
            (Value::Object(x), Value::Object(y)) if !leaf => {
                let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
                for k in keys {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    match (x.get(k), y.get(k)) {
                        (Some(_), None) => out.push(format!("-{p}")),
                        (None, Some(_)) => out.push(format!("+{p}")),
                        (Some(a), Some(b)) => walk(&p, a, b, out),
                        (None, None) => {}
                    }
                }
            }
            _ if a != b => out.push(format!("~{path}")),
            _ => {}
        }
    }
    let mut out = vec![];
    walk("", &norm(mainnet), &norm(ours), &mut out);
    out
}

/// The `private-latest` genesis of a 5051 devnet against the XDC mainnet genesis in the
/// repo (`crates/xone-chainspec/genesis/mainnet.json`): the same system contracts (0x88, 0x89, 0x90,
/// 0x99 code), the same XDPoS epoch, gap, reward and reward checkpoint, and every other difference on
/// the allow-list below, each with its reason. A difference not on the list, or a listed one that is
/// gone, fails the test.
#[test]
fn private_latest_genesis_differs_from_mainnet_only_where_intended() {
    let v: Vec<Address> = (1..=4u8).map(Address::repeat_byte).collect();
    let (g, _) =
        xone_node::dev::chain_private_latest(&v, 2, 5051, &xone_node::dev::Fixture::default())
            .unwrap();
    let ours: serde_json::Value = serde_json::from_str(&g).unwrap();
    let mainnet: serde_json::Value =
        serde_json::from_str(xone_chainspec::Network::Mainnet.genesis_json()).unwrap();
    let got = genesis_diff(&mainnet, &ours);
    // every intended difference and why; the PR body lists the same
    const ALLOWED: &[(&str, &str)] = &[
        ("~config.chainid", "the chain id (--chain-id)"),
        (
            "~extradata",
            "the signers: the V1 checkpoint list of the genesis",
        ),
        (
            "~alloc.0000000000000000000000000000000000000088.storage",
            "the signers as the 0x88 candidates",
        ),
        (
            "~alloc.0000000000000000000000000000000000000088.balance",
            "the signers' stake held by 0x88",
        ),
        (
            "+config.xdpos.v2",
            "the V2 switch (900) and config; mainnet keeps them in client code",
        ),
        (
            "+config.xdpos.skipv1validation",
            "false, the mainnet behaviour; a key of the devnet genesis",
        ),
        (
            "~config.xdpos.foudationwalletaddr",
            "the devnet foundation wallet, not the mainnet one",
        ),
        (
            "-config.eip150hash",
            "a zero hash on mainnet; no rule reads it",
        ),
        ("~timestamp", "the devnet genesis time"),
        ("+basefeepergas", "the devnet genesis base fee field"),
        (
            "~alloc.0000000000000000000000000000000000000099.storage",
            "the devnet multisig owners",
        ),
        (
            "+alloc.0000000000000000000000000000000000000068",
            "the devnet team multisig (the code of 0x99), in place of mainnet's 746249c6",
        ),
        (
            "-alloc.746249c61f5832c5eed53172776b460491bdcd5c",
            "the mainnet team multisig",
        ),
        (
            "-alloc.54d4369719bf06b194c32f8be57e2605dd5b59e5",
            "the mainnet supply holder",
        ),
        (
            "+alloc.0101010101010101010101010101010101010101",
            "the treasury (the first signer by default): mainnet's supply less the stakes and test funds",
        ),
        (
            "+alloc.f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "the funded dev account (dev::DEV_ACCOUNT)",
        ),
    ];
    // the genesis carries the whole schedule: every row past Byzantium is a row mainnet's genesis
    // lacks (mainnet keeps it in client code), and no other row is added
    let rows: Vec<String> = xone_node::dev::PRIVATE_LATEST
        .iter()
        .filter(|(k, _)| !xone_node::dev::PRIVATE_LATEST_GENESIS.contains(k))
        .map(|(k, _)| format!("+config.{}", k.to_lowercase()))
        .collect();
    let unlisted: Vec<&String> = got
        .iter()
        .filter(|d| !ALLOWED.iter().any(|(p, _)| p == d) && !rows.contains(d))
        .collect();
    assert!(
        unlisted.is_empty(),
        "differences not on the allow-list: {unlisted:#?}"
    );
    let gone: Vec<&str> = ALLOWED
        .iter()
        .map(|(p, _)| *p)
        .chain(rows.iter().map(String::as_str))
        .filter(|p| !got.iter().any(|d| d == p))
        .collect();
    assert!(
        gone.is_empty(),
        "allowed differences no longer there: {gone:?}"
    );
    // what must match: the system contracts' code, and the XDPoS epoch, gap and reward settings
    for a in ["88", "89", "90", "99"] {
        let a = format!("{a:0>40}");
        assert_eq!(
            ours["alloc"][&a]["code"], mainnet["alloc"][&a]["code"],
            "the code of 0x{a}"
        );
    }
    for k in ["epoch", "gap", "rewardCheckpoint", "period"] {
        assert_eq!(
            ours["config"]["XDPoS"][k], mainnet["config"]["XDPoS"][k],
            "XDPoS {k}"
        );
    }
    assert_eq!(
        ours["config"]["XDPoS"]["reward"],
        mainnet["config"]["XDPoS"]["reward"]
    );
    // Homestead to Byzantium at mainnet's blocks 1 to 4
    for k in [
        "homesteadBlock",
        "eip150Block",
        "eip155Block",
        "eip158Block",
        "byzantiumBlock",
    ] {
        assert_eq!(ours["config"][k], mainnet["config"][k], "{k}");
    }
    for k in [
        "gasLimit",
        "difficulty",
        "nonce",
        "mixHash",
        "coinbase",
        "number",
        "gasUsed",
        "parentHash",
    ] {
        assert!(!got.iter().any(|d| d[1..].eq_ignore_ascii_case(k)), "{k}");
    }
    // seeded: a changed system contract or epoch is a difference no entry allows
    let mut bad = ours.clone();
    bad["alloc"]["0000000000000000000000000000000000000089"]["code"] = serde_json::json!("0x00");
    bad["config"]["XDPoS"]["epoch"] = serde_json::json!(450);
    let seeded = genesis_diff(&mainnet, &bad);
    for d in [
        "~alloc.0000000000000000000000000000000000000089.code",
        "~config.xdpos.epoch",
    ] {
        assert!(
            seeded.iter().any(|x| x == d) && !ALLOWED.iter().any(|(p, _)| *p == d),
            "{d}"
        );
    }
    let extra = ours["extraData"].as_str().unwrap();
    for a in &v {
        assert!(
            extra.contains(&alloy_primitives::hex::encode(a)),
            "signer {a}"
        );
    }
}

/// Every listener of every node comes from `--base-port`: four nodes on one host share no port, and none
/// is a fixed default (8545, 8546, 8551, 6060).
#[test]
fn every_node_port_comes_from_the_base_port_without_collisions() {
    let out = std::env::temp_dir().join(format!("xone-netgen-ports-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = Plan {
        masternodes: 4,
        period: 2,
        chain_id: 5051,
        base_port: 14100,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    init(&out, &plan).unwrap();
    let mut seen = std::collections::BTreeMap::new();
    for k in 1..=4 {
        let c = Config::from_file(&node_dir(&out, k).join("config.toml")).unwrap();
        let p = xone_node::netgen::node_ports(14100, k - 1);
        let got = [
            ("p2p", c.p2p.port),
            ("http", c.http.port),
            ("metrics", c.metrics.port),
            ("ws", c.ws.port),
            ("authrpc", c.authrpc.port),
            ("pprof", c.pprof.port),
        ];
        assert_eq!(
            got.map(|(_, v)| v),
            [p.p2p, p.http, p.metrics, p.ws, p.authrpc, p.pprof],
            "node {k}"
        );
        for (name, port) in got {
            assert!(
                (14100..=14100 + xone_node::netgen::PORT_SPAN + 3).contains(&port),
                "node {k} {name} {port}"
            );
            if let Some(other) = seen.insert(port, format!("node {k} {name}")) {
                panic!("port {port}: node {k} {name} and {other}");
            }
        }
    }
    assert_eq!(seen.len(), 4 * 6);
    // a base port too close to the top leaves no room for the ranges
    let mut high = plan.clone();
    high.base_port = u16::MAX - 100;
    assert!(init(&out.join("high"), &high).is_err());
    let _ = std::fs::remove_dir_all(&out);
}

/// The generated genesis alone gives the node the same fork schedule and XDPoS settings as genesis plus
/// forks.json: every fork row, the effective Istanbul and Petersburg, epoch, gap, reward, period, the V2
/// switch and every V2 config (one source, the fork table's XDPoS section).
#[test]
fn private_latest_genesis_alone_reads_as_genesis_with_the_fork_table() {
    use xone_chainspec::ChainSpec;
    let v = [Address::repeat_byte(1), Address::repeat_byte(2)];
    let (g, t) = chain_with(&v, 2, 5051, Upgrades::PrivateLatest).unwrap();
    let table = xone_chainspec::load_custom(&t).unwrap();
    let alone = ChainSpec::from_genesis_json(&g).unwrap();
    assert_eq!(alone.fork_rows(), table.fork_rows());
    assert_eq!(alone.effective, table.effective);
    assert_eq!(alone.chain_id, table.chain_id);
    assert_eq!(format!("{:?}", alone.xdpos), format!("{:?}", table.xdpos));
    let genesis: serde_json::Value = serde_json::from_str(&g).unwrap();
    let forks: serde_json::Value = serde_json::from_str(&t).unwrap();
    let (gx, tx) = (
        &genesis["config"]["XDPoS"],
        &forks["networks"]["dev"]["xdpos"],
    );
    for k in ["reward", "period", "epoch", "gap", "rewardCheckpoint"] {
        assert_eq!(gx[k], tx[k], "XDPoS {k}");
    }
    assert_eq!(gx["v2"]["allConfigs"], tx["v2"]["allConfigs"]);
    // the flag `pqDevnet` is not written: the PQ rows are the switch (a genesis that sets it beside
    // them is refused), and without `--pq` there is none
    assert!(genesis["config"].get("pqDevnet").is_none());
    assert!(!alone.pq_devnet());
}

/// 100 nodes (the spacing of the port ranges) get distinct ports; 101 are refused.
#[test]
fn a_hundred_masternodes_fit_the_port_ranges() {
    let mut seen = std::collections::BTreeSet::new();
    for k in 0..100 {
        let p = xone_node::netgen::node_ports(14100, k);
        for port in [p.p2p, p.http, p.metrics, p.ws, p.authrpc, p.pprof] {
            assert!(seen.insert(port), "node {k} port {port} collides");
        }
    }
    let out = std::env::temp_dir().join(format!("xone-netgen-101-{}", std::process::id()));
    let plan = Plan {
        masternodes: 101,
        period: 2,
        chain_id: 5051,
        base_port: 14100,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    assert_eq!(
        init(&out, &plan).err().as_deref(),
        Some("--masternodes: 1 to 100")
    );
}

/// `--pq --pq-backup`: `pqBackupSwitchBlock` 5400 in the genesis `config`, an SLH-DSA-SHA2-128s
/// keystore per masternode beside its role keys, and a registry entry per masternode that the
/// verifier turns into `BACKUP_ALG || C`. A quorum of backup votes made with the generated keys is
/// refused in the epoch before the switch and accepted from the switch epoch; a bad switch block and
/// `--pq-backup` without `--pq` are refused, and `--pq` alone writes no backup.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_backup_writes_the_keys_the_commitments_and_the_switch_row() {
    use alloy_primitives::{keccak256, Bytes, B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::cert;
    use xone_consensus::v2::hybrid::{registry_keys, verify_qc, BackupKey, Family, BACKUP_ENTRY};
    use xone_primitives::pq_registry::{self as reg, Role, BACKUP_ALG, PQ_ROLE_REGISTRY_ADDRESS};
    use xone_primitives::{BlockInfo, Domain, QuorumCert};
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("netgen");
    let _ = std::fs::remove_dir_all(&out);
    for bad in [2700, 5000] {
        let mut p = pq_plan(4);
        p.pq_backup = Some(bad);
        assert!(init(&out, &p).is_err(), "--pq-backup {bad}");
        let _ = std::fs::remove_dir_all(&out);
    }
    let mut no_pq = pq_plan(4);
    (no_pq.pq, no_pq.upgrades, no_pq.pq_backup) = (false, Upgrades::PrivateLatest, Some(5400));
    assert!(init(&out, &no_pq).is_err(), "--pq-backup needs --pq");
    let _ = std::fs::remove_dir_all(&out);
    // `--pq` alone: no backup file, no row
    init(&out, &pq_plan(4)).unwrap();
    assert!(!std::fs::read_to_string(out.join("genesis.json"))
        .unwrap()
        .contains("pqBackupSwitchBlock"));
    assert!(std::fs::read_dir(out.join("pq")).unwrap().all(|f| !f
        .unwrap()
        .file_name()
        .to_string_lossy()
        .ends_with("-backup.json")));
    std::fs::remove_dir_all(&out).unwrap();

    let mut plan = pq_plan(4);
    plan.pq_backup = Some(5400);
    let made = init(&out, &plan).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    spec.read_pq_rows_from_genesis(&json, &xone_chainspec::Genesis::from_json(&json).unwrap())
        .unwrap();
    assert_eq!(spec.pq_backup_switch_block, ForkBlock::At(5400));
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    let storage = g["alloc"][alloy_primitives::hex::encode(PQ_ROLE_REGISTRY_ADDRESS)]["storage"]
        .as_object()
        .unwrap();
    let st = xone_state::testkit::MemState::slots(storage.iter().map(|(k, v)| {
        let k: B256 = k.parse().unwrap();
        let v: U256 = v.as_str().unwrap().parse().unwrap();
        ((PQ_ROLE_REGISTRY_ADDRESS, k), v)
    }));
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    let list = &made.masternodes;
    let (pre, post) = (reg::epoch_index(4500, 900), reg::epoch_index(5400, 900));
    let pre_keys = registry_keys(&spec, &st, list, Role::Vote, pre).unwrap();
    let post_keys = registry_keys(&spec, &st, list, Role::Vote, post).unwrap();
    assert_eq!(post_keys.len(), 4);
    let info = BlockInfo {
        hash: B256::repeat_byte(7),
        round: 9,
        number: 5401,
    };
    let payload = cert::vote_payload(&info, 4950);
    let m = xone_evm::fees::hybrid_message_for(&spec, Domain::VoteV2, BACKUP_ALG, &payload);
    let mut votes = vec![];
    for (k, a) in list.iter().enumerate() {
        let stem = alloy_primitives::hex::encode(a.as_slice());
        let path = out.join(format!("pq/{stem}-backup.json"));
        let key = BackupKey::open(&path, &pw).unwrap();
        let c = reg::backup_commitment(BACKUP_ALG, &key.public_key());
        let entry = &post_keys[a];
        assert_eq!(entry.len(), BACKUP_ENTRY);
        assert_eq!(
            entry[..],
            [&BACKUP_ALG.to_be_bytes()[..], c.as_slice()].concat()[..]
        );
        assert_eq!(pre_keys[a].len(), 1_952, "ML-DSA-65 before the switch");
        let hex = std::fs::read_to_string(node_dir(&out, k + 1).join("validator.key")).unwrap();
        let ec = k256::ecdsa::SigningKey::from_slice(
            &alloy_primitives::hex::decode(hex.trim()).unwrap(),
        )
        .unwrap();
        let (s, id) = ec
            .sign_prehash_recoverable(keccak256(&m).as_slice())
            .unwrap();
        let mut sig = s.to_bytes().to_vec();
        sig.push(id.to_byte());
        votes.push(Bytes::from(
            [sig, key.public_key().to_vec(), key.sign(&m).unwrap()].concat(),
        ));
    }
    let qc = QuorumCert {
        proposed_block_info: info,
        signatures: votes[..3].to_vec(),
        gap_number: 4950,
    };
    assert_eq!(
        verify_qc(&spec, Family::Backup, &post_keys, &qc, list, 0.667),
        Ok(())
    );
    assert!(verify_qc(&spec, Family::MlDsa, &pre_keys, &qc, list, 0.667).is_err());
    std::fs::remove_dir_all(&out).unwrap();
}

/// `--pq --pq-v05`: the genesis schedules `pqVerifyBlock` and `pqV05Stage1Block`, installs the
/// v0.5 `PQRegistry` 0x...009b with each masternode's seal key as its candidate key, and does not
/// install the legacy role-key registry 0x...5051. The BFT key reader of the generated chain reads
/// those candidate keys from 0x...009b. `--pq` alone still installs 0x...5051 only.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_v05_installs_009b_and_not_the_legacy_registry() {
    use alloy_primitives::{B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::hybrid::{registry_keys, ML_DSA_65};
    use xone_consensus::v2::pq_registry_a1::{v05_registry_scheduled, PQ_REGISTRY_A1_ADDRESS};
    use xone_primitives::pq_registry::{Role, PQ_ROLE_REGISTRY_ADDRESS};
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("netgen-v05");
    let mut plan = pq_plan(4);
    plan.pq_v05 = true;
    let made = init(&out, &plan).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    spec.read_pq_rows_from_genesis(&json, &xone_chainspec::Genesis::from_json(&json).unwrap())
        .unwrap();
    assert_eq!(spec.pq_v05_stage1_block, ForkBlock::At(2700));
    assert_eq!(spec.pq_verify_block, ForkBlock::At(2700));
    assert!(v05_registry_scheduled(&spec));
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(g["alloc"][alloy_primitives::hex::encode(PQ_ROLE_REGISTRY_ADDRESS)].is_null());
    let storage = g["alloc"][alloy_primitives::hex::encode(PQ_REGISTRY_A1_ADDRESS)]["storage"]
        .as_object()
        .unwrap();
    let st = xone_state::testkit::MemState::slots(storage.iter().map(|(k, v)| {
        let k: B256 = k.parse().unwrap();
        let v: U256 = v.as_str().unwrap().parse().unwrap();
        ((PQ_REGISTRY_A1_ADDRESS, k), v)
    }));
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    let list = &made.masternodes;
    for role in [Role::Seal, Role::Vote, Role::Timeout] {
        let keys = registry_keys(&spec, &st, list, role, 3).unwrap();
        assert_eq!(keys.len(), 4, "{role:?}");
        for a in list {
            let path = out.join(format!("pq/{}-seal.json", alloy_primitives::hex::encode(a)));
            let seal = xone_consensus::v2::hybrid::PqKey::open(&path, &pw).unwrap();
            assert_eq!(seal.id(), ML_DSA_65);
            assert_eq!(keys.get(a), Some(&seal.public_key()), "{role:?} {a}");
        }
    }
    // `--pq` alone: legacy registry only
    let out2 = tmp.path().join("netgen-pq");
    init(&out2, &pq_plan(4)).unwrap();
    let g: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out2.join("genesis.json")).unwrap()).unwrap();
    assert!(!g["alloc"][alloy_primitives::hex::encode(PQ_ROLE_REGISTRY_ADDRESS)].is_null());
    assert!(g["alloc"][alloy_primitives::hex::encode(PQ_REGISTRY_A1_ADDRESS)].is_null());
}
