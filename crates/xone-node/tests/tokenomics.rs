#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Every generated chain defaults to XDC mainnet's tokenomics: `xone network init` (each `--upgrades`
//! profile and V2 switch) and `xone --dev`. The expected numbers are read here from
//! `genesis/mainnet.json` and the mainnet row of `generated/forks.json`, not typed, so a change to
//! mainnet's files changes what this test wants. Only the test-fund caps are policy numbers.

use alloy_primitives::{Address, U256};
use serde_json::Value;
use xone_node::{
    dev::{Rewards, Supply, Upgrades},
    netgen::{init, Plan},
};

/// The mainnet values, read from the files directly (not through `xone_chainspec::tokenomics`).
struct Mainnet {
    supply: U256,
    candidate_cap: U256,
    voter_cap: U256,
    reward: u64,
    reward_checkpoint: u64,
    epoch: u64,
    /// Every V2 tier reward of every mainnet V2 config.
    tiers: Vec<f64>,
    holder: Address,
}

fn hex_u256(s: &str) -> U256 {
    match s.strip_prefix("0x") {
        Some(h) => U256::from_str_radix(h, 16).unwrap(),
        None => U256::from_str_radix(s, 10).unwrap(),
    }
}

fn balance(e: &Value) -> U256 {
    e["balance"].as_str().map_or(U256::ZERO, hex_u256)
}

fn alloc_sum(g: &Value) -> U256 {
    g["alloc"].as_object().unwrap().values().map(balance).sum()
}

/// The 0x88 storage word at slot `n`, zero when absent.
fn slot88(g: &Value, n: u64) -> U256 {
    g["alloc"]["0000000000000000000000000000000000000088"]["storage"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(k, _)| hex_u256(k) == U256::from(n))
        .map_or(U256::ZERO, |(_, v)| hex_u256(v.as_str().unwrap()))
}

const TIERS: [&str; 3] = ["masternodeReward", "protectorReward", "observerReward"];

fn mainnet() -> Mainnet {
    let g: Value = serde_json::from_str(xone_chainspec::Network::Mainnet.genesis_json()).unwrap();
    let t: Value = serde_json::from_str(xone_chainspec::FORKS_JSON).unwrap();
    let x = &g["config"]["XDPoS"];
    let tx = &t["networks"]["mainnet"]["xdpos"];
    // the genesis and the fork table agree on the XDPoS numbers
    for k in ["reward", "rewardCheckpoint", "epoch"] {
        assert_eq!(x[k], tx[k], "mainnet {k}");
    }
    let tiers = tx["v2"]["allConfigs"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|c| TIERS.map(|k| c[k].as_f64().unwrap()))
        .collect();
    let holder = g["alloc"]
        .as_object()
        .unwrap()
        .iter()
        .max_by_key(|(_, e)| balance(e))
        .map(|(k, _)| k.parse().unwrap())
        .unwrap();
    Mainnet {
        supply: alloc_sum(&g),
        candidate_cap: slot88(&g, 11),
        voter_cap: slot88(&g, 12),
        reward: x["reward"].as_u64().unwrap(),
        reward_checkpoint: x["rewardCheckpoint"].as_u64().unwrap(),
        epoch: x["epoch"].as_u64().unwrap(),
        tiers,
        holder,
    }
}

/// The tokenomics checks of the issue on one generated genesis and fork table with `n` candidates.
fn check(m: &Mainnet, genesis: &str, table: &str, n: usize, what: &str) {
    let g: Value = serde_json::from_str(genesis).unwrap();
    let t: Value = serde_json::from_str(table).unwrap();
    assert_eq!(alloc_sum(&g), m.supply, "{what}: total supply");
    assert_eq!(slot88(&g, 11), m.candidate_cap, "{what}: minCandidateCap");
    assert_eq!(slot88(&g, 12), m.voter_cap, "{what}: minVoterCap");
    assert_eq!(
        balance(&g["alloc"]["0000000000000000000000000000000000000088"]),
        m.candidate_cap * U256::from(n),
        "{what}: 0x88 holds the stake of {n} candidates"
    );
    assert_eq!(slot88(&g, 8), U256::from(n), "{what}: candidates");
    for a in ["68", "89", "90", "99"] {
        assert_eq!(
            balance(&g["alloc"][format!("{a:0>40}")]),
            U256::ZERO,
            "{what}: 0x{a} balance"
        );
    }
    let n_x = &t["networks"]["dev"]["xdpos"];
    for (src, x) in [("genesis", &g["config"]["XDPoS"]), ("forks.json", n_x)] {
        assert_eq!(x["reward"].as_u64(), Some(m.reward), "{what}: {src} reward");
        assert_eq!(
            x["rewardCheckpoint"].as_u64(),
            Some(m.reward_checkpoint),
            "{what}: {src} rewardCheckpoint"
        );
        assert_eq!(x["epoch"].as_u64(), Some(m.epoch), "{what}: {src} epoch");
        let configs = x["v2"]["allConfigs"]
            .as_object()
            .unwrap()
            .values()
            .chain(x["v2"].get("config"));
        for c in configs {
            for k in TIERS {
                let r = c[k].as_f64().unwrap();
                assert_eq!(r, 0.0, "{what}: {src} {k}");
                assert!(
                    m.tiers.contains(&r),
                    "{what}: {src} {k} not a mainnet value"
                );
            }
        }
    }
    assert!(t.get("tokenomics").is_none(), "{what}: no opt-out note");
    // the node reads the same: one checkpoint pays at most mainnet's `reward * 10^18` wei, at any height
    let spec = xone_chainspec::load_custom(table).unwrap();
    let most = U256::from(m.reward) * U256::from(10u64).pow(U256::from(18u64));
    for number in [900, 1800, 31_536_000, 80_000_000, 200_000_000] {
        let r = xone_consensus::reward::inflation(
            &spec,
            number,
            U256::from(spec.xdpos.reward) * U256::from(10u64).pow(U256::from(18u64)),
        );
        assert!(r <= most, "{what}: block {number} pays {r}");
    }
}

fn treasury() -> Address {
    Address::repeat_byte(0x7e)
}

fn plan(masternodes: usize, upgrades: Upgrades, switch_block: Option<u64>) -> Plan {
    Plan {
        masternodes,
        period: 2,
        chain_id: 4242,
        base_port: 32000,
        switch_block,
        upgrades,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: Supply::treasury(treasury()),
        pq_backup: None,
        pq_v05: false,
    }
}

fn generate(p: &Plan) -> Result<(String, String), String> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("net");
    init(&out, p)?;
    Ok((
        std::fs::read_to_string(out.join("genesis.json")).unwrap(),
        std::fs::read_to_string(out.join("forks.json")).unwrap(),
    ))
}

#[test]
fn the_split_is_mainnet_90_0_10() {
    use xone_consensus::reward::{FOUNDATION_PERCENT, OWNER_PERCENT, VOTER_PERCENT};
    assert_eq!(
        (OWNER_PERCENT, VOTER_PERCENT, FOUNDATION_PERCENT),
        (90, 0, 10)
    );
}

/// Every `--upgrades` profile and V2 switch, with 1, 4 and 21 masternodes.
#[test]
fn network_init_defaults_to_mainnet_tokenomics() {
    let m = mainnet();
    for n in [1, 4, 21] {
        for u in [Upgrades::All, Upgrades::Mainnet, Upgrades::Devnet] {
            for sw in [None, Some(0), Some(900)] {
                let (g, t) = generate(&plan(n, u, sw)).unwrap();
                check(&m, &g, &t, n, &format!("{u:?} switch {sw:?} n={n}"));
            }
        }
        let (g, t) = generate(&plan(n, Upgrades::PrivateLatest, None)).unwrap();
        check(&m, &g, &t, n, &format!("PrivateLatest n={n}"));
        let gv: Value = serde_json::from_str(&g).unwrap();
        assert_eq!(
            balance(&gv["alloc"][alloy_primitives::hex::encode(treasury())]),
            m.supply
                - m.candidate_cap * U256::from(n)
                - U256::from(xone_node::dev::TEST_ACCOUNT_CAP),
            "the treasury holds the rest"
        );
    }
}

/// `xone --dev` (one masternode, the developer account), also with every test account at the cap.
#[test]
fn dev_chain_defaults_to_mainnet_tokenomics() {
    let m = mainnet();
    let dev = |accounts: Option<&str>, balance: Option<&str>| {
        let dir = tempfile::tempdir().unwrap();
        let mut c = xone_node::Config {
            datadir: dir.path().join("dd"),
            ..Default::default()
        };
        c.dev.enabled = true;
        if let Some(a) = accounts {
            c.set("dev.accounts", a).unwrap();
        }
        if let Some(b) = balance {
            c.set("dev.balance", b).unwrap();
        }
        let r = xone_node::dev::prepare(&mut c, true).map(|_| {
            (
                std::fs::read_to_string(dir.path().join("dd/dev/genesis.json")).unwrap(),
                std::fs::read_to_string(dir.path().join("dd/dev/forks.json")).unwrap(),
            )
        });
        (r, dir.path().join("dd/dev").exists())
    };
    let (r, _) = dev(None, None);
    let (g, t) = r.unwrap();
    check(&m, &g, &t, 1, "--dev");
    // the cap fully used: 10 accounts of 1,000,000 XDC, the supply unchanged
    let (r, _) = dev(Some("10"), Some("1000000000000000000000000"));
    let (g, t) = r.unwrap();
    check(&m, &g, &t, 1, "--dev at the cap");
    let gv: Value = serde_json::from_str(&g).unwrap();
    let funded: U256 = xone_node::dev::Funding {
        count: 10,
        balance: U256::from(xone_node::dev::TEST_ACCOUNT_CAP),
        ..Default::default()
    }
    .accounts()
    .unwrap()
    .iter()
    .map(|(a, _)| balance(&gv["alloc"][alloy_primitives::hex::encode(a)]))
    .sum();
    assert_eq!(
        funded,
        U256::from(10u128.pow(25)),
        "10^25 wei of test funds"
    );
    assert_eq!(alloc_sum(&gv), m.supply);
    // 11 accounts at the per-account cap: over the total cap, refused before any file is written
    let (r, wrote) = dev(Some("11"), Some("1000000000000000000000000"));
    assert!(r.err().unwrap().to_string().contains("cap"));
    assert!(!wrote);
    let (r, _) = dev(Some("1"), Some("1000000000000000000000001"));
    assert!(r.is_err(), "one account above the cap");
}

/// `--faucet` above the per-account cap and a missing or mainnet treasury are refused before any file
/// is written; a faucet at the cap is carved from the treasury.
#[test]
fn faucet_and_treasury_are_checked_before_anything_is_written() {
    let m = mainnet();
    let addr = "0xfafafafafafafafafafafafafafafafafafafafa";
    assert!(
        xone_node::netgen::parse_faucet(&format!("{addr}:10000000000000000000000001")).is_err()
    );
    let at_cap = xone_node::netgen::parse_faucet(addr).unwrap();
    assert_eq!(at_cap.1, U256::from(xone_node::dev::TEST_ACCOUNT_CAP));
    let refused = |p: &Plan| {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("net");
        let e = init(&out, p).err().unwrap();
        assert!(!out.exists(), "{e}: wrote {}", out.display());
        e
    };
    let mut p = plan(4, Upgrades::PrivateLatest, None);
    p.faucet = Some((at_cap.0, at_cap.1 + U256::from(1)));
    assert!(refused(&p).contains("cap"));
    p.faucet = Some(at_cap);
    let (g, t) = generate(&p).unwrap();
    check(&m, &g, &t, 4, "--faucet at the cap");
    let gv: Value = serde_json::from_str(&g).unwrap();
    assert_eq!(balance(&gv["alloc"]["fa".repeat(20)]), at_cap.1);
    for bad in [None, Some(Address::ZERO), Some(m.holder)] {
        let mut p = plan(1, Upgrades::All, None);
        p.supply.treasury = bad;
        assert!(refused(&p).contains("--treasury"), "{bad:?}");
    }
    let mut p = plan(1, Upgrades::All, None);
    p.supply.foundation = Some(Address::ZERO);
    assert!(refused(&p).contains("--foundation"));
}

/// `--foundation` sets the foundation wallet of both files; `--rewards devnet` is opt-in, refused on the
/// mainnet profiles and flagged in forks.json.
#[test]
fn foundation_and_the_opt_in_reward_profile() {
    let m = mainnet();
    let f = Address::repeat_byte(0xf0);
    let mut p = plan(1, Upgrades::All, None);
    p.supply.foundation = Some(f);
    let (g, t) = generate(&p).unwrap();
    check(&m, &g, &t, 1, "--foundation");
    let spec = xone_chainspec::load_custom(&t).unwrap();
    assert_eq!(spec.xdpos.foundation_wallet, f);
    let gv: Value = serde_json::from_str(&g).unwrap();
    assert_eq!(
        gv["config"]["XDPoS"]["foudationWalletAddr"],
        format!("0x{}", "f0".repeat(20))
    );
    p.supply.rewards = Rewards::Devnet;
    assert!(generate(&p).unwrap_err().contains("--rewards devnet"));
    let mut p = plan(1, Upgrades::PrivateLatest, None);
    p.supply.rewards = Rewards::Devnet;
    let (g, t) = generate(&p).unwrap();
    let tv: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(tv["tokenomics"], xone_node::dev::REWARDS_DEVNET_NOTE);
    assert_ne!(
        tv["networks"]["dev"]["xdpos"]["reward"].as_u64(),
        Some(m.reward),
        "the devnet reward"
    );
    // the supply and stakes stay mainnet's with the opt-in reward
    let gv: Value = serde_json::from_str(&g).unwrap();
    assert_eq!(alloc_sum(&gv), m.supply);
    xone_chainspec::load_custom(&t).unwrap();
}

/// `--pq` (a `pq-devnet` build): the same tokenomics, with the PQ role-key registry beside them.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_network_defaults_to_mainnet_tokenomics() {
    let m = mainnet();
    let mut p = plan(1, Upgrades::PrivateLatest, None);
    p.pq = true;
    let (g, t) = generate(&p).unwrap();
    check(&m, &g, &t, 1, "--pq");
}
