#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]
//! `--mine` is refused unless a keystore and a password file are named, and on chain id 50 unless
//! `--mine.mainnet` is set; Apothem (51) is allowed. The refusal is typed and comes before anything is opened.
//! Every chain signs behind the ADR-010 quiet window of its chainspec, which configuration can only raise.

use xone_chainspec::Network;
use xone_consensus::v2::safety::Fence;
use xone_node::{
    services::producer::{handover_warning, plan, Custody, ProducerError},
    Config,
};

fn cfg(keystore: bool, password: bool) -> Config {
    let mut c = Config::default();
    c.set("mine", "true").unwrap();
    if keystore {
        c.set("keystore", "/k.json").unwrap();
    }
    if password {
        c.set("password", "/pw").unwrap();
    }
    c
}

#[test]
fn mainnet_is_refused_without_the_flag_whatever_the_files() {
    assert_eq!(
        plan(&cfg(true, true), &Network::Mainnet.spec()),
        Err(ProducerError::PublicNetwork(50))
    );
}

/// chain 50 + `--mine` without `--mine.mainnet` is refused and the message names the flag; with it,
/// a local keystore and a remote signer both plan, and the other checks still run.
#[test]
fn mainnet_mine_needs_the_acknowledgement_flag() {
    let mainnet = Network::Mainnet.spec();
    let e = plan(&cfg(true, true), &mainnet).unwrap_err();
    assert!(e.to_string().contains("--mine.mainnet"), "{e}");
    let mut c = cfg(true, true);
    c.set("mine.mainnet", "true").unwrap();
    assert!(matches!(
        plan(&c, &mainnet).unwrap().custody,
        Custody::Local { .. }
    ));
    let mut c = Config::default();
    c.set("mine", "true").unwrap();
    c.set("mine.mainnet", "true").unwrap();
    assert_eq!(plan(&c, &mainnet), Err(ProducerError::NoKeystore));
    c.set("signer.remote", "https://signer.example:9000/v1/sign")
        .unwrap();
    c.set(
        "signer.address",
        "0x0000000000000000000000000000000000000001",
    )
    .unwrap();
    assert!(matches!(
        plan(&c, &mainnet).unwrap().custody,
        Custody::Remote { .. }
    ));
    // the plaintext-signer refusal on chain 50 is unchanged
    c.set("signer.remote", "http://10.0.0.5:9000/v1/sign")
        .unwrap();
    c.set("signer.allow-http", "true").unwrap();
    assert!(matches!(
        plan(&c, &mainnet),
        Err(ProducerError::BadRemote(m)) if m.contains("--signer.allow-http")
    ));
    // the quiet window still cannot be lowered
    let mut c = cfg(true, true);
    c.set("mine.mainnet", "true").unwrap();
    c.set("miner.quietwindow", "1").unwrap();
    assert!(matches!(
        plan(&c, &mainnet),
        Err(ProducerError::QuietWindowLowered { .. })
    ));
    // the flag changes nothing on Apothem
    let mut c = cfg(true, false);
    c.set("mine.mainnet", "true").unwrap();
    assert_eq!(
        plan(&c, &Network::Apothem.spec()),
        Err(ProducerError::NoPassword)
    );
}

#[test]
fn apothem_is_allowed_with_its_files() {
    assert!(plan(&cfg(true, true), &Network::Apothem.spec()).is_ok());
}

#[test]
fn a_keystore_and_a_password_file_must_be_named() {
    let devnet = Network::Devnet.spec();
    assert_eq!(
        plan(&cfg(false, true), &devnet),
        Err(ProducerError::NoKeystore)
    );
    assert_eq!(
        plan(&cfg(true, false), &devnet),
        Err(ProducerError::NoPassword)
    );
    let p = plan(&cfg(true, true), &devnet).unwrap();
    match p.custody {
        Custody::Local { keystore, .. } => assert_eq!(keystore.to_str(), Some("/k.json")),
        Custody::Remote { .. } => panic!("expected a local keystore"),
    }
}

/// on net2040 the fence is closed for the 120 ticks of its window and a sighting closes it again.
#[test]
fn the_net2040_fence_is_closed_for_its_quiet_window() {
    let spec = Network::Net2040.spec();
    plan(&cfg(true, true), &spec).unwrap();
    let quiet = u32::try_from(spec.quiet_window()).unwrap();
    assert_eq!(quiet, 120);
    let mut f = Fence::start(quiet);
    for _ in 1..quiet {
        f.tick();
        assert!(!f.open());
    }
    f.tick();
    assert!(f.open());
    f.sighted();
    assert!(!f.open());
}

#[test]
fn the_quiet_window_can_only_be_raised() {
    let net2040 = Network::Net2040.spec();
    let mut c = cfg(true, true);
    c.set("miner.quietwindow", "0").unwrap();
    assert_eq!(
        plan(&c, &net2040),
        Err(ProducerError::QuietWindowLowered { have: 0, min: 120 })
    );
    c.set("miner.quietwindow", "119").unwrap();
    assert!(plan(&c, &net2040).is_err());
    c.set("miner.quietwindow", "300").unwrap();
    assert!(plan(&c, &net2040).is_ok());
}

/// `--miner.coldstart` (ADR-010 section 16) is for private networks: refused on 50 and 51.
#[test]
fn a_cold_start_is_refused_on_mainnet_and_apothem() {
    let mut c = cfg(true, true);
    c.set("miner.coldstart", "true").unwrap();
    c.set("mine.mainnet", "true").unwrap();
    assert_eq!(
        plan(&c, &Network::Mainnet.spec()),
        Err(ProducerError::ColdStartPublic(50))
    );
    assert_eq!(
        plan(&c, &Network::Apothem.spec()),
        Err(ProducerError::ColdStartPublic(51))
    );
    assert!(plan(&c, &Network::Devnet.spec()).is_ok());
}

/// a handover wait is not a way to lower `--miner.quietwindow`, and its warning names both numbers.
#[test]
fn a_handover_wait_cannot_lower_the_window_and_warns() {
    let net2040 = Network::Net2040.spec();
    let mut c = cfg(true, true);
    c.set("miner.handover", "0").unwrap();
    assert!(plan(&c, &net2040).is_ok());
    let w = handover_warning(0, 120);
    assert!(
        w.contains("WARNING") && w.contains("0 s") && w.contains("120 s"),
        "{w}"
    );
    c.set("miner.quietwindow", "60").unwrap();
    assert!(plan(&c, &net2040).is_err());
}

#[test]
fn a_remote_signer_is_accepted_without_a_keystore() {
    let devnet = Network::Devnet.spec();
    let mut c = Config::default();
    c.set("mine", "true").unwrap();
    c.set("signer.remote", "http://127.0.0.1:9000/v1/sign")
        .unwrap();
    c.set(
        "signer.address",
        "0x0000000000000000000000000000000000000001",
    )
    .unwrap();
    let p = plan(&c, &devnet).unwrap();
    match p.custody {
        Custody::Remote {
            url,
            address,
            retries,
            ..
        } => {
            assert_eq!(url, "http://127.0.0.1:9000/v1/sign");
            assert_eq!(
                address.to_string(),
                "0x0000000000000000000000000000000000000001"
            );
            assert_eq!(retries, 2);
        }
        Custody::Local { .. } => panic!("expected a remote signer"),
    }
}

#[test]
fn a_remote_signer_cannot_share_the_keystore_and_needs_an_address() {
    let devnet = Network::Devnet.spec();
    let mut c = cfg(true, true);
    c.set("signer.remote", "http://127.0.0.1:9000/v1/sign")
        .unwrap();
    c.set(
        "signer.address",
        "0x0000000000000000000000000000000000000001",
    )
    .unwrap();
    assert_eq!(plan(&c, &devnet), Err(ProducerError::RemoteAndKeystore));
    let mut c = Config::default();
    c.set("mine", "true").unwrap();
    c.set("signer.remote", "http://127.0.0.1:9000/v1/sign")
        .unwrap();
    assert_eq!(plan(&c, &devnet), Err(ProducerError::NoSignerAddress));
}

/// chain 50 + `--mine` (no `--mine.mainnet`) is refused whatever the files; chain 50 + `--mine.shadow` (no `--mine`) plans.
#[test]
fn mainnet_mine_is_refused_and_shadow_plans() {
    let mainnet = Network::Mainnet.spec();
    assert_eq!(
        plan(&cfg(true, true), &mainnet),
        Err(ProducerError::PublicNetwork(50))
    );
    let mut c = Config::default();
    c.set("mine.shadow", "true").unwrap();
    c.set("keystore", "/k.json").unwrap();
    c.set("password", "/pw").unwrap();
    assert!(plan(&c, &mainnet).is_ok());
    // and still needs a key
    let mut c = Config::default();
    c.set("mine.shadow", "true").unwrap();
    assert_eq!(plan(&c, &mainnet), Err(ProducerError::NoKeystore));
}

/// `--signer.allow-http` is refused by the loaded chain id, so a mainnet genesis
/// given through `--override.genesis` (no `--networkid`) cannot slip past the config check.
#[test]
fn signer_allow_http_is_refused_on_a_mainnet_spec() {
    let mut c = Config::default();
    c.set("mine.shadow", "true").unwrap();
    c.set("signer.remote", "http://10.0.0.5:9000/v1/sign")
        .unwrap();
    c.set("signer.allow-http", "true").unwrap();
    c.set(
        "signer.address",
        "0x0000000000000000000000000000000000000001",
    )
    .unwrap();
    c.override_genesis = Some("/mainnet-genesis.json".into());
    assert!(
        c.public_mainnet().is_none(),
        "the config check is blind here"
    );
    assert!(matches!(
        plan(&c, &Network::Mainnet.spec()),
        Err(ProducerError::BadRemote(m)) if m.contains("--signer.allow-http")
    ));
    assert!(plan(&c, &Network::Devnet.spec()).is_ok());
}

/// `--mine.shadow` and `--mine` are mutually exclusive, refused at config validation.
#[test]
fn shadow_and_mine_are_mutually_exclusive() {
    let mut c = Config::default();
    c.set("mine", "true").unwrap();
    c.set("mine.shadow", "true").unwrap();
    assert!(c.check().unwrap_err().to_string().contains("--mine.shadow"));
    c.set("mine", "false").unwrap();
    assert!(c.check().is_ok());
}

/// The documented precedence of `public_mainnet`: dev, then the Ethereum chain, then the profile,
/// then a custom genesis, then the network id.
fn mainnet_model(
    dev: bool,
    eth: Option<xone_chainspec::EthereumNetwork>,
    profile: Option<xone_node::Profile>,
    genesis: bool,
    network_id: Option<u64>,
) -> Option<u64> {
    if dev {
        return None;
    }
    if let Some(e) = eth {
        return (e == xone_chainspec::EthereumNetwork::Mainnet).then_some(1);
    }
    if profile == Some(xone_node::Profile::Mainnet) {
        return Some(50);
    }
    match network_id {
        None if profile.is_none() && !genesis => Some(50),
        Some(n @ (1 | 50)) => Some(n),
        _ => None,
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
    /// `public_mainnet` follows its precedence for every mix of dev, Ethereum chain,
    /// profile, custom genesis and network id, and whatever it says, the producer plan refuses
    /// `--signer.allow-http` exactly on a spec with chain id 1 or 50.
    #[test]
    fn prop_signer_allow_http_follows_the_spec_chain_id(
        dev in proptest::prelude::any::<bool>(),
        eth in proptest::option::of(proptest::sample::select(xone_chainspec::EthereumNetwork::ALL.to_vec())),
        profile in proptest::option::of(proptest::sample::select(vec![
            xone_node::Profile::Mainnet,
            xone_node::Profile::Apothem,
            xone_node::Profile::Devnet,
            xone_node::Profile::Net2040,
        ])),
        genesis in proptest::prelude::any::<bool>(),
        network_id in proptest::option::of(proptest::prop_oneof![
            proptest::strategy::Just(1u64),
            proptest::strategy::Just(50u64),
            proptest::strategy::Just(51u64),
            2u64..100_000,
        ]),
        spec_ix in 0usize..3,
    ) {
        let mut c = Config::default();
        c.set("mine.shadow", "true").unwrap();
        c.set("signer.remote", "http://10.0.0.5:9000/v1/sign").unwrap();
        c.set("signer.allow-http", "true").unwrap();
        c.set("signer.address", "0x0000000000000000000000000000000000000001").unwrap();
        c.dev.enabled = dev;
        c.ethereum_chain = eth;
        c.profile = profile;
        c.override_genesis = genesis.then(|| "/genesis.json".into());
        c.network_id = network_id;
        let mainnet = c
            .public_mainnet()
            .map(|s| if s.contains("chain id 1)") { 1 } else { 50 });
        proptest::prop_assert_eq!(mainnet, mainnet_model(dev, eth, profile, genesis, network_id));
        let spec = match spec_ix {
            0 => Network::Mainnet.spec(),
            1 => xone_chainspec::EthereumNetwork::Mainnet.spec().unwrap(),
            _ => Network::Devnet.spec(),
        };
        let refused = matches!(
            plan(&c, &spec),
            Err(ProducerError::BadRemote(m)) if m.contains("--signer.allow-http")
        );
        proptest::prop_assert_eq!(refused, matches!(spec.chain_id, 1 | 50), "chain id {}", spec.chain_id);
    }
}

/// `plan` refuses a bad `--signer.tls.policy` itself; it does not depend on `Config::validate`.
#[test]
fn a_bad_signer_tls_policy_is_refused_and_a_good_one_plans() {
    let mut c = Config::default();
    c.set("mine", "true").unwrap();
    c.set("signer.remote", "http://127.0.0.1:9000/v1/sign")
        .unwrap();
    c.set(
        "signer.address",
        "0x0000000000000000000000000000000000000001",
    )
    .unwrap();
    let devnet = Network::Devnet.spec();
    c.mining.signer_tls_policy = "unknown".into();
    assert!(matches!(
        plan(&c, &devnet),
        Err(ProducerError::BadRemote(_))
    ));
    c.mining.signer_tls_policy = "tls13".into();
    assert!(plan(&c, &devnet).is_ok());
}
