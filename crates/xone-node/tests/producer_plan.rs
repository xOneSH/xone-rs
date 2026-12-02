#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]
//! `--mine` is refused unless a keystore and a password file are named, and always on chain id 50 in
//! this build (temporary, until Gate D); Apothem (51) is allowed. The refusal is typed and comes before anything is opened.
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
fn mainnet_is_refused_whatever_the_files() {
    assert_eq!(
        plan(&cfg(true, true), &Network::Mainnet.spec()),
        Err(ProducerError::PublicNetwork(50))
    );
}

#[test]
fn apothem_is_allowed_with_its_files_and_keeps_its_window() {
    assert_eq!(
        plan(&cfg(true, true), &Network::Apothem.spec())
            .unwrap()
            .quiet,
        120
    );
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
    assert_eq!(p.quiet, 20);
}

/// on net2040 the fence is closed for the 120 ticks of its window and a sighting closes it again.
#[test]
fn the_net2040_fence_is_closed_for_its_quiet_window() {
    let p = plan(&cfg(true, true), &Network::Net2040.spec()).unwrap();
    assert_eq!(p.quiet, 120);
    let mut f = Fence::start(p.quiet);
    for _ in 1..p.quiet {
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
    assert_eq!(plan(&c, &net2040).unwrap().quiet, 300);
}

/// the default wait stays 120 s; a lowered handover wait is accepted down to 0, is not a way to
/// lower `--miner.quietwindow`, and logs a warning that names both numbers.
#[test]
fn a_handover_wait_below_the_default_is_accepted_and_warns() {
    let net2040 = Network::Net2040.spec();
    let mut c = cfg(true, true);
    let p = plan(&c, &net2040).unwrap();
    assert_eq!((p.quiet, p.handover), (120, None));
    c.set("miner.handover", "0").unwrap();
    let p = plan(&c, &net2040).unwrap();
    assert_eq!((p.quiet, p.handover), (120, Some(0)));
    c.set("miner.handover", "30").unwrap();
    assert_eq!(plan(&c, &net2040).unwrap().handover, Some(30));
    // at or above the window is no handover
    c.set("miner.handover", "120").unwrap();
    assert_eq!(plan(&c, &net2040).unwrap().handover, None);
    let w = handover_warning(0, 120);
    assert!(
        w.contains("WARNING") && w.contains("0 s") && w.contains("120 s"),
        "{w}"
    );
    // the raise-only flag is unchanged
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

/// chain 50 + `--mine` is refused whatever the files; chain 50 + `--mine.shadow` (no `--mine`) plans.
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
