#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The node start (`services::build`, the code `xone` runs) refuses a `pq_devnet` chain spec whose
//! PQ policy names a consensus pair with no hybrid id, before it opens anything, and names the id.
//! The policy loader refuses such a row, so the spec is changed in memory. Its own process: a start
//! that passed this check would set the process-wide PQ limits.

mod common;

use common::scratch;
use xone_chainspec::{
    PolicyAccounts, PolicyActivation, PolicyAggregate, PolicyConsensus, PolicyMode, PolicyPair,
    PqPolicy,
};
use xone_node::{datadir, services, Config};

const STAMP: &str = "xOne/v0.0.0-test/linux-x86_64/rustc1";

#[test]
fn a_pair_without_a_hybrid_id_stops_the_start() {
    let dir = scratch("pq-limits-start");
    let mut cfg = Config::default();
    cfg.set("apothem", "true").unwrap();
    cfg.datadir = dir.clone();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    let (marker, mut spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    // in memory only: the loader refuses both the PQ rows on this chain and the pair below
    spec.set_pq_devnet(true);
    spec.pq_policy = Some(PqPolicy {
        version: 1,
        consensus: PolicyConsensus {
            pair: PolicyPair::EcdsaLeanXmss,
            mode: PolicyMode::Hybrid,
            aggregate: PolicyAggregate::None,
        },
        accounts: PolicyAccounts {
            schemes: vec![2],
            mode: PolicyMode::Hybrid,
        },
        min_category: 3,
        activation: PolicyActivation {
            registration: 1800,
            hybrid: 3600,
            pq_only: None,
        },
    });
    let e = services::build(&cfg, &marker, spec, &genesis, STAMP)
        .err()
        .expect("refused at start");
    assert!(e.contains("0x0006"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}
