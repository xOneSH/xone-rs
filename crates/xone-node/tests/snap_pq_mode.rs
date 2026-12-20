#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The snap bootstrap (`services::snap_sync`) dials peers before `build` starts the node, so it must
//! take the node's `--rlpx.pq` policy first. When it did not, it dialled with the classical
//! handshake on a strict network (QNet) and every peer closed it. The mode is process-wide, so this
//! test has its own process.

use xone_chainspec::Network;
use xone_net::rlpx::{pq_mode, set_pq_mode, PqMode};
use xone_node::{lifecycle::Shutdown, services::snap_sync, Config};

#[test]
fn snap_sync_sets_the_rlpx_pq_mode_before_it_dials() {
    let cfg = Config::default();
    let genesis = Network::Mainnet.genesis().unwrap();
    // XDC mainnet stays off: a stale mode is reset, not kept
    set_pq_mode(PqMode::Strict);
    snap_sync(
        &cfg,
        &Network::Mainnet.spec(),
        &genesis,
        "t",
        &Shutdown::default(),
    )
    .unwrap();
    assert_eq!(pq_mode(), PqMode::Off);
    snap_sync(
        &cfg,
        &Network::Apothem.spec(),
        &genesis,
        "t",
        &Shutdown::default(),
    )
    .unwrap();
    assert_eq!(pq_mode(), PqMode::Off);
    // QNet: strict by default, set before the snap phase; a build without rlpx-pq refuses it
    let r = snap_sync(
        &cfg,
        &Network::Qnet.spec(),
        &genesis,
        "t",
        &Shutdown::default(),
    );
    if xone_net::rlpx::PQ_BUILT {
        r.unwrap();
        assert_eq!(pq_mode(), PqMode::Strict);
    } else {
        assert!(r.is_err());
        assert_eq!(pq_mode(), PqMode::Off);
    }
}
