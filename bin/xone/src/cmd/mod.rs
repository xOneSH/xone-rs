//! `xone import` and `xone export`: geth-compatible block files.
//!
//! By default both work on the node's datadir ([`datadir`]): the same chain marker, genesis and
//! exclusive lock as a node start, `import` through `Core::import` (the follower's validation and
//! durable commit) from the persisted head on, `export` from the stored canonical blocks. The
//! verification forms (`import --verify-only`, `export --input`) run the file through the staged
//! pipeline on an in-memory chain from the network's genesis and keep nothing.

mod account;
mod attach;
mod bench;
mod code_cache;
mod configdiff;
mod db;
mod db_backup;
mod era;
mod evm;
mod exit;
mod export;
mod import;
mod invariants;
mod network;
mod orphans;
mod p2p;
mod profile;
mod rpccheck;
mod rpcdaemon;
mod setup;
mod signer;
mod snapshot;
mod syncstatus;
mod tasks;
mod upgrade;
mod verify_proofs;
mod verify_stateless;
mod wait;
mod walletinfo;

use std::{process::ExitCode, time::Instant};

use clap::ArgMatches;
use xone_chainspec::Network;
use xone_node::services::core::now;
use xone_sync::{
    chain::{Chain, ChainRead},
    import::FileSource,
    stages::{self, Limits, Summary},
    testkit::MemStore,
    xdc::{genesis, XdcExecutor},
};

pub use account::account;
pub use attach::attach;
pub use bench::bench;
pub use configdiff::config_diff;
pub use db::db;
pub use era::{
    download_era, download_erae, export_era, export_erae, import_era, import_era_cl, import_erae,
    init_state,
};
pub use evm::evm;
pub use exit::exit_cmd;
pub use export::{export, export_datadir};
pub use import::{import, import_datadir};
pub use invariants::invariants;
pub use network::{dumpgenesis, network as network_cmd};
pub use p2p::p2p;
pub use profile::profile;
pub use rpccheck::rpc_check;
pub use rpcdaemon::rpcdaemon;
pub use setup::setup;
pub use signer::signer_cmd;
pub use snapshot::snapshot;
pub use syncstatus::sync_status;
pub use tasks::tasks;
pub use upgrade::upgrade_cmd;
pub use verify_stateless::verify_cmd;
pub use wait::wait_ready;
pub use walletinfo::wallet_info;

type Accept = fn(
    &dyn ChainRead,
    &xone_primitives::Header,
    &xone_primitives::Header,
    u64,
) -> Result<(), xone_consensus::verify::HeaderError>;
pub type Mem = Chain<MemStore, XdcExecutor, Accept>;

/// The header check of `execute_block` runs inside the executor, with the epoch context it holds.
fn accept(
    _: &dyn ChainRead,
    _: &xone_primitives::Header,
    _: &xone_primitives::Header,
    _: u64,
) -> Result<(), xone_consensus::verify::HeaderError> {
    Ok(())
}

fn network(m: &ArgMatches) -> Result<Network, String> {
    m.get_one::<String>("network")
        .map_or("apothem", String::as_str)
        .parse::<Network>()
        .map_err(|e| e.to_string())
}

/// A chain at the genesis block of `net`.
fn open(net: Network) -> Result<Mem, String> {
    let (g, flat, _) = genesis(net).map_err(|e| e.to_string())?;
    let store = MemStore::with_anchor(g, flat, 128, 100_000);
    let exec = XdcExecutor::new(net).map_err(|e| e.to_string())?;
    Ok(Chain::new(net.spec(), store, exec, accept as Accept))
}

/// The node's chain over its datadir, opened as a node start opens it (marker, genesis, lock).
/// Every block is committed to the device before the next (no group commit).
pub(super) fn datadir(cfg: &xone_node::Config) -> Result<xone_node::services::core::Core, String> {
    datadir_opts(cfg)
}

/// [`datadir`] for a command that writes many blocks (`import`, `import-era`): group commit, one
/// steady point per period instead of a durable commit per block; `Core`'s drop makes the
/// last blocks steady.
pub(super) fn datadir_bulk(
    cfg: &xone_node::Config,
) -> Result<xone_node::services::core::Core, String> {
    open_datadir(cfg, true)
}

pub(super) fn datadir_opts(
    cfg: &xone_node::Config,
) -> Result<xone_node::services::core::Core, String> {
    open_datadir(cfg, false)
}

fn open_datadir(
    cfg: &xone_node::Config,
    group_commit: bool,
) -> Result<xone_node::services::core::Core, String> {
    let (marker, spec, genesis) =
        xone_node::datadir::prepare_chain(cfg).map_err(|e| e.to_string())?;
    let store = cfg.datadir.join("xone");
    match xone_node::autocompact::maybe_at_start(
        &store,
        cfg.db_autocompact,
        cfg.db_autocompact_interval,
    ) {
        Ok(Some(msg)) => eprintln!("db: {msg}"),
        Ok(None) => {}
        Err(e) => eprintln!("db: automatic compaction skipped: {e}"),
    }
    let core = xone_node::services::core::Core::open_opts(
        spec,
        &genesis,
        &cfg.datadir.join("xone"),
        xone_node::services::CHECKPOINT_EVERY,
        xone_node::services::core::Opts {
            minimal: cfg.sync.minimal,
            group_commit,
            disk_state: cfg.state_disk(),
            body_history: cfg.sync.body_history,
            receipt_history: cfg.sync.receipt_history,
            log_history: cfg.sync.log_history,
            tx_history: cfg.sync.tx_history,
            pre_merge_drop: cfg.sync.pre_merge_drop,
            archive: cfg.sync.gcmode == "archive",
            ..xone_node::services::core::Opts::default()
        },
    )
    .map_err(|e| e.to_string())?;
    if core.genesis.to_string() != marker.genesis_hash {
        return Err("the genesis hash of the node differs from the chain marker".into());
    }
    Ok(core)
}

/// Imports the block file `path` into `chain`.
fn load(chain: &Mem, path: &str) -> Result<(Summary, f64), String> {
    let f = xone_sync::archive::open_block_file(std::path::Path::new(path))
        .map_err(|e| format!("{path}: {e}"))?;
    let t0 = Instant::now();
    let sum = stages::sync(chain, &mut FileSource::new(f), &Limits::default(), now())
        .map_err(|e| e.to_string())?;
    Ok((sum, t0.elapsed().as_secs_f64()))
}

/// Peak resident set of this process in KiB (`VmHWM`), where `/proc` has it.
pub fn peak_rss_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

pub fn fail(e: impl std::fmt::Display) -> ExitCode {
    eprintln!("xone: {e}");
    ExitCode::from(1)
}
