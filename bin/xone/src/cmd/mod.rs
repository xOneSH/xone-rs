//! `xone import` and `xone export`: geth-compatible block files.
//!
//! Both work on a node datadir: the same chain marker, genesis and exclusive lock as a node start,
//! `import` through `Core::import` (the follower's validation, the node executor and durable
//! commit) from the persisted head on, `export` from the stored canonical blocks. By default that
//! is the node's datadir ([`datadir`]). The verification forms (`import --verify-only`,
//! `export --input`) use a new temporary datadir instead ([`Scratch`]), from the network's genesis,
//! and remove it when they finish, on success and on failure.

mod account;
mod attach;
mod bench;
mod code_cache;
mod configdiff;
mod db;
mod db_backup;
mod engine;
mod era;
mod evm;
mod exit;
mod export;
mod import;
mod invariants;
mod network;
mod orphans;
mod p2p;
mod pq;
#[cfg(feature = "pq-profiles-lab")]
mod pq_profile_audit;
#[cfg(feature = "pq-profiles-lab")]
mod pq_profile_keygen;
#[cfg(feature = "pq-profiles-lab")]
mod pq_profile_restore;
mod pq_v05;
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

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};

use clap::ArgMatches;
use xone_chainspec::Network;
use xone_node::services::core::{now, Core, CoreError};

pub use account::account;
pub use attach::attach;
pub use bench::bench;
pub use configdiff::config_diff;
pub use db::db;
pub use engine::engine;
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
pub use pq::pq;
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

fn network(m: &ArgMatches) -> Result<Network, String> {
    m.get_one::<String>("network")
        .map_or("apothem", String::as_str)
        .parse::<Network>()
        .map_err(|e| e.to_string())
}

/// The temporary datadir of `import --verify-only` and `export --input`: a new directory under the
/// system temporary directory (`TMPDIR`), removed on drop. Declare it before the [`Core`] opened on
/// it, so the store is closed first.
pub(super) struct Scratch {
    pub cfg: xone_node::Config,
}

impl Scratch {
    /// The built-in network of the subcommand's `--network` (default apothem), or the genesis file
    /// of the global `--override.genesis` when it is given.
    fn new(sub: &ArgMatches, top: &ArgMatches) -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir =
            std::env::temp_dir().join(format!("xone-verify-{}-{nanos:09}", std::process::id()));
        std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut cfg = xone_node::Config {
            datadir: dir,
            ..xone_node::Config::default()
        };
        cfg.exec_backend = top.get_one::<String>("exec.backend").cloned();
        match top.get_one::<String>("override.genesis") {
            Some(g) => cfg.override_genesis = Some(PathBuf::from(g)),
            None => cfg.profile = xone_node::Profile::of(network(sub)?),
        }
        Ok(Self { cfg })
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.cfg.datadir) {
            eprintln!(
                "xone: temporary datadir {} not removed: {e}",
                self.cfg.datadir.display()
            );
        }
    }
}

/// The scratch datadir and its chain for a verification form.
pub(super) fn scratch(sub: &ArgMatches, top: &ArgMatches) -> Result<(Scratch, Core), String> {
    let s = Scratch::new(sub, top)?;
    let core = datadir_bulk(&s.cfg)?;
    Ok((s, core))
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
    // the block executor's engine, chosen as `start` chooses it (--exec.backend, else the default)
    xone_executor::set_exec_backend(cfg.exec_engine()?)?;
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
    xone_node::services::set_multilane_keccak(cfg.sync.keccak_lanes);
    let core = xone_node::services::core::Core::open_opts(
        spec,
        &genesis,
        &cfg.datadir.join("xone"),
        xone_node::services::CHECKPOINT_EVERY,
        xone_node::services::core::Opts {
            minimal: cfg.sync.minimal,
            group_commit,
            disk_state: cfg.offline_state_disk(),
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

/// Imports the blocks of the geth block file `path` above `core`'s head, each through
/// `Core::import_run` (header rules, the node executor, commit), as the follower imports them.
/// Gives the blocks imported and the seconds taken. An error names the block.
/// The evm2 counters after an import on evm2 (what ran where), empty on revm.
fn evm2_note() -> String {
    if xone_executor::exec_backend() == xone_evm::api::Engine::Evm2 {
        format!("\n{}", xone_executor::evm2_counts())
    } else {
        String::new()
    }
}

fn import_file(core: &Core, path: &str) -> Result<(u64, f64), String> {
    use xone_sync::stages::Source;
    // plain or gzip
    let f =
        xone_sync::archive::open_block_file(Path::new(path)).map_err(|e| format!("{path}: {e}"))?;
    let mut src = xone_sync::import::FileSource::new(f);
    let t0 = Instant::now();
    let mut done = 0u64;
    loop {
        let from = core.head().0 + 1;
        let headers = src.headers(from, 256).map_err(|e| e.to_string())?;
        if headers.is_empty() {
            break;
        }
        let bodies = src.bodies(&headers, 16 << 20).map_err(|e| e.to_string())?;
        if bodies.is_empty() {
            return Err(format!("the file has no body for block {from}"));
        }
        // the byte budget may cut the run short: the rest comes with the next round
        let want = bodies.len();
        let got = core
            .import_run(headers.into_iter().zip(bodies).collect(), now())
            .map_err(|e| match e {
                // already "block <n>: ..." with the block that failed
                CoreError::Insert { .. } => e.to_string(),
                e => format!("block {from}: {e}"),
            })?;
        done += got as u64;
        if got != want {
            return Err(format!("block {}: not adopted", from + got as u64));
        }
    }
    core.chain.flush_pipeline().map_err(|e| e.to_string())?;
    Ok((done, t0.elapsed().as_secs_f64()))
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

/// `--ipcpath`, else `<--datadir or xone-data>/xone.ipc`.
pub(crate) fn resolve_ipc_path(m: &ArgMatches) -> std::path::PathBuf {
    if let Some(p) = m.get_one::<String>("ipcpath") {
        return p.into();
    }
    let datadir = m.get_one::<String>("datadir").map_or("xone-data", |s| s);
    std::path::Path::new(datadir).join("xone.ipc")
}

/// Largest IPC reply read; a longer one is an error.
const IPC_REPLY_CAP: u64 = 1 << 20;

/// One JSON-RPC call over the node's IPC socket: the `result`, or the `error` as text.
pub(crate) fn ipc_call(
    path: &std::path::Path,
    method: &str,
    params: serde_json::Value,
    timeout: std::time::Duration,
) -> Result<serde_json::Value, String> {
    use std::io::{BufRead, BufReader, Read, Write};
    let io = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut s = std::os::unix::net::UnixStream::connect(path).map_err(io)?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let req = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    s.write_all(format!("{req}\n").as_bytes()).map_err(io)?;
    let mut buf = Vec::new();
    BufReader::new(s.take(IPC_REPLY_CAP))
        .read_until(b'\n', &mut buf)
        .map_err(io)?;
    if buf.len() as u64 >= IPC_REPLY_CAP && buf.last() != Some(&b'\n') {
        return Err(format!(
            "{}: reply over {IPC_REPLY_CAP} bytes",
            path.display()
        ));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&buf).map_err(|e| format!("invalid json-rpc reply: {e}"))?;
    if let Some(err) = v.get("error") {
        return Err(format!("rpc error: {err}"));
    }
    v.get("result")
        .cloned()
        .ok_or_else(|| "missing result in json-rpc reply".to_owned())
}

#[cfg(test)]
mod ipc_tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
        time::Duration,
    };

    /// serves each of `replies` (raw bytes) to one connection each.
    fn serve(tag: &str, replies: Vec<Vec<u8>>) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("xone-ipc-{tag}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let l = UnixListener::bind(&p).unwrap();
        std::thread::spawn(move || {
            for r in replies {
                let (mut s, _) = l.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&s).read_line(&mut line).unwrap();
                let _ = s.write_all(&r);
            }
        });
        p
    }

    #[test]
    fn audit_4453_ipc_call_result_error_and_cap() {
        let big = vec![b'a'; (IPC_REPLY_CAP as usize) + 10];
        let p = serve(
            "call",
            vec![
                b"{\"id\":1,\"result\":{\"ok\":true}}\n".to_vec(),
                b"{\"id\":1,\"error\":{\"code\":-1}}\n".to_vec(),
                big,
            ],
        );
        let t = Duration::from_secs(5);
        let ok = ipc_call(&p, "m", serde_json::json!([]), t).unwrap();
        assert_eq!(ok["ok"], true);
        let e = ipc_call(&p, "m", serde_json::json!([]), t).unwrap_err();
        assert!(e.starts_with("rpc error"), "{e}");
        let e = ipc_call(&p, "m", serde_json::json!([]), t).unwrap_err();
        assert!(e.contains("reply over"), "{e}");
    }

    #[test]
    fn audit_4453_resolve_ipc_path() {
        let cmd = || {
            clap::Command::new("t")
                .arg(clap::Arg::new("ipcpath").long("ipcpath"))
                .arg(clap::Arg::new("datadir").long("datadir"))
        };
        let r = |a: &[&str]| resolve_ipc_path(&cmd().get_matches_from(a));
        assert_eq!(
            r(&["t", "--ipcpath", "/x/y.ipc"]),
            std::path::Path::new("/x/y.ipc")
        );
        assert_eq!(
            r(&["t", "--datadir", "/d"]),
            std::path::Path::new("/d/xone.ipc")
        );
        assert_eq!(r(&["t"]), std::path::Path::new("xone-data/xone.ipc"));
    }
}
