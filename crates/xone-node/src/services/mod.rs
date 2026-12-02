//! The runnable node: services over `xone-net`, `xone-sync`, `xone-builder` and `xone-rpc`.
pub mod backfill;
pub mod beacon_follow;
mod blob_store;
pub mod chain;
pub mod ckpt_bin;
pub mod cl_watch;
pub mod core;
pub mod custody;
pub mod engine_journal;
pub mod engine_sync;
pub mod gapreplay;
pub mod gaprpc;
pub mod hist;
pub mod historical;
pub mod light;
pub mod net;
pub mod peerfile;
pub mod pending;
pub mod pool;
pub mod pool_backup;
pub mod producer;
pub mod reexec;
pub mod rpc;
pub mod safety_file;
pub mod senders;
pub mod snap;
mod snapauth;
mod snapflight;
mod snaprpc;
pub mod snapsync;
pub mod snapview;
pub mod stall;
pub mod statesvc;
pub mod stats;
pub mod store;
pub mod txgossip;
pub mod upload_budget;

use crate::config::SyncMode;
use crate::lifecycle::Service;
use alloy_primitives::Bytes;
use xone_net::eth::Raw;
use xone_sync::store::Store;

fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    u64::from_le_bytes(b)
}

pub(crate) fn short(p: &xone_net::rlpx::PeerId) -> String {
    alloy_primitives::hex::encode(&p[..4])
}

/// A transaction as the wire carries it in a list (a typed one is an RLP string around its encoding,
/// a legacy one is the list itself) from its consensus encoding.
pub fn to_wire(tx: &Bytes) -> Raw {
    if tx.first().is_some_and(|b| *b >= 0xc0) {
        Raw(tx.clone())
    } else {
        Raw(Bytes::from(alloy_rlp::encode(tx)))
    }
}

/// The consensus encoding of a wire item: a list is a legacy transaction, a string holds a typed one.
/// A string around a list (a legacy item wrapped) is not unwrapped: geth's `decodeTyped` refuses it
/// (`ErrTxTypeNotSupported`), so the item stays as received and every later check refuses it too.
pub fn from_wire(r: &Raw) -> Bytes {
    let mut b = &r.0[..];
    match alloy_rlp::Header::decode(&mut b) {
        Ok(h) if !h.list && b.first().is_some_and(|t| *t < 0xc0) => {
            r.0.slice(r.0.len() - b.len()..)
        }
        _ => r.0.clone(),
    }
}

/// State checkpoint spacing, as the replay harness's default.
pub const CHECKPOINT_EVERY: u64 = 1000;

/// A node and the handles of its services, for the binary and for tests.
pub struct Built {
    pub node: crate::Node,
    pub net: net::NetHandle,
    pub core: std::sync::Arc<core::Core>,
}

/// whether a node in full mode starts with snap sync instead: only under Ethereum rules
/// (XDC and Apothem are never switched), on an empty datadir, with `--snap.beacon` given, when the
/// consensus client's finalized block is more than [`engine_sync::FAR_HEAD`] blocks above
/// genesis, and when nothing needs the full history (archive, minimal, a sync target, mining).
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "each flag is one documented refusal of the switch; a struct would only rename them"
)]
pub(crate) fn auto_snap_wanted(
    ethereum_rules: bool,
    mode: SyncMode,
    needs_history: bool,
    fresh: bool,
    finalized: u64,
) -> bool {
    ethereum_rules
        && mode == SyncMode::Full
        && !needs_history
        && fresh
        && finalized > engine_sync::FAR_HEAD
}

/// [`auto_snap_wanted`] for this start: the config to run with (`--syncmode snap`), or `None` to
/// keep the configured mode. A beacon that does not answer keeps full mode.
pub fn auto_snap(cfg: &crate::Config, spec: &xone_chainspec::ChainSpec) -> Option<crate::Config> {
    let url = cfg.sync.snap_beacon.as_deref()?;
    let needs_history = cfg.sync.gcmode == "archive"
        || cfg.sync.minimal
        || cfg.sync.target.is_some()
        || cfg.sync.exit_when_synced
        || cfg.sync.halt_block.is_some()
        || cfg.sync.halt_time.is_some()
        || cfg.mining.mine;
    if !spec.ethereum_rules || cfg.sync.mode != SyncMode::Full || needs_history {
        return None;
    }
    let fresh = snapsync::is_fresh(&cfg.datadir).unwrap_or(false);
    if !fresh {
        return None;
    }
    let finalized = match gaprpc::beacon_finalized(url) {
        Ok((n, _)) => n,
        Err(e) => {
            eprintln!(
                "sync: --snap.beacon did not give a finalized block ({e}); staying in full mode"
            );
            return None;
        }
    };
    if !auto_snap_wanted(
        spec.ethereum_rules,
        cfg.sync.mode,
        needs_history,
        fresh,
        finalized,
    ) {
        return None;
    }
    let mut c = cfg.clone();
    c.sync.mode = SyncMode::Snap;
    if let Err(e) = c.check() {
        eprintln!("sync: not switching to snap sync: {e}");
        return None;
    }
    eprintln!(
        "sync: the finalized block {finalized} is more than {} blocks above an empty datadir: starting with snap sync from it; pass no --snap.beacon to walk and execute from genesis",
        engine_sync::FAR_HEAD
    );
    Some(c)
}

/// the snap pin rule a start applies, read-only, for `xone checkconfig`.
/// `Err` when a start would refuse; else the warning a start would log, if any. It applies only to
/// `--syncmode snap` on an empty datadir, as at start.
pub fn snap_pin_check(
    cfg: &crate::Config,
    spec: &xone_chainspec::ChainSpec,
) -> Result<Option<&'static str>, String> {
    if cfg.sync.mode != SyncMode::Snap || !snapsync::is_fresh(&cfg.datadir)? {
        return Ok(None);
    }
    let pins = snapsync::read_pins(cfg).map_err(|e| e.to_string())?;
    snapsync::pin_policy(
        spec.chain_id,
        spec.ethereum_rules,
        pins.as_ref().map(Vec::len),
    )
    .map_err(|e| e.to_string())
}

/// `--syncmode snap` on an empty datadir: fills it from peers (`snapsync`) before [`build`] opens
/// it. On a datadir that holds a chain, and in full mode, it does nothing.
pub fn snap_sync(
    cfg: &crate::Config,
    spec: &xone_chainspec::ChainSpec,
    genesis: &xone_chainspec::Genesis,
    stamp: &str,
    stop: &crate::lifecycle::Shutdown,
) -> Result<(), snapsync::SnapSyncError> {
    let stamp = &node_name(stamp, cfg.identity.as_deref());
    if cfg.sync.mode != SyncMode::Snap {
        return Ok(());
    }
    if !snapsync::is_fresh(&cfg.datadir).map_err(snapsync::SnapSyncError::Io)? {
        eprintln!(
            "snap: the datadir holds a chain: continuing it (snap sync fills an empty datadir only)"
        );
        return Ok(());
    }
    // before any listener or peer, so a refused mainnet start leaves nothing behind
    let pins = snapsync::read_pins(cfg)?;
    if let Some(w) = snapsync::pin_policy(
        spec.chain_id,
        spec.ethereum_rules,
        pins.as_ref().map(Vec::len),
    )? {
        eprintln!("WARN snap: {w}");
    }
    // the board sees the node from the start, not from the first imported block
    let view = snapview::Handle::new();
    let mut board = cfg.ethstats.as_ref().map(|url| {
        crate::observe::ethstats::Ethstats::new(
            crate::observe::ethstats::EthstatsCfg {
                url: url.clone(),
                allow_plaintext: cfg.ethstats_allow_plaintext,
                identity: identity(cfg, spec.chain_id, stamp, true),
            },
            std::sync::Arc::new(snapview::Snap::new(view.clone())),
            std::sync::Arc::new(snapview::Snap::new(view.clone())),
        )
    });
    if let Some(b) = board.as_mut() {
        if let Err(e) = b.start() {
            eprintln!("snap: ethstats: {e}");
            board = None;
        }
    }
    // Under Ethereum rules the consensus client keeps importing (SYNCING) while the state downloads.
    let auth = match rpc::authrpc_jwt_path(cfg, spec.ethereum_rules) {
        Some(path) if spec.ethereum_rules => Some(snap_authrpc(cfg, &path, spec.chain_id, stamp)?),
        _ => None,
    };
    // the `xone_snap_*` series are scrapeable while the download runs, on the node's own
    // metrics address; the node's server takes the port after the install
    let mut metrics = cfg.metrics.enabled.then(|| {
        crate::observe::metrics::MetricsServer::new(
            crate::observe::metrics::MetricsCfg {
                addr: cfg.metrics.addr.clone(),
                port: cfg.metrics.port,
                max_head_age_secs: cfg.readyz_max_head_age_secs,
            },
            std::sync::Arc::new(SnapMetrics),
        )
    });
    if let Some(Err(e)) = metrics.as_mut().map(Service::start) {
        eprintln!("snap: metrics: {e}");
        metrics = None;
    }
    // the HTTP port answers sync status from the start; state methods wait for the install
    let stub = snaprpc::start(
        cfg,
        snaprpc::Stub {
            chain_id: spec.chain_id,
            network_id: cfg.network_id.unwrap_or(spec.chain_id),
            stamp: stamp.to_owned(),
            apis: cfg.http.api.clone(),
            view: view.clone(),
        },
    );
    let r = snapsync::run(cfg, spec, genesis, stamp, stop, &view);
    if let Some((rt, _)) = stub {
        // frees the HTTP port for the node's own RPC server
        rt.shutdown_timeout(std::time::Duration::from_secs(2));
    }
    if let Some(mut m) = metrics {
        m.stop();
    }
    if let Some(rt) = auth {
        // frees the authrpc port for the node's own Engine API
        rt.shutdown_timeout(std::time::Duration::from_secs(2));
    }
    if let Some(mut b) = board {
        b.stop();
    }
    r
}

/// whether the sessions of a snap sync, opened under `snap`, may serve the node configured as
/// `node`: the same network, protocols and peer limits. The head moves with [`Peers::set_head`].
///
/// [`Peers::set_head`]: xone_net::peers::Peers::set_head
fn handover_fits(snap: &xone_net::peers::Config, node: &xone_net::peers::Config) -> bool {
    snap.network_id == node.network_id
        && snap.genesis == node.genesis
        && snap.versions == node.versions
        && snap.subs == node.subs
        && snap.max_peers == node.max_peers
        && snap.max_inbound_per_prefix == node.max_inbound_per_prefix
        && snap.max_outbound_per_group == node.max_outbound_per_group
        && snap.required_blocks == node.required_blocks
        && snap.ethereum_rules == node.ethereum_rules
        && snap.subnet == node.subnet
        && snap.standard_ping == node.standard_ping
        && snap.offer_snap2 == node.offer_snap2
        && snap.asmap.is_none()
        && node.asmap.is_none()
}

/// The metrics source while the snap download runs: no chain yet, so only the snap series (and a
/// node that is not ready) are meaningful.
struct SnapMetrics;

impl crate::observe::metrics::MetricsSource for SnapMetrics {
    fn snapshot(&self) -> crate::observe::metrics::Snapshot {
        crate::observe::metrics::Snapshot::default()
    }
}

/// The SYNCING Engine API of [`snapauth`] on the authrpc address, on its own runtime.
fn snap_authrpc(
    cfg: &crate::Config,
    jwt: &std::path::Path,
    chain_id: u64,
    stamp: &str,
) -> Result<tokio::runtime::Runtime, snapsync::SnapSyncError> {
    let io = |e: String| snapsync::SnapSyncError::Io(e);
    let secret = rpc::load_or_create_jwt_secret(jwt).map_err(io)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("xone-snap-auth")
        .enable_all()
        .build()
        .map_err(|e| io(e.to_string()))?;
    let at = format!("{}:{}", cfg.authrpc.addr, cfg.authrpc.port);
    let listener = rt
        .block_on(tokio::net::TcpListener::bind(&at))
        .map_err(|e| io(format!("authrpc {at}: {e}")))?;
    rt.spawn(snapauth::serve(
        listener,
        secret,
        chain_id,
        stamp.to_owned(),
    ));
    eprintln!("snap: authrpc {at} answers SYNCING to the consensus client during the download");
    Ok(rt)
}

/// The node of the config: net, chain, pool, producer (with `--mine`) and rpc, in that order (stopped in reverse, each with
/// its deadline). `stamp` is the build's one version string (`xone --version`): it is the p2p
/// client name and `web3_clientVersion`. A restart replays the stored chain here, before the
/// services start.
pub fn build(
    cfg: &crate::Config,
    marker: &crate::datadir::Marker,
    spec: xone_chainspec::ChainSpec,
    genesis: &xone_chainspec::Genesis,
    stamp: &str,
) -> Result<Built, String> {
    build_with(cfg, marker, spec, genesis, stamp, None)
}

/// [`build`] for `--dev`: the producer signs with `key`, made in memory by [`crate::dev::prepare`].
/// Refused on any chain but the dev chain id.
pub fn build_dev(
    cfg: &crate::Config,
    marker: &crate::datadir::Marker,
    spec: xone_chainspec::ChainSpec,
    genesis: &xone_chainspec::Genesis,
    stamp: &str,
    key: xone_signer::LocalSigner,
) -> Result<Built, String> {
    if spec.chain_id != crate::dev::CHAIN_ID {
        return Err(format!(
            "the in-memory dev key signs on chain {} only, not {}",
            crate::dev::CHAIN_ID,
            spec.chain_id
        ));
    }
    build_with(cfg, marker, spec, genesis, stamp, Some(key))
}

fn build_with(
    cfg: &crate::Config,
    marker: &crate::datadir::Marker,
    spec: xone_chainspec::ChainSpec,
    genesis: &xone_chainspec::Genesis,
    stamp: &str,
    dev_key: Option<xone_signer::LocalSigner>,
) -> Result<Built, String> {
    use std::{sync::Arc, time::Duration};

    let stamp = &node_name(stamp, cfg.identity.as_deref());
    let (stop_at, exit_when_synced) = cfg.sync_stop().map_err(|e| e.to_string())?;
    let (halt_block, halt_time) = cfg.halt().map_err(|e| e.to_string())?;
    let halt = Arc::new(crate::syncstop::Halt::new(halt_block, halt_time));
    // `--dev` only: pause and mint blocks on request
    let is_dev = dev_key.is_some();
    // key flags on a follower load nothing; say so, and name a loose mode
    if !is_dev {
        for note in producer::unused_key_notes(cfg) {
            eprintln!("{note}");
        }
    }
    // the producer's checks come first: a refused `--mine` opens nothing
    let producer_key = match dev_key {
        Some(k) => Some(producer::ProdSigner::Local(k)),
        None => (cfg.mining.mine || cfg.mining.shadow)
            .then(|| producer::plan(cfg, &spec))
            .transpose()
            .map_err(|e| e.to_string())?
            .map(|p| match p.custody {
                producer::Custody::Local { keystore, password } => {
                    xone_signer::local_keystore::load(&keystore, &password, None)
                        .map(producer::ProdSigner::Local)
                        .map_err(|e| format!("keystore: {e}"))
                }
                producer::Custody::Remote {
                    url,
                    address,
                    timeout,
                    retries,
                    tls,
                } => {
                    let signer = xone_signer::remote::HttpRemoteSigner::with_tls(
                        &url,
                        timeout,
                        retries,
                        Some(address),
                        &tls,
                    )
                    .map_err(|e| format!("signer.remote: {e}"))?;
                    let fence = {
                        let millis = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis())
                            .unwrap_or(1);
                        let n = u64::try_from(millis).unwrap_or(u64::MAX).max(1);
                        xone_signer::remote::FencingToken(n)
                    };
                    Ok(producer::ProdSigner::Remote(xone_consensus::unit::Fenced {
                        signer,
                        fence,
                        address,
                    }))
                }
            })
            .transpose()?,
    };

    // a key disabled through the key manager is not used to produce
    if let Some(k) = producer_key.as_ref().filter(|_| !is_dev) {
        if crate::keyman::is_disabled(&cfg.datadir, k.address())? {
            return Err(format!(
                "validator key {} is disabled in the key manager; enable it first",
                k.address().to_checksum(None)
            ));
        }
    }
    cfg.check().map_err(|e| e.to_string())?;
    if let Some(tree) = &cfg.datadir_ancient {
        xone_db::segments::set_static_root(&cfg.datadir.join("xone"), tree)
            .map_err(|e| format!("--datadir.ancient: {e}"))?;
    }
    // where the start after an install or a restart spends its time, one line per step
    let began = std::time::Instant::now();
    let mark = |step: &str| {
        eprintln!(
            "xone: start: {step} after {} ms",
            began.elapsed().as_millis()
        )
    };
    // the KZG trusted setup loads beside the store open, not inside the first blob transaction
    if spec.ethereum_rules {
        let _ = xone_evm::kzg::warmup_in_background();
    }
    let geometry = cfg.db_geometry().map_err(|e| e.to_string())?;
    let store = cfg.datadir.join("xone");
    match crate::autocompact::maybe_at_start(
        &store,
        cfg.db_autocompact,
        cfg.db_autocompact_interval,
    ) {
        Ok(Some(msg)) => eprintln!("db: {msg}"),
        Ok(None) => {}
        Err(e) => eprintln!("db: automatic compaction skipped: {e}"),
    }
    let open = |minimal: bool| {
        core::Core::open_opts(
            spec.clone(),
            genesis,
            &cfg.datadir.join("xone"),
            CHECKPOINT_EVERY,
            core::Opts {
                minimal,
                // a node that signs commits every block to the device before it goes on
                group_commit: producer_key.is_none(),
                disk_state: cfg.state_disk(),
                cache_mb: cfg.sync.cache_mb,
                segment_readers: cfg.sync.db_segment_readers,
                archive: cfg.sync.gcmode == "archive",
                geometry,
                chunk_bytes: cfg.sync.chunk_bytes,
                retention: cfg.sync.state_history.unwrap_or(core::RETENTION),
                history_state: cfg.sync.state_history,
                preimages: cfg.sync.preimage_policy(),
                readahead: cfg.sync.readahead_policy(),
                body_history: cfg.sync.body_history,
                receipt_history: cfg.sync.receipt_history,
                pre_merge_drop: cfg.sync.pre_merge_drop,
                log_history: cfg.sync.log_history,
                tx_history: cfg.sync.tx_history,
                defer_index: true,
                replay_fault: None,
            },
        )
    };
    // a snap-synced datadir is anchored: it runs as a minimal node from its pivot. So does an
    // Ethereum datadir that `xone init-state` installed, whatever the sync mode.
    let core = match open(cfg.sync.minimal) {
        Err(core::CoreError::Anchored)
            if cfg.sync.mode == SyncMode::Snap || spec.ethereum_rules =>
        {
            open(true)
        }
        r => r,
    };
    let mut core = core.map_err(|e| e.to_string())?;
    mark("store and core open");
    core.chain.set_overlap(cfg.sync.overlap);
    if !cfg.sync.retain_logs.trim().is_empty() {
        let rules = xone_sync::bootstrap::retention::parse_retain_logs(&cfg.sync.retain_logs)
            .map_err(|e| format!("--history.retain-logs: {e}"))?;
        core.chain.with_store_mut(|s| s.set_retain_logs(rules));
    }
    // checked in the peer sessions (below), and for every block and header the chain takes
    let required = cfg
        .required_blocks_of_chain(cfg.network_id.unwrap_or(marker.chain_id))
        .map_err(|e| e.to_string())?;
    core.chain.set_required_blocks(required.clone());
    core.slow_block = cfg
        .logging
        .slow_block_threshold()
        .map_err(|e| e.to_string())?;
    if cfg.dev.enabled && cfg.dev.fork.is_some() {
        let pin = crate::fork::Pin::load(&cfg.datadir).map_err(|e| format!("--dev.fork: {e}"))?;
        let fork = std::sync::Arc::new(
            crate::fork::Fork::with_cache(
                pin,
                crate::fork::cache_dir(cfg.dev.fork_cache.as_deref()).as_deref(),
            )
            .map_err(|e| format!("--dev.fork: {e}"))?,
        );
        if let Some(t) = fork.pin.tx.clone() {
            let r = fork.replay().map_err(|e| format!("--dev.fork-tx: {e}"))?;
            eprintln!(
                "dev.fork-tx: replayed {} transaction(s) of block {} ({} gas); state at {:#x} {}",
                r.txs,
                t.block,
                r.gas_used,
                t.hash,
                if t.after {
                    "after it ran"
                } else {
                    "before it runs"
                }
            );
        }
        core.hist.write().fork = Some(fork.clone());
        core.fork = Some(fork);
    }
    if cfg.trace_store {
        let store = crate::trace_store::TraceStore::open(
            &cfg.datadir,
            cfg.trace_store_blocks,
            &cfg.trace_store_types,
        )?;
        core.trace_store = Some(store);
        eprintln!(
            "trace store: writing traces to {} (blocks-to-keep {})",
            cfg.datadir.join("xone").join("tracestore").display(),
            cfg.trace_store_blocks
        );
    }
    if cfg.ots_index {
        core.ots_index = Some(crate::ots_index::OtsIndex::open(
            &cfg.datadir,
            core.spec.chain_id,
            cfg.ots_index_frames,
        )?);
    }
    let core = Arc::new(core);
    if let Some(idx) = &core.ots_index {
        if cfg.ots_index_frames {
            // trace each indexed block for its internal-call addresses
            let weak = Arc::downgrade(&core);
            idx.set_frames(Box::new(move |_, hash| {
                let c = weak.upgrade().ok_or("the node is stopping")?;
                crate::trace_store::frame_addresses(&c, hash)
            }));
        }
        core.add_hook(idx.hook());
        // fill the index from the blocks the datadir already holds, below the live writes
        let (idx, weak) = (idx.clone(), Arc::downgrade(&core));
        let _ = std::thread::Builder::new()
            .name("ots-backfill".into())
            .spawn(move || {
                let Some(head) = weak.upgrade().map(|c| c.head().0) else {
                    return;
                };
                let r = idx.backfill(head, |n| {
                    let c = weak.upgrade()?;
                    let hash = c.canonical_hash(n)?;
                    let (body, receipts) = c.records(n, hash)?;
                    Some((hash, body.transactions, receipts))
                });
                match r {
                    Ok(0) => {}
                    Ok(n) => eprintln!("ots index: backfilled {n} blocks down to block 1"),
                    Err(e) => eprintln!("ots index: backfill stopped: {e}"),
                }
            });
    }
    if let Some(path) = &cfg.shadow_replay {
        // replay each new block under the candidate spec on a worker thread
        let read = |p: &std::path::Path| {
            std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
        };
        let cand = crate::shadow::load_candidate(&read(path)?, core.spec.chain_id)
            .map_err(|e| format!("--shadow-replay: {e}"))?;
        let expect = match &cfg.shadow_replay_expect {
            Some(p) => crate::shadow::Expectations::parse(&read(p)?)
                .map_err(|e| format!("--shadow-replay.expect: {e}"))?,
            None => crate::shadow::Expectations::default(),
        };
        core.add_hook(crate::shadow::live_hook(&core, cand, expect));
        eprintln!(
            "shadow-replay: running each new block under {}",
            path.display()
        );
    }
    if let Some(store) = &core.trace_store {
        core.add_hook(store.hook(std::sync::Arc::downgrade(&core)));
    }
    if cfg.vmtrace.as_deref() == Some("firehose") {
        let out = crate::firehose::parse_config(cfg.vmtrace_jsonconfig.as_deref())
            .map_err(|e| format!("--vmtrace.jsonconfig: {e}"))?;
        let where_to = out
            .as_ref()
            .map_or("stdout".to_owned(), |p| p.display().to_string());
        let fh = crate::firehose::Firehose::start(std::sync::Arc::downgrade(&core), out)
            .map_err(|e| format!("--vmtrace firehose: {e}"))?;
        core.add_hook(fh.hook());
        eprintln!(
            "vmtrace: firehose {} blocks go to {where_to}",
            crate::firehose::PROTOCOL
        );
    }
    if core.genesis.to_string() != marker.genesis_hash {
        return Err("the genesis hash of the node differs from the chain marker".into());
    }
    if cfg.snapshot_background_verify {
        let anchor = core
            .chain
            .with_store(xone_sync::store::Store::anchor)
            .and_then(|b| xone_sync::bootstrap::anchor::Anchor::decode(&b).ok());
        match anchor {
            Some(a) => crate::snapshot_verify::spawn(
                core.clone(),
                genesis.clone(),
                crate::snapshot_verify::Target {
                    number: a.number,
                    hash: a.hash,
                    state_root: a.state_root,
                },
            )?,
            None => eprintln!(
                "snapshot: --snapshot.background-verify: this datadir was not bootstrapped from a snapshot; nothing to verify"
            ),
        }
    }
    if cfg.snapshot_interval > 0 {
        let dir = cfg
            .snapshot_dir
            .clone()
            .unwrap_or_else(|| cfg.datadir.join("xone").join("snapshots"));
        eprintln!(
            "snapshot: every {} blocks into {}, keeping {}",
            cfg.snapshot_interval,
            dir.display(),
            cfg.snapshot_keep
        );
        crate::snapshot_schedule::spawn(
            core.clone(),
            crate::snapshot_schedule::Schedule {
                interval: cfg.snapshot_interval,
                dir,
                keep: usize::try_from(cfg.snapshot_keep).unwrap_or(usize::MAX),
                chain_id: core.spec.chain_id,
            },
        )?;
    }
    let key = net::load_or_create_key(&cfg.datadir)?;
    let mut pc = xone_net::peers::Config::new(
        stamp,
        cfg.network_id.unwrap_or(marker.chain_id),
        core.genesis,
    );
    if !pc.subs.contains(&xone_net::rlpx::Sub::Les) {
        pc.subs.insert(0, xone_net::rlpx::Sub::Les);
    }
    pc.max_peers = cfg.p2p.max_peers as usize;
    pc.max_inbound_per_prefix = cfg.p2p.inbound_per_prefix;
    pc.max_outbound_per_group = cfg.p2p.outbound_per_group;
    pc.restrict = cfg.netrestrict()?;
    (pc.proxy, pc.onlynet) = cfg.p2p_proxy()?;
    if cfg.vmtrace.as_deref() == Some("supply") {
        let sc =
            crate::supply::SupplyConfig::parse(cfg.vmtrace_jsonconfig.as_deref(), &cfg.datadir)
                .map_err(|e| format!("--vmtrace.jsonconfig: {e}"))?;
        let path = sc.path.display().to_string();
        let t = crate::supply::SupplyTracer::start(sc)
            .map_err(|e| format!("--vmtrace supply: {path}: {e}"))?;
        crate::supply::install(t);
        eprintln!("vmtrace: supply records go to {path}");
    }
    if let Some(path) = &cfg.p2p.asmap {
        let data = std::fs::read(path)
            .map_err(|e| format!("--p2p.asmap: asmap {}: {e}", path.display()))?;
        let m =
            xone_net::asmap::AsMap::from_bytes(&data).map_err(|e| format!("--p2p.asmap: {e}"))?;
        // the hash to compare with the published SHA256SUMS (docs/ops/asmap.md)
        let sha = {
            use sha2::Digest;
            alloy_primitives::hex::encode(sha2::Sha256::digest(&data))
        };
        eprintln!(
            "p2p: asmap {} loaded ({} bytes, sha256 {sha}); inbound peers are capped per autonomous system",
            path.display(),
            data.len()
        );
        if cfg.p2p.outbound_per_group > 0 {
            eprintln!(
                "p2p: at most {} dialled peers per autonomous system",
                cfg.p2p.outbound_per_group
            );
        }
        pc.asmap = Some(Arc::new(m));
    }
    pc.required_blocks = required;
    pc.shutdown_grace = Duration::from_secs(1);
    pc.fork_schedule = core.spec.fork_schedule.clone();
    pc.genesis_time = core.spec.fork_schedule.genesis_time;
    {
        let h = core.hist.read();
        pc.head = h.tip().hash;
        pc.td = h.td;
    }
    pc.ethereum_rules = core.spec.ethereum_rules;
    if core.spec.ethereum_rules {
        pc.versions = xone_net::eth::PUBLIC_VERSIONS.to_vec();
    }
    pc.subnet = core.spec.xdpos.subnet;
    if core.spec.ethereum_rules || cfg.p2p.standard_ping {
        pc.standard_ping = true;
    }
    if core.spec.ethereum_rules || cfg.p2p.offer_snap2 {
        pc.offer_snap2 = true;
    }
    let (rt, peers, events) = match snapsync::take_handover() {
        Some(h) if handover_fits(h.peers.config(), &pc) => {
            // the sessions of the snap sync go on; new ones announce the installed head
            h.peers.set_head(pc.head, pc.td);
            let (tx, rx) = tokio::sync::mpsc::channel(pc.event_queue.max(1));
            let (live, mut events) = (h.live, h.events);
            eprintln!(
                "net: {} peer sessions of the snap sync carried over",
                live.len()
            );
            h.rt.spawn(async move {
                for e in live {
                    if tx.send(e).await.is_err() {
                        return;
                    }
                }
                while let Some(e) = events.recv().await {
                    if tx.send(e).await.is_err() {
                        return;
                    }
                }
            });
            (h.rt, h.peers, rx)
        }
        other => {
            if let Some(h) = other {
                eprintln!(
                    "net: the snap sync's peer settings differ from the node's: its sessions close"
                );
                let peers = h.peers.clone();
                h.rt.block_on(async move {
                    peers.shutdown().await;
                });
                h.rt.shutdown_timeout(Duration::from_secs(1));
            }
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_name("xone-rt")
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let (peers, events) = xone_net::peers::Peers::new(pc.clone(), key);
            (rt, peers, events)
        }
    };
    {
        let h = core.hist.read();
        peers.set_head_view(h.tip_number(), h.tip().header.timestamp);
        drop(h);
        peers.set_earliest(core.served_from());
    }
    mark("indexes, runtime and peer config");
    let net_svc = net::NetService::new(cfg, rt, peers, key, &pc)?;
    mark("net service");
    let nh = net_svc.handle();
    let rth = nh.runtime();
    let pool = Arc::new(pool::PoolShared::with_config(
        core.clone(),
        &cfg.txpool.pool_config(),
    )?);
    pool.set_prewarm(cfg.sync.cache_prewarm_pool);
    if !cfg.txpool.nolocals {
        let journal = &cfg.txpool.journal;
        pool.set_locals(pool::LocalCfg {
            senders: cfg.txpool.local_senders().map_err(|e| e.to_string())?,
            journal: (!journal.is_empty()).then(|| core.dir.join(journal)),
            rejournal_secs: cfg.txpool.rejournal_secs,
        });
    }
    if cfg.txpool.censor_detect {
        pool.set_censor(
            cfg.txpool.censor_addrs().map_err(|e| e.to_string())?,
            cfg.txpool.censor_blocks,
        );
    }
    pool.set_priority(cfg.txpool.priority_addrs().map_err(|e| e.to_string())?);
    // blob sidecars live on disk under Ethereum rules; XDC has no blob transactions
    if core.spec.ethereum_rules {
        let dir = core.dir.join("blobpool");
        if let Err(e) = pool.set_blob_store(&dir) {
            eprintln!(
                "pool: blob store {} not used: {e}; sidecars stay in memory",
                dir.display()
            );
        }
    }
    pool.set_blob_limits(pool::BlobLimits {
        datacap: cfg.txpool.blob_datacap,
        per_account: cfg.txpool.blob_per_account,
    });
    pool.set_gossip(Arc::new(txgossip::TxGossip::with_cfg(
        nh.peers.clone(),
        nh.id,
        txgossip::GossipCfg {
            to: cfg.txpool.tx_gossip().map_err(|e| e.to_string())?,
            fanout: cfg.txpool.gossip_fanout().map_err(|e| e.to_string())?,
            no_local: cfg.txpool.no_local_gossip,
            locals: cfg
                .txpool
                .local_senders()
                .map_err(|e| e.to_string())?
                .into_iter()
                .collect(),
        },
    )));
    if !cfg.txpool.filter.is_empty() {
        let f = crate::txfilter::AddressFilter::new(&cfg.txpool.filter)?;
        eprintln!(
            "txpool: address filter with {} addresses; refused at admission only",
            f.len()
        );
        pool.set_filter(Arc::new(f));
    }
    if let Some(path) = &cfg.permissions_accounts {
        let l = crate::permissions::AccountAllowlist::load(path)?;
        eprintln!(
            "permissions: account allowlist {} ({} accounts)",
            path.display(),
            l.accounts().len()
        );
        pool.set_allowlist(Arc::new(l));
    }
    let devctl = is_dev.then(|| {
        let d = Arc::new(crate::devctl::DevControl::with_pool(pool.clone()));
        pool.set_impersonation(d.impersonate.clone());
        d
    });
    // the producer's BFT machine reads the votes, timeouts and SyncInfos the follower receives
    let (bft_tx, bft_rx) = std::sync::mpsc::sync_channel(chain::BFT_QUEUE);
    let gate = crate::diskguard::ImportGate::default();
    // the Engine API path (newPayload, forkchoiceUpdated, backfill) obeys them too
    core.set_engine_limits(gate.clone(), stop_at, halt.clone());
    let wants = chain::BlockWants::default();
    mark("pool");
    let chain_svc = chain::ChainService::new(
        core.clone(),
        rth.clone(),
        nh.clone(),
        pool.clone(),
        events,
        (producer_key.is_some()
            || (!spec.ethereum_rules && spec.xdpos.v2.is_some() && spec.chain_id != 50))
            .then_some(bft_tx),
    )
    .with_gate(gate.clone())
    .with_stop_at(stop_at)
    .with_halt(halt.clone())
    .with_ingress(cfg.txpool.tx_ingress().map_err(|e| e.to_string())?)
    .with_upload_budget(upload_budget::UploadBudget::per_day(
        cfg.p2p.upload_budget(),
    ))
    .with_wants(wants.clone());
    let progress = chain_svc.progress.clone();
    let pool_svc = pool::PoolService::new(pool.clone(), rth.clone());
    let tallies = std::sync::Arc::new(crate::observe::metrics::Tallies::default());
    let gas = producer::GasTargets::new(
        cfg.mining
            .gas_limit
            .unwrap_or(xone_builder::producer::gaslimit::GETH_DEFAULT_GAS_CEIL),
        cfg.mining.gas_floor,
    );
    let mining = producer::MiningCtl::new(producer_key.as_ref().map(|k| k.address()), gate.clone());
    let bft_pool = producer::BftPool::new();
    let producer_svc = if let Some(k) = producer_key {
        Some(
            producer::ProducerService::new(
                k,
                cfg,
                core.clone(),
                pool.clone(),
                nh.peers.clone(),
                bft_rx,
                progress.clone(),
                gas.clone(),
                mining.clone(),
                bft_pool.clone(),
            )?
            .with_gate(gate.clone())
            .with_dev(devctl.clone())
            .with_tallies(tallies.clone())
            .with_wants(wants),
        )
    } else if !spec.ethereum_rules && spec.xdpos.v2.is_some() && spec.chain_id != 50 {
        Some(
            producer::ProducerService::new_standby(
                cfg,
                core.clone(),
                pool.clone(),
                nh.peers.clone(),
                bft_rx,
                progress.clone(),
                gas.clone(),
                mining.clone(),
                bft_pool.clone(),
            )?
            .with_gate(gate.clone())
            .with_dev(devctl.clone())
            .with_tallies(tallies.clone())
            .with_wants(wants),
        )
    } else {
        None
    };
    let l = &cfg.limits;
    let mut node = crate::Node::new(
        Duration::from_millis(l.service_stop_timeout_ms),
        Duration::from_millis(l.stop_timeout_ms),
    );
    // first in, last out, so a clean stop pops the record after every other service
    node.add(Box::new(crate::unclean::UncleanShutdownService::new(
        &cfg.datadir,
    )));
    let rpc_methods = Arc::new(xone_rpc::method_stats::MethodStats::default());
    let stats = Arc::new(stats::NodeStats {
        rpc_methods: rpc_methods.clone(),
        stamp: stamp.to_owned(),
        core: core.clone(),
        progress: progress.clone(),
        pool: pool.clone(),
        peers: nh.peers.clone(),
        draining: node.draining(),
        internal_stop: node.internal_stop(),
        supervisor: node.supervisor(),
        gate: gate.clone(),
        datadir: cfg.datadir.clone(),
        tallies: tallies.clone(),
        storage_sample: std::sync::Mutex::new((0, 0)),
        solo: cfg.dev.enabled,
        initial_sync: std::sync::atomic::AtomicBool::new(false),
    });
    // a status line while the head does not move
    {
        let period = if core.spec.ethereum_rules {
            12
        } else {
            core.spec.xdpos.period
        };
        rth.spawn(stall::run(stats.clone(), period));
    }
    // at full slots drop one random unprotected peer every 3 to 7 minutes. Ethereum rules
    // only (XDC peers are masternodes); never while syncing.
    if core.spec.ethereum_rules && !cfg.p2p.no_drop {
        let (peers, stats) = (nh.peers.clone(), stats.clone());
        rth.spawn(async move {
            use crate::observe::ChainStats;
            loop {
                tokio::time::sleep(xone_net::peers::dropper::interval(rand_u64())).await;
                if stats.syncing() {
                    continue;
                }
                if let Some((id, inbound)) = peers.drop_one(rand_u64()) {
                    tracing::debug!(target: "net", "dropper: disconnected {} (inbound: {inbound})", short(&id));
                }
            }
        });
    }
    mark("chain service");
    let rpc_svc = rpc::RpcService::new(
        cfg,
        rth,
        core.clone(),
        progress.clone(),
        pool,
        nh.clone(),
        devctl,
        rpc_methods,
        gas,
        mining,
        bft_pool,
        Some(stats.clone()),
    )?;
    // first: the guard reads free space before the node imports anything
    let mut guard = crate::diskguard::DiskGuard::new(
        cfg.datadir.clone(),
        cfg.limits.clone(),
        gate.clone(),
        node.internal_stop(),
    );
    // --prune.trigger.free-space: a bounded prune (the scheduled prune's floors) off the import thread
    if cfg.prune_trigger_free_space != 0 {
        if core.archive {
            eprintln!("xone-node: --prune.trigger.free-space ignored on an archive node");
        } else {
            let c = core.clone();
            guard = guard.with_prune(crate::diskguard::PruneTrigger {
                below: cfg.prune_trigger_free_space,
                cooldown: std::time::Duration::from_secs(cfg.prune_trigger_cooldown),
                run: Arc::new(move || {
                    if let Err(e) = c.prune_history(1) {
                        eprintln!("xone-node: triggered prune failed: {e}");
                    }
                }),
            });
        }
    }
    node.add(Box::new(guard));
    // a segment tree on another filesystem (--datadir.ancient) has its own free space: its guard
    // owns a second gate bit, so block writes stop when either volume runs low
    if let Ok(tree) = xone_db::segments::static_root_of(&cfg.datadir.join("xone")) {
        if tree.exists() && !crate::diskguard::same_filesystem(&cfg.datadir, &tree) {
            node.add(Box::new(
                crate::diskguard::DiskGuard::new(
                    tree,
                    cfg.limits.clone(),
                    gate.clone(),
                    node.internal_stop(),
                )
                .on_slot(1, "disk-guard-history"),
            ));
        }
    }
    node.add(Box::new(net_svc));
    if cfg.sync.mode == SyncMode::Light {
        let ckpt = crate::config::target_hash(
            cfg.sync
                .light_checkpoint
                .as_deref()
                .ok_or("light mode needs --light.checkpoint")?,
        )
        .ok_or("light.checkpoint: a 0x block hash")?;
        node.add(Box::new(light::LightService::new(
            &cfg.datadir,
            ckpt,
            spec.chain_id,
            cfg.http.addr.clone(),
            cfg.http.port,
            cfg.http.enabled,
            cfg.sync.light_upstream.clone(),
        )?));
    } else {
        node.add(Box::new(chain_svc.with_supervisor(node.supervisor())));
        if cfg.sync.bodies_from.is_some() || cfg.sync.receipts_from.is_some() {
            node.add(Box::new(backfill::BackfillService::new(
                core.clone(),
                nh.peers.clone(),
                nh.runtime(),
                cfg.sync.bodies_from,
                cfg.sync.receipts_from,
            )));
        }
        if cfg.sync.epoch_backfill && core.spec.xdpos.v2.is_some() && !core.spec.xdpos.subnet {
            node.add(Box::new(backfill::EpochBackfillService::new(
                core.clone(),
                nh.peers.clone(),
                nh.runtime(),
            )));
        }
        if core.spec.ethereum_rules {
            let era = match (&cfg.sync.era_path, &cfg.sync.era_url) {
                (Some(p), _) => Some(engine_sync::EraOrigin::Path(p.clone())),
                (None, Some(u)) => Some(engine_sync::EraOrigin::Url(u.clone())),
                (None, None) => None,
            };
            node.add(Box::new(
                engine_sync::EngineSyncService::new(core.clone(), nh.peers.clone(), nh.runtime())
                    .with_era(era),
            ));
            // warn and fail readiness when no consensus client drives the node. The
            // in-process beacon light client does not go through the Engine API, so it is not
            // watched.
            if cfg.sync.beacon_light.is_none() {
                node.add(Box::new(cl_watch::ClWatchService::new(
                    core.clone(),
                    nh.runtime(),
                    format!("{}:{}", cfg.authrpc.addr, cfg.authrpc.port),
                )));
            }
            if let Some(url) = cfg.sync.beacon_light.clone() {
                node.add(Box::new(beacon_follow::BeaconFollowService::new(
                    core.clone(),
                    url,
                    cfg.sync.beacon_checkpoint.clone().unwrap_or_default(),
                    cfg.sync.beacon_light_head,
                    cfg.sync.beacon_api_headers.clone(),
                )));
            }
        }
        node.add(Box::new(pool_svc));
        if let Some(p) = producer_svc {
            node.add(Box::new(p.with_supervisor(node.supervisor())));
        }
        node.add(Box::new(rpc_svc));
    }
    if let Some(listen) = cfg.rpc_state_service.as_deref().filter(|s| !s.is_empty()) {
        let token = match cfg.rpc_state_token.as_deref().filter(|s| !s.is_empty()) {
            Some(t) => t.to_owned(),
            None => {
                let t = statesvc::generate_token()?;
                let path = cfg.datadir.join("rpc-state.token");
                statesvc::write_token_file(&path, &t)?;
                eprintln!("rpc: wrote state-service token to {}", path.display());
                t
            }
        };
        node.add(Box::new(statesvc::StateService::new(
            core.clone(),
            listen,
            token,
        )?));
    }
    if let Some(listen) = cfg.history_serve.as_deref().filter(|s| !s.is_empty()) {
        let pin = crate::history_seed::resolve_pin(cfg.history_serve_pin.as_deref(), &cfg.datadir)
            .map_err(|e| e.to_string())?;
        let tree = xone_db::segments::static_root_of(&cfg.datadir.join("xone"))
            .unwrap_or_else(|_| cfg.datadir.join("xone").join("static"));
        node.add(Box::new(crate::history_seed::HistoryServe::new(
            tree,
            listen.to_owned(),
            pin,
        )));
    }
    if let Some(listen) = cfg.snapshot_serve.as_deref().filter(|s| !s.is_empty()) {
        let file = cfg
            .snapshot_serve_file
            .clone()
            .ok_or("snapshot.serve needs --snapshot.serve-file")?;
        let token_path = cfg
            .snapshot_serve_token_file
            .as_ref()
            .ok_or("snapshot.serve needs --snapshot.serve-token-file")?;
        let token = rpc::read_secret_text("--snapshot.serve-token-file", token_path)?;
        if token.is_empty() {
            return Err("--snapshot.serve-token-file is empty".into());
        }
        let chain_id = cfg
            .snapshot_serve_chain_id
            .ok_or("snapshot.serve needs --snapshot.serve-chain-id")?;
        let number = cfg
            .snapshot_serve_anchor_number
            .ok_or("snapshot.serve needs --snapshot.serve-anchor")?;
        let hash = crate::snapshot_serve::parse_hash(
            cfg.snapshot_serve_anchor_hash
                .as_deref()
                .ok_or("snapshot.serve needs --snapshot.serve-anchor")?,
        )
        .ok_or("snapshot.serve-anchor: not a 0x hash")?;
        let state_root = crate::snapshot_serve::parse_hash(
            cfg.snapshot_serve_state_root
                .as_deref()
                .ok_or("snapshot.serve needs --snapshot.serve-state-root")?,
        )
        .ok_or("snapshot.serve-state-root: not a 0x hash")?;
        let mut pins = match &cfg.snapshot_serve_pins {
            Some(pf) => crate::snapshot_serve::parse_pins_file(
                &std::fs::read_to_string(pf).map_err(|e| format!("--snapshot.serve-pins: {e}"))?,
            )
            .map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        if !pins.iter().any(|p| p.number == number && p.hash == hash) {
            pins.insert(0, crate::snapshot_serve::Pin { number, hash });
        }
        let max = cfg.snapshot_serve_max.max(1) as usize;
        node.add(Box::new(
            crate::snapshot_serve::SnapshotServe::from_parts(
                file,
                chain_id,
                number,
                hash,
                state_root,
                pins,
                token,
                listen.to_owned(),
                max,
            )
            .map_err(|e| e.to_string())?,
        ));
    }
    if stop_at.is_some() || exit_when_synced || halt.is_set() {
        node.add(Box::new(crate::syncstop::SyncStop::new(
            core.clone(),
            progress.clone(),
            stop_at,
            exit_when_synced,
            halt,
            node.finished(),
        )));
    }
    crate::observe::metrics::set_compat(cfg.metrics_compat);
    crate::observe::metrics::set_selection(cfg.metrics_categories);
    if cfg.metrics.enabled {
        node.add(Box::new(crate::observe::metrics::MetricsServer::new(
            crate::observe::metrics::MetricsCfg {
                addr: cfg.metrics.addr.clone(),
                port: cfg.metrics.port,
                max_head_age_secs: cfg.readyz_max_head_age_secs,
            },
            stats.clone(),
        )));
    }
    if let Some(url) = &cfg.pprof_push.url {
        #[cfg(feature = "profiling")]
        node.add(Box::new(crate::observe::pprof::PprofPusher::new(
            crate::observe::pprof::PushCfg {
                url: url.clone(),
                interval_secs: cfg.pprof_push.interval_secs,
                labels: vec![
                    ("network".into(), core.spec.chain_id.to_string()),
                    (
                        "role".into(),
                        if cfg.mining.mine { "producer" } else { "node" }.into(),
                    ),
                    ("version".into(), env!("CARGO_PKG_VERSION").into()),
                ],
            },
        )));
        #[cfg(not(feature = "profiling"))]
        {
            let _ = url;
            return Err(
                "--pprof.push.url: this build has no profiler (rebuild with --features profiling)"
                    .into(),
            );
        }
    }
    if cfg.pprof.enabled {
        #[cfg(feature = "profiling")]
        node.add(Box::new(crate::observe::pprof::PprofServer::new(
            &cfg.pprof.addr,
            cfg.pprof.port,
        )));
        #[cfg(not(feature = "profiling"))]
        {
            return Err(
                "--pprof: this build has no profiler (rebuild with --features profiling)".into(),
            );
        }
    }
    if cfg.mcp.enabled {
        node.add(Box::new(crate::mcp::McpServer::new(
            cfg.mcp.addr.clone(),
            cfg.mcp.port,
            core.clone(),
            progress.clone(),
            nh.clone(),
        )));
    }
    if cfg.ui.enabled {
        let hint = format!("{}:{}", cfg.http.addr, cfg.http.port);
        node.add(Box::new(
            crate::ui::Ui::new(cfg.ui.addr.clone(), cfg.ui.port, hint).with_hosts(
                crate::ui::HostPolicy {
                    remote: cfg.ui_allow_remote,
                    names: cfg.ui_vhosts.clone(),
                },
            ),
        ));
    }
    if cfg.dev.enabled && cfg.dev.explorer {
        let hint = format!("{}:{}", cfg.http.addr, cfg.http.port);
        node.add(Box::new(crate::explorer::Explorer::new(
            cfg.dev.explorer_addr.clone(),
            cfg.dev.explorer_port,
            hint,
        )));
    }
    if let Some(url) = &cfg.metrics_push.url {
        node.add(Box::new(crate::observe::push::Pusher::new(
            &crate::observe::push::PushCfg {
                url: url.clone(),
                job: cfg.metrics_push.job.clone(),
                interval: Duration::from_secs(cfg.metrics_push.interval_secs),
            },
            stats.clone(),
        )?));
    }
    if let Some(endpoint) = &cfg.metrics_push.influx_endpoint {
        let m = &cfg.metrics_push;
        let every = Duration::from_secs(m.interval_secs);
        let pusher = if m.influx_v2 {
            let Some(token_file) = m.influx_token_file.clone() else {
                return Err("--metrics.influxdbv2 needs --metrics.influxdb.token".into());
            };
            let v2 = crate::observe::push::InfluxV2 {
                organization: m.influx_organization.clone(),
                bucket: m.influx_bucket.clone(),
                token_file,
            };
            crate::observe::push::InfluxPusher::new_v2(
                endpoint,
                &m.influx_database,
                &m.influx_tags,
                &v2,
                every,
                stats.clone(),
            )?
        } else {
            crate::observe::push::InfluxPusher::new(
                endpoint,
                &m.influx_database,
                m.influx_username.as_deref(),
                m.influx_password_file.as_deref(),
                &m.influx_tags,
                every,
                stats.clone(),
            )?
        };
        node.add(Box::new(pusher));
    }
    if let Some(brokers) = &cfg.kafka.brokers {
        let ckpt = cfg
            .kafka
            .checkpoint
            .clone()
            .unwrap_or_else(|| cfg.datadir.join("xone").join("kafka-checkpoint"));
        let broker = crate::kafka::KafkaBroker::new(brokers, cfg.kafka.topic.clone())
            .map_err(|e| format!("--kafka.brokers: {e}"))?;
        let last = crate::kafka::read_checkpoint(&ckpt)
            .map_err(|e| format!("--kafka.checkpoint {}: {e}", ckpt.display()))?;
        let exp = Arc::new(crate::kafka::Exporter::start(broker, Some(ckpt), 4096));
        // export the blocks after the checkpoint before live blocks
        if let Some(ck) = last {
            let head = core.head().0;
            match crate::kafka::resume_point(&ck, |n| {
                core.canonical_hash(n).map(|h| format!("{h:#x}"))
            }) {
                Some(r) if r.from <= head || r.revert.is_some() => {
                    eprintln!(
                        "kafka export: resuming at block {} (head {head}){}",
                        r.from,
                        r.revert.as_ref().map_or(String::new(), |(n, _)| format!(
                            ", reverting block {n} first"
                        ))
                    );
                    exp.backfill(&r, head, |n| core.export_at(n), Duration::from_secs(60));
                }
                Some(_) => {}
                None => eprintln!(
                    "kafka export: the checkpoint has no block number (older file); blocks made while the node was off are not exported"
                ),
            }
        }
        *core
            .exporter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(exp);
    }
    if let Some(url) = &cfg.ethstats {
        node.add(Box::new(crate::observe::ethstats::Ethstats::new(
            crate::observe::ethstats::EthstatsCfg {
                url: url.clone(),
                allow_plaintext: cfg.ethstats_allow_plaintext,
                identity: identity(cfg, marker.chain_id, stamp, core.minimal),
            },
            stats.clone(),
            stats,
        )));
    }
    Ok(Built {
        node,
        net: nh,
        core,
    })
}

/// The board's `syncMode`. `--minimal` holds only an anchored window and refuses older history,
/// whatever `--syncmode` says (spec/bootstrap/minimal-mode.md); a node started with snap (or its
/// alias fast) whose datadir is anchored got its state by snap sync; any other node followed from
/// genesis. `archive` never reaches here: `gcmode archive` is refused by the config.
fn sync_mode(mode: SyncMode, minimal: bool, anchored: bool) -> &'static str {
    match mode {
        _ if minimal => "minimal",
        SyncMode::Light => "light",
        SyncMode::Snap if anchored => "snap",
        _ => "full",
    }
}

/// The client name announced to peers, in `web3_clientVersion` and to ethstats: the build stamp,
/// with `--identity` after the client as geth does (`Geth/<identity>/v1.x`, node/config.go
/// NodeName). Without `--identity`, or with a blank one, it is the stamp unchanged.
pub fn node_name(stamp: &str, identity: Option<&str>) -> String {
    match (
        identity.map(str::trim).filter(|i| !i.is_empty()),
        stamp.split_once('/'),
    ) {
        (Some(id), Some((client, rest))) => format!("{client}/{id}/{rest}"),
        (Some(id), None) => format!("{stamp}/{id}"),
        (None, _) => stamp.to_owned(),
    }
}

/// The hello frame's static facts. `node` and `client` are the build's one stamp.
fn identity(
    cfg: &crate::Config,
    chain_id: u64,
    stamp: &str,
    anchored: bool,
) -> crate::observe::ethstats::Identity {
    crate::observe::ethstats::Identity {
        node: stamp.to_owned(),
        client: stamp.to_owned(),
        port: cfg.p2p.port,
        net: cfg.network_id.unwrap_or(chain_id).to_string(),
        protocol: "eth/63, xdpos/100".into(),
        os: std::env::consts::OS.into(),
        os_v: std::env::consts::ARCH.into(),
        sync_mode: sync_mode(cfg.sync.mode, cfg.sync.minimal, anchored).into(),
        gc_mode: cfg.sync.gcmode.clone(),
        state_scheme: "hash".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::identity;
    use crate::observe::ethstats::hello;

    /// `build` hands the import gate and `--halt.*` to the Engine API path. Without the
    /// wiring the engine checks read nothing and a block past `--halt.block` was not held.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn build_wires_the_halt_into_the_engine_path() {
        let dir = std::env::temp_dir().join(format!("xone-engine-limits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = crate::Config::default();
        cfg.set("apothem", "true").unwrap();
        cfg.set("halt.block", "5").unwrap();
        cfg.datadir = dir.clone();
        cfg.p2p.port = 0;
        cfg.p2p.no_discover = true;
        cfg.http.enabled = false;
        cfg.ws.enabled = false;
        cfg.ipc.disabled = true;
        let (marker, spec, genesis) = crate::datadir::prepare_chain(&cfg).unwrap();
        let built = super::build(
            &cfg,
            &marker,
            spec,
            &genesis,
            "xone/v0.0.0-test/linux-x86_64/rustc1",
        )
        .unwrap();
        assert!(!built.core.engine_held(5, 0, false));
        assert!(built.core.engine_held(6, 0, false));
        drop(built);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The ethstats `node` and `client` are the build stamp, byte for byte.
    #[test]
    fn ethstats_identity_is_the_stamp() {
        let stamp = "xone/v1-abcd1234-01012026/linux-x86_64/rustc1";
        let i = identity(&crate::Config::default(), 51, stamp, true);
        assert_eq!(i.node, stamp);
        assert_eq!(i.client, stamp);
    }

    /// `--identity` goes after the client name, as geth's NodeName; blank or unset leaves the stamp.
    #[test]
    fn identity_goes_after_the_client_name() {
        let stamp = "xone/v1-abcd1234-01012026/linux-x86_64/rustc1";
        assert_eq!(
            super::node_name(stamp, Some("xone-rs")),
            "xone/xone-rs/v1-abcd1234-01012026/linux-x86_64/rustc1"
        );
        assert_eq!(super::node_name(stamp, None), stamp);
        assert_eq!(super::node_name(stamp, Some("  ")), stamp);
        assert_eq!(super::node_name("xOne", Some("a")), "xOne/a");
    }

    /// The hello `syncMode` per node type: full, snap and fast anchored, minimal.
    #[test]
    fn hello_sync_mode_per_node_type() {
        for (flags, anchored, want) in [
            (&[("syncmode", "full")][..], false, "full"),
            (&[("syncmode", "snap")][..], false, "full"), // snap on a chain followed from genesis
            (&[("syncmode", "snap")][..], true, "snap"),
            (&[("syncmode", "fast")][..], true, "snap"),
            (&[("minimal", "true")][..], true, "minimal"),
            (
                &[("syncmode", "snap"), ("minimal", "true")][..],
                true,
                "minimal",
            ),
        ] {
            let mut c = crate::Config::default();
            for (k, v) in flags {
                c.set(k, v).unwrap_or_else(|e| panic!("{e}"));
            }
            let h = hello("n", "s", &identity(&c, 2040, "xOne/v0", anchored), None);
            assert!(
                h.contains(&format!("\"syncMode\":\"{want}\",\"gcMode\":\"full\"")),
                "{flags:?} anchored={anchored}: {h}"
            );
        }
    }
}

#[cfg(test)]
mod auto_snap_tests {
    use super::*;

    /// checkconfig sees the snap pin rule of a start.
    #[test]
    fn audit_gap1330_snap_pin_check_matches_the_start() {
        let dir = std::env::temp_dir().join(format!("xone-gap1330-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = crate::Config {
            datadir: dir.clone(),
            ..Default::default()
        };
        let mut spec = xone_chainspec::mainnet();
        spec.chain_id = 50;
        spec.ethereum_rules = false;
        cfg.sync.mode = SyncMode::Full;
        assert_eq!(snap_pin_check(&cfg, &spec), Ok(None));
        cfg.sync.mode = SyncMode::Snap;
        assert!(
            snap_pin_check(&cfg, &spec).is_err(),
            "mainnet snap without pins"
        );
        let pins = dir.join("pins.json");
        cfg.sync.snap_pins = Some(pins.clone());
        assert!(
            snap_pin_check(&cfg, &spec).is_err(),
            "a pins file that cannot be read fails the check, as it fails the start"
        );
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&pins, "# no entries yet\n").unwrap();
        assert!(
            snap_pin_check(&cfg, &spec).is_err_and(|e| e.contains("no entries")),
            "a pins file with no entries"
        );
        std::fs::write(
            &pins,
            format!("100 {:#x}\n", alloy_primitives::B256::repeat_byte(7)),
        )
        .unwrap();
        assert_eq!(snap_pin_check(&cfg, &spec), Ok(None));
        cfg.sync.snap_pins = None;
        spec.chain_id = 51;
        assert!(matches!(snap_pin_check(&cfg, &spec), Ok(Some(_))));
        spec.ethereum_rules = true;
        assert_eq!(snap_pin_check(&cfg, &spec), Ok(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_fresh_full_ethereum_node_far_from_the_head_switches() {
        let far = engine_sync::FAR_HEAD + 1;
        assert!(auto_snap_wanted(true, SyncMode::Full, false, true, far));
        // XDC / Apothem rules: never
        assert!(!auto_snap_wanted(false, SyncMode::Full, false, true, far));
        // a datadir that holds a chain, a near head, or a mode chosen by the operator
        assert!(!auto_snap_wanted(true, SyncMode::Full, false, false, far));
        assert!(!auto_snap_wanted(
            true,
            SyncMode::Full,
            false,
            true,
            engine_sync::FAR_HEAD
        ));
        assert!(!auto_snap_wanted(true, SyncMode::Light, false, true, far));
        assert!(!auto_snap_wanted(true, SyncMode::Snap, false, true, far));
        // archive, minimal, a sync target or mining need the history from genesis
        assert!(!auto_snap_wanted(true, SyncMode::Full, true, true, far));
    }
}

#[cfg(test)]
mod snap_metrics_tests {
    use super::*;
    use std::io::{Read, Write};

    /// the metrics port answers with the `xone_snap_*` series before the node's services
    /// exist (no chain, no net), as it does during the snap download.
    #[test]
    fn the_snap_series_are_served_without_a_node() {
        let mut m = crate::observe::metrics::MetricsServer::new(
            crate::observe::metrics::MetricsCfg {
                addr: "127.0.0.1".into(),
                port: 0,
                max_head_age_secs: 60,
            },
            std::sync::Arc::new(SnapMetrics),
        );
        m.start().unwrap();
        let mut c = std::net::TcpStream::connect(m.local_addr().unwrap()).unwrap();
        c.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        m.stop();
        assert!(out.contains("xone_snap_phase "), "{out}");
        assert!(out.contains("xone_snap_accounts_total "), "{out}");
    }
}

#[cfg(test)]
mod handover_tests {
    use super::handover_fits;
    use alloy_primitives::B256;
    use xone_net::{peers::Config, rlpx::Sub};

    /// the snap sync's sessions carry over only under the node's own peer settings.
    #[test]
    fn snap_sessions_carry_over_only_under_the_same_peer_settings() {
        let snap = Config::new("xone/test", 551, B256::repeat_byte(7));
        let mut node = snap.clone();
        node.head = B256::repeat_byte(9);
        assert!(handover_fits(&snap, &node), "the head may differ");
        node.subs.retain(|s| *s != Sub::Snap);
        assert!(!handover_fits(&snap, &node), "other protocols");
        let mut node = snap.clone();
        node.max_peers += 1;
        assert!(!handover_fits(&snap, &node), "other limits");
        let mut node = snap.clone();
        node.network_id += 1;
        assert!(!handover_fits(&snap, &node), "another network");
    }
}
