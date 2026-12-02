//! xOneRS command line: geth-compatible flags, `init`, `dumpconfig`, a bounded
//! start and stop. `--version` and `version` print and exit before anything is read.

#![forbid(unsafe_code)]

mod cmd;
mod errid;
mod flags;
mod license;

use std::{ffi::OsString, process::ExitCode};

use clap::parser::ValueSource;
use xone_chainspec::Network;
use xone_node::{
    datadir,
    observe::logs::Logs,
    observe::otlp::{Otlp, OtlpCfg},
    observe::otlp_logs::{OtlpLogs, OtlpLogsCfg},
    services, Config, Service, Shutdown,
};

/// The one place the version stamp comes from.
pub fn stamp() -> &'static str {
    env!("XONE_STAMP")
}

fn genesis_hash(network: &str) -> Result<String, xone_chainspec::Error> {
    let network: Network = network.parse()?;
    Ok(network.genesis()?.hash(&network.spec())?.to_string())
}

fn write_stdout(b: &[u8]) -> ExitCode {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    match out.write_all(b).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

fn fail(e: impl std::fmt::Display) -> ExitCode {
    errid::report(&e.to_string());
    ExitCode::from(1)
}

/// `dumpconfig --schema` and docs/config/schema.json.
fn config_schema() -> String {
    serde_json::to_string_pretty(&xone_node::config::Config::json_schema()).unwrap_or_default()
}

fn run(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let (args, warnings) = flags::normalise(args);
    for w in warnings {
        eprintln!("xone: warning: {w}");
    }
    let m = match flags::command().try_get_matches_from(args) {
        Ok(m) => m,
        Err(e) => e.exit(), // usage errors exit 2, --help exits 0
    };
    let on = |k: &str| m.get_one::<String>(k).is_some_and(|v| v == "true");
    if on("version") || matches!(m.subcommand_name(), Some("version")) {
        println!("{}", stamp());
        return ExitCode::SUCCESS;
    }
    match m.subcommand() {
        Some(("completions", s)) => {
            let sh = s.get_one::<String>("shell").map_or("", String::as_str);
            return match flags::completion(sh) {
                Some(b) => write_stdout(&b),
                None => fail(format!("no completion for shell {sh}")),
            };
        }
        Some(("manpage", _)) => return write_stdout(&flags::manpage()),
        _ => {}
    }
    if let Some(("license", s)) = m.subcommand() {
        let text = if s.get_flag("notices") {
            license::notices(stamp())
        } else {
            license::license(stamp())
        };
        print!("{text}");
        return ExitCode::SUCCESS;
    }
    // the schema of the file, not of this run's config: no config is read
    if let Some(("dumpconfig", s)) = m.subcommand() {
        if s.get_flag("schema") {
            println!("{}", config_schema());
            return ExitCode::SUCCESS;
        }
    }
    if let Some(("genesis-hash", s)) = m.subcommand() {
        let net = s.get_one::<String>("network").map_or("", String::as_str);
        return match genesis_hash(net) {
            Ok(h) => {
                println!("{h}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        };
    }
    match m.subcommand() {
        // the verification-only forms run on an in-memory chain and read no config
        Some(("import", s)) if s.get_flag("verify-only") => return cmd::import(s),
        Some(("export", s)) if s.contains_id("input") => return cmd::export(s),
        Some(("snapshot", s)) => return cmd::snapshot(s),
        Some(("account", s)) => return cmd::account(s),
        Some(("db", s)) => return cmd::db(s),
        Some(("evm", s)) => return cmd::evm(s),
        Some(("p2p", s)) => return cmd::p2p(s),
        Some(("network", s)) => return cmd::network_cmd(s),
        Some(("dumpgenesis", s)) => return cmd::dumpgenesis(s),
        Some(("wait-ready", s)) => return cmd::wait_ready(s),
        Some(("exit", s)) => return cmd::exit_cmd(s),
        Some(("signer", s)) => return cmd::signer_cmd(s),
        Some(("upgrade", s)) => return cmd::upgrade_cmd(s),
        Some(("attach", s)) => return cmd::attach(s),
        Some(("rpcdaemon", s)) => return cmd::rpcdaemon(s),
        Some(("rpc", s)) => {
            if let Some(("check", c)) = s.subcommand() {
                return cmd::rpc_check(c);
            }
        }
        Some(("setup", s)) => return cmd::setup(s),
        Some(("sync-status", s)) => return cmd::sync_status(s),
        Some(("verify", s)) => return cmd::verify_cmd(s),
        Some(("invariants", s)) => return cmd::invariants(s),
        Some(("tasks", s)) => return cmd::tasks(s),
        Some(("profile", s)) => return cmd::profile(s),
        Some(("wallet-info", s)) => return cmd::wallet_info(s),
        Some(("config-diff", s)) => return cmd::config_diff(s),
        _ => {}
    }
    let profiles = ["xdcmainnet", "apothem", "xdcdevnet", "net2040"];
    if profiles.iter().filter(|k| on(k)).count() + usize::from(m.contains_id("network")) > 1 {
        eprintln!(
            "xone: --xdcmainnet, --apothem, --xdcdevnet, --net2040 and --network are mutually exclusive"
        );
        return ExitCode::from(2);
    }
    if m.contains_id("chain") && (m.contains_id("network") || profiles.iter().any(|k| on(k))) {
        eprintln!(
            "xone: --chain (Ethereum) cannot be combined with --network or an XDC profile flag"
        );
        return ExitCode::from(2);
    }
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let config_path = m
        .get_one::<String>("config")
        .cloned()
        .or_else(|| env(&flags::env_name("config")));
    let mut cfg = match config_path {
        Some(p) => match Config::from_file(p.as_ref()) {
            Ok(c) => c,
            Err(e) => return fail(e),
        },
        None => Config::default(),
    };
    // a misspelled XONE_ variable is reported before anything long starts; `checkconfig`
    // (the unattended validation) refuses it
    let unknown = flags::unknown_env(std::env::vars_os().filter_map(|(k, _)| k.into_string().ok()));
    for u in &unknown {
        eprintln!("xone: {u}");
    }
    if !unknown.is_empty() && matches!(m.subcommand(), Some(("checkconfig", _))) {
        return ExitCode::from(2);
    }
    // the environment wins over the file (XONE_<FLAG>, or GETH_<FLAG> for a geth flag)
    let on_cli = |n: &str| m.value_source(n) == Some(ValueSource::CommandLine);
    match flags::apply_env(&mut cfg, on_cli, env) {
        Ok(warns) => {
            for w in warns {
                eprintln!("xone: {w}");
            }
        }
        Err(e) => {
            errid::report(&e.to_string());
            return ExitCode::from(2);
        }
    }
    // flags win over the environment and the file
    for x in flags::FLAGS
        .iter()
        .filter(|x| !matches!(x.name, "config" | "version"))
    {
        if m.value_source(x.name) == Some(ValueSource::CommandLine) {
            if let Some(v) = m.get_one::<String>(x.name) {
                if let Err(e) = cfg.set(x.name, v) {
                    errid::report(&e.to_string());
                    return ExitCode::from(2);
                }
            }
        }
    }
    // one core count for every compute pool, logged once
    if let Some(n) = cfg.sync.cpu_cores {
        xone_primitives::cpus::set_cpus(n);
    }
    eprintln!(
        "xone: compute pools use {} cores{}",
        xone_primitives::cpus::cpus(),
        if cfg.sync.cpu_cores.is_some() {
            " (--cpu-cores)"
        } else {
            ""
        }
    );
    // with no --cache the default follows the effective memory limit (cgroup v2,
    // v1, parent slices, else host RAM); an explicit one above a third of it is lowered
    let cache_given = m.value_source("cache") == Some(ValueSource::CommandLine)
        || env(&flags::env_name("cache")).is_some()
        || env("GETH_CACHE").is_some()
        || cfg.sync.cache_mb != Config::default().sync.cache_mb;
    if let Some((l, src)) =
        xone_node::doctor::effective_memory_limit(&xone_node::doctor::Host::default())
    {
        if !cache_given {
            let c = xone_node::config::default_cache_mb(Some(l));
            if c != cfg.sync.cache_mb {
                eprintln!(
                    "xone: cache default from memory limit source={} limit_mb={} cache_mb={c}",
                    src.as_str(),
                    l >> 20
                );
                cfg.sync.cache_mb = c;
            }
        } else if !cfg.sync.cache_nocap {
            if let Some(c) = xone_node::config::capped_cache_mb(cfg.sync.cache_mb, l) {
                eprintln!(
                    "xone: cache capped source={} limit_mb={} provided_mb={} cache_mb={c}",
                    src.as_str(),
                    l >> 20,
                    cfg.sync.cache_mb
                );
                cfg.sync.cache_mb = c;
            }
        }
    }
    // the merged config, before anything is opened
    if let Err(e) = cfg.validate() {
        errid::report(&e.to_string());
        return ExitCode::from(2);
    }
    match m.subcommand() {
        Some(("dumpconfig", _)) => match cfg
            .redacted()
            .with_effective_required_blocks()
            .map_err(|e| e.to_string())
            .and_then(|c| c.to_toml().map_err(|e| e.to_string()))
        {
            Ok(t) => {
                print!("{t}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Some(("doctor", _)) => {
            let found = xone_node::doctor::check(&cfg, &xone_node::doctor::Host::default());
            for f in &found {
                println!("{:<8} {:<18} {}", f.status.label(), f.check, f.detail);
            }
            if found
                .iter()
                .any(|f| f.status == xone_node::doctor::Status::Fail)
            {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Some(("checkconfig", _)) => checkconfig(&cfg),
        Some(("import", s)) => cmd::import_datadir(s, &cfg),
        Some(("export", s)) => cmd::export_datadir(s, &cfg),
        Some(("import-era", s)) => cmd::import_era(s, &cfg),
        Some(("import-erae", s)) => cmd::import_erae(s, &cfg),
        Some(("import-era-cl", s)) => cmd::import_era_cl(s, &cfg),
        Some(("download-era", s)) => cmd::download_era(s, &cfg),
        Some(("download-erae", s)) => cmd::download_erae(s, &cfg),
        Some(("bench", s)) => cmd::bench(s, &cfg),
        Some(("export-era", s)) => cmd::export_era(s, &cfg),
        Some(("export-erae", s)) => cmd::export_erae(s, &cfg),
        Some(("init-state", s)) => cmd::init_state(s, &cfg),
        Some(("init", s)) => {
            let path = s.get_one::<String>("genesis").map_or("", String::as_str);
            let marker = std::fs::read_to_string(path)
                .map_err(|e| format!("{path}: {e}"))
                .and_then(|json| datadir::init(&cfg.datadir, &json).map_err(|e| e.to_string()));
            match marker {
                Ok(m) => {
                    println!("chain id: {}\ngenesis hash: {}", m.chain_id, m.genesis_hash);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ if cfg.dev.enabled => {
            let given = m.value_source("datadir") == Some(ValueSource::CommandLine)
                || cfg.datadir != Config::default().datadir;
            match xone_node::dev::prepare(&mut cfg, given) {
                Ok(d) => {
                    println!("{}", d.banner);
                    start(&cfg, Some(d))
                }
                Err(e) => fail(e),
            }
        }
        _ => start(&cfg, None),
    }
}

/// `xone checkconfig`: every configuration check a start makes before it opens anything,
/// read-only. The datadir is not created, the marker not written, no port bound.
fn checkconfig(cfg: &Config) -> ExitCode {
    #[cfg(not(feature = "profiling"))]
    if cfg.pprof.enabled {
        return fail("--pprof: this build has no profiler (rebuild with --features profiling)");
    }
    if let Err(e) = cfg.logging.levels() {
        errid::report(&e.to_string());
        return ExitCode::from(2);
    }
    if let Err(e) = cfg.check() {
        errid::report(&e.to_string());
        return ExitCode::from(2);
    }
    // claim the pid file before services start, so a second start is refused first.
    let _pidfile = match cfg.pid_file.as_ref() {
        Some(path) => match xone_node::pidfile::PidFile::create(path) {
            Ok(f) => Some(f),
            Err(e) => return fail(format!("--pidfile: {e}")),
        },
        None => None,
    };
    if let Err(e) = cfg.sync_stop() {
        return fail(e);
    }
    // `--halt.*` with `--mine`
    if let Err(e) = cfg.halt() {
        return fail(e);
    }
    // the values a start parses when it opens the services
    if let Err(e) = cfg.check_values() {
        return fail(e);
    }
    match datadir::check_chain(cfg) {
        Ok((m, existing)) => {
            // the snap pin rule a start applies
            if cfg.sync.mode == xone_node::config::SyncMode::Snap {
                let pins = datadir::resolve(cfg)
                    .map_err(|e| e.to_string())
                    .and_then(|(_, spec, _)| xone_node::services::snap_pin_check(cfg, &spec));
                match pins {
                    Ok(Some(w)) => eprintln!("WARN snap: {w}"),
                    Ok(None) => {}
                    Err(e) => {
                        errid::report(&e);
                        return ExitCode::from(2);
                    }
                }
            }
            println!(
                "config ok\nchain id: {}\ngenesis hash: {}\ndatadir: {} ({})",
                m.chain_id,
                m.genesis_hash,
                cfg.datadir.display(),
                if existing {
                    "matches its chain marker"
                } else {
                    "no chain marker yet; a start writes it"
                }
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// Check the datadir marker, open the chain (a restart replays what is stored), then run net, chain,
/// pool and rpc until SIGTERM or SIGINT.
fn start(cfg: &Config, dev: Option<xone_node::dev::Started>) -> ExitCode {
    xone_executor::set_parallel_execution(cfg.exec_parallel);
    xone_executor::set_tx_state_history(cfg.history_tx_state);
    xone_executor::set_store_reward(cfg.store_reward);
    // a dev datadir xone created itself is removed when the node stops or fails to start;
    // an operator's --datadir is never touched
    struct Owned(Option<std::path::PathBuf>);
    impl Drop for Owned {
        fn drop(&mut self) {
            if let Some(d) = self.0.take() {
                let _ = std::fs::remove_dir_all(d);
            }
        }
    }
    let _owned = Owned(dev.as_ref().and_then(|d| d.owned.clone()));
    // raise the soft open-file limit to the hard limit, then compare it with the need
    if let Some((from, to)) = xone_node::doctor::raise_nofile() {
        tracing::info!(from, to, "open-file limit raised");
    }
    let need = xone_node::doctor::nofile_need(cfg);
    if let Some(soft) = xone_node::doctor::nofile_soft().filter(|s| *s < need) {
        tracing::warn!(
            soft,
            need,
            "open-file limit is below the configured need: raise the hard limit (LimitNOFILE or --ulimit nofile)"
        );
    }
    // an unsynchronised clock is said before a sync or a signer starts; never corrected
    if dev.is_none() {
        let c = xone_node::doctor::clock_finding(&xone_node::doctor::host_clock());
        if matches!(
            c.status,
            xone_node::doctor::Status::Fail | xone_node::doctor::Status::Warn
        ) {
            eprintln!("xone: warning: clock {}", c.detail);
        }
    }
    // the connection file goes with the node; a reader never sees a stale one
    struct Conn(Option<std::path::PathBuf>);
    impl Drop for Conn {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let _conn = Conn(cfg.dev.connection_file.clone().filter(|_| dev.is_some()));
    let mut logs = match logs(cfg) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    let code = run_node(cfg, dev);
    logs.0.stop();
    if let Some(mut o) = logs.2 {
        o.stop();
    }
    if let Some(mut o) = logs.1 {
        o.stop();
    }
    code
}

/// The tracing subscriber: verbosity, vmodule and format from the config, to stdout or `--log.file`.
/// When `--tracing.otlp` is set, the OTLP layer is attached before the subscriber is installed
/// and a bounded export worker is started.
/// What the `--ui` log view must never show: the ethstats value and its secret, tokens, the dev
/// seed, and the key, password and JWT files (their paths and their contents).
fn log_secrets(cfg: &Config) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if let Some(u) = &cfg.ethstats {
        v.push(u.clone());
        if let Some((pre, _)) = u.rsplit_once('@') {
            v.extend(pre.rsplit_once(':').map(|(_, s)| s.to_owned()));
        }
    }
    v.extend(cfg.rpc_state_token.clone());
    v.extend(cfg.dev.mnemonic.clone());
    v.extend(cfg.dev.seed.clone());
    let files = [
        &cfg.http.jwt_secret,
        &cfg.ws.jwt_secret,
        &cfg.authrpc.jwt_secret,
        &cfg.mining.password_file,
        &cfg.mining.keystore,
        &cfg.mining.signer_tls_key_password,
        &cfg.mining.signer_token_file,
        &cfg.metrics_push.influx_password_file,
    ];
    for p in files.into_iter().flatten() {
        v.push(p.display().to_string());
        if let Ok(c) = std::fs::read_to_string(p) {
            // a key file is not a secret text; the password and JWT files are, and are short
            if c.len() < 256 {
                v.push(c.trim().to_owned());
            }
        }
    }
    v
}

fn logs(cfg: &Config) -> Result<(Logs, Option<Otlp>, Option<OtlpLogs>), String> {
    let otlp = if let Some(url) = cfg.logging.otlp.as_deref().filter(|u| !u.is_empty()) {
        let mut o = Otlp::new(OtlpCfg {
            url: url.to_owned(),
            queue: cfg.logging.otlp_queue as usize,
        })?;
        o.start().map_err(|e| e.to_string())?;
        Some(o)
    } else {
        None
    };
    let otlp_logs = if let Some(url) = cfg.logging.logs_otlp.as_deref() {
        let mut o = OtlpLogs::new(OtlpLogsCfg {
            url: url.to_owned(),
            filter: cfg.logging.logs_otlp_filter.clone(),
            queue: usize::try_from(cfg.logging.otlp_queue).unwrap_or(usize::MAX),
        })?;
        o.start().map_err(|e| e.to_string())?;
        Some(o)
    } else {
        None
    };
    let (levels, format) = cfg.logging.levels().map_err(|e| e.to_string())?;
    let sink = cfg.logging.sink().map_err(|e| e.to_string())?;
    let mut l = Logs::new(levels, format, &sink).map_err(|e| e.to_string())?;
    if let Some(tee) = cfg.logging.stdout_tee().map_err(|e| e.to_string())? {
        l = l.tee_stdout(tee);
    }
    if cfg.ui.enabled {
        l = l.tail(log_secrets(cfg));
    }
    if cfg.logging.journald {
        l = l.journald(&cfg.logging.journald_filter);
    }
    l.start().map_err(|e| e.to_string())?;
    Ok((l, otlp, otlp_logs))
}

/// A start or stop line on stdout: as it always was in text, a log line in json so every line parses.
fn note(cfg: &Config, m: &str) {
    if cfg.logging.format == "json" {
        tracing::info!(target: "xone", "{m}");
    } else {
        println!("{m}");
    }
}

fn run_node(cfg: &Config, dev: Option<xone_node::dev::Started>) -> ExitCode {
    if let Err(e) = cfg.check() {
        errid::report(&e.to_string());
        return ExitCode::from(2);
    }
    // `--synctarget` / `--exitwhensynced` with `--mine` or snap sync: refused before anything opens
    if let Err(e) = cfg.sync_stop() {
        return fail(e);
    }
    let (marker, spec, genesis) = match datadir::prepare_chain(cfg) {
        Ok(m) => m,
        Err(e) => return fail(e),
    };
    if spec.xdpos.subnet {
        note(
            cfg,
            &format!(
                "XDC subnet {} (chain {}); headers use the official subnet layout",
                spec.xdpos.network_name, spec.chain_id
            ),
        );
    }
    // a far head above an empty datadir starts with snap sync (Ethereum rules only)
    let switched = services::auto_snap(cfg, &spec);
    let cfg = switched.as_ref().unwrap_or(cfg);
    // JWT secret mode check up front: a JWT secret others can read stops the start now, not when the RPC
    // server opens after a snap download that can take hours
    if let Err(e) = services::rpc::jwt_preflight(cfg, spec.ethereum_rules) {
        return fail(e);
    }
    let shutdown = Shutdown::default();
    if let Err(e) = shutdown.install_signals() {
        return fail(e);
    }
    // snap sync writes before the services (and their disk guard) exist: admit it on a first
    // sample, and let a guard of its own stop it at the exit line. An external
    // `--datadir.ancient` volume is admitted too.
    let mut snap_guards = Vec::new();
    if cfg.sync.mode == xone_node::config::SyncMode::Snap {
        let mut volumes = vec![cfg.datadir.clone()];
        if let Some(tree) = cfg.datadir_ancient.clone() {
            if !xone_node::diskguard::same_filesystem(&cfg.datadir, &tree) {
                if let Err(e) = std::fs::create_dir_all(&tree) {
                    return fail(format!("--datadir.ancient: {e}"));
                }
                volumes.push(tree);
            }
        }
        let gate = xone_node::diskguard::ImportGate::default();
        for (i, path) in volumes.into_iter().enumerate() {
            if let Err(e) = xone_node::diskguard::admit(&path, &cfg.limits) {
                return fail(e);
            }
            let mut g = xone_node::diskguard::DiskGuard::new(
                path,
                cfg.limits.clone(),
                gate.clone(),
                shutdown.clone(),
            );
            if i == 1 {
                g = g.on_slot(1, "disk-guard-history");
            }
            if let Err(e) = xone_node::Service::start(&mut g) {
                return fail(e);
            }
            snap_guards.push(g);
        }
    }
    let snap = services::snap_sync(cfg, &spec, &genesis, stamp(), &shutdown);
    let disk_full = {
        let mut full = false;
        for g in &mut snap_guards {
            xone_node::Service::stop(g);
            full |= g.exited();
        }
        full
    };
    if disk_full {
        eprintln!("xone: {}", xone_node::NodeError::DiskFull);
        return ExitCode::from(xone_node::NodeError::DiskFull.exit_code());
    }
    match snap {
        Ok(()) => {}
        Err(services::snapsync::SnapSyncError::Stopped) => {
            note(cfg, "stopped during snap sync; the datadir is still empty");
            return ExitCode::SUCCESS;
        }
        Err(e) => return fail(format!("snap sync: {e}")),
    }
    let fixture = dev.as_ref().map(|d| d.connection.clone());
    let built = match dev {
        Some(d) => services::build_dev(cfg, &marker, spec, &genesis, stamp(), d.key),
        None => services::build(cfg, &marker, spec, &genesis, stamp()),
    };
    let mut node = match built {
        Ok(b) => b.node,
        Err(e) => return fail(e),
    };
    let ready = || {
        if let (Some(p), Some(f)) = (&cfg.dev.connection_file, &fixture) {
            let bound = xone_node::endpoints::all();
            match xone_node::dev::write_connection(p, f, &marker.genesis_hash, &bound) {
                Ok(()) => note(cfg, &format!("dev connection file {}", p.display())),
                Err(e) => eprintln!("xone: --dev.connection-file {}: {e}", p.display()),
            }
        }
        // one line, after every service started, with the ports actually bound; only
        // addresses and paths, never a secret
        note(
            cfg,
            &format!(
                "started chain {} genesis {} datadir {} sync {}; serving {}",
                marker.chain_id,
                marker.genesis_hash,
                cfg.datadir.display(),
                cfg.sync.mode,
                xone_node::endpoints::summary(&xone_node::endpoints::all())
            ),
        )
    };
    match node.run_with(&shutdown, ready) {
        Ok(()) if xone_node::syncstop::halted() => {
            note(cfg, "stopped at the halt");
            ExitCode::from(xone_node::syncstop::HALT_EXIT_CODE)
        }
        Ok(()) => {
            note(cfg, "stopped");
            ExitCode::SUCCESS
        }
        Err(e) => {
            errid::report(&e.to_string());
            ExitCode::from(e.exit_code())
        }
    }
}

/// jemalloc: ethrex measured the inline purge at about 12 % of block execution CPU before
/// it moved purging to a background thread, as here.
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Starts jemalloc's background purge threads; `false` when the allocator refused (the node runs,
/// with inline purging).
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
fn allocator_background() -> bool {
    tikv_jemalloc_ctl::background_thread::write(true).is_ok()
        && tikv_jemalloc_ctl::background_thread::read().unwrap_or(false)
}

#[cfg(not(all(feature = "jemalloc", not(target_env = "msvc"))))]
fn allocator_background() -> bool {
    false
}

/// jemalloc counters for `/metrics` and `debug_memStats`, after an epoch advance.
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
fn jemalloc_stats() -> Option<xone_rpc::memstats::AllocStats> {
    use tikv_jemalloc_ctl::{epoch, stats};
    epoch::advance().ok()?;
    let n = |r: tikv_jemalloc_ctl::Result<usize>| r.ok().map(|v| v as u64);
    Some(xone_rpc::memstats::AllocStats {
        allocated: n(stats::allocated::read())?,
        active: n(stats::active::read())?,
        metadata: n(stats::metadata::read())?,
        mapped: n(stats::mapped::read())?,
        resident: n(stats::resident::read())?,
        retained: n(stats::retained::read())?,
    })
}

/// jemalloc's heap sampler behind `--pprof`. A `profiling` build compiles the sampler in;
/// jemalloc reads its options only at start, and this crate forbids the `unsafe` export of
/// `malloc_conf`, so the process is started with [`HEAP_CONF`] in `_RJEM_MALLOC_CONF`.
#[cfg(all(feature = "jemalloc", feature = "profiling", not(target_env = "msvc")))]
const HEAP_CONF: &str =
    "heap sampling is off: start xone with _RJEM_MALLOC_CONF=prof:true,prof_active:false,lg_prof_sample:19";

#[cfg(all(feature = "jemalloc", feature = "profiling", not(target_env = "msvc")))]
struct JemallocHeap;

#[cfg(all(feature = "jemalloc", feature = "profiling", not(target_env = "msvc")))]
impl xone_node::observe::pprof::HeapProfiler for JemallocHeap {
    fn active(&self) -> bool {
        jemalloc_pprof::PROF_CTL
            .as_ref()
            .is_some_and(|c| c.blocking_lock().activated())
    }
    fn activate(&self) -> Result<(), String> {
        let c = jemalloc_pprof::PROF_CTL.as_ref().ok_or(HEAP_CONF)?;
        c.blocking_lock().activate().map_err(|e| e.to_string())
    }
    fn dump(&self) -> Result<Vec<u8>, String> {
        let c = jemalloc_pprof::PROF_CTL.as_ref().ok_or(HEAP_CONF)?;
        c.blocking_lock().dump_pprof().map_err(|e| e.to_string())
    }
}

fn install_allocator_hooks() {
    #[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
    xone_rpc::memstats::set_allocator(xone_rpc::memstats::AllocHooks {
        stats: jemalloc_stats,
    });
    #[cfg(all(feature = "jemalloc", feature = "profiling", not(target_env = "msvc")))]
    xone_node::observe::pprof::set_heap_profiler(Box::new(JemallocHeap));
}

fn main() -> ExitCode {
    install_allocator_hooks();
    if !allocator_background() {
        tracing::debug!("allocator: no background purge thread");
    }
    run(std::env::args_os())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `XONE_` variable the release scripts read is a known name, so a release shell that
    /// also runs `xone` gets no unknown-variable warning for it.
    #[test]
    fn release_script_env_names_are_known() {
        let scripts = [
            include_str!("../../../ci/release.sh"),
            include_str!("../../../ci/publish.sh"),
            include_str!("../../../ci/package.sh"),
        ];
        let mut names = std::collections::BTreeSet::new();
        for text in scripts {
            let mut rest = text;
            while let Some(i) = rest.find("XONE_") {
                let tail = &rest[i..];
                let end = tail
                    .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
                    .unwrap_or(tail.len());
                if end > "XONE_".len() {
                    names.insert(tail[..end].to_owned());
                }
                rest = &tail[end.max(1)..];
            }
        }
        for n in [
            "XONE_SIGN",
            "XONE_MINISIGN_SECRET",
            "XONE_DRY_RUN",
            "XONE_UNSIGNED",
        ] {
            assert!(
                names.contains(n),
                "{n} is no longer read by the release scripts"
            );
        }
        assert_eq!(flags::unknown_env(names), Vec::<String>::new());
    }

    #[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
    #[test]
    fn jemalloc_hooks_report_counters() {
        let a = jemalloc_stats().expect("jemalloc stats");
        assert!(a.allocated > 0 && a.active >= a.allocated && a.mapped >= a.active);
    }

    #[test]
    #[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
    fn jemalloc_is_the_allocator_with_a_background_purge_thread() {
        assert!(allocator_background());
        // the epoch advances only under jemalloc
        assert!(tikv_jemalloc_ctl::epoch::advance().is_ok());
        let v: Vec<u8> = vec![1; 1 << 20];
        assert_eq!(v.iter().map(|b| u64::from(*b)).sum::<u64>(), 1 << 20);
    }

    /// diversity trackers group by the first segment of the Hello id. The Hello
    /// client id, `web3_clientVersion` and the ethstats `client` are all the node name built from
    /// this stamp, with or without `--identity`, so all start with `xone/`.
    #[test]
    fn every_client_identifier_starts_with_xone() {
        let s = stamp();
        assert!(s.starts_with("xone/v"), "{s}");
        for id in [None, Some("validator-1")] {
            let n = xone_node::services::node_name(s, id);
            assert!(n.starts_with("xone/"), "{n}");
            assert!(!n.starts_with("xOneRS"), "{n}");
        }
    }

    #[test]
    fn stamp_shape() {
        let s = stamp();
        // xone / v<semver>-<commit8>[-dirty]-<DDMMYYYY> / <os>-<arch> / rustc<version>
        let parts: Vec<_> = s.split('/').collect();
        assert_eq!(parts.len(), 4, "{s}");
        assert_eq!(parts[0], "xone");
        assert!(
            parts[1].starts_with(&format!("v{}-", env!("CARGO_PKG_VERSION"))),
            "{s}"
        );
        let date = parts[1].rsplit('-').next().unwrap();
        assert!(
            date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()),
            "{s}"
        );
        assert_eq!(
            parts[2],
            format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
        );
        assert!(parts[3].starts_with("rustc1."), "{s}");
    }

    #[test]
    fn genesis_hash_command_matches_geth() {
        assert_eq!(
            genesis_hash("mainnet").unwrap(),
            "0x4a9d748bd78a8d0385b67788c2435dcdb914f98a96250b68863a1f8b7642d6b1"
        );
        assert!(genesis_hash("nope").is_err());
    }

    /// Flags `join.sh` (ItWorksinMyLocal 24b915e) passes to geth (line 570) and xone (line 682).
    const JOIN_SH_GETH: &[&str] = &[
        "datadir",
        "networkid",
        "syncmode",
        "bootnodes",
        "port",
        "nat",
        "identity",
        "maxpeers",
        "http",
        "http.corsdomain",
        "http.addr",
        "http.port",
        "http.vhosts",
        "http.api",
        "ws",
        "ws.addr",
        "ws.origins",
        "ws.port",
        "ws.api",
        "authrpc.port",
        "ethstats",
    ];
    const JOIN_SH_XONE: &[&str] = &[
        "override.genesis",
        "networkid",
        "syncmode",
        "datadir",
        "port",
        "discovery.port",
        "nat",
        "bootnodes",
        "maxpeers",
        "http",
        "http.addr",
        "http.port",
        "http.vhosts",
        "http.api",
        "authrpc.port",
        "ethstats",
        "version",
    ];

    #[test]
    fn join_sh_flags_are_in_the_table() {
        for n in JOIN_SH_GETH.iter().chain(JOIN_SH_XONE) {
            assert!(flags::FLAGS.iter().any(|f| f.name == *n), "{n} missing");
        }
    }

    #[test]
    fn every_row_is_accepted_by_config() {
        for f in flags::FLAGS
            .iter()
            .filter(|f| !matches!(f.name, "config" | "version"))
        {
            let mut c = Config::default();
            let v = if f.value.is_some() { f.example } else { "true" };
            assert_eq!(
                c.set(f.name, v).map_err(|e| e.to_string()),
                Ok(()),
                "{}",
                f.name
            );
            for a in f.deprecated.iter().chain(f.aliases) {
                assert!(c.set(a, v).is_ok(), "{a}");
            }
        }
    }

    #[test]
    fn every_flag_has_a_unique_env_name_and_the_cli_wins() {
        let mut seen = std::collections::HashSet::new();
        for f in flags::FLAGS {
            let n = flags::env_name(f.name);
            assert!(n.starts_with("XONE_") && !n.contains(['.', '-']), "{n}");
            // names the launcher and the build use for themselves
            assert!(
                !matches!(n.as_str(), "XONE_BIN" | "XONE_BOOTNODES_DIR" | "XONE_STAMP"),
                "{n}"
            );
            assert!(seen.insert(n.clone()), "{n} twice");
        }
        assert_eq!(flags::env_name("http.api"), "XONE_HTTP_API");
        // a typo is named with its closest variable; known non-flag names are quiet
        let u = flags::unknown_env(
            [
                "XONE_SYNCMOD",
                "XONE_SYNCMODE",
                "XONE_BIN",
                "XONE_BOOTNODES_DIR",
                "PATH",
                "XONE_ZZZZZZZZZZ",
            ]
            .map(String::from),
        );
        assert_eq!(
            u,
            vec![
                "unknown environment variable XONE_SYNCMOD; did you mean XONE_SYNCMODE?".to_owned(),
                "unknown environment variable XONE_ZZZZZZZZZZ; it sets nothing".to_owned(),
            ]
        );
        assert_eq!(flags::env_name("snap.gap-rpc"), "XONE_SNAP_GAP_RPC");
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        // the environment over the default, XONE_ over GETH_
        let mut c = Config::default();
        let w = flags::apply_env(
            &mut c,
            |_| false,
            env(&[
                ("XONE_MAXPEERS", "7"),
                ("GETH_MAXPEERS", "9"),
                ("GETH_HTTP_PORT", "9545"),
            ]),
        )
        .map_err(|e| e.to_string());
        assert_eq!(c.p2p.max_peers, 7);
        assert_eq!(c.http.port, 9545);
        assert_eq!(w.map(|w| w.len()), Ok(1));
        // a flag on the command line is left to the command line
        let mut c = Config::default();
        assert!(
            flags::apply_env(&mut c, |n| n == "maxpeers", env(&[("XONE_MAXPEERS", "7")])).is_ok()
        );
        assert_eq!(c.p2p.max_peers, Config::default().p2p.max_peers);
        // an xone-only flag has no GETH_ name; a bad value names the variable
        let mut c = Config::default();
        assert!(flags::apply_env(&mut c, |_| false, env(&[("GETH_STATE_DISK", "true")])).is_ok());
        assert!(!c.state_disk());
        let e = flags::apply_env(&mut c, |_| false, env(&[("XONE_MAXPEERS", "many")]));
        assert!(e.is_err_and(|e| e.starts_with("XONE_MAXPEERS")));
    }

    #[test]
    fn single_dash_is_normalised_and_deprecated_warns() {
        let a = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        let (out, w) = flags::normalise(a(&[
            "xone",
            "-datadir",
            "d",
            "-http",
            "-http.port=9",
            "-txlookuplimit",
            "1",
            "-V",
            "-nope",
            "--",
            "-datadir",
        ]));
        assert_eq!(
            out,
            a(&[
                "xone",
                "--datadir",
                "d",
                "--http",
                "--http.port=9",
                "--txlookuplimit",
                "1",
                "-V",
                "-nope",
                "--",
                "-datadir"
            ])
        );
        assert_eq!(
            w,
            ["flag -txlookuplimit is deprecated, use --history.transactions"]
        );
    }

    #[test]
    fn config_schema_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/config/schema.json");
        let want = config_schema() + "\n";
        if std::env::var_os("UPDATE_DOCS").is_some() {
            std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/config"))
                .unwrap();
            std::fs::write(path, &want).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(path).unwrap_or_default(),
            want,
            "run UPDATE_DOCS=1 cargo test -p xone config_schema"
        );
    }

    #[test]
    fn flags_doc_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli/flags.md");
        let want = flags::render_doc();
        if std::env::var_os("UPDATE_DOCS").is_some() {
            std::fs::write(path, &want).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(path).unwrap_or_default(),
            want,
            "run UPDATE_DOCS=1 cargo test -p xone flags_doc"
        );
    }

    /// one committed page per subcommand, and no page for a command that is gone.
    #[test]
    fn command_pages_are_current() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli");
        let pages = flags::command_pages();
        if std::env::var_os("UPDATE_DOCS").is_some() {
            let _ = std::fs::remove_dir_all(format!("{dir}/commands"));
            std::fs::create_dir_all(format!("{dir}/commands")).unwrap();
            for (p, body) in &pages {
                std::fs::write(format!("{dir}/{p}"), body).unwrap();
            }
        }
        for (p, body) in &pages {
            assert_eq!(
                std::fs::read_to_string(format!("{dir}/{p}")).unwrap_or_default(),
                *body,
                "{p} is stale: run UPDATE_DOCS=1 cargo test -p xone command_pages"
            );
        }
        let on_disk = std::fs::read_dir(format!("{dir}/commands"))
            .unwrap()
            .count();
        assert_eq!(
            on_disk,
            pages.len() - 1,
            "stale pages in docs/cli/commands: run UPDATE_DOCS=1 cargo test -p xone command_pages"
        );
        assert!(pages
            .iter()
            .any(|(p, _)| p == "commands/xone-db-stage-run.md"));
    }

    /// `account ledger-address` and `ledger-sign` are in --help, the pages and the completions
    /// only in a build with the `ledger` feature; a build without it still parses them and refuses.
    #[test]
    fn ledger_subcommands_show_only_in_a_ledger_build() {
        let mut c = flags::command();
        let acct = c.find_subcommand_mut("account").unwrap();
        for n in ["ledger-address", "ledger-sign"] {
            let sub = acct.find_subcommand(n).unwrap();
            assert_eq!(sub.is_hide_set(), !cfg!(feature = "ledger"), "{n}");
        }
        let help = acct.render_long_help().to_string();
        assert_eq!(
            help.contains("ledger-address"),
            cfg!(feature = "ledger"),
            "{help}"
        );
        assert_eq!(
            help.contains("ledger-sign"),
            cfg!(feature = "ledger"),
            "{help}"
        );
        let pages = flags::command_pages();
        assert_eq!(
            pages
                .iter()
                .any(|(p, _)| p == "commands/xone-account-ledger-address.md"),
            cfg!(feature = "ledger")
        );
        let m = flags::command()
            .try_get_matches_from(["xone", "account", "ledger-address"])
            .unwrap();
        assert!(matches!(m.subcommand(), Some(("account", _))));
    }

    /// the committed completions and manual page are what the command tree generates.
    #[test]
    fn completions_and_manpage_are_current() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli");
        let files: Vec<(String, Vec<u8>)> = [
            ("bash", "xone.bash"),
            ("zsh", "_xone"),
            ("fish", "xone.fish"),
        ]
        .iter()
        .map(|(sh, f)| {
            (
                format!("{dir}/completions/{f}"),
                flags::completion(sh).unwrap(),
            )
        })
        .chain([(format!("{dir}/xone.1"), flags::manpage())])
        .collect();
        for (path, want) in &files {
            if std::env::var_os("UPDATE_DOCS").is_some() {
                std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
                std::fs::write(path, want).unwrap();
            }
            assert!(
                std::fs::read(path).unwrap_or_default() == *want,
                "{path} is stale: run UPDATE_DOCS=1 cargo test -p xone completions_and_manpage"
            );
        }
    }

    #[test]
    fn every_flag_and_subcommand_is_completed_deterministically() {
        let text = |b: Option<Vec<u8>>| String::from_utf8(b.unwrap()).unwrap();
        let (bash, zsh, fish) = (
            text(flags::completion("bash")),
            text(flags::completion("zsh")),
            text(flags::completion("fish")),
        );
        let man = String::from_utf8(flags::manpage()).unwrap();
        for f in flags::FLAGS {
            let long = format!("--{}", f.name);
            assert!(bash.contains(&long), "bash: {long}");
            assert!(zsh.contains(&long), "zsh: {long}");
            assert!(fish.contains(&format!("-l {}", f.name)), "fish: {long}");
            assert!(man.contains(&long.replace('-', "\\-")), "man: {long}");
        }
        for sub in flags::command().get_subcommands() {
            let n = sub.get_name();
            assert!(
                bash.contains(&format!("xone__{}", n.replace('-', "__"))) || bash.contains(n),
                "bash: {n}"
            );
            assert!(
                zsh.contains(&format!("({n})")) || zsh.contains(&format!("'{n}:")),
                "zsh: {n}"
            );
            assert!(
                fish.contains(&format!("-a \"{n}\"")) || fish.contains(&format!("\"{n}\"")),
                "fish: {n}"
            );
        }
        assert_eq!(flags::completion("bash"), flags::completion("bash"));
        assert_eq!(flags::manpage(), flags::manpage());
        assert!(flags::completion("tcsh").is_none());
    }
}
