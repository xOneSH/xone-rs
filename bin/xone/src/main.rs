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
    let m = match flags::command().try_get_matches_from(args.clone()) {
        Ok(m) => m,
        Err(e) => match flags::unsupported_geth_xdc(&e) {
            Some(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(2);
            }
            None => e.exit(), // usage errors exit 2, --help exits 0
        },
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
    if let Some(msg) =
        early_ignored_flag(&m, |k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
    {
        eprintln!("error: {msg}");
        return ExitCode::from(2);
    }
    match m.subcommand() {
        // the verification forms run on a temporary datadir and read no config
        Some(("import", s)) if s.get_flag("verify-only") => return cmd::import(s, &m),
        Some(("export", s)) if s.contains_id("input") => return cmd::export(s, &m),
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
        Some(("pq", s)) => return cmd::pq(s),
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
    if cfg.datadir_staging.is_some() {
        eprintln!("WARN config key datadir_staging is ignored");
    }
    if cfg.sync.commit_per_run {
        eprintln!("WARN config key sync.commit-per-run is deprecated and ignored");
    }
    // a misspelled XONE_ variable is reported before anything long starts; `checkconfig`
    // (the unattended validation) refuses it
    let env_names: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    for w in flags::ignored_env_warnings(env_names.clone()) {
        eprintln!("WARN {w}");
    }
    let unknown = flags::unknown_env(env_names);
    for u in &unknown {
        eprintln!("xone: {u}");
    }
    if !unknown.is_empty() && matches!(m.subcommand(), Some(("checkconfig", _))) {
        return ExitCode::from(2);
    }
    // the environment wins over the file (XONE_<FLAG>, else XDC_<FLAG>, else the deprecated GETH_<FLAG>)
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
    match flags::ignored_warnings(&m, args) {
        Ok(warns) => {
            for w in warns {
                eprintln!("WARN {w}");
            }
        }
        Err(e) => {
            errid::report(&e);
            return ExitCode::from(2);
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
        || env("XDC_CACHE").is_some_and(|v| v.parse::<u64>().is_ok())
        || env("GETH_CACHE").is_some_and(|v| v.parse::<u64>().is_ok())
        || cfg.sync.cache_mb != Config::default().sync.cache_mb;
    let host = xone_node::doctor::Host::default();
    let limit = xone_node::doctor::effective_memory_limit(&host);
    if let Some((l, src)) = limit {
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
    let read_only = matches!(
        m.subcommand_name(),
        // `init` takes its chain from the genesis file, so it must not record a mode
        Some("dumpconfig" | "doctor" | "checkconfig" | "init")
    );
    // a new datadir's mode is recorded only once its command is accepted
    let record_mode = cfg.resolve_state_disk() && !read_only;
    if let Some(w) = cfg.overlap_warning() {
        eprintln!("WARN {w}");
    }
    if let Some(w) = cfg.sunset_warning() {
        eprintln!("WARN {w}");
    }
    // a memory-state snap sync under a small memory limit is OOM-killed: refuse it
    if let Some(e) = xone_node::doctor::snap_memory_state_refusal(&cfg, limit.map(|(l, _)| l)) {
        if !read_only {
            return fail(e);
        }
        eprintln!("WARN {e}");
    }
    if let Some(w) = xone_node::doctor::tmpfs_datadir_warning(&cfg, &host, limit.map(|(_, s)| s)) {
        eprintln!("WARN {w}");
    }
    // the merged config, before anything is opened
    if let Err(e) = cfg.validate() {
        errid::report(&e.to_string());
        return ExitCode::from(2);
    }
    // a subcommand records it here; a node start records it once `Config::check` passes
    if record_mode && m.subcommand_name().is_some() {
        if let Err(e) = cfg.record_state_mode() {
            return fail(format!("datadir {}: {e}", cfg.datadir.display()));
        }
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
        Some(("engine", s)) => cmd::engine(s, &cfg),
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
                .and_then(|json| {
                    datadir::init_checked(&cfg.datadir, &json, cfg.chainspec_strict)
                        .map_err(|e| e.to_string())
                });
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
                    start(&cfg, Some(d), false)
                }
                Err(e) => fail(e),
            }
        }
        _ => start(&cfg, None, record_mode && m.subcommand_name().is_none()),
    }
}

/// Subcommands that run before any `Config` is built, so the top-level `--datadir`, `--config` and
/// `XONE_DATADIR` do not reach them. `rpc` is early only for `rpc check`.
const EARLY: &[&str] = &[
    "snapshot",
    "account",
    "db",
    "evm",
    "p2p",
    "network",
    "dumpgenesis",
    "wait-ready",
    "exit",
    "signer",
    "upgrade",
    "attach",
    "rpcdaemon",
    "setup",
    "sync-status",
    "verify",
    "invariants",
    "tasks",
    "profile",
    "wallet-info",
    "pq",
    "config-diff",
    "rpc",
];

/// The refusal for an early-dispatch subcommand given a top-level `--datadir` or `--config` it would
/// ignore, or `XONE_DATADIR` (read through `env`) when it takes a `--datadir` and was not given one.
/// A subcommand's own `--datadir` is the one it uses, so it is never refused.
fn early_ignored_flag(m: &clap::ArgMatches, env: impl Fn(&str) -> bool) -> Option<String> {
    let (name, mut s) = m.subcommand().filter(|(n, _)| EARLY.contains(n))?;
    if name == "rpc" && s.subcommand_name() != Some("check") {
        return None;
    }
    let root = flags::command();
    let mut c = root.find_subcommand(name)?;
    let (mut defines, mut own, mut target, mut exit_pid) = (false, false, false, false);
    loop {
        let given = |k: &&str| {
            defines_arg(c, k) && s.value_source(k) == Some(clap::parser::ValueSource::CommandLine)
        };
        exit_pid |= ["pid", "pidfile"].iter().any(given);
        // an explicit endpoint or socket: the run does not read the datadir
        target |= ["endpoint", "rpc", "ipcpath"].iter().any(given);
        if defines_arg(c, "datadir") {
            defines = true;
            own |= s.value_source("datadir") == Some(clap::parser::ValueSource::CommandLine);
        }
        match s.subcommand() {
            Some((n, sm)) => {
                s = sm;
                c = c.find_subcommand(n)?;
            }
            None => break,
        }
    }
    // `exit` also falls back to `<datadir>/xone.pid`: its socket alone is not enough
    let target = target && (name != "exit" || exit_pid);
    let on_cli = |k| m.value_source(k) == Some(clap::parser::ValueSource::CommandLine);
    let flag = if on_cli("datadir") && !own {
        "--datadir"
    } else if on_cli("config") {
        "--config"
    } else if defines && !own && !target && env("XONE_DATADIR") {
        "XONE_DATADIR"
    } else {
        return None;
    };
    Some(if flag == "--config" {
        format!("`xone {name}` reads no config file; remove the top-level --config")
    } else {
        format!("give --datadir after {name}: `xone {name}` ignores {flag} before the subcommand")
    })
}

/// Whether the command `c` itself defines the argument `id`. Read from the definition, not from
/// `ArgMatches`: clap's `try_contains_id` rejects an unknown id only in debug builds, and in a
/// release build returns `Ok` for any id.
fn defines_arg(c: &clap::Command, id: &str) -> bool {
    c.get_arguments().any(|a| a.get_id() == id)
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
    // read-only: the file is written by a node start (`run_node`), not here
    if let Some(path) = cfg.pid_file.as_ref() {
        if let Err(e) = xone_node::pidfile::PidFile::check(path) {
            return fail(format!("--pidfile: {e}"));
        }
    }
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
            match datadir::fork_override_changes(cfg) {
                Ok(changes) => {
                    for line in override_lines(&changes) {
                        println!("{line}");
                    }
                }
                Err(e) => return fail(e),
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// One `checkconfig` line per `--override.<fork>`: the time a start uses and the bundled one.
fn override_lines(changes: &[xone_chainspec::TimeChange]) -> Vec<String> {
    changes
        .iter()
        .map(|(fork, old, new)| {
            let bundled = old.map_or_else(|| "unset".to_owned(), |t| t.to_string());
            format!("fork {fork}: {new} (--override.{fork}; bundled {bundled}; not saved, give it on every start)")
        })
        .collect()
}

/// Check the datadir marker, open the chain (a restart replays what is stored), then run net, chain,
/// pool and rpc until SIGTERM or SIGINT.
fn start(cfg: &Config, dev: Option<xone_node::dev::Started>, record_mode: bool) -> ExitCode {
    xone_executor::set_parallel_execution(cfg.exec_parallel);
    let engine = match cfg
        .exec_engine()
        .and_then(|e| xone_executor::set_exec_backend(e).map(|()| e))
    {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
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
    // said here, not where the engine is chosen: no subscriber is installed before `logs`
    match engine {
        xone_evm::api::Engine::Revm => {}
        e if cfg.exec_backend.is_some() => {
            tracing::info!(backend = %e, "block executor runs plain EVM transactions on {e} (--exec.backend); revm keeps system calls, frame, special and traced transactions")
        }
        // ponytail: warns on every start without `--exec.backend`, for one release after the XDC
        // default moved to evm2 (an existing XDC node or validator changes engine at its next
        // restart); demote it to info after that.
        e => {
            tracing::warn!(backend = %e, "block executor runs plain EVM transactions on {e}, the default on every chain, XDC networks included: an existing XDC node, a validator too, runs evm2 from this restart. `--exec.backend revm` restores revm (same datadir)")
        }
    }
    let code = run_node(cfg, dev, record_mode);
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

/// Preflight validation for `--pq.epoch-prover` before opening the datadir or P2P: refuses
/// validator/masternode signers (`--mine` / `--mine.shadow`) and unconfigured backends.
/// The daemon itself is started inside `services::build` and wired into `ChainService`.
fn validate_epoch_prover(cfg: &Config) -> Result<(), String> {
    use xone_node::services::pq_epoch_prover as prover;
    let signer = cfg.mining.mine || cfg.mining.shadow;
    prover::validate_epoch_prover_startup(&cfg.pq_epoch_prover, signer, false)
        .map_err(|e| e.to_string())
}

fn run_node(cfg: &Config, dev: Option<xone_node::dev::Started>, record_mode: bool) -> ExitCode {
    if let Err(e) = cfg.check() {
        errid::report(&e.to_string());
        return ExitCode::from(2);
    }
    // `--pq.epoch-prover`: refused before anything opens on a validator/masternode signer, and while
    // `--pq.epoch-prover.backend` is `none` or unregistered `external`. Off by default.
    if let Err(e) = validate_epoch_prover(cfg) {
        return fail(e);
    }
    // `--synctarget` / `--exitwhensynced` with `--mine` or snap sync: refused before anything opens
    if let Err(e) = cfg.sync_stop() {
        return fail(e);
    }
    // claim the pid file before anything opens, so a second start is refused first; the guard lives
    // until this function returns and removes the file on a clean stop
    let _pidfile = match cfg.pid_file.as_ref() {
        Some(path) => match xone_node::pidfile::PidFile::create(path) {
            Ok(f) => Some(f),
            Err(e) => return fail(format!("--pidfile: {e}")),
        },
        None => None,
    };
    // the start is accepted: a new datadir records its state mode now, not before
    if record_mode {
        if let Err(e) = cfg.record_state_mode() {
            return fail(format!("datadir {}: {e}", cfg.datadir.display()));
        }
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
    // --snap.fallback-full-after: the waits without a usable snap/1 pivot reached the flag before
    // any state was downloaded; the start goes on in full sync on the same (empty) datadir
    let full_after_snap;
    let cfg = match snap {
        Ok(()) => cfg,
        Err(e @ services::snapsync::SnapSyncError::FallbackFull(_)) => {
            match services::full_fallback(cfg) {
                Ok(c) => {
                    eprintln!(
                        "WARN snap: {e}. Going on with --syncmode full on the empty datadir: it needs no snap/1 server and executes from genesis"
                    );
                    full_after_snap = c;
                    &full_after_snap
                }
                Err(why) => {
                    errid::report(&format!("{e}; full sync refused: {why}"));
                    return ExitCode::from(e.exit_code());
                }
            }
        }
        // 0 only for an operator stop (SIGTERM, SIGINT); a pivot wait that gave up is 9
        Err(e) => match e.exit_code() {
            0 => {
                note(cfg, "stopped during snap sync; the datadir is still empty");
                return ExitCode::SUCCESS;
            }
            code @ (services::snapsync::NO_SOURCE_EXIT_CODE
            | services::snapsync::STALE_PINS_EXIT_CODE
            | services::snapsync::NO_PEER_EXIT_CODE) => {
                // one line with the reason, then its own status
                errid::report(&e.to_string());
                if code == services::snapsync::NO_PEER_EXIT_CODE {
                    eprintln!("xone: {}", services::snapsync::NO_PEER_ADVICE);
                }
                return ExitCode::from(code);
            }
            _ => return fail(format!("snap sync ended with status 1: {e}")),
        },
    };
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

#[cfg(all(feature = "dhat-heap", feature = "jemalloc"))]
compile_error!(
    "dhat-heap and jemalloc each set the global allocator; build dhat-heap with --no-default-features"
);

/// dhat heap profile. Only a `dhat-heap` build, which leaves jemalloc off.
#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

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

/// Starts child processes. In tests the start takes a shared hold on `SPAWNS`: a child holds a
/// copy of every open descriptor between its fork and its exec, flock locks included, so a test that
/// checks a datadir lock takes `no_spawns_during_test` to keep such copies out of its way.
pub(crate) trait GuardedSpawn {
    fn guarded_spawn(&mut self) -> std::io::Result<std::process::Child>;
    fn guarded_output(&mut self) -> std::io::Result<std::process::Output>;
    fn guarded_status(&mut self) -> std::io::Result<std::process::ExitStatus>;
}

impl GuardedSpawn for std::process::Command {
    fn guarded_spawn(&mut self) -> std::io::Result<std::process::Child> {
        #[cfg(test)]
        let _g = SPAWNS.read().unwrap_or_else(|e| e.into_inner());
        self.spawn()
    }
    fn guarded_output(&mut self) -> std::io::Result<std::process::Output> {
        #[cfg(test)]
        let _g = SPAWNS.read().unwrap_or_else(|e| e.into_inner());
        self.output()
    }
    fn guarded_status(&mut self) -> std::io::Result<std::process::ExitStatus> {
        #[cfg(test)]
        let _g = SPAWNS.read().unwrap_or_else(|e| e.into_inner());
        self.status()
    }
}

#[cfg(test)]
static SPAWNS: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Held by a test that checks a datadir flock: no child process starts while it is held.
#[cfg(test)]
pub(crate) fn no_spawns_during_test() -> std::sync::RwLockWriteGuard<'static, ()> {
    SPAWNS.write().unwrap_or_else(|e| e.into_inner())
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

    #[test]
    fn variables_read_outside_the_flag_table_are_not_unknown() {
        let names = [
            "XONE_LANG",
            "XONE_SNAPSHOT_ACCESS_KEY",
            "XONE_SNAPSHOT_SECRET_KEY",
            "XONE_SNAPSHOT_SESSION_TOKEN",
            "XONE_BLOCKTEST_DUMP",
        ];
        let u = flags::unknown_env(names.map(String::from));
        assert!(u.is_empty(), "{u:?}");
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
        // an ignored flag's variable is known (checkconfig accepts it) and warns like the flag
        assert!(flags::unknown_env(["XONE_SYNC_COMMIT_PER_RUN".to_owned()]).is_empty());
        assert_eq!(
            flags::ignored_env_warnings(["XONE_SYNC_COMMIT_PER_RUN".to_owned(), "PATH".to_owned()]),
            ["variable XONE_SYNC_COMMIT_PER_RUN is ignored; deprecated, it has no effect (the commit journal is gone); removal in a later release"]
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
        // XDC_ (canonical XDPoSChain) applies, beats GETH_, and loses to XONE_
        let mut c = Config::default();
        let w = flags::apply_env(
            &mut c,
            |_| false,
            env(&[
                ("XDC_MAXPEERS", "8"),
                ("GETH_MAXPEERS", "9"),
                ("XDC_HTTP_PORT", "9546"),
            ]),
        )
        .unwrap();
        assert_eq!((c.p2p.max_peers, c.http.port), (8, 9546));
        assert!(w.iter().all(|w| w.contains("XDC_")), "{w:?}");
        // a canonical flag outside the old GETH_ set (txpool.pricebump) reads XDC_ too
        let mut c = Config::default();
        flags::apply_env(&mut c, |_| false, env(&[("XDC_TXPOOL_PRICEBUMP", "15")])).unwrap();
        assert_eq!(c.txpool.price_bump, 15);
        let mut c = Config::default();
        flags::apply_env(
            &mut c,
            |_| false,
            env(&[
                ("XONE_MAXPEERS", "7"),
                ("XDC_MAXPEERS", "8"),
                ("GETH_MAXPEERS", "9"),
            ]),
        )
        .unwrap();
        assert_eq!(c.p2p.max_peers, 7);
        // a GETH_ value still applies and its warning says deprecated
        let mut c = Config::default();
        let w = flags::apply_env(&mut c, |_| false, env(&[("GETH_MAXPEERS", "9")])).unwrap();
        assert_eq!(c.p2p.max_peers, 9);
        assert!(w[0].contains("deprecated"), "{w:?}");
        // a bad XDC_ or GETH_ value warns and is ignored; a bad XONE_ value is an error
        let mut c = Config::default();
        let w = flags::apply_env(
            &mut c,
            |_| false,
            env(&[("XDC_MAXPEERS", "many"), ("GETH_HTTP_PORT", "x")]),
        )
        .unwrap();
        assert_eq!(c.p2p.max_peers, Config::default().p2p.max_peers);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w.iter().all(|w| w.starts_with("ignoring ")), "{w:?}");
        // eligibility is the explicit field, not the Source text
        let mut x = *flags::FLAGS.iter().find(|x| x.name == "maxpeers").unwrap();
        x.source = "edited text";
        assert_eq!(flags::xdc_env_name(&x).as_deref(), Some("XDC_MAXPEERS"));
        assert_eq!(flags::geth_env_name(&x).as_deref(), Some("GETH_MAXPEERS"));
        x.canonical = false;
        assert!(flags::xdc_env_name(&x).is_none() && flags::geth_env_name(&x).is_none());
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

    /// A top-level --datadir or --config before an early-dispatch subcommand is refused (it
    /// would read ./xone-data); the subcommand's own --datadir still works, and XONE_DATADIR is
    /// refused only when the subcommand takes a --datadir it was not given.
    #[test]
    fn early_subcommands_refuse_a_top_level_datadir_config_or_env() {
        let check = |argv: &[&str], env: bool| {
            let (args, _) = flags::normalise(argv.iter().map(OsString::from));
            let m = flags::command().try_get_matches_from(args).unwrap();
            early_ignored_flag(&m, |k| env && k == "XONE_DATADIR")
        };
        for sub in [
            &["db", "stats"][..],
            &["account", "list"],
            &["upgrade", "prepare", "--at", "1", "bin"], // its own --datadir has a default value
            &[
                "snapshot",
                "verify",
                "--in",
                "f",
                "--pins",
                "p",
                "--network",
                "apothem",
            ],
        ] {
            let with = |top: &[&'static str]| {
                let mut v = vec!["xone"];
                v.extend(top);
                v.extend(sub);
                v
            };
            let msg =
                check(&with(&["--datadir", "/x"]), false).unwrap_or_else(|| panic!("{sub:?}"));
            assert!(
                msg.starts_with(&format!("give --datadir after {}", sub[0])),
                "{msg}"
            );
            assert!(
                check(&with(&["--config", "/c.toml"]), false).is_some(),
                "{sub:?}"
            );
            // nothing set: nothing refused
            assert_eq!(check(&with(&[]), false), None, "{sub:?}");
        }
        // the subcommand's own --datadir works, also next to a top-level one
        assert_eq!(
            check(&["xone", "db", "stats", "--datadir", "/x"], true),
            None
        );
        assert_eq!(
            check(
                &["xone", "--datadir", "/y", "db", "stats", "--datadir", "/x"],
                false
            ),
            None
        );
        assert_eq!(
            check(
                &[
                    "xone",
                    "upgrade",
                    "prepare",
                    "--at",
                    "1",
                    "bin",
                    "--datadir",
                    "/x"
                ],
                true
            ),
            None
        );
        // ambient XONE_DATADIR: refused for a command that takes --datadir, not for one that does not
        assert!(check(&["xone", "db", "stats"], true).is_some());
        assert_eq!(check(&["xone", "wait-ready"], true), None);
        // ... nor when the run was given its own endpoint or socket (`exit` also needs a pid source)
        for argv in [
            &["xone", "exit", "--ipcpath", "/p", "--pid", "1"][..],
            &[
                "xone",
                "exit",
                "--ipcpath",
                "/p",
                "--pidfile",
                "/run/xone.pid",
            ],
            &["xone", "attach", "--rpc", "http://127.0.0.1:1"],
            &["xone", "attach", "/p/xone.ipc"],
        ] {
            assert_eq!(check(argv, true), None, "{argv:?}");
        }
        // the systemd ExecStop shape: a pid source does not stand in for the socket, which would be
        // ./xone-data/xone.ipc; and a socket alone leaves the pid file at <datadir>/xone.pid
        for argv in [
            &[
                "xone",
                "exit",
                "--wait-for-restart-window",
                "--pidfile",
                "/run/xone.pid",
            ][..],
            &["xone", "exit", "--pid", "1"],
            &["xone", "exit", "--ipcpath", "/p"],
        ] {
            assert_eq!(
                check(argv, true).as_deref(),
                Some("give --datadir after exit: `xone exit` ignores XONE_DATADIR before the subcommand"),
                "{argv:?}"
            );
        }
        // a node start is not an early subcommand
        assert_eq!(
            check(&["xone", "--datadir", "/x", "checkconfig"], true),
            None
        );
    }

    /// "Takes a --datadir" comes from the command definition, so a debug build checks what a
    /// release build does: `ArgMatches::try_contains_id` accepts any id in a release build.
    #[test]
    fn early_subcommand_arguments_are_read_from_the_definition() {
        let root = flags::command();
        let sub = |path: &[&str]| {
            path.iter().fold(&root, |c, n| {
                c.find_subcommand(n).unwrap_or_else(|| panic!("{path:?}"))
            })
        };
        for (path, id, want) in [
            (&["wait-ready"][..], "datadir", false),
            (&["wait-ready"], "pid", false),
            (&["attach"], "datadir", true),
            (&["db", "stats"], "datadir", true),
            (&["upgrade", "prepare"], "datadir", true),
            (&["exit"], "pid", true),
            (&["exit"], "pidfile", true),
            (&["exit"], "ipcpath", true),
            (&["attach"], "rpc", true),
        ] {
            assert_eq!(defines_arg(sub(path), id), want, "{path:?} {id}");
        }
    }

    fn parse_cli(argv: &[&str]) -> Result<(Config, Vec<String>, Vec<String>), String> {
        let (args, dep) = flags::normalise(argv.iter().map(OsString::from));
        let m = flags::command()
            .try_get_matches_from(args.clone())
            .map_err(|e| e.to_string())?;
        let mut cfg = Config::default();
        for x in flags::FLAGS
            .iter()
            .filter(|x| !matches!(x.name, "config" | "version"))
        {
            if m.value_source(x.name) == Some(ValueSource::CommandLine) {
                if let Some(v) = m.get_one::<String>(x.name) {
                    cfg.set(x.name, v).map_err(|e| format!("{}: {e}", x.name))?;
                }
            }
        }
        let ignored = flags::ignored_warnings(&m, args)?;
        Ok((cfg, dep, ignored))
    }

    fn config_from_cli(args: &[&str]) -> Config {
        let (cfg, _, _) = parse_cli(args).unwrap_or_else(|e| panic!("{e}"));
        cfg
    }

    #[test]
    fn tls_policy_options_accept_named_modes_and_reject_old_flags() {
        for flag in ["--rpc.tls.policy", "--signer.tls.policy"] {
            for name in ["compatible", "tls13", "pq-only", "mlkem1024"] {
                assert!(parse_cli(&["xone", flag, name, "dumpconfig"]).is_ok());
            }
            let error = parse_cli(&["xone", flag, "unknown", "dumpconfig"])
                .expect_err("invalid TLS policy");
            assert!(error.contains("expected compatible, tls13, pq-only or mlkem1024"));
        }
        assert!(parse_cli(&[
            "xone",
            "--rpc.tls.policy=pq-only",
            "--rpc.tls.min-version",
            "1.3",
            "dumpconfig",
        ])
        .is_err());
    }

    /// `--builder.max-blobs` and its geth spelling `--miner.maxblobs` set the per-payload blob
    /// cap; unset leaves the fork's maximum.
    #[test]
    fn builder_max_blobs_flag_sets_the_payload_blob_cap() {
        let c = config_from_cli(&["xone", "--builder.max-blobs", "3", "dumpconfig"]);
        assert_eq!(c.mining.builder_max_blobs, Some(3));
        let c = config_from_cli(&["xone", "--miner.maxblobs=0", "dumpconfig"]);
        assert_eq!(c.mining.builder_max_blobs, Some(0));
        let c = config_from_cli(&["xone", "dumpconfig"]);
        assert_eq!(c.mining.builder_max_blobs, None);
        assert!(parse_cli(&["xone", "--builder.max-blobs", "-1", "dumpconfig"]).is_err());
        assert!(parse_cli(&["xone", "--builder.max-blobs", "many", "dumpconfig"]).is_err());
    }

    /// `--maxpendpeers` is a start flag, also as the geth-XDC env `XDC_MAXPENDPEERS`.
    #[test]
    fn maxpendpeers_flag_sets_the_inbound_handshake_pool() {
        let c = config_from_cli(&["xone", "--maxpendpeers", "128", "dumpconfig"]);
        assert_eq!(c.p2p.max_pending_peers, 128);
        let c = config_from_cli(&["xone", "dumpconfig"]);
        assert_eq!(c.p2p.max_pending_peers, 64);
        assert!(parse_cli(&["xone", "--maxpendpeers", "many", "dumpconfig"]).is_err());
        let x = *flags::FLAGS
            .iter()
            .find(|x| x.name == "maxpendpeers")
            .unwrap();
        assert_eq!(flags::xdc_env_name(&x).as_deref(), Some("XDC_MAXPENDPEERS"));
    }

    #[test]
    fn each_geth_xdc_flag_spelling_maps_to_its_primary() {
        let mut seen = std::collections::HashSet::new();
        for f in flags::FLAGS {
            assert!(seen.insert(f.name), "{} used twice", f.name);
            for a in f.aliases.iter().chain(f.deprecated) {
                assert!(seen.insert(*a), "{a} used twice");
            }
        }
        for s in flags::GETH_SPELLINGS {
            assert!(
                flags::FLAGS.iter().any(|f| f.name == s.name),
                "{} is not a primary flag",
                s.name
            );
            assert!(
                !s.aliases.is_empty() || !s.deprecated.is_empty(),
                "{} has no extra spellings",
                s.name
            );
            for a in s.aliases.iter().chain(s.deprecated) {
                assert!(seen.insert(*a), "{a} used twice");
                let f = flags::lookup_flag(a).unwrap_or_else(|| panic!("{a}"));
                assert_eq!(f.name, s.name, "{a}");
            }
        }
        for x in flags::IGNORED_FLAGS {
            assert!(seen.insert(x.name), "{} used twice", x.name);
            for a in x.aliases {
                assert!(seen.insert(*a), "{a} used twice");
                assert_eq!(
                    flags::lookup_ignored(a).map(|f| f.name),
                    Some(x.name),
                    "{a}"
                );
            }
        }
        // a hyphenated spelling and the primary name accept the same value
        for s in flags::GETH_SPELLINGS {
            let f = flags::FLAGS.iter().find(|f| f.name == s.name).unwrap();
            for a in s.aliases.iter().chain(s.deprecated) {
                let (via_alias, via_primary) = if f.value.is_some() {
                    (
                        config_from_cli(&["xone", &format!("--{a}"), f.example, "dumpconfig"]),
                        config_from_cli(&[
                            "xone",
                            &format!("--{}", s.name),
                            f.example,
                            "dumpconfig",
                        ]),
                    )
                } else {
                    (
                        config_from_cli(&["xone", &format!("--{a}"), "dumpconfig"]),
                        config_from_cli(&["xone", &format!("--{}", s.name), "dumpconfig"]),
                    )
                };
                assert_eq!(via_alias, via_primary, "{a} -> {}", s.name);
            }
        }
    }

    /// The hyphenated launch line of XinFinOrg/XDPoSChain `cicd/local/start.sh`
    /// at 03a7b9f (LGPL; names and layout cited, not copied), with placeholder
    /// values, including `--miner-gasprice` (maps to `--txpool.pricelimit`)
    /// and `--debugdatadir` (accepted and ignored).
    #[test]
    fn a_hyphenated_stock_launch_line_matches_the_primary_names() {
        let hyphen = [
            "xone",
            "--gcmode",
            "archive",
            "--syncmode",
            "full",
            "--ethstats",
            "node:secret@127.0.0.1:3000",
            "--nat",
            "extip:127.0.0.1",
            "--bootnodes",
            "enode://abcd@127.0.0.1:30303",
            "--datadir",
            "/tmp/xone-stock-flags",
            "--port",
            "30303",
            "--http",
            "--http-corsdomain",
            "*",
            "--http-addr",
            "0.0.0.0",
            "--http-port",
            "8545",
            "--http-api",
            "db,eth,net,txpool,web3,XDPoS",
            "--http-vhosts",
            "*",
            "--unlock",
            "0x0000000000000000000000000000000000000001",
            "--password",
            "/tmp/xone-stock-flags.pwd",
            "--mine",
            "--miner-gasprice",
            "1",
            "--miner-gaslimit",
            "50000000",
            "--verbosity",
            "3",
            "--debugdatadir",
            "/tmp/xone-stock-flags/debug",
            "--store-reward",
            "--ws",
            "--ws-addr=0.0.0.0",
            "--ws-port",
            "8555",
            "--ws-origins",
            "*",
        ];
        let primary = [
            "xone",
            "--gcmode",
            "archive",
            "--syncmode",
            "full",
            "--ethstats",
            "node:secret@127.0.0.1:3000",
            "--nat",
            "extip:127.0.0.1",
            "--bootnodes",
            "enode://abcd@127.0.0.1:30303",
            "--datadir",
            "/tmp/xone-stock-flags",
            "--port",
            "30303",
            "--http",
            "--http.corsdomain",
            "*",
            "--http.addr",
            "0.0.0.0",
            "--http.port",
            "8545",
            "--http.api",
            "db,eth,net,txpool,web3,XDPoS",
            "--http.vhosts",
            "*",
            "--unlock",
            "0x0000000000000000000000000000000000000001",
            "--password",
            "/tmp/xone-stock-flags.pwd",
            "--mine",
            "--txpool.pricelimit",
            "1",
            "--miner.gaslimit",
            "50000000",
            "--verbosity",
            "3",
            "--debugdatadir",
            "/tmp/xone-stock-flags/debug",
            "--store-reward",
            "--ws",
            "--ws.addr=0.0.0.0",
            "--ws.port",
            "8555",
            "--ws.origins",
            "*",
        ];
        let (cfg_h, _, ign_h) = parse_cli(&hyphen).expect("hyphenated line");
        let (cfg_p, _, ign_p) = parse_cli(&primary).expect("primary line");
        assert_eq!(cfg_h, cfg_p);
        assert_eq!(cfg_h.txpool.price_limit, 1);
        assert_eq!(ign_h, ["flag --debugdatadir is ignored"]);
        assert_eq!(ign_h, ign_p);
        // a compact legacy spelling of the same launch line also resolves
        let (args, warns) = flags::normalise(
            [
                "xone",
                "--http",
                "--rpcapi",
                "eth,net",
                "--wsport",
                "8555",
                "--targetgaslimit",
                "50000000",
            ]
            .iter()
            .map(OsString::from),
        );
        let _ = args;
        assert!(
            warns
                .iter()
                .any(|w| w.contains("rpcapi") && w.contains("http.api")),
            "{warns:?}"
        );
        assert!(
            warns
                .iter()
                .any(|w| w.contains("wsport") && w.contains("ws.port")),
            "{warns:?}"
        );
        assert!(
            warns
                .iter()
                .any(|w| w.contains("targetgaslimit") && w.contains("miner.gaslimit")),
            "{warns:?}"
        );
        for flag in ["--usb", "--no-such-flag"] {
            assert!(
                flags::command()
                    .try_get_matches_from(["xone", flag])
                    .is_err(),
                "{flag} must stay unknown"
            );
        }
        // a refused geth-XDC flag names its reason; any other unknown flag keeps clap's text
        let reason = |argv: &[&str]| {
            let e = flags::command().try_get_matches_from(argv).err()?;
            flags::unsupported_geth_xdc(&e)
        };
        let usb = reason(&["xone", "--usb"]).unwrap_or_default();
        assert!(
            usb.starts_with("--usb ") && usb.contains("no local USB wallet"),
            "{usb}"
        );
        let alias = reason(&["xone", "--rpcidletimeout=5s"]).unwrap_or_default();
        assert!(
            alias.starts_with("--rpcidletimeout ") && alias.contains("no equivalent"),
            "{alias}"
        );
        assert_eq!(reason(&["xone", "--no-such-flag"]), None);
        assert_eq!(
            reason(&["xone", "--http-port", "x", "--http-port", "y"]),
            None
        );
    }

    /// The refused geth-XDC flags in code are the second table of the migration guide, row
    /// for row, and none of them is an xone flag.
    #[test]
    fn the_unsupported_geth_xdc_table_matches_the_migration_guide() {
        let doc = include_str!("../../../docs/ops/migrate-from-geth-xdc.md");
        let rows: Vec<(String, Vec<String>, String)> = doc
            .lines()
            .skip_while(|l| *l != "| geth-XDC | aliases and legacy | reason |")
            .skip(2)
            .take_while(|l| l.starts_with('|'))
            .map(|l| {
                let c: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
                let flag = |f: &str| f.trim_matches('`').trim_start_matches('-').to_owned();
                let aliases = c[1]
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(flag)
                    .collect();
                (flag(c[0]), aliases, c[2].to_owned())
            })
            .collect();
        let code: Vec<(String, Vec<String>, String)> = flags::UNSUPPORTED_GETH_XDC
            .iter()
            .map(|(n, a, r)| {
                let aliases = a.iter().map(|x| (*x).to_owned()).collect();
                ((*n).to_owned(), aliases, (*r).to_owned())
            })
            .collect();
        assert_eq!(code, rows);
        for (n, _, _) in flags::UNSUPPORTED_GETH_XDC {
            let flag = format!("--{n}");
            assert!(
                flags::command()
                    .try_get_matches_from(["xone", flag.as_str()])
                    .is_err(),
                "{flag} is an xone flag but listed as unsupported"
            );
        }
    }

    /// Full launch line of XinFinOrg/XinFin-Node `mainnet/start-node.sh`
    /// (names and layout cited, not copied), with RPC, WebSocket and the fast
    /// pivot flags present, and placeholder values.
    #[test]
    fn a_mainnet_stock_launch_line_parses_with_ignored_flag_warnings() {
        let args = [
            "xone",
            "--ethstats",
            "node:secret@127.0.0.1:3000",
            "--bootnodes",
            "enode://abcd@127.0.0.1:30303",
            "--syncmode",
            "fast",
            "--gcmode",
            "archive",
            "--datadir",
            "/tmp/xone-stock-flags",
            "--XDCx.datadir",
            "/tmp/xone-stock-flags/XDCx",
            "--networkid",
            "50",
            "--port",
            "30303",
            "--unlock",
            "0x0000000000000000000000000000000000000001",
            "--password",
            "/tmp/xone-stock-flags.pwd",
            "--mine",
            "--gasprice",
            "1",
            "--targetgaslimit",
            "420000000",
            "--verbosity",
            "2",
            "--store-reward",
            "--nat",
            "extip:127.0.0.1",
            "--fastsyncpivotnumber",
            "1",
            "--fastsyncpivothash",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "--fastsyncpivotroot",
            "0x0000000000000000000000000000000000000000000000000000000000000002",
            "--http",
            "--http-addr",
            "0.0.0.0",
            "--http-port",
            "8545",
            "--http-api",
            "eth,net,web3,txpool,XDPoS",
            "--http-corsdomain",
            "*",
            "--http-vhosts",
            "*",
            "--ws",
            "--ws-addr",
            "0.0.0.0",
            "--ws-port",
            "8546",
            "--ws-api",
            "eth,net,web3,txpool,XDPoS",
            "--ws-origins",
            "*",
        ];
        let (cfg, dep, ignored) = parse_cli(&args).expect("stock mainnet line");
        assert!(
            dep.iter()
                .any(|w| w.contains("gasprice") && w.contains("txpool.pricelimit")),
            "{dep:?}"
        );
        assert_eq!(
            ignored,
            [
                "flag --fastsyncpivothash is ignored; the pivot is chosen by snap sync",
                "flag --fastsyncpivotnumber is ignored; the pivot is chosen by snap sync",
                "flag --fastsyncpivotroot is ignored; the pivot is chosen by snap sync",
                "flag --XDCx.datadir is ignored",
            ]
        );
        assert_eq!(cfg.txpool.price_limit, 1);
        assert_eq!(cfg.mining.gas_limit, Some(420_000_000));
        assert_eq!(cfg.network_id, Some(50));
        assert!(cfg.http.enabled);
        assert!(cfg.ws.enabled);
        assert_eq!(cfg.sync.mode, xone_node::config::SyncMode::Snap);
    }

    /// Full launch line of XinFinOrg/XinFin-Node `testnet/start-apothem.sh`
    /// (names and layout cited, not copied), with RPC, WebSocket, the
    /// mismatch policy and the fast pivot flags present, and placeholder
    /// values.
    #[test]
    fn an_apothem_stock_launch_line_parses_with_ignored_flag_warnings() {
        let args = [
            "xone",
            "--ethstats",
            "node:secret@127.0.0.1:2000",
            "--bootnodes",
            "enode://abcd@127.0.0.1:30312",
            "--syncmode",
            "fast",
            "--gcmode",
            "archive",
            "--chain-config-mismatch-policy",
            "update-config-only",
            "--datadir",
            "/tmp/xone-stock-flags",
            "--XDCx.datadir",
            "/tmp/xone-stock-flags/XDCx",
            "--networkid",
            "51",
            "--port",
            "30312",
            "--unlock",
            "0x0000000000000000000000000000000000000001",
            "--password",
            "/tmp/xone-stock-flags.pwd",
            "--mine",
            "--gasprice",
            "1",
            "--targetgaslimit",
            "420000000",
            "--verbosity",
            "2",
            "--fastsyncpivotnumber",
            "1",
            "--fastsyncpivothash",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "--fastsyncpivotroot",
            "0x0000000000000000000000000000000000000000000000000000000000000002",
            "--http",
            "--http-addr",
            "0.0.0.0",
            "--http-port",
            "8545",
            "--http-api",
            "eth,net,web3,txpool,XDPoS",
            "--http-corsdomain",
            "*",
            "--http-vhosts",
            "*",
            "--ws",
            "--ws-addr",
            "0.0.0.0",
            "--ws-port",
            "8546",
            "--ws-api",
            "eth,net,web3,txpool,XDPoS",
            "--ws-origins",
            "*",
        ];
        let (cfg, dep, ignored) = parse_cli(&args).expect("stock apothem line");
        assert!(
            dep.iter()
                .any(|w| w.contains("gasprice") && w.contains("txpool.pricelimit")),
            "{dep:?}"
        );
        assert_eq!(
            ignored,
            [
                "flag --chain-config-mismatch-policy is ignored",
                "flag --fastsyncpivothash is ignored; the pivot is chosen by snap sync",
                "flag --fastsyncpivotnumber is ignored; the pivot is chosen by snap sync",
                "flag --fastsyncpivotroot is ignored; the pivot is chosen by snap sync",
                "flag --XDCx.datadir is ignored",
            ]
        );
        assert_eq!(cfg.txpool.price_limit, 1);
        assert_eq!(cfg.mining.gas_limit, Some(420_000_000));
        assert_eq!(cfg.network_id, Some(51));
        assert_eq!(cfg.p2p.port, 30312);
    }

    #[test]
    fn a_malformed_value_for_an_ignored_flag_is_refused() {
        let cases: &[(&[&str], &[&str])] = &[
            (
                &[
                    "xone",
                    "--fastsyncpivotnumber",
                    "not-a-number",
                    "dumpconfig",
                ],
                &["fastsyncpivotnumber", "not-a-number"],
            ),
            (
                &["xone", "--fastsyncpivotnumber", "0", "dumpconfig"],
                &["fastsyncpivotnumber", "greater than 0"],
            ),
            (
                &[
                    "xone",
                    "--chain-config-mismatch-policy",
                    "keep-going",
                    "dumpconfig",
                ],
                &["chain-config-mismatch-policy", "keep-going"],
            ),
            (
                &["xone", "--fastsyncpivothash", "0xab", "dumpconfig"],
                &["fastsyncpivothash", "0xab"],
            ),
            (
                &[
                    "xone",
                    "--fastsyncpivothash",
                    "0000000000000000000000000000000000000000000000000000000000000001",
                    "dumpconfig",
                ],
                &["fastsyncpivothash"],
            ),
            (
                &[
                    "xone",
                    "--fastsyncpivotroot",
                    "0xzzzz000000000000000000000000000000000000000000000000000000000000",
                    "dumpconfig",
                ],
                &["fastsyncpivotroot", "0xzzzz"],
            ),
        ];
        for (args, needles) in cases {
            let err = parse_cli(args).expect_err(&format!("{args:?}"));
            for n in *needles {
                assert!(err.contains(n), "{args:?} => {err}");
            }
        }
    }

    /// The commit journal is gone, so `--sync.commit-per-run` does nothing. The flag and the
    /// config key stay one release: both are accepted, the flag warns, the value is not kept as a flag.
    #[test]
    fn sync_commit_per_run_is_accepted_with_a_warning() {
        let (_, _, ignored) =
            parse_cli(&["xone", "--sync.commit-per-run", "dumpconfig"]).expect("accepted");
        assert_eq!(
            ignored,
            ["flag --sync.commit-per-run is ignored; deprecated, it has no effect (the commit journal is gone); removal in a later release"]
        );
        let mut cfg = Config::default();
        cfg.set("sync.commit-per-run", "true")
            .expect("key accepted");
        assert!(cfg.sync.commit_per_run);
    }

    /// The node-level `--datadir.staging` set a field nothing read. It shipped in v0.2.7 to
    /// v0.2.9, so a start script that still passes it is accepted with a warning and the value has
    /// no effect; `xone snapshot import --datadir.staging` is its own flag and works.
    #[test]
    fn node_level_datadir_staging_is_accepted_with_a_warning() {
        let (cfg, _, ignored) =
            parse_cli(&["xone", "--datadir.staging", "/s", "dumpconfig"]).expect("accepted");
        assert_eq!(
            ignored,
            ["flag --datadir.staging is ignored; deprecated, it has no effect; removal in a later release"]
        );
        assert_eq!(cfg, Config::default());
        let sub = flags::command().try_get_matches_from([
            "xone",
            "snapshot",
            "import",
            "--datadir.staging",
            "/s",
            "--datadir",
            "/d",
            "--in",
            "/x",
        ]);
        assert!(sub.is_ok(), "{sub:?}");
    }

    /// Geth-XDC's cache sizing, `--fdlimit` and `--nocompaction` do nothing here, so an
    /// unchanged geth-XDC start script keeps them: each is accepted, in any spelling, with one
    /// warning, and its value is still checked against the geth-XDC type.
    #[test]
    fn no_op_geth_xdc_flags_are_accepted_with_a_warning() {
        let (_, _, ignored) = parse_cli(&[
            "xone",
            "--cache-database",
            "17",
            "--cache.gc=34",
            "--cache-trie",
            "0x5",
            "-cache.blocklogs",
            "32",
            "--cache-prefetch",
            "--cache-preimages=false",
            "--fdlimit",
            "+4096",
            "--nocompaction",
            "dumpconfig",
        ])
        .expect("no-op geth-XDC flags");
        let caches = "xone sizes its caches with --cache and its own cache flags";
        assert_eq!(
            ignored,
            [
                format!("flag --cache.blocklogs is ignored; {caches}"),
                format!("flag --cache-database is ignored; {caches}"),
                format!("flag --cache.gc is ignored; {caches}"),
                format!("flag --cache-prefetch is ignored; {caches}"),
                format!("flag --cache-preimages is ignored; {caches}"),
                format!("flag --cache-trie is ignored; {caches}"),
                "flag --fdlimit is ignored; the open-file limit is raised to the hard limit at start"
                    .to_owned(),
                "flag --nocompaction is ignored".to_owned(),
            ]
        );
        let bad: &[(&[&str], &str)] = &[
            (&["xone", "--cache-gc", "lots", "dumpconfig"], "cache-gc"),
            (&["xone", "--fdlimit=--4", "dumpconfig"], "fdlimit"),
            (
                &["xone", "--fdlimit", "9223372036854775808", "dumpconfig"],
                "fdlimit",
            ),
            (
                &["xone", "--nocompaction=maybe", "dumpconfig"],
                "nocompaction",
            ),
        ];
        for (args, flag) in bad {
            let err = parse_cli(args).expect_err(&format!("{args:?}"));
            assert!(err.contains(flag), "{args:?} => {err}");
        }
        parse_cli(&["xone", "--fdlimit=-1", "dumpconfig"]).expect("geth IntFlag takes a sign");
    }

    #[test]
    fn an_xdc_prefixed_pivot_hash_is_accepted() {
        let hash = "xdc0000000000000000000000000000000000000000000000000000000000000001";
        let (_, _, ignored) = parse_cli(&["xone", "--fastsyncpivothash", hash, "dumpconfig"])
            .expect("xdc-prefixed hash");
        assert_eq!(
            ignored,
            ["flag --fastsyncpivothash is ignored; the pivot is chosen by snap sync"]
        );
    }

    #[test]
    fn a_stock_launch_line_with_http_and_ws_off_parses() {
        let (cfg, _, ignored) = parse_cli(&[
            "xone",
            "--datadir",
            "/tmp/xone-stock-flags",
            "--networkid",
            "50",
            "--http=false",
            "--ws=false",
            "dumpconfig",
        ])
        .expect("http and ws off");
        assert!(ignored.is_empty(), "{ignored:?}");
        assert!(!cfg.http.enabled);
        assert!(!cfg.ws.enabled);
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

    /// `docs/compat/geth-xdc-flags.md` lists every flag of geth-XDC's `cmd/utils/flags.go` at
    /// the pin. Each name and alias must be an xone flag, an ignored flag or a refused one, and the
    /// xone column is what the code does (an alias that maps apart from its name is named there).
    #[test]
    fn geth_xdc_flag_table_is_current() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/compat/geth-xdc-flags.md"
        );
        let doc = std::fs::read_to_string(path).unwrap();
        let resolve = |n: &str| -> Option<String> {
            if let Some(f) = flags::lookup_flag(n) {
                return Some(format!("`--{}`", f.name));
            }
            if let Some(x) = flags::lookup_ignored(n) {
                return Some(if x.note.is_empty() {
                    "ignored".to_owned()
                } else {
                    format!("ignored; {}", x.note)
                });
            }
            flags::UNSUPPORTED_GETH_XDC
                .iter()
                .find(|(m, a, _)| *m == n || a.contains(&n))
                .map(|(_, _, why)| format!("refused: {why}"))
        };
        let flag = |c: &str| c.trim_matches('`').trim_start_matches("--").to_owned();
        let (mut want, mut missing, mut rows) = (String::new(), Vec::new(), 0);
        for line in doc.lines() {
            if !line.starts_with("| `--") {
                want.push_str(line);
                want.push('\n');
                continue;
            }
            rows += 1;
            let c: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            let name = flag(c[0]);
            let mut got = resolve(&name).unwrap_or_else(|| {
                missing.push(name.clone());
                String::new()
            });
            // an alias that xone treats apart from its name (geth-XDC `--testnet` is refused, its
            // alias `--apothem` is xone's Apothem profile) is written after the name's mapping
            for a in c[1].split(',').map(str::trim).filter(|a| !a.is_empty()) {
                match resolve(&flag(a)) {
                    None => missing.push(format!("{} (alias of {name})", flag(a))),
                    Some(m) if m != got && !got.is_empty() => {
                        got = format!("{got}; {a} is {m}");
                    }
                    Some(_) => {}
                }
            }
            want.push_str(&format!("| {} | {} | {} | {got} |\n", c[0], c[1], c[2]));
        }
        assert!(rows > 100, "{rows} rows: the table is missing");
        assert!(
            missing.is_empty(),
            "geth-XDC flags with no mapping: {missing:?}"
        );
        if std::env::var_os("UPDATE_DOCS").is_some() {
            std::fs::write(path, &want).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            want,
            "run UPDATE_DOCS=1 cargo test -p xone --bin xone geth_xdc_flag_table"
        );
    }

    /// the verification forms say they use a temporary datadir that is removed.
    #[test]
    fn verify_only_and_export_input_state_their_datadir() {
        let pages = flags::command_pages();
        let page = |name: &str| {
            pages
                .iter()
                .find(|(p, _)| p.ends_with(name))
                .map(|(_, b)| b.clone())
                .unwrap_or_default()
        };
        for p in ["commands/xone-import.md", "commands/xone-export.md"] {
            let body = page(p);
            assert!(body.contains("temporary datadir"), "{p}: {body}");
            assert!(body.contains("removed afterwards"), "{p}: {body}");
            assert!(!body.contains("in memory"), "{p}: {body}");
        }
    }

    /// one committed page per subcommand, and no page for a command that is gone.
    #[test]
    #[cfg_attr(
        feature = "pq-profiles-lab",
        ignore = "the pages are generated for the default build; a lab build adds lab-only commands"
    )]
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

    /// every flag and subcommand is in each completion script and in the manual page; the output is
    /// deterministic (the release script generates both from the built binary).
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

    #[test]
    fn epoch_prover_flags_are_off_by_default_and_validated() {
        let c = config_from_cli(&["xone"]);
        assert!(!c.pq_epoch_prover.enabled);
        assert_eq!(c.pq_epoch_prover.threads, 1);
        assert_eq!(
            c.pq_epoch_prover.backend,
            xone_node::services::pq_epoch_prover::EpochProverBackendKind::None
        );
        assert!(validate_epoch_prover(&c).is_ok());
        let c = config_from_cli(&[
            "xone",
            "--pq.epoch-prover",
            "--pq.epoch-prover.threads",
            "4",
            "--pq.epoch-prover.backend",
            "option-b",
        ]);
        assert!(c.pq_epoch_prover.enabled);
        assert_eq!(c.pq_epoch_prover.threads, 4);
        assert_eq!(
            c.pq_epoch_prover.backend,
            xone_node::services::pq_epoch_prover::EpochProverBackendKind::OptionB
        );
        assert!(validate_epoch_prover(&c).is_ok());
        let mut cfg = config_from_cli(&["xone"]);
        for bad in ["0", "5"] {
            assert!(cfg.set("pq.epoch-prover.threads", bad).is_err(), "{bad}");
        }
        assert!(cfg.set("pq.epoch-prover.backend", "stub").is_err());
    }

    #[test]
    fn epoch_prover_startup_refuses_validator_and_missing_backend() {
        #[inline(never)]
        fn check_err(args: &[&str], needle: &str) {
            let cfg = Box::new(config_from_cli(args));
            let e = validate_epoch_prover(&cfg).expect_err(needle);
            assert!(e.contains(needle), "{e}");
        }
        #[inline(never)]
        fn check_ok(args: &[&str]) {
            let cfg = Box::new(config_from_cli(args));
            assert!(validate_epoch_prover(&cfg).is_ok());
        }
        check_err(&["xone", "--pq.epoch-prover"], "backend=none");
        check_ok(&[
            "xone",
            "--pq.epoch-prover",
            "--pq.epoch-prover.backend",
            "option-b",
        ]);
        check_err(
            &[
                "xone",
                "--pq.epoch-prover",
                "--pq.epoch-prover.backend",
                "external",
            ],
            "none is registered",
        );
        check_err(
            &[
                "xone",
                "--pq.epoch-prover",
                "--pq.epoch-prover.backend",
                "option-b",
                "--mine",
            ],
            "validator/masternode signer",
        );
        check_err(
            &[
                "xone",
                "--pq.epoch-prover",
                "--pq.epoch-prover.backend",
                "option-b",
                "--mine.shadow",
            ],
            "validator/masternode signer",
        );
        // a validator without the flag is unaffected
        check_ok(&["xone", "--mine"]);
    }
}
