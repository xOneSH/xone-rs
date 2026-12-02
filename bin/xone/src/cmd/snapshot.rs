//! `xone snapshot export|import`. The work is `xone_node::snapshot`; this reads the
//! flags, the clock and the pins file and prints what happened.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};

use clap::ArgMatches;
use xone_chainspec::Network;
use xone_node::snapshot::{
    export_datadir, import_datadir, list_datadir_paths, network_of, revert_created_paths, short,
    verify_snapshot,
};

use super::{fail, now};

const DAY: u64 = 86_400;

fn arg<'a>(m: &'a ArgMatches, k: &str) -> &'a str {
    m.get_one::<String>(k).map_or("", String::as_str)
}

fn num(m: &ArgMatches, k: &str, default: u64) -> Result<u64, String> {
    m.get_one::<String>(k).map_or(Ok(default), |v| {
        v.parse().map_err(|_| format!("--{k}: not a number"))
    })
}

fn network(m: &ArgMatches, datadir: &Path) -> Result<Network, String> {
    match m.get_one::<String>("network") {
        Some(n) => n.parse::<Network>().map_err(|e| e.to_string()),
        None => network_of(datadir),
    }
}

/// The config that selects the chain: `--genesis` (and `--chainspec`) for a private chain,
/// else the built-in network of `--network` or of the datadir's marker.
fn chain_cfg(m: &ArgMatches, datadir: &Path) -> Result<xone_node::Config, String> {
    let mut cfg = xone_node::Config {
        datadir: datadir.to_owned(),
        ..Default::default()
    };
    match m.get_one::<String>("genesis") {
        Some(g) => {
            cfg.override_genesis = Some(g.into());
            cfg.chainspec = m.get_one::<String>("chainspec").map(Into::into);
        }
        None => cfg.profile = xone_node::Profile::of(network(m, datadir)?),
    }
    Ok(cfg)
}

/// Local path, or a URL downloaded (with resume and checksum) into staging or the datadir.
fn resolve_one(raw: &str, s: &ArgMatches, dest_dir: &Path) -> Result<PathBuf, String> {
    if !xone_node::fetch::is_url(raw) {
        if s.contains_id("checksum") {
            // a local file may also be checked
            let sum = xone_node::fetch::Checksum::parse(arg(s, "checksum"))?;
            let got = xone_node::fetch::Checksum::of_path(Path::new(raw))?;
            if got != sum {
                return Err(format!(
                    "checksum mismatch: expected {}, got {}",
                    sum.hex(),
                    got.hex()
                ));
            }
        }
        return Ok(PathBuf::from(raw));
    }
    let sum = match s.get_one::<String>("checksum") {
        Some(c) => xone_node::fetch::Checksum::parse(c)?,
        None => return Err("--in URL requires --checksum sha256:<hex>".into()),
    };
    let dest = dest_dir.join("snapshot.fetch");
    let max = super::era::download_max_size(s, xone_node::fetch::Kind::Snapshot)?;
    xone_node::fetch::download_kind(raw, &dest, Some(&sum), max)?;
    Ok(dest)
}

fn resolve_input(s: &ArgMatches, dest_dir: &Path) -> Result<PathBuf, String> {
    if let Some(raw) = s.get_one::<String>("in") {
        match resolve_one(raw, s, dest_dir) {
            Ok(p) => return Ok(p),
            Err(e) => {
                if s.get_many::<String>("fallback-providers").is_none() {
                    return Err(e);
                }
                eprintln!("xone: --in failed ({e}); trying fallback providers");
            }
        }
    }
    if s.get_many::<String>("fallback-providers").is_none() {
        return Err("--in is required (or --fallback-providers / --seed)".into());
    }
    let policy = policy_from(s)?;
    let token = policy.token.clone();
    let sel = xone_node::checkpoint::select(&policy, |u| {
        xone_node::checkpoint::fetch_reply(u, token.as_deref())
    })
    .map_err(|e| e.to_string())?;
    let sum = xone_node::fetch::Checksum::parse(&sel.sha256)?;
    let dest = dest_dir.join("snapshot.fetch");
    let max = super::era::download_max_size(s, xone_node::fetch::Kind::Snapshot)?;
    xone_node::fetch::download_kind(&sel.snapshot_url, &dest, Some(&sum), max)?;
    eprintln!(
        "xone: selected checkpoint {} at block {} from {} ({} vote(s))",
        sel.hash, sel.number, sel.provider, sel.votes
    );
    Ok(dest)
}

fn policy_from(s: &ArgMatches) -> Result<xone_node::checkpoint::Policy, String> {
    let providers = s
        .get_many::<String>("fallback-providers")
        .map(|i| i.cloned().collect())
        .unwrap_or_default();
    let pin = s
        .get_one::<String>("checkpoint")
        .map(|h| xone_node::checkpoint::parse_hash(h).map_err(|e| e.to_string()))
        .transpose()?;
    let quorum = s
        .get_one::<String>("quorum")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| "--quorum: not a number".to_owned())
        })
        .transpose()?
        .unwrap_or(0);
    let token = match s.get_one::<String>("token-file") {
        Some(path) => {
            let t = xone_node::services::rpc::read_secret_text(
                "--token-file",
                std::path::Path::new(path),
            )?;
            Some(t.lines().next().unwrap_or("").trim().to_owned())
        }
        None => None,
    };
    Ok(xone_node::checkpoint::Policy {
        providers,
        pin,
        quorum,
        discover: s.get_flag("discover"),
        token,
    })
}

fn checkpoint_cmd(s: &ArgMatches) -> Result<(), String> {
    let policy = policy_from(s)?;
    let token = policy.token.clone();
    let sel = xone_node::checkpoint::select(&policy, |u| {
        xone_node::checkpoint::fetch_reply(u, token.as_deref())
    })
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&sel).map_err(|e| e.to_string())?
    );
    Ok(())
}

pub fn snapshot(m: &ArgMatches) -> ExitCode {
    let (name, s) =
        match m.subcommand() {
            Some(x) => x,
            None => return fail(
                "snapshot: export, export-genesis, import, verify, publish, serve or checkpoint",
            ),
        };
    if name == "checkpoint" {
        return match checkpoint_cmd(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        };
    }
    if name == "verify" {
        return match verify(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        };
    }
    if matches!(name, "manifest" | "fetch" | "seed") {
        let r = match name {
            "manifest" => manifest(s),
            "seed" => seed(s),
            _ => fetch_torrent(s),
        };
        return match r {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        };
    }
    if name == "publish" {
        return match publish(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        };
    }
    if name == "serve" {
        return match serve(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        };
    }
    let datadir = Path::new(arg(s, "datadir"));
    let run = || -> Result<(), String> {
        let cfg = chain_cfg(s, datadir)?;
        let t0 = Instant::now();
        match name {
            "export-genesis" => {
                let at = s
                    .get_one::<String>("at")
                    .map(|v| {
                        v.parse::<u64>()
                            .map_err(|_| "--at: not a number".to_owned())
                    })
                    .transpose()?;
                match xone_node::datadir::check_chain(&cfg).map_err(|e| e.to_string())? {
                    (_, true) => {}
                    (_, false) => return Err(format!("{}: no chain marker", datadir.display())),
                }
                let (_, spec, genesis) =
                    xone_node::datadir::resolve(&cfg).map_err(|e| e.to_string())?;
                let chain_id: u64 = s
                    .get_one::<String>("chain-id")
                    .ok_or("--chain-id is required")?
                    .parse()
                    .map_err(|_| "--chain-id: not a number".to_owned())?;
                let validators = xone_node::export_genesis::parse_validators(
                    s.get_one::<String>("validators")
                        .ok_or("--validators is required")?,
                )?;
                let period = s
                    .get_one::<String>("period")
                    .map(|v| {
                        v.parse::<u64>()
                            .map_err(|_| "--period: not a number".to_owned())
                    })
                    .transpose()?
                    .unwrap_or(spec.xdpos.period.max(1));
                let max_accounts = s
                    .get_one::<String>("max-accounts")
                    .map(|v| {
                        v.parse::<u64>()
                            .map_err(|_| "--max-accounts: not a number".to_owned())
                    })
                    .transpose()?
                    .unwrap_or(xone_node::export_genesis::DEFAULT_MAX_ACCOUNTS);
                let req = xone_node::export_genesis::Request {
                    chain_id,
                    validators,
                    period,
                    max_accounts,
                };
                let out = Path::new(arg(s, "out"));
                let forks_out = s
                    .get_one::<String>("forks-out")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        let mut p = out.to_path_buf();
                        p.set_extension("forks.json");
                        if out.extension().is_some() {
                            p = PathBuf::from(format!("{}.forks.json", out.display()));
                        }
                        p
                    });
                let doc =
                    xone_node::export_genesis::export_datadir(&spec, &genesis, datadir, at, &req)?;
                std::fs::write(out, &doc.genesis_json)
                    .map_err(|e| format!("{}: {e}", out.display()))?;
                std::fs::write(&forks_out, &doc.forks_json)
                    .map_err(|e| format!("{}: {e}", forks_out.display()))?;
                eprintln!(
                    "wrote {} accounts to {} (genesis root {}, hash {}) and {}",
                    doc.accounts,
                    out.display(),
                    doc.genesis_root,
                    doc.genesis_hash,
                    forks_out.display()
                );
            }
            "export" => {
                let at = s
                    .get_one::<String>("at")
                    .map(|v| {
                        v.parse::<u64>()
                            .map_err(|_| "--at: not a number".to_owned())
                    })
                    .transpose()?;
                // the datadir must already be this chain's: a wrong genesis or fork table is
                // refused before anything is read
                match xone_node::datadir::check_chain(&cfg).map_err(|e| e.to_string())? {
                    (_, true) => {}
                    (_, false) => return Err(format!("{}: no chain marker", datadir.display())),
                }
                let (_, spec, genesis) =
                    xone_node::datadir::resolve(&cfg).map_err(|e| e.to_string())?;
                let d = export_datadir(
                    &spec,
                    &genesis,
                    datadir,
                    Path::new(arg(s, "out")),
                    at,
                    now(),
                    num(s, "max-age", DAY)?,
                )?;
                println!(
                    "exported block {} {} root {}: {} accounts, {} slots, {} codes, {} headers, {} bodies, {} bytes in {:.1}s",
                    d.at,
                    short(d.hash),
                    short(d.state_root),
                    d.accounts,
                    d.slots,
                    d.codes,
                    d.headers,
                    d.bodies,
                    d.bytes,
                    t0.elapsed().as_secs_f64()
                );
            }
            _ => {
                // the datadir marker, so that a datadir of another chain is refused
                let marker = datadir.join(xone_node::datadir::MARKER);
                let fresh = !marker.exists();
                let pins = s.get_one::<String>("pins").map(Path::new);
                let seeds: Vec<String> = s
                    .get_many::<String>("seed")
                    .map(|i| i.cloned().collect())
                    .unwrap_or_default();
                // a failed --seed into a fresh datadir must not leave the marker or db files it
                // created; snapshot the tree before prepare_chain writes anything
                let before = if fresh && !seeds.is_empty() {
                    Some(list_datadir_paths(datadir))
                } else {
                    None
                };
                let revert = |e: String| -> String {
                    if let Some(before) = &before {
                        revert_created_paths(datadir, before);
                    }
                    e
                };
                let (_, spec, _) =
                    xone_node::datadir::prepare_chain(&cfg).map_err(|e| revert(e.to_string()))?;
                if !seeds.is_empty() {
                    let pins_path = pins.ok_or_else(|| {
                        revert(
                            "--seed requires --pins so the manifest can be checked against the pins"
                                .to_owned(),
                        )
                    })?;
                    let text = std::fs::read_to_string(pins_path)
                        .map_err(|e| revert(format!("{}: {e}", pins_path.display())))?;
                    let pin_list = xone_sync::bootstrap::manifest::parse_pins(&text)
                        .map_err(|e| revert(format!("--pins: {e}")))?;
                    let chunk_pins = xone_node::history_seed::parse_chunk_pins(&text)
                        .map_err(|e| revert(format!("--pins: {e}")))?;
                    // seeding writes into the datadir before the import: a datadir that already
                    // holds a chain is refused first
                    xone_node::snapshot::ensure_empty_datadir(datadir)
                        .map_err(|e| revert(e.to_string()))?;
                    let tree = xone_db::segments::static_root_of(&datadir.join("xone"))
                        .map_err(|e| revert(e.to_string()))?;
                    std::fs::create_dir_all(&tree)
                        .map_err(|e| revert(format!("{}: {e}", tree.display())))?;
                    let man = xone_node::history_seed::fetch_from_seeds(
                        &seeds,
                        &pin_list,
                        &chunk_pins,
                        &tree,
                    )
                    .map_err(|e| revert(e.to_string()))?;
                    println!(
                        "seeded {} closed XSEG chunks into {}",
                        man.chunks.len(),
                        tree.display()
                    );
                    if s.get_one::<String>("in").is_none() {
                        return Ok(());
                    }
                }
                let pins = s.get_one::<String>("pins").map(Path::new);
                let staging = s
                    .get_one::<String>("staging")
                    .or_else(|| s.get_one::<String>("datadir.staging"));
                let fetch_dir = staging
                    .map(PathBuf::from)
                    .unwrap_or_else(|| datadir.join("xone"));
                let input = resolve_input(s, &fetch_dir)?;
                let d = import_datadir(
                    &spec,
                    datadir,
                    &input,
                    pins,
                    now(),
                    num(s, "max-age-cap", 7 * DAY)?,
                    staging.map(Path::new),
                )
                .map_err(|e| {
                    // a refused import leaves no chain marker it wrote; the staging prefix of an
                    // interrupted one stays for the next run
                    if fresh {
                        let _ = std::fs::remove_file(&marker);
                    }
                    e.to_string()
                })?;
                let st = &d.stats;
                println!(
                    "imported block {} {} root {}: {} accounts, {} slots, {} codes, {} headers, {} bodies, {} chunks, {} bytes in {:.1}s{}",
                    d.anchor.number,
                    short(d.anchor.hash),
                    short(d.anchor.state_root),
                    st.accounts,
                    st.slots,
                    st.codes,
                    st.headers,
                    st.bodies,
                    st.chunks,
                    st.bytes,
                    t0.elapsed().as_secs_f64(),
                    st.resumed_from
                        .map_or(String::new(), |b| format!(" (resumed from byte {b})")),
                );
            }
        }
        Ok(())
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

/// `snapshot verify`: no datadir, no install; the staging copy goes to `--staging` or the system
/// temporary directory.
fn verify(s: &ArgMatches) -> Result<(), String> {
    let net = arg(s, "network")
        .parse::<Network>()
        .map_err(|e| e.to_string())?;
    let staging = s
        .get_one::<String>("staging")
        .map_or_else(std::env::temp_dir, Into::into);
    let t0 = Instant::now();
    let input = resolve_input(s, &staging)?;
    let d = verify_snapshot(
        &net.spec(),
        &input,
        Path::new(arg(s, "pins")),
        &staging,
        now(),
        num(s, "max-age-cap", 7 * DAY)?,
    )
    .map_err(|e| e.to_string())?;
    let st = &d.stats;
    println!(
        "verified block {} {} root {}: {} accounts, {} slots, {} codes, {} headers, {} bodies, {} chunks, {} bytes in {:.1}s; nothing installed",
        d.anchor.number,
        short(d.anchor.hash),
        short(d.anchor.state_root),
        st.accounts,
        st.slots,
        st.codes,
        st.headers,
        st.bodies,
        st.chunks,
        st.bytes,
        t0.elapsed().as_secs_f64(),
    );
    Ok(())
}

fn manifest(s: &ArgMatches) -> Result<(), String> {
    use xone_node::torrent;
    let urls: Vec<String> = s.get_many::<String>("url").unwrap().cloned().collect();
    let piece = num(s, "piece-len", torrent::DEFAULT_PIECE)?;
    let raw = torrent::make(Path::new(arg(s, "in")), piece, &urls)?;
    std::fs::write(arg(s, "out"), &raw).map_err(|e| format!("{}: {e}", arg(s, "out")))?;
    let t = torrent::Torrent::parse(&raw)?;
    println!(
        "wrote {}: {} bytes in {} pieces, info-hash {}, {} web seed(s)",
        arg(s, "out"),
        t.length,
        t.pieces.len(),
        t.info_hash_hex(),
        t.webseeds.len()
    );
    Ok(())
}

/// `xone snapshot seed`: serve a verified file until the process is stopped.
fn seed(s: &ArgMatches) -> Result<(), String> {
    use xone_node::torrent;
    let raw =
        std::fs::read(arg(s, "torrent")).map_err(|e| format!("{}: {e}", arg(s, "torrent")))?;
    let t = torrent::Torrent::parse(&raw)?;
    let l = std::net::TcpListener::bind(arg(s, "listen"))
        .map_err(|e| format!("{}: {e}", arg(s, "listen")))?;
    let d = torrent::SeedCfg::default();
    let cfg = torrent::SeedCfg {
        max_conns: num(s, "max-conns", d.max_conns as u64)? as usize,
        unchoke: num(s, "unchoke", d.unchoke as u64)? as usize,
        peer_bps: num(s, "peer-rate", d.peer_bps)?,
        total_bps: num(s, "total-rate", d.total_bps)?,
        announce: s.get_one::<String>("announce-staging").map(PathBuf::from),
        ..d
    };
    torrent::verify_file(&t, Path::new(arg(s, "file")))?;
    eprintln!(
        "xone: seeding {} (info-hash {}) on {}",
        arg(s, "file"),
        t.info_hash_hex(),
        l.local_addr().map_err(|e| e.to_string())?
    );
    torrent::seed(
        &t,
        Path::new(arg(s, "file")),
        &l,
        &cfg,
        &std::sync::atomic::AtomicBool::new(false),
    )
}

/// `--torrent` file or URL, the file downloaded from its web seeds and tracker peers, then `verify_snapshot` on it.
fn fetch_torrent(s: &ArgMatches) -> Result<(), String> {
    use xone_node::torrent;
    let net = arg(s, "network")
        .parse::<Network>()
        .map_err(|e| e.to_string())?;
    let out = Path::new(arg(s, "out"));
    let staging = s
        .get_one::<String>("staging")
        .map_or_else(std::env::temp_dir, Into::into);
    let raw_arg = arg(s, "torrent");
    let raw = if xone_node::fetch::is_url(raw_arg) {
        let f = staging.join("snapshot.torrent");
        let cap = xone_node::fetch::Kind::Listing.default_max();
        xone_node::fetch::download_max(raw_arg, &f, None, cap)?;
        std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))?
    } else {
        std::fs::read(raw_arg).map_err(|e| format!("{raw_arg}: {e}"))?
    };
    let t = torrent::Torrent::parse(&raw)?;
    if let Some(h) = s.get_one::<String>("info-hash") {
        torrent::check_info_hash(&t, h)?;
    }
    let max = super::era::download_max_size(s, xone_node::fetch::Kind::Snapshot)?;
    let t0 = Instant::now();
    let id = torrent::peer_id();
    let peers = torrent::tracker_peers(&t, &staging, &id);
    let banned = torrent::download_ex(&t, out, max, &xone_node::fetch::fetch_range, &peers, &id)?;
    if !banned.is_empty() {
        eprintln!(
            "xone: banned {} peer(s) that sent a bad piece: {banned:?}",
            banned.len()
        );
    }
    eprintln!(
        "xone: fetched {} bytes, info-hash {}; verifying",
        t.length,
        t.info_hash_hex()
    );
    let d = verify_snapshot(
        &net.spec(),
        out,
        Path::new(arg(s, "pins")),
        &staging,
        now(),
        num(s, "max-age-cap", 7 * DAY)?,
    )
    .map_err(|e| {
        // the file passed its piece hashes but not the snapshot's own checks
        let _ = std::fs::remove_file(out);
        format!("{e}; the fetched file was removed")
    })?;
    println!(
        "fetched and verified block {} {} in {:.1}s into {}; nothing installed",
        d.anchor.number,
        short(d.anchor.hash),
        t0.elapsed().as_secs_f64(),
        out.display()
    );
    Ok(())
}

fn publish(s: &ArgMatches) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    use xone_node::publish::{self, Creds, StoreCfg, DEFAULT_PART_BYTES};

    let datadir = Path::new(arg(s, "datadir"));
    let cfg = chain_cfg(s, datadir)?;
    match xone_node::datadir::check_chain(&cfg).map_err(|e| e.to_string())? {
        (_, true) => {}
        (_, false) => return Err(format!("{}: no chain marker", datadir.display())),
    }
    let (_, spec, genesis) = xone_node::datadir::resolve(&cfg).map_err(|e| e.to_string())?;
    let at = s
        .get_one::<String>("at")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "--at: not a number".to_owned())
        })
        .transpose()?;
    let creds = match s.get_one::<String>("credentials-file") {
        Some(p) => Creds::from_file(Path::new(p))?,
        None => Creds::from_env()?,
    };
    let part_bytes = match s.get_one::<String>("part-bytes") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| "--part-bytes: not a number".to_owned())?,
        None => DEFAULT_PART_BYTES,
    };
    publish::check_part_bytes(part_bytes)?;
    let store = StoreCfg {
        endpoint: arg(s, "endpoint").to_owned(),
        bucket: arg(s, "bucket").to_owned(),
        prefix: arg(s, "prefix").to_owned(),
        region: s
            .get_one::<String>("region")
            .map_or_else(|| "us-east-1".to_owned(), Clone::clone),
        path_style: true,
        part_bytes,
        creds,
        allow_insecure_http: s.get_flag("allow-insecure-http"),
    };
    let cancel = publish::cancel_flag();
    let t0 = Instant::now();
    let p = publish::publish_datadir(
        &spec,
        &genesis,
        datadir,
        at,
        now(),
        num(s, "max-age", DAY)?,
        &store,
        &cancel,
    )?;
    if cancel.load(Ordering::Relaxed) {
        return Err("publish cancelled".into());
    }
    let d = &p.exported;
    println!(
        "published block {} {} root {} ({} bytes, digest {}, url {}) in {:.1}s; import with --in <url> --checksum <digest> --pins <file> (do not trust the latest pointer alone)",
        d.at,
        short(d.hash),
        short(d.state_root),
        d.bytes,
        p.catalog.archive.digest,
        p.archive_url,
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}

fn serve(s: &ArgMatches) -> Result<(), String> {
    let input = PathBuf::from(arg(s, "in"));
    let listen = arg(s, "listen").to_owned();
    let token = xone_node::services::rpc::read_secret_text(
        "--token-file",
        std::path::Path::new(arg(s, "token-file")),
    )?;
    if token.is_empty() {
        return Err("--token-file is empty".into());
    }
    let chain_id: u64 = arg(s, "chain-id")
        .parse()
        .map_err(|_| "--chain-id: not a number".to_owned())?;
    let anchor = arg(s, "anchor");
    let (n, h) = anchor
        .split_once('=')
        .ok_or("--anchor: expected <number>=<0x hash>")?;
    let number: u64 = n
        .trim()
        .parse()
        .map_err(|_| "--anchor: number".to_owned())?;
    let hash = xone_node::snapshot_serve::parse_hash(h.trim()).ok_or("--anchor: not a 0x hash")?;
    let state_root = xone_node::snapshot_serve::parse_hash(arg(s, "state-root"))
        .ok_or("--state-root: not a 0x hash")?;
    let mut pins = Vec::new();
    if let Some(pf) = s.get_one::<String>("pins") {
        pins = xone_node::snapshot_serve::parse_pins_file(
            &std::fs::read_to_string(pf).map_err(|e| format!("--pins: {e}"))?,
        )
        .map_err(|e| e.to_string())?;
    }
    if !pins.iter().any(|p| p.number == number && p.hash == hash) {
        pins.insert(0, xone_node::snapshot_serve::Pin { number, hash });
    }
    let max = s
        .get_one::<String>("max")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| "--max: not a number".to_owned())
        })
        .transpose()?
        .unwrap_or(xone_node::snapshot_serve::DEFAULT_MAX_CONCURRENT);
    let mut srv = xone_node::snapshot_serve::SnapshotServe::from_parts(
        input, chain_id, number, hash, state_root, pins, token, listen, max,
    )
    .map_err(|e| e.to_string())?;
    use xone_node::lifecycle::Service;
    srv.start().map_err(|e| e.to_string())?;
    // stay until SIGINT; the node process uses the same service when --snapshot.serve is set
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
