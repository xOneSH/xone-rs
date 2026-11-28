//! `xone import-era <dir|url>`, `xone download-era <url> <dir>` (#2302), `xone export-era --from --to <dir>`,
//! `xone import-erae <dir> [--remote-url]`, `xone download-erae <url> <dir>` (#2382),
//! `xone export-erae --from --to <dir>` (#2377) and `xone init-state` (#1509):
//! era1 and EraE history archives, Ethereum networks only. Import verifies every file and then
//! sends each block through `Core::import_run`, the follower's validation and durable commit.

use std::{fs, path::Path, process::ExitCode};

use clap::ArgMatches;
use xone_node::era_history;

use super::fail;

fn ethereum_core(
    cfg: &xone_node::Config,
    bulk: bool,
) -> Result<xone_node::services::core::Core, String> {
    let core = if bulk {
        super::datadir_bulk(cfg)?
    } else {
        super::datadir(cfg)?
    };
    if !core.spec.ethereum_rules {
        return Err("history archives exist for Ethereum networks only (use --chain)".into());
    }
    Ok(core)
}

/// The era number in an era1 file name (`<network>-<era>-<root>.era1`).
fn era_of(name: &str) -> Option<u64> {
    name.strip_suffix(".era1")?.split('-').nth(1)?.parse().ok()
}

use xone_node::era_source::{checksum_for, listing_files};
use xone_node::fetch::Kind;

/// GAP-1332: `--download.max-size` of a downloading command, else `kind`'s default maximum.
pub(super) fn download_max_size(m: &ArgMatches, kind: Kind) -> Result<u64, String> {
    match m.try_get_one::<String>("download.max-size").ok().flatten() {
        None => Ok(kind.default_max()),
        Some(v) => xone_node::config::parse_size(v, 0)
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                format!("--download.max-size {v}: a size such as 8GiB, or a number of bytes")
            }),
    }
}

/// The era1 names an index page links, sorted, and the mirror's `checksums.txt` (empty when it
/// has none). Both are downloaded into `tmp`.
fn listing(base: &str, tmp: &Path) -> Result<(Vec<String>, Option<String>), String> {
    listing_files(
        base,
        tmp,
        |n| n.ends_with(".era1") && !n.contains('/'),
        "checksums.txt",
    )
}

fn is_erae_href(n: &str) -> bool {
    let lower = n.to_ascii_lowercase();
    (lower.ends_with(".ere") || lower.ends_with(".erae")) && !n.contains('/')
}

/// The era number in an EraE file name (`<network>-<era>-<hash4>-noproofs.ere`).
fn erae_of(name: &str) -> Option<u64> {
    let lower = name.to_ascii_lowercase();
    let stem = if lower.ends_with(".ere") {
        &name[..name.len() - 4]
    } else if lower.ends_with(".erae") {
        &name[..name.len() - 5]
    } else {
        return None;
    };
    stem.split('-').nth(1)?.parse().ok()
}

/// Download each name into `dir`, checking sha256. An already-present file resumes and is re-checked.
fn fetch_named(
    base: &str,
    dir: &Path,
    picked: &[&String],
    all: &[String],
    sums: &str,
    log: &str,
    max: u64,
) -> Result<Vec<std::path::PathBuf>, String> {
    let mut files = Vec::new();
    for n in picked {
        let sum = checksum_for(sums, all, n)
            .ok_or_else(|| format!("{n}: no checksum (give --checksums)"))?;
        let dest = dir.join(n);
        xone_node::fetch::download_max(&format!("{base}{n}"), &dest, Some(&sum), max)?;
        eprintln!("{log}: {n} verified");
        files.push(dest);
    }
    Ok(files)
}

/// The EraE files of `server` for eras `lo..=hi`, downloaded into `dir` and checked against
/// `checksums` (a local file) or the mirror's `checksums_sha256.txt`. Writes that list into `dir`.
fn fetch_erae(
    server: &str,
    dir: &Path,
    lo: u64,
    hi: u64,
    checksums: Option<&str>,
    max: u64,
) -> Result<(Vec<std::path::PathBuf>, String), String> {
    if !xone_node::fetch::is_url(server) {
        return Err(format!(
            "{server}: an https URL (or http on a loopback host)"
        ));
    }
    let base = format!("{}/", server.trim_end_matches('/'));
    let index = dir.join(".erae-index");
    let (names, served) = listing_files(&base, &index, is_erae_href, "checksums_sha256.txt")?;
    let sums = match checksums {
        Some(f) => fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?,
        None => {
            served.ok_or_else(|| format!("{server}: no checksums_sha256.txt (give --checksums)"))?
        }
    };
    let picked: Vec<&String> = names
        .iter()
        .filter(|n| erae_of(n).is_some_and(|e| (lo..=hi).contains(&e)))
        .collect();
    if picked.is_empty() {
        let _ = fs::remove_dir_all(&index);
        return Err(format!("{server}: no EraE file in the range"));
    }
    let files = fetch_named(&base, dir, &picked, &names, &sums, "download-erae", max)?;
    let list = dir.join("checksums_sha256.txt");
    fs::write(&list, &sums).map_err(|e| format!("{}: {e}", list.display()))?;
    let _ = fs::remove_dir_all(&index);
    Ok((files, sums))
}

/// The `.era1` files of `src` in era order: a directory, or an http(s) base URL whose index page
/// links them (downloaded into `tmp`, checked against its `checksums.txt` when it has one).
fn sources(src: &str, tmp: &Path, max: u64) -> Result<Vec<std::path::PathBuf>, String> {
    if !xone_node::fetch::is_url(src) {
        return era_history::local_files(Path::new(src));
    }
    let base = format!("{}/", src.trim_end_matches('/'));
    let (names, sums) = listing(&base, tmp)?;
    let sums = sums.as_deref().unwrap_or("");
    names
        .iter()
        .map(|n| {
            let dest = tmp.join(n);
            let sum = checksum_for(sums, &names, n);
            xone_node::fetch::download_max(&format!("{base}{n}"), &dest, sum.as_ref(), max)?;
            Ok(dest)
        })
        .collect()
}

/// An inclusive range `a..b`, `a..`, `..b` or `n`.
fn range(v: &str) -> Result<(u64, u64), String> {
    let n = |s: &str, d: u64| {
        if s.is_empty() {
            Ok(d)
        } else {
            s.parse::<u64>()
                .map_err(|_| format!("{v}: not a range such as 10..20"))
        }
    };
    match v.split_once("..") {
        Some((a, b)) => Ok((n(a, 0)?, n(b.trim_start_matches('='), u64::MAX)?)),
        None => n(v, 0).map(|x| (x, x)),
    }
}

/// `xone download-era <url> <dir>` (#2302): the era1 files of a mirror, or the eras of `--epoch`
/// (or holding the blocks of `--block`), into `dir`. Each file is checked against the sha256 of
/// `--checksums` or of the mirror's `checksums.txt`; a file without one is refused. An interrupted
/// transfer resumes with HTTP Range on the next run. `--import` then imports them (`import-era`).
pub fn download_era(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let s = |k: &str| m.get_one::<String>(k).map(String::as_str);
        let server = s("server").unwrap_or_default();
        if !xone_node::fetch::is_url(server) {
            return Err(format!(
                "{server}: an https URL (or http on a loopback host)"
            ));
        }
        let dir = Path::new(s("dir").unwrap_or_default());
        let (lo, hi) = match (s("epoch"), s("block")) {
            (Some(e), _) => range(e)?,
            (None, Some(b)) => {
                let (a, z) = range(b)?;
                (a / era_history::ERA, z / era_history::ERA)
            }
            (None, None) => (0, u64::MAX),
        };
        let base = format!("{}/", server.trim_end_matches('/'));
        let (names, served) = listing(&base, &dir.join(".era-index"))?;
        let sums = match s("checksums") {
            Some(f) => fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?,
            None => {
                served.ok_or_else(|| format!("{server}: no checksums.txt (give --checksums)"))?
            }
        };
        let picked: Vec<&String> = names
            .iter()
            .filter(|n| era_of(n).is_some_and(|e| (lo..=hi).contains(&e)))
            .collect();
        if picked.is_empty() {
            return Err(format!("{server}: no era1 file in the range"));
        }
        let files = fetch_named(
            &base,
            dir,
            &picked,
            &names,
            &sums,
            "download-era",
            download_max_size(m, Kind::Era)?,
        )?;
        let _ = fs::remove_dir_all(dir.join(".era-index"));
        let mut out = format!(
            "downloaded and verified {} era1 files into {}",
            files.len(),
            dir.display()
        );
        if m.get_flag("import") {
            let core = ethereum_core(cfg, true)?;
            let done = era_history::import(&core, &files, None, 0, 0)?;
            let (n, hash) = core.head();
            out.push_str(&format!(
                "; imported {} blocks, head {n} {hash}",
                done.blocks
            ));
        }
        Ok(out)
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

pub fn import_era(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let core = ethereum_core(cfg, true)?;
        let src = m.get_one::<String>("source").map_or("", String::as_str);
        let known = m
            .get_one::<String>("accumulators")
            .map(|p| era_history::accumulators(Path::new(p)))
            .transpose()?;
        let tmp = cfg.datadir.join("era-download");
        let t0 = std::time::Instant::now();
        let result = sources(src, &tmp, download_max_size(m, Kind::Era)?)
            .and_then(|files| era_history::import(&core, &files, known.as_deref(), 0, 0));
        if xone_node::fetch::is_url(src) {
            let _ = fs::remove_dir_all(&tmp);
        }
        let done = result?;
        let secs = t0.elapsed().as_secs_f64();
        let (n, hash) = core.head();
        Ok(format!(
            "verified {} era1 files, imported {} blocks in {secs:.1}s ({:.0} blocks/s), head {n} {hash}",
            done.files,
            done.blocks,
            done.blocks as f64 / secs.max(1e-9)
        ))
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

pub fn export_era(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let core = ethereum_core(cfg, false)?;
        let head = core.head().0;
        let num = |k: &str, d: u64| {
            m.get_one::<String>(k)
                .map_or(Ok(d), |v| v.parse::<u64>().map_err(|e| format!("{k}: {e}")))
        };
        let (first, last) = (num("from", 0)?, num("to", head)?);
        let dir = m.get_one::<String>("dir").map_or("", String::as_str);
        let network = cfg.ethereum_chain.map_or("ethereum", |n| n.name());
        let files = era_history::export(&core, network, Path::new(dir), first, last)?;
        Ok(format!(
            "exported {first}..={last} as {files} era1 files to {dir}"
        ))
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `xone download-erae <url> <dir>` (#2382): the EraE files of a mirror, or the eras of `--epoch`
/// (or holding the blocks of `--block`), into `dir`. Each file is checked against the sha256 of
/// `--checksums` or of the mirror's `checksums_sha256.txt`; a file without one is refused. An
/// interrupted transfer resumes with HTTP Range on the next run. `--import` then imports them
/// (`import-erae`). Proof-profile files stay refused, as `import-erae` does today.
pub fn download_erae(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let s = |k: &str| m.get_one::<String>(k).map(String::as_str);
        let server = s("server").unwrap_or_default();
        let dir = Path::new(s("dir").unwrap_or_default());
        let (lo, hi) = match (s("epoch"), s("block")) {
            (Some(e), _) => range(e)?,
            (None, Some(b)) => {
                let (a, z) = range(b)?;
                (a / era_history::ERA, z / era_history::ERA)
            }
            (None, None) => (0, u64::MAX),
        };
        let (files, sums) = fetch_erae(
            server,
            dir,
            lo,
            hi,
            s("checksums"),
            download_max_size(m, Kind::Era)?,
        )?;
        let mut out = format!(
            "downloaded and verified {} EraE files into {}",
            files.len(),
            dir.display()
        );
        if m.get_flag("import") {
            let core = ethereum_core(cfg, true)?;
            let done = era_history::import_erae(&core, &files, Some(&sums), 0, 0)?;
            let (n, hash) = core.head();
            out.push_str(&format!(
                "; imported {} blocks, head {n} {hash}",
                done.blocks
            ));
        }
        Ok(out)
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

pub fn import_erae(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let s = |k: &str| m.get_one::<String>(k).map(String::as_str);
        let dir = Path::new(s("dir").unwrap_or_default());
        let num = |k: &str, d: u64| {
            s(k).map_or(Ok(d), |v| v.parse::<u64>().map_err(|e| format!("{k}: {e}")))
        };
        let (from, to) = (num("from", 0)?, num("to", 0)?);
        if let Some(url) = s("remote-url") {
            let last = if to == 0 { u64::MAX } else { to };
            let _ = fetch_erae(
                url,
                dir,
                from / era_history::ERA,
                last / era_history::ERA,
                s("checksums"),
                download_max_size(m, Kind::Era)?,
            )?;
        }
        let core = ethereum_core(cfg, true)?;
        let files = era_history::local_erae_files(dir)?;
        let sums = s("checksums")
            .map(|p| fs::read_to_string(p).map_err(|e| format!("{p}: {e}")))
            .transpose()?;
        let t0 = std::time::Instant::now();
        let done = era_history::import_erae(&core, &files, sums.as_deref(), from, to)?;
        let secs = t0.elapsed().as_secs_f64();
        let (n, hash) = core.head();
        Ok(format!(
            "verified {} EraE files, imported {} blocks in {secs:.1}s ({:.0} blocks/s), head {n} {hash}",
            done.files,
            done.blocks,
            done.blocks as f64 / secs.max(1e-9)
        ))
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `xone import-era-cl <dir> [--from] [--to]` (#2625).
pub fn import_era_cl(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let s = |k: &str| m.get_one::<String>(k).map(String::as_str);
        let dir = Path::new(s("dir").unwrap_or(""));
        let num =
            |k: &str| s(k).map_or(Ok(0), |v| v.parse::<u64>().map_err(|e| format!("{k}: {e}")));
        let (from, to) = (num("from")?, num("to")?);
        let core = ethereum_core(cfg, true)?;
        let files = era_history::local_era_files(dir)?;
        if files.is_empty() {
            return Err(format!("{}: no .era files", dir.display()));
        }
        let t0 = std::time::Instant::now();
        let done = era_history::import_era_cl(&core, &files, from, to)?;
        let secs = t0.elapsed().as_secs_f64();
        let (n, hash) = core.head();
        Ok(format!(
            "read {} era files, imported {} blocks in {secs:.1}s, head {n} {hash}",
            done.files, done.blocks
        ))
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

pub fn export_erae(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let core = ethereum_core(cfg, false)?;
        let head = core.head().0;
        let num = |k: &str, d: u64| {
            m.get_one::<String>(k)
                .map_or(Ok(d), |v| v.parse::<u64>().map_err(|e| format!("{k}: {e}")))
        };
        let (first, last) = (num("from", 0)?, num("to", head)?);
        let dir = m.get_one::<String>("dir").map_or("", String::as_str);
        let network = cfg.ethereum_chain.map_or("ethereum", |n| n.name());
        let files = era_history::export_erae(&core, network, Path::new(dir), first, last)?;
        Ok(format!(
            "exported {first}..={last} as {files} EraE files to {dir}"
        ))
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `xone init-state <jsonl> --block <rlp> [--receipts <rlp>]` (#1509): the state of one block from
/// a dump, installed as an anchored datadir (`xone_node::eth_install`).
pub fn init_state(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    match run_init_state(m, cfg) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn run_init_state(m: &ArgMatches, cfg: &xone_node::Config) -> Result<String, String> {
    let arg = |k: &str| m.get_one::<String>(k).map(String::as_str);
    let (_, spec, _) = xone_node::datadir::prepare_chain(cfg).map_err(|e| e.to_string())?;
    if !spec.ethereum_rules {
        return Err("init-state is for Ethereum networks (use --chain)".into());
    }
    if !xone_node::services::snapsync::is_fresh(&cfg.datadir)? {
        return Err(format!(
            "{} already holds a chain: init-state writes into an empty datadir",
            cfg.datadir.display()
        ));
    }
    let t0 = std::time::Instant::now();
    let path = arg("state").unwrap_or_default();
    let file = fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let dump = xone_node::eth_install::read_state_dump(std::io::BufReader::new(file))
        .map_err(|e| format!("{path}: {e}"))?;
    let accounts = dump.rows.accounts.len();
    let slots = dump.rows.storage.len();
    let read = |k: &str| -> Result<Option<Vec<u8>>, String> {
        arg(k)
            .map(|p| fs::read(p).map_err(|e| format!("{p}: {e}")))
            .transpose()
    };
    let block = read("block")?.ok_or("--block is required")?;
    let receipts = read("receipts")?;
    let p = xone_node::eth_install::init_state_pivot(&spec, dump, &block, receipts.as_deref())?;
    let (number, hash) = (p.record.block.number(), p.record.block.hash());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    xone_node::eth_install::install_eth(&cfg.datadir.join("xone"), &spec, cfg.state_disk(), p, now)
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "init-state: block {number} {hash}: {accounts} accounts and {slots} slots installed in {:.1} s; start the node with the same --chain and datadir",
        t0.elapsed().as_secs_f64()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aa11111111111111111111111111111111111111111111111111111111111111";
    const B: &str = "bb22222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn era_names_ranges_and_checksums_are_read() {
        assert_eq!(era_of("mainnet-00042-5ec1ffb8.era1"), Some(42));
        assert_eq!(era_of("mainnet-x-5ec1ffb8.era1"), None);
        assert_eq!(era_of("checksums.txt"), None);
        assert_eq!(erae_of("mainnet-00000-aabbccdd-noproofs.ere"), Some(0));
        assert_eq!(erae_of("sepolia-00012-deadbeef-proofs.ERAE"), Some(12));
        assert_eq!(erae_of("checksums_sha256.txt"), None);
        assert!(is_erae_href("mainnet-00000-aa-noproofs.ere"));
        assert!(!is_erae_href("dir/x.ere") && !is_erae_href("x.era1"));
        assert_eq!(range("3..7").unwrap(), (3, 7));
        assert_eq!(range("3..").unwrap(), (3, u64::MAX));
        assert_eq!(range("..=7").unwrap(), (0, 7));
        assert_eq!(range("5").unwrap(), (5, 5));
        assert!(range("x..1").is_err());
        let all = vec!["m-00000-a.era1".to_string(), "m-00001-b.era1".to_string()];
        // bare digests: in listing order
        let bare = format!("{A}\n0x{B}\n");
        assert_eq!(
            checksum_for(&bare, &all, "m-00001-b.era1").unwrap().hex(),
            format!("sha256:{B}")
        );
        // `<sha> <name>` lines: by name, whatever the order
        let named = format!("{B}  m-00001-b.era1\n{A} *m-00000-a.era1\n");
        assert_eq!(
            checksum_for(&named, &all, "m-00000-a.era1").unwrap().hex(),
            format!("sha256:{A}")
        );
        assert!(checksum_for(&named, &all, "m-00009-z.era1").is_none());
        assert!(checksum_for("", &all, "m-00000-a.era1").is_none());
    }
}
