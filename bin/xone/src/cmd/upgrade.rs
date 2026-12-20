//! `xone upgrade prepare|status|rollback|run`:
//! verify (SHA256SUMS.minisig against the pinned release key) and stage an upgrade binary for a
//! target block height, switch at `--halt.block` when the running node exits with the halt code (6)
//! (or, for a binary from before that code, exits 0 with its durable head at the halt block),
//! and support rollback without lowering `xone/safety/`.

use std::{
    fs::{self, File},
    io::{BufReader, Read},
    os::unix::{
        fs::{symlink, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode, ExitStatus, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::ArgMatches;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xone_node::{syncstop::HALT_EXIT_CODE, Shutdown};

use crate::GuardedSpawn;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Staged,
    Active,
    RolledBack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradePlan {
    pub status: PlanStatus,
    pub name: String,
    pub halt_block: u64,
    pub binary: String,
    pub sha256: String,
    pub previous_binary: Option<String>,
    pub staged_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_at: Option<u64>,
}

fn default_datadir(m: &ArgMatches) -> PathBuf {
    m.get_one::<String>("datadir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("xone-data"))
}

fn upgrades_dir(datadir: &Path) -> PathBuf {
    datadir.join("upgrades")
}

fn plan_path(datadir: &Path) -> PathBuf {
    upgrades_dir(datadir).join("upgrade-plan.json")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    xone_node::fsutil::write_durable(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut r = BufReader::new(f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = r
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let out = hasher.finalize();
    Ok(alloy_primitives::hex::encode(out))
}

fn valid_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid upgrade name '{name}': use ASCII letters, digits, '.', '_' or '-'"
        ));
    }
    Ok(())
}

fn verify_gpg(sig: &Path, target: &Path, keyring: Option<&Path>) -> Result<(), String> {
    if !sig.is_file() {
        return Err(format!("signature file does not exist: {}", sig.display()));
    }
    if !target.is_file() {
        return Err(format!("signed file does not exist: {}", target.display()));
    }
    let mut temp_home: Option<PathBuf> = None;
    let mut cmd = Command::new("gpg");
    cmd.arg("--batch");
    if let Some(kr) = keyring {
        if !kr.is_file() {
            return Err(format!("keyring file does not exist: {}", kr.display()));
        }
        let dir =
            std::env::temp_dir().join(format!("xone-gpg-{}-{}", std::process::id(), now_secs()));
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let imp = Command::new("gpg")
            .arg("--batch")
            .arg("--homedir")
            .arg(&dir)
            .arg("--import")
            .arg(kr)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .guarded_output()
            .map_err(|e| format!("gpg import failed: {e}"))?;
        if !imp.status.success() {
            let _ = fs::remove_dir_all(&dir);
            return Err(format!(
                "gpg --import {} failed: {}",
                kr.display(),
                String::from_utf8_lossy(&imp.stderr).trim()
            ));
        }
        cmd.arg("--homedir").arg(&dir);
        temp_home = Some(dir);
    }
    // the status lines say which key signed and how far it is trusted; the exit status
    // alone accepts a good signature from any key in the keyring
    let out = cmd
        .arg("--no-auto-key-retrieve")
        .arg("--status-fd")
        .arg("1")
        .arg("--verify")
        .arg(sig)
        .arg(target)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .guarded_output();
    if let Some(dir) = temp_home {
        let _ = fs::remove_dir_all(&dir);
    }
    let out = out.map_err(|e| format!("failed to run gpg: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "gpg signature verification failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    gpg_status_ok(&String::from_utf8_lossy(&out.stdout), keyring.is_none())
}

/// a gpg `--status-fd` report accepts the release only with a `VALIDSIG` and no bad,
/// expired or revoked signature. With the operator's own keyring (`need_trust`) the signing key
/// must also be fully or ultimately trusted there; with `--keyring` the isolated keyring holds only
/// the keys given.
fn gpg_status_ok(status: &str, need_trust: bool) -> Result<(), String> {
    let words: Vec<&str> = status
        .lines()
        .filter_map(|l| l.strip_prefix("[GNUPG:] "))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    let has = |w: &str| words.contains(&w);
    for bad in [
        "BADSIG",
        "ERRSIG",
        "EXPSIG",
        "EXPKEYSIG",
        "REVKEYSIG",
        "NO_PUBKEY",
    ] {
        if has(bad) {
            return Err(format!("gpg signature verification failed: {bad}"));
        }
    }
    if !has("VALIDSIG") {
        return Err("gpg signature verification failed: no valid signature".to_owned());
    }
    if need_trust && !has("TRUST_FULLY") && !has("TRUST_ULTIMATE") {
        return Err("the signing key is not fully trusted in your keyring: pass --keyring <release key> or certify the key".to_owned());
    }
    Ok(())
}

/// The release public keys, pinned at build time: the primary (`keys/xone-release.minisign.pub`) and
/// the first key (`keys/xone-release-2026-v1.minisign.pub`, which signed v0.2.11 to v0.2.13 and can sign a
/// release alone). Both stay trusted so those releases keep verifying. A signature by either is accepted.
const RELEASE_PUBKEYS: [&str; 2] = [
    include_str!("../../../../keys/xone-release.minisign.pub"),
    include_str!("../../../../keys/xone-release-2026-v1.minisign.pub"),
];

/// The key line of a minisign public key file: its last line that is not blank or a comment.
fn pinned_key_line(file: &str) -> Option<&str> {
    file.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
}

/// `minisign -V` of `sums` with `sig` against `pubkey` (a key file) or, by default, any pinned release key.
/// Fails closed: a missing signature, a missing `minisign`, another key or a changed file refuse.
fn verify_minisign(sig: &Path, sums: &Path, pubkey: Option<&Path>) -> Result<(), String> {
    if !sig.is_file() {
        return Err(format!(
            "unsigned binary refused: signature file does not exist: {}",
            sig.display()
        ));
    }
    if !sums.is_file() {
        return Err(format!("signed file does not exist: {}", sums.display()));
    }
    match pubkey {
        Some(p) => run_minisign(sig, sums, Some(p), None),
        None => {
            let mut last = Err("the built-in release public keys are empty".to_owned());
            for file in RELEASE_PUBKEYS {
                let key = pinned_key_line(file).ok_or("a built-in release public key is empty")?;
                last = run_minisign(sig, sums, None, Some(key));
                if last.is_ok() {
                    return Ok(());
                }
            }
            last.map_err(|e| {
                format!(
                    "{e} (checked against {} pinned release keys)",
                    RELEASE_PUBKEYS.len()
                )
            })
        }
    }
}

/// One `minisign -V` run against a key file or a key string.
fn run_minisign(
    sig: &Path,
    sums: &Path,
    pubkey: Option<&Path>,
    key: Option<&str>,
) -> Result<(), String> {
    let mut cmd = Command::new("minisign");
    cmd.args(["-V", "-q", "-m"]).arg(sums).arg("-x").arg(sig);
    match (pubkey, key) {
        (Some(p), _) => cmd.arg("-p").arg(p),
        (None, Some(k)) => cmd.arg("-P").arg(k),
        (None, None) => return Err("no public key".to_owned()),
    };
    let out = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .guarded_output()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                "minisign is not on PATH; install minisign to verify SHA256SUMS".to_owned()
            }
            _ => format!("failed to run minisign: {e}"),
        })?;
    if !out.status.success() {
        return Err(format!(
            "bad signature on {} (not signed by the {} key, or changed after signing): {}",
            sums.display(),
            pubkey.map_or("pinned release".to_owned(), |p| p.display().to_string()),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn verify_sums_entry(sums: &Path, binary: &Path, actual_sha256: &str) -> Result<(), String> {
    let text = fs::read_to_string(sums).map_err(|e| format!("{}: {e}", sums.display()))?;
    let name = binary
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("binary path has no filename: {}", binary.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(digest) = parts.next() else {
            continue;
        };
        let Some(file_field) = parts.next() else {
            continue;
        };
        let entry_name = Path::new(file_field.trim_start_matches('*'))
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if entry_name == name {
            if !digest.eq_ignore_ascii_case(actual_sha256) {
                return Err(format!(
                    "checksum mismatch in {} for {name}: expected {digest}, got {actual_sha256}",
                    sums.display()
                ));
            }
            return Ok(());
        }
    }
    Err(format!("no entry for {name} found in {}", sums.display()))
}

fn update_current_symlink(datadir: &Path, target: &Path) -> Result<(), String> {
    let dir = upgrades_dir(datadir);
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let link = dir.join("current");
    let tmp = dir.join(format!("current.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    symlink(target, &tmp).map_err(|e| format!("symlink {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &link).map_err(|e| format!("rename {}: {e}", link.display()))?;
    Ok(())
}

fn load_plan(datadir: &Path) -> Result<Option<UpgradePlan>, String> {
    let p = plan_path(datadir);
    if !p.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let plan: UpgradePlan =
        serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Some(plan))
}

fn save_plan(datadir: &Path, plan: &UpgradePlan) -> Result<(), String> {
    let raw = serde_json::to_vec_pretty(plan).map_err(|e| e.to_string())?;
    write_atomic(&plan_path(datadir), &raw)
}

pub fn upgrade_cmd(m: &ArgMatches) -> ExitCode {
    match run(m) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("xone upgrade: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(m: &ArgMatches) -> Result<ExitCode, String> {
    match m.subcommand() {
        Some(("prepare", s)) => {
            cmd_prepare(s)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(("status", s)) => {
            cmd_status(s)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(("rollback", s)) => {
            cmd_rollback(s)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(("run", s)) => cmd_run(s),
        _ => Err("expected `prepare`, `status`, `rollback`, or `run`".to_owned()),
    }
}

fn cmd_prepare(s: &ArgMatches) -> Result<(), String> {
    let datadir = default_datadir(s);
    let bin_raw = s
        .get_one::<String>("binary")
        .ok_or_else(|| "missing <binary>".to_owned())?;
    let bin_src = Path::new(bin_raw);
    if !bin_src.is_file() {
        return Err(format!("binary does not exist: {}", bin_src.display()));
    }
    let at_raw = s
        .get_one::<String>("at")
        .ok_or_else(|| "missing --at <block>".to_owned())?;
    let halt_block: u64 = at_raw
        .parse()
        .map_err(|_| format!("invalid --at block: {at_raw}"))?;
    if halt_block == 0 {
        return Err("--at must be > 0".to_owned());
    }

    let sums = s.get_one::<String>("sums").map(Path::new);
    let gpg = s.get_flag("gpg");
    let sig_path = match (s.get_one::<String>("sig"), sums) {
        (Some(sig), Some(_)) => PathBuf::from(sig),
        (Some(sig), None) if gpg => PathBuf::from(sig),
        (None, Some(sums)) if !gpg => {
            let mut p = sums.as_os_str().to_owned();
            p.push(".minisig");
            PathBuf::from(p)
        }
        (None, _) if gpg => {
            return Err("unsigned binary refused: --gpg needs --sig <file>".to_owned())
        }
        _ => {
            return Err(
                "unsigned binary refused: --sums <SHA256SUMS> (signed in SHA256SUMS.minisig) is required to verify the release"
                    .to_owned(),
            )
        }
    };

    let name = s
        .get_one::<String>("name")
        .cloned()
        .unwrap_or_else(|| format!("block-{halt_block}"));
    valid_name(&name)?;
    let abs_datadir = if datadir.is_absolute() {
        datadir.clone()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(&datadir)
    };
    // the copy that is staged is the file that is hashed and verified
    let stage_dir = upgrades_dir(&abs_datadir).join(&name);
    fs::create_dir_all(&stage_dir).map_err(|e| format!("{}: {e}", stage_dir.display()))?;
    let tmp_bin = stage_dir.join(format!("xone.tmp.{}", std::process::id()));
    fs::copy(bin_src, &tmp_bin).map_err(|e| format!("copy {}: {e}", bin_src.display()))?;
    let checked = check_release(s, &tmp_bin, bin_src, &sig_path, sums);
    let actual_sha = match checked {
        Ok(sha) => sha,
        Err(e) => {
            let _ = fs::remove_file(&tmp_bin);
            // only removed when empty: an earlier upgrade's files stay
            let _ = fs::remove_dir(&stage_dir);
            let _ = fs::remove_dir(upgrades_dir(&abs_datadir));
            return Err(e);
        }
    };
    stage(
        s,
        &datadir,
        &abs_datadir,
        &stage_dir,
        &tmp_bin,
        name,
        halt_block,
        actual_sha,
    )
}

/// The digest of `copy` once the signed `sums` entry for `named`'s file name (or with `--gpg` its
/// own signature) and the optional `--sha256` match.
fn check_release(
    s: &ArgMatches,
    copy: &Path,
    named: &Path,
    sig_path: &Path,
    sums: Option<&Path>,
) -> Result<String, String> {
    let actual_sha = sha256_file(copy)?;
    if let Some(expected_sha) = s.get_one::<String>("sha256") {
        let norm = expected_sha.trim().trim_start_matches("0x");
        if norm.len() != 64 || !norm.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("invalid --sha256 digest: {expected_sha}"));
        }
        if !norm.eq_ignore_ascii_case(&actual_sha) {
            return Err(format!(
                "sha256 mismatch: expected {norm}, got {actual_sha}"
            ));
        }
    }

    let keyring = s.get_one::<String>("keyring").map(Path::new);
    match sums {
        Some(sums_path) if s.get_flag("gpg") => verify_gpg(sig_path, sums_path, keyring)?,
        Some(sums_path) => {
            let pubkey = s.get_one::<String>("pubkey").map(Path::new);
            verify_minisign(sig_path, sums_path, pubkey)?;
        }
        None => verify_gpg(sig_path, copy, keyring)?,
    }
    if let Some(sums_path) = sums {
        verify_sums_entry(sums_path, named, &actual_sha)?;
    }
    Ok(actual_sha)
}

#[allow(
    clippy::too_many_arguments,
    reason = "the parts of one checked release that the plan records"
)]
fn stage(
    s: &ArgMatches,
    datadir: &Path,
    abs_datadir: &Path,
    stage_dir: &Path,
    tmp_bin: &Path,
    name: String,
    halt_block: u64,
    actual_sha: String,
) -> Result<(), String> {
    let refuse = |e: String| {
        let _ = fs::remove_file(tmp_bin);
        Err(e)
    };
    if !s.get_flag("force") {
        match load_plan(datadir) {
            Ok(Some(existing))
                if existing.status == PlanStatus::Staged && existing.name != name =>
            {
                return refuse(format!(
                    "upgrade '{}' is already staged for block {}; pass --force to replace",
                    existing.name, existing.halt_block
                ));
            }
            Err(e) => return refuse(e),
            _ => {}
        }
    }

    let dest = stage_dir.join("xone");
    // prev is the binary that runs until the next halt and the rollback target; staging over it
    // (same --name as the plan that owns it) would replace it and record prev == binary
    let prev = match load_plan(abs_datadir) {
        Ok(p) => p.and_then(|p| match p.status {
            PlanStatus::Active => Some(p.binary),
            _ => p.previous_binary,
        }),
        Err(e) => return refuse(e),
    };
    if let Some(prev) = prev.as_deref().filter(|p| same_file(Path::new(p), &dest)) {
        return refuse(format!(
            "{prev} is the running (previous) binary; stage the next upgrade under another --name"
        ));
    }
    fs::set_permissions(tmp_bin, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod {}: {e}", tmp_bin.display()))?;
    let f = File::open(tmp_bin).map_err(|e| format!("{}: {e}", tmp_bin.display()))?;
    f.sync_all()
        .map_err(|e| format!("{}: {e}", tmp_bin.display()))?;
    drop(f);
    fs::rename(tmp_bin, &dest).map_err(|e| format!("rename {}: {e}", dest.display()))?;

    let plan = UpgradePlan {
        status: PlanStatus::Staged,
        name: name.clone(),
        halt_block,
        binary: dest.to_string_lossy().into_owned(),
        sha256: actual_sha.clone(),
        previous_binary: prev,
        staged_at: now_secs(),
        activated_at: None,
        rolled_back_at: None,
    };
    let info_bytes = serde_json::to_vec_pretty(&plan).map_err(|e| e.to_string())?;
    write_atomic(&stage_dir.join("upgrade-info.json"), &info_bytes)?;
    save_plan(abs_datadir, &plan)?;

    if s.get_flag("json") {
        println!(
            "{}",
            serde_json::to_string(&plan).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "staged upgrade '{}' at block {} -> {} (sha256 {})",
            plan.name, plan.halt_block, plan.binary, plan.sha256
        );
    }
    Ok(())
}

fn cmd_status(s: &ArgMatches) -> Result<(), String> {
    let datadir = default_datadir(s);
    match load_plan(&datadir)? {
        None => {
            if s.get_flag("json") {
                println!(r#"{{"status":"none"}}"#);
            } else {
                println!("no upgrade staged in {}", datadir.display());
            }
        }
        Some(plan) => {
            if s.get_flag("json") {
                println!(
                    "{}",
                    serde_json::to_string(&plan).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "upgrade '{}' status={:?} haltBlock={} binary={} previous={}",
                    plan.name,
                    plan.status,
                    plan.halt_block,
                    plan.binary,
                    plan.previous_binary.as_deref().unwrap_or("none")
                );
            }
        }
    }
    Ok(())
}

fn cmd_rollback(s: &ArgMatches) -> Result<(), String> {
    let datadir = default_datadir(s);
    let mut plan = load_plan(&datadir)?
        .ok_or_else(|| format!("no upgrade plan found in {}", datadir.display()))?;
    let prev = plan
        .previous_binary
        .clone()
        .ok_or_else(|| "no previous binary recorded for rollback".to_owned())?;
    if !Path::new(&prev).is_file() {
        return Err(format!("previous binary does not exist: {prev}"));
    }
    update_current_symlink(&datadir, Path::new(&prev))?;
    plan.status = PlanStatus::RolledBack;
    plan.rolled_back_at = Some(now_secs());
    save_plan(&datadir, &plan)?;
    if s.get_flag("json") {
        println!(
            "{}",
            serde_json::to_string(&plan).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "rolled back upgrade '{}' to previous binary {} (safety record untouched)",
            plan.name, prev
        );
    }
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    a == b || matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

fn resolve_initial_bin(s: &ArgMatches) -> Result<String, String> {
    if let Some(b) = s.get_one::<String>("bin") {
        return Ok(b.clone());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(exe.to_string_lossy().into_owned())
}

fn has_halt_block(args: &[String]) -> bool {
    args.iter()
        .any(|a| a == "--halt.block" || a == "-halt.block" || a.starts_with("--halt.block="))
}

/// Exit code of `upgrade run` when it refuses a staged upgrade of a mining node (sysexits
/// EX_CONFIG); the service units do not restart on it.
pub const MINE_REFUSED_EXIT_CODE: u8 = 78;

/// The configuration the node resolves from `args`, as `main.rs` does: the `--config` file (or
/// `XONE_CONFIG`), then the environment (`XONE_*`, `GETH_*`), then the command-line values of
/// the flags named in `from_cli`. `None` when the args cannot be parsed or the config is bad: the
/// node then fails on its own.
fn node_config(
    args: &[String],
    env: impl Fn(&str) -> Option<String>,
    from_cli: &[&str],
) -> Option<xone_node::config::Config> {
    use clap::parser::ValueSource;
    let argv = std::iter::once("xone".into()).chain(args.iter().map(Into::into));
    let m = crate::flags::command()
        .try_get_matches_from(crate::flags::normalise(argv).0)
        .ok()?;
    let env = |k: &str| env(k).filter(|v| !v.is_empty());
    let mut cfg = match m
        .get_one::<String>("config")
        .cloned()
        .or_else(|| env(&crate::flags::env_name("config")))
    {
        Some(p) => xone_node::config::Config::from_file(Path::new(&p)).ok()?,
        None => xone_node::config::Config::default(),
    };
    let on_cli = |n: &str| m.value_source(n) == Some(ValueSource::CommandLine);
    crate::flags::apply_env(&mut cfg, on_cli, env).ok()?;
    for name in from_cli.iter().filter(|n| on_cli(n)) {
        if let Some(v) = m.get_one::<String>(name) {
            cfg.set(name, v).ok()?;
        }
    }
    Some(cfg)
}

/// Whether the node would mine with `args`, resolved as the node does (`main.rs`): the
/// `--config` file (or `XONE_CONFIG`), then `XONE_MINE` or `GETH_MINE`, then `--mine` on the
/// command line. The node refuses `--halt.block` with `--mine` (`Config::halt`), so a staged
/// upgrade cannot supervise it. Args this binary cannot parse (or a bad config) count as not
/// mining: the node then fails on its own, as before.
fn mines(args: &[String], env: impl Fn(&str) -> Option<String>) -> bool {
    node_config(args, env, &["mine"]).is_some_and(|cfg| cfg.mining.mine)
}

/// The datadir the node resolves from `args` (same sources as [`mines`], plus `--datadir`).
fn node_datadir(args: &[String], env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    node_config(args, env, &["datadir"]).map(|cfg| cfg.datadir)
}

/// The head a stopped node left in `datadir`, from its durable chain manifest (read-only; the
/// node has exited). A datadir with no manifest falls back to the committed block. `None` when
/// the datadir holds no readable chain database.
fn durable_head(datadir: &Path) -> Option<u64> {
    let v = crate::cmd::db::metadata(datadir).ok()?;
    v["head"]["number"]
        .as_u64()
        .or_else(|| v["committed"]["number"].as_u64())
}

/// Whether a child that exited with `status` has reached the halt block `halt_block`.
/// - [`HALT_EXIT_CODE`] says so itself.
/// - A binary from before that code (up to v0.2.12) stops at `--halt.block` and exits 0, the
///   same as a stop below the halt. Exit 0 counts only when `head` (the durable head the node
///   left in its datadir, read only for this case) is at or above the halt block.
///
/// The second field is that head, for the log, when it was read.
fn halt_reached(
    status: ExitStatus,
    halt_block: u64,
    head: impl FnOnce() -> Option<u64>,
) -> (bool, Option<u64>) {
    if status.code() == Some(i32::from(HALT_EXIT_CODE)) {
        return (true, None);
    }
    if !status.success() {
        return (false, None);
    }
    let head = head();
    (head.is_some_and(|h| h >= halt_block), head)
}

/// Common signal names for the log; others are logged by number only.
fn signal_name(sig: i32) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        _ => "signal",
    }
}

/// The supervisor's exit code for a child's status: its code, or `128 + signal` (logged by name).
fn exit_of(bin: &str, status: ExitStatus) -> ExitCode {
    if let Some(sig) = status.signal() {
        eprintln!(
            "xone upgrade: {bin} was killed by {} ({sig})",
            signal_name(sig)
        );
        return ExitCode::from(u8::try_from(128 + sig).unwrap_or(1));
    }
    ExitCode::from(u8::try_from(status.code().unwrap_or(1)).unwrap_or(1))
}

/// Runs `bin args` to its end. A SIGTERM or SIGINT to the supervisor is sent on to the child as
/// SIGTERM (the node's clean stop), so a container or service stop does not SIGKILL the node.
/// Returns the child's status and whether a stop was forwarded.
fn supervise(bin: &str, args: &[String], stop: &Shutdown) -> Result<(ExitStatus, bool), String> {
    // WATCHDOG_PID names this supervisor; the node would skip its pings. Drop it so the node
    // pings the unit itself (NotifyAccess=all).
    let mut child = Command::new(bin)
        .args(args)
        .env_remove("WATCHDOG_PID")
        .guarded_spawn()
        .map_err(|e| format!("spawn {bin}: {e}"))?;
    let mut forwarded = false;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("wait {bin}: {e}"))? {
            return Ok((status, forwarded));
        }
        if !forwarded && stop.is_requested() {
            forwarded = true;
            eprintln!("xone upgrade: stop requested, sending SIGTERM to {bin}");
            // `--`: procps reads a leading `-` as an option
            let _ = Command::new("kill")
                .args(["-s", "TERM", "--", &child.id().to_string()])
                .guarded_status();
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn cmd_run(s: &ArgMatches) -> Result<ExitCode, String> {
    let datadir = default_datadir(s);
    let auto_rollback = s.get_flag("auto-rollback");
    let initial_bin = resolve_initial_bin(s)?;
    let node_args: Vec<String> = s
        .get_many::<String>("args")
        .map(|it| it.cloned().collect())
        .unwrap_or_default();
    let stop = Shutdown::default();
    stop.install_signals()
        .map_err(|e| format!("install signal handlers: {e}"))?;

    loop {
        let plan_opt = load_plan(&datadir)?;
        match plan_opt {
            Some(mut plan) if plan.status == PlanStatus::Staged => {
                // ponytail: refuse, not halt-and-seal; letting a validator stop sealing at the
                // halt (Config::halt with --mine) is an open owner option
                if mines(&node_args, |k| std::env::var(k).ok()) {
                    eprintln!(
                        "xone upgrade: upgrade '{}' is staged, but this node mines (--mine); a staged upgrade does not support validators (the node refuses --halt.block with --mine). Switch binaries manually: stop the node at block {}, swap the binary, start it (ops/upgrade-rollback.md), or rely on the binary's own fork gate",
                        plan.name, plan.halt_block
                    );
                    return Ok(ExitCode::from(MINE_REFUSED_EXIT_CODE));
                }
                let mut child_args = node_args.clone();
                if !has_halt_block(&child_args) {
                    child_args.push("--halt.block".to_owned());
                    child_args.push(plan.halt_block.to_string());
                }
                // `prepare` records the binary that runs now (the active plan's, or the one rolled
                // back to) as previousBinary; only a first upgrade falls back to `--bin`
                let (bin, why) = match plan.previous_binary.as_deref() {
                    Some(p) if Path::new(p).is_file() => (p.to_owned(), "the plan's previous binary"),
                    Some(p) => {
                        return Err(format!(
                            "previous binary of upgrade '{}' does not exist: {p}; restore it, or remove {} and run prepare again",
                            plan.name,
                            plan_path(&datadir).display()
                        ))
                    }
                    None => (initial_bin.clone(), "no previous binary recorded, using --bin"),
                };
                eprintln!(
                    "xone upgrade: running {bin} ({why}) until halt block {}",
                    plan.halt_block
                );
                let (status, _) = supervise(&bin, &child_args, &stop)?;
                // the halt exit code proves the head reached the halt block; so does an exit 0
                // with the durable head at or above it (a binary before that code); a
                // stop, crash or --exitwhensynced below it keeps the plan staged
                let (reached, head) = halt_reached(status, plan.halt_block, || {
                    node_datadir(&node_args, |k| std::env::var(k).ok())
                        .as_deref()
                        .and_then(durable_head)
                });
                if !reached {
                    if status.success() {
                        let head = head.map_or("unknown".to_owned(), |h| h.to_string());
                        eprintln!(
                            "xone upgrade: {bin} exited 0 below halt block {} (head {head}); upgrade '{}' stays staged",
                            plan.halt_block, plan.name
                        );
                    }
                    return Ok(exit_of(&bin, status));
                }
                if let Some(h) = head {
                    eprintln!(
                        "xone upgrade: {bin} exited 0 with head {h} at halt block {} (it predates the halt exit code); treating the halt as reached",
                        plan.halt_block
                    );
                }
                if !Path::new(&plan.binary).is_file() {
                    return Err(format!("staged binary missing: {}", plan.binary));
                }
                plan.previous_binary = Some(bin);
                plan.status = PlanStatus::Active;
                plan.activated_at = Some(now_secs());
                update_current_symlink(&datadir, Path::new(&plan.binary))?;
                save_plan(&datadir, &plan)?;
                eprintln!(
                    "xone upgrade: reached block {}, switching to {}",
                    plan.halt_block, plan.binary
                );
            }
            Some(mut plan) if plan.status == PlanStatus::Active => {
                let (status, stopped) = supervise(&plan.binary, &node_args, &stop)?;
                if status.success() {
                    return Ok(ExitCode::SUCCESS);
                }
                // a signal death (kill -9, OOM) or an operator stop does not show the new binary is bad
                if auto_rollback && !stopped && status.signal().is_none() {
                    if let Some(prev) = plan
                        .previous_binary
                        .clone()
                        .filter(|p| Path::new(p).is_file())
                    {
                        eprintln!(
                            "xone upgrade: new binary exited {}, rolling back to {prev}",
                            status.code().unwrap_or(1)
                        );
                        update_current_symlink(&datadir, Path::new(&prev))?;
                        plan.status = PlanStatus::RolledBack;
                        plan.rolled_back_at = Some(now_secs());
                        save_plan(&datadir, &plan)?;
                        continue;
                    }
                }
                return Ok(exit_of(&plan.binary, status));
            }
            Some(plan) if plan.status == PlanStatus::RolledBack => {
                let bin = plan
                    .previous_binary
                    .as_deref()
                    .unwrap_or(initial_bin.as_str());
                let (status, _) = supervise(bin, &node_args, &stop)?;
                return Ok(exit_of(bin, status));
            }
            _ => {
                let (status, _) = supervise(&initial_bin, &node_args, &stop)?;
                return Ok(exit_of(&initial_bin, status));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "xone-upgrade-unit-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn unsigned_binary_is_refused_and_writes_nothing() {
        let dir = scratch("unsigned");
        let bin = dir.join("fake-xone");
        fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        let dd = dir.join("dd");
        let m = crate::flags::command()
            .try_get_matches_from([
                "xone",
                "upgrade",
                "prepare",
                bin.to_str().unwrap(),
                "--at",
                "10",
                "--datadir",
                dd.to_str().unwrap(),
            ])
            .unwrap();
        let err = run(m.subcommand_matches("upgrade").unwrap()).unwrap_err();
        assert!(err.contains("unsigned binary refused"), "{err}");
        assert!(!plan_path(&dd).exists());

        // SHA256SUMS without its SHA256SUMS.minisig is refused before minisign runs
        let sums = dir.join("SHA256SUMS");
        fs::write(
            &sums,
            format!("{}  fake-xone\n", sha256_file(&bin).unwrap()),
        )
        .unwrap();
        let m = crate::flags::command()
            .try_get_matches_from([
                "xone",
                "upgrade",
                "prepare",
                bin.to_str().unwrap(),
                "--at",
                "10",
                "--sums",
                sums.to_str().unwrap(),
                "--datadir",
                dd.to_str().unwrap(),
            ])
            .unwrap();
        let err = run(m.subcommand_matches("upgrade").unwrap()).unwrap_err();
        assert!(err.contains("SHA256SUMS.minisig"), "{err}");
        assert!(!dd.join("upgrades").exists(), "nothing is written");
        let _ = fs::remove_dir_all(&dir);
    }

    /// only a VALIDSIG passes, and without --keyring only from a trusted key.
    #[test]
    fn audit_sec1331_gpg_status_needs_a_valid_trusted_signature() {
        let good = "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG AA Rel\n[GNUPG:] VALIDSIG F1 2026-11-28 0 4 0 22 8 00 F1\n";
        assert!(gpg_status_ok(good, false).is_ok());
        let err =
            gpg_status_ok(&format!("{good}[GNUPG:] TRUST_UNDEFINED 0 pgp\n"), true).unwrap_err();
        assert!(err.contains("not fully trusted"), "{err}");
        assert!(gpg_status_ok(&format!("{good}[GNUPG:] TRUST_FULLY 0 pgp\n"), true).is_ok());
        assert!(gpg_status_ok(&format!("{good}[GNUPG:] TRUST_ULTIMATE 0 pgp\n"), true).is_ok());
        assert!(gpg_status_ok("[GNUPG:] GOODSIG AA Rel\n", false).is_err());
        assert!(gpg_status_ok(&format!("{good}[GNUPG:] EXPKEYSIG AA Rel\n"), false).is_err());
        assert!(gpg_status_ok(
            "[GNUPG:] ERRSIG AA 22 8 00 0 9\n[GNUPG:] NO_PUBKEY AA\n",
            false
        )
        .is_err());
        assert!(gpg_status_ok("", false).is_err());
    }

    /// every subset of status words, in the order given by a rotation, with and without
    /// `--keyring`: accepted only with VALIDSIG, no failure word, and (no keyring) a trusted key.
    #[test]
    fn gpg_status_accepts_exactly_the_valid_trusted_subsets() {
        let words = [
            "GOODSIG",
            "VALIDSIG",
            "TRUST_FULLY",
            "TRUST_ULTIMATE",
            "TRUST_UNDEFINED",
            "BADSIG",
            "ERRSIG",
            "EXPSIG",
            "EXPKEYSIG",
            "REVKEYSIG",
            "NO_PUBKEY",
        ];
        let bad = &words[5..];
        for mask in 0..(1u32 << words.len()) {
            let on: Vec<&str> = (0..words.len())
                .filter(|i| mask >> i & 1 == 1)
                .map(|i| words[i])
                .collect();
            for rot in 0..on.len().max(1) {
                let mut o = on.clone();
                o.rotate_left(rot);
                let text: String = o
                    .iter()
                    .map(|w| format!("[GNUPG:] {w} AA rest\n"))
                    .collect();
                let has = |w: &str| on.contains(&w);
                let sig = has("VALIDSIG") && !bad.iter().any(|b| has(b));
                for need in [false, true] {
                    let trust = !need || has("TRUST_FULLY") || has("TRUST_ULTIMATE");
                    assert_eq!(
                        gpg_status_ok(&text, need).is_ok(),
                        sig && trust,
                        "{o:?} {need}"
                    );
                }
            }
        }
    }

    /// The VALIDSIG rule with a real gpg (skipped when gpg is not installed): a key outside --keyring is
    /// refused, the key in it is accepted, and the staged copy has the verified digest.
    #[test]
    fn audit_sec1331_keyring_signatures_with_gpg() {
        if Command::new("gpg")
            .arg("--version")
            .guarded_output()
            .is_err()
        {
            return;
        }
        let dir = scratch("gpg");
        let gpg = |home: &Path, args: &[&str]| {
            let o = Command::new("gpg")
                .arg("--batch")
                .arg("--quiet")
                .arg("--homedir")
                .arg(home)
                .args(args)
                .guarded_output()
                .unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            o.stdout
        };
        let (rel, other) = (dir.join("rel"), dir.join("other"));
        for (h, uid) in [
            (&rel, "Rel <rel@example.invalid>"),
            (&other, "Other <o@example.invalid>"),
        ] {
            fs::create_dir_all(h).unwrap();
            fs::set_permissions(h, fs::Permissions::from_mode(0o700)).unwrap();
            gpg(
                h,
                &[
                    "--passphrase",
                    "",
                    "--quick-gen-key",
                    uid,
                    "ed25519",
                    "sign",
                    "1d",
                ],
            );
        }
        let bin = dir.join("xone-new");
        fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        let keyring = dir.join("rel.pub");
        fs::write(&keyring, gpg(&rel, &["--export"])).unwrap();
        let sig_by = |home: &Path, out: &str| {
            let p = dir.join(out);
            gpg(
                home,
                &[
                    "--yes",
                    "-o",
                    p.to_str().unwrap(),
                    "--detach-sign",
                    bin.to_str().unwrap(),
                ],
            );
            p
        };
        let (good, bad) = (sig_by(&rel, "good.sig"), sig_by(&other, "bad.sig"));
        let dd = dir.join("dd");
        let prepare = |sig: &Path| {
            let m = crate::flags::command()
                .try_get_matches_from([
                    "xone",
                    "upgrade",
                    "prepare",
                    bin.to_str().unwrap(),
                    "--at",
                    "10",
                    "--gpg",
                    "--sig",
                    sig.to_str().unwrap(),
                    "--keyring",
                    keyring.to_str().unwrap(),
                    "--datadir",
                    dd.to_str().unwrap(),
                ])
                .unwrap();
            run(m.subcommand_matches("upgrade").unwrap())
        };
        assert!(
            prepare(&bad).is_err(),
            "a key outside --keyring must be refused"
        );
        assert!(!plan_path(&dd).exists());
        let _ = prepare(&good).unwrap();
        let plan = load_plan(&dd).unwrap().unwrap();
        assert_eq!(plan.sha256, sha256_file(Path::new(&plan.binary)).unwrap());
        assert_eq!(plan.sha256, sha256_file(&bin).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A stub node: appends its name and argv to `log`, exits with the halt code when given
    /// `--halt.block`, else 0.
    fn stub(dir: &Path, name: &str, log: &Path) -> String {
        script(
            dir,
            name,
            &format!(
                "echo \"{name} $*\" >> '{}'\ncase \"$*\" in *--halt.block*) exit {HALT_EXIT_CODE};; esac\n",
                log.display()
            ),
        )
    }

    fn script(dir: &Path, name: &str, body: &str) -> String {
        let p = dir.join(name);
        fs::write(&p, format!("#!/bin/sh\n{body}")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p.to_string_lossy().into_owned()
    }

    /// an exit 0 is not proof of the halt (a SIGTERM or --exitwhensynced below it); the
    /// plan stays staged and the staged binary does not run.
    #[test]
    fn exit_zero_below_the_halt_keeps_the_plan_staged() {
        let dir = scratch("below-halt");
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let (v0, v1) = (
            script(
                &dir,
                "v0",
                &format!("echo \"v0 $*\" >> '{}'\n", log.display()),
            ),
            stub(&dir, "v1", &log),
        );
        plan_in(&dd, PlanStatus::Staged, "first", &v1, &v0);
        let m = upgrade_matches(&["run", "--datadir", dd.to_str().unwrap(), "--bin", &v0]);
        let code = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(load_plan(&dd).unwrap().unwrap().status, PlanStatus::Staged);
        assert_eq!(fs::read_to_string(&log).unwrap(), "v0 --halt.block 10\n");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A datadir whose durable manifest says the node stopped at `head`, as a node leaves it.
    fn datadir_with_head(dd: &Path, head: u64) {
        use xone_db::mdbx::{Env, T};
        use xone_db::{Manifest, Segment, SegmentEntry, MANIFEST_KEY};
        let store = dd.join("xone");
        fs::create_dir_all(&store).unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
        let w = env.write().unwrap();
        let e = |segment| SegmentEntry {
            segment,
            first_block: 0,
            last_block: head,
            len: 0,
            tail_digest: Default::default(),
        };
        let m = Manifest {
            generation: 1,
            head_number: head,
            head_hash: Default::default(),
            entries: [
                e(Segment::Headers),
                e(Segment::Bodies),
                e(Segment::Receipts),
            ],
        };
        w.put(T::Meta, MANIFEST_KEY, &m.encode()).unwrap();
        w.commit().unwrap();
    }

    /// A node from before the halt exit code (v0.2.12): it stops at `--halt.block` and exits 0.
    fn legacy(dir: &Path, name: &str, log: &Path) -> String {
        script(
            dir,
            name,
            &format!("echo \"{name} $*\" >> '{}'\n", log.display()),
        )
    }

    /// Runs `upgrade run` for a staged plan (halt block 10, no previous binary recorded, so
    /// `--bin` is the node `stop`) whose node leaves `head` in the datadir; returns the scratch
    /// dir, the datadir, the plan after the run and the node's path.
    fn run_staged(
        tag: &str,
        stop: impl Fn(&Path, &str, &Path) -> String,
        head: Option<u64>,
    ) -> (PathBuf, PathBuf, UpgradePlan, String) {
        let dir = scratch(tag);
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let (v0, v1) = (stop(&dir, "v0", &log), stub(&dir, "v1", &log));
        if let Some(h) = head {
            datadir_with_head(&dd, h);
        }
        let mut plan = plan_in(&dd, PlanStatus::Staged, "first", &v1, &v0);
        plan.previous_binary = None;
        save_plan(&dd, &plan).unwrap();
        let dd_s = dd.to_str().unwrap();
        let m = upgrade_matches(&[
            "run",
            "--datadir",
            dd_s,
            "--bin",
            &v0,
            "--",
            "--datadir",
            dd_s,
        ]);
        let code = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        (dir, dd.clone(), load_plan(&dd).unwrap().unwrap(), v0)
    }

    /// the halt exit code switches, whatever the datadir holds, and records the binary that ran
    /// as the rollback target (here from `--bin`, a first upgrade).
    #[test]
    fn halt_exit_code_switches_and_records_the_previous_binary() {
        let (dir, dd, plan, v0) = run_staged("exit6", stub, None);
        assert_eq!(plan.status, PlanStatus::Active);
        assert_eq!(plan.previous_binary.as_deref(), Some(v0.as_str()));
        let log = fs::read_to_string(dir.join("argv.log")).unwrap();
        let dd_s = dd.to_str().unwrap();
        assert_eq!(
            log,
            format!("v0 --datadir {dd_s} --halt.block 10\nv1 --datadir {dd_s}\n")
        );
        let m = upgrade_matches(&["rollback", "--datadir", dd_s]);
        cmd_rollback(m.subcommand_matches("rollback").unwrap()).unwrap();
        assert_eq!(
            load_plan(&dd).unwrap().unwrap().status,
            PlanStatus::RolledBack
        );
        assert_eq!(
            fs::read_link(upgrades_dir(&dd).join("current")).unwrap(),
            PathBuf::from(&v0)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// a node without the halt exit code exits 0 at the halt block: the head in its datadir is
    /// the proof, the plan switches, and the old binary stays the rollback target.
    #[test]
    fn legacy_exit_zero_at_the_halt_block_switches_and_rolls_back() {
        for head in [10, 12] {
            let (dir, dd, plan, v0) = run_staged("legacy-at", legacy, Some(head));
            assert_eq!(plan.status, PlanStatus::Active, "head {head}");
            assert_eq!(plan.previous_binary.as_deref(), Some(v0.as_str()));
            let log = fs::read_to_string(dir.join("argv.log")).unwrap();
            assert!(
                log.contains("v0 ") && log.ends_with(&format!("v1 --datadir {}\n", dd.display())),
                "{log}"
            );
            let m = upgrade_matches(&["rollback", "--datadir", dd.to_str().unwrap()]);
            cmd_rollback(m.subcommand_matches("rollback").unwrap()).unwrap();
            assert_eq!(
                load_plan(&dd).unwrap().unwrap().status,
                PlanStatus::RolledBack
            );
            assert_eq!(
                fs::read_link(upgrades_dir(&dd).join("current")).unwrap(),
                PathBuf::from(&v0)
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// the same exit 0 with the head below the halt block, or no readable head, is a stop, not
    /// the halt: the plan stays staged and the staged binary does not run.
    #[test]
    fn legacy_exit_zero_below_the_halt_block_stays_staged() {
        for head in [Some(9), Some(0), None] {
            let (dir, _, plan, _) = run_staged("legacy-below", legacy, head);
            assert_eq!(plan.status, PlanStatus::Staged, "head {head:?}");
            let log = fs::read_to_string(dir.join("argv.log")).unwrap();
            assert!(!log.contains("v1 "), "{log}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// a failing exit never counts as the halt, even with the head at the halt block.
    #[test]
    fn failing_exit_at_the_halt_block_stays_staged() {
        let dir = scratch("legacy-fail");
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let v0 = script(&dir, "v0", "exit 1\n");
        let v1 = stub(&dir, "v1", &log);
        datadir_with_head(&dd, 10);
        plan_in(&dd, PlanStatus::Staged, "first", &v1, &v0);
        let dd_s = dd.to_str().unwrap();
        let m = upgrade_matches(&[
            "run",
            "--datadir",
            dd_s,
            "--bin",
            &v0,
            "--",
            "--datadir",
            dd_s,
        ]);
        let code = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
        assert_eq!(code, ExitCode::from(1));
        assert_eq!(load_plan(&dd).unwrap().unwrap().status, PlanStatus::Staged);
        assert!(!log.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// a new binary killed by a signal (kill -9, OOM) is not rolled back; the supervisor
    /// exits 128 + signal.
    #[test]
    fn signal_death_is_not_an_auto_rollback() {
        let dir = scratch("sigkill");
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let v0 = stub(&dir, "v0", &log);
        let v1 = script(&dir, "v1", "kill -9 $$\n");
        plan_in(&dd, PlanStatus::Active, "first", &v1, &v0);
        let dd_s = dd.to_str().unwrap();
        let m = upgrade_matches(&["run", "--auto-rollback", "--datadir", dd_s, "--bin", &v0]);
        let code = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
        assert_eq!(code, ExitCode::from(137));
        assert_eq!(load_plan(&dd).unwrap().unwrap().status, PlanStatus::Active);
        assert!(!log.exists(), "the previous binary must not run");
        // a normal non-zero exit still rolls back
        let v1 = script(&dir, "v1", "exit 42\n");
        plan_in(&dd, PlanStatus::Active, "first", &v1, &v0);
        let m = upgrade_matches(&["run", "--auto-rollback", "--datadir", dd_s, "--bin", &v0]);
        let _ = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
        assert_eq!(
            load_plan(&dd).unwrap().unwrap().status,
            PlanStatus::RolledBack
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// a staged plan with a mining node is refused before any spawn, with its own exit code:
    /// the node would refuse --halt.block with --mine and restart in a loop.
    #[test]
    fn staged_run_refuses_a_mining_node() {
        let dir = scratch("mine");
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let (v0, v1) = (stub(&dir, "v0", &log), stub(&dir, "v1", &log));
        plan_in(&dd, PlanStatus::Staged, "first", &v1, &v0);
        let toml = dir.join("mine.toml");
        fs::write(&toml, "[mining]\nmine = true\n").unwrap();
        let toml = format!("--config={}", toml.display());
        let dd_s = dd.to_str().unwrap();
        for extra in [&["--mine"][..], &["-mine=true"], &[toml.as_str()]] {
            let mut args = vec!["run", "--datadir", dd_s, "--bin", &v0, "--"];
            args.extend_from_slice(extra);
            let m = upgrade_matches(&args);
            let code = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
            assert_eq!(code, ExitCode::from(MINE_REFUSED_EXIT_CODE), "{extra:?}");
            assert!(!log.exists(), "nothing may run: {extra:?}");
        }
        assert_eq!(load_plan(&dd).unwrap().unwrap().status, PlanStatus::Staged);
        // resolved as the node does: file < XONE_MINE/GETH_MINE < command line
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |k: &str| vars.iter().find(|v| v.0 == k).map(|v| v.1.to_owned())
        };
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let no_env = env(&[]);
        assert!(mines(&[], env(&[("GETH_MINE", "true")])));
        assert!(!mines(&a(&["--mine=false"]), env(&[("XONE_MINE", "true")])));
        assert!(!mines(&a(&[&toml]), env(&[("XONE_MINE", "false")])));
        assert!(mines(&a(&["--datadir", "config", "--mine"]), no_env));
        assert!(!mines(&a(&["--identity", "mine"]), no_env));
        assert!(!mines(&a(&["--mine=false", "--mine.shadow"]), no_env));
        let _ = fs::remove_dir_all(&dir);
    }

    fn upgrade_matches(args: &[&str]) -> ArgMatches {
        let m = crate::flags::command()
            .try_get_matches_from(["xone", "upgrade"].iter().chain(args))
            .unwrap();
        m.subcommand_matches("upgrade").unwrap().clone()
    }

    fn plan_in(dd: &Path, status: PlanStatus, name: &str, bin: &str, prev: &str) -> UpgradePlan {
        let plan = UpgradePlan {
            status,
            name: name.to_owned(),
            halt_block: 10,
            binary: bin.to_owned(),
            sha256: String::new(),
            previous_binary: Some(prev.to_owned()),
            staged_at: 0,
            activated_at: None,
            rolled_back_at: None,
        };
        save_plan(dd, &plan).unwrap();
        plan
    }

    /// stage `bin` as upgrade `name` at block 20, as `prepare` does after the signature check.
    fn stage_as(dd: &Path, bin: &str, name: &str) -> Result<(), String> {
        let m = upgrade_matches(&["prepare", bin, "--at", "20"]);
        let s = m.subcommand_matches("prepare").unwrap();
        let stage_dir = upgrades_dir(dd).join(name);
        fs::create_dir_all(&stage_dir).unwrap();
        let tmp = stage_dir.join("xone.tmp");
        fs::copy(bin, &tmp).unwrap();
        stage(
            s,
            dd,
            dd,
            &stage_dir,
            &tmp,
            name.to_owned(),
            20,
            String::new(),
        )
    }

    /// with v1 Active, a second upgrade (v2) runs v1 until its halt, not `--bin` (v0), and
    /// keeps v1 as the rollback target.
    #[test]
    fn second_upgrade_runs_the_active_binary_and_keeps_it_as_rollback() {
        let dir = scratch("second");
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let (v0, v1, v2) = (
            stub(&dir, "v0", &log),
            stub(&dir, "v1", &log),
            stub(&dir, "v2", &log),
        );
        plan_in(&dd, PlanStatus::Active, "first", &v1, &v0);
        stage_as(&dd, &v2, "second").unwrap();
        let staged = load_plan(&dd).unwrap().unwrap();
        assert_eq!(staged.previous_binary.as_deref(), Some(v1.as_str()));

        let dd_s = dd.to_str().unwrap();
        let run_args = ["run", "--datadir", dd_s, "--bin", &v0, "--", "--foo"];
        let m = upgrade_matches(&run_args);
        let _ = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
        let plan = load_plan(&dd).unwrap().unwrap();
        assert_eq!(plan.status, PlanStatus::Active);
        assert_eq!(plan.previous_binary.as_deref(), Some(v1.as_str()));
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "v1 --foo --halt.block 20\nv2 --foo\n"
        );

        let m = upgrade_matches(&["rollback", "--datadir", dd_s]);
        cmd_rollback(m.subcommand_matches("rollback").unwrap()).unwrap();
        assert_eq!(
            fs::read_link(upgrades_dir(&dd).join("current")).unwrap(),
            PathBuf::from(&v1)
        );
        let m = upgrade_matches(&run_args);
        let _ = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
        assert!(fs::read_to_string(&log).unwrap().ends_with("\nv1 --foo\n"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// every mix of the `--config` file, `XONE_MINE`, `GETH_MINE` and the command line (the
    /// command line wins, then `XONE_MINE`, then `GETH_MINE`, then the file; an empty variable is
    /// unset): `mines` equals that model, a staged plan with a mining node is refused before any
    /// spawn, and a non-mining one is not.
    #[test]
    fn staged_run_mining_check_equals_the_source_precedence_model() {
        let dir = scratch("mine-gen");
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let (v0, v1) = (stub(&dir, "v0", &log), stub(&dir, "v1", &log));
        let vals = [None, Some("true"), Some("false"), Some("")];
        let truth = |v: &str| v == "true";
        let dd_s = dd.to_str().unwrap();
        for file in [None, Some(true), Some(false)] {
            let toml = dir.join("n.toml");
            let cfg_arg = file.map(|f| {
                fs::write(&toml, format!("[mining]\nmine = {f}\n")).unwrap();
                format!("--config={}", toml.display())
            });
            for cli in [
                None,
                Some("--mine"),
                Some("--mine=true"),
                Some("--mine=false"),
            ] {
                let args: Vec<String> = cfg_arg
                    .iter()
                    .map(String::as_str)
                    .chain(cli)
                    .map(str::to_owned)
                    .collect();
                for xone in vals {
                    for geth in vals {
                        let env = |k: &str| match k {
                            "XONE_MINE" => xone.map(str::to_owned),
                            "GETH_MINE" => geth.map(str::to_owned),
                            _ => None,
                        };
                        let from_env = [xone, geth].into_iter().flatten().find(|v| !v.is_empty());
                        let want = match cli {
                            Some("--mine=false") => false,
                            Some(_) => true,
                            None => from_env.map_or(file == Some(true), truth),
                        };
                        assert_eq!(
                            mines(&args, env),
                            want,
                            "file {file:?} cli {cli:?} XONE_MINE {xone:?} GETH_MINE {geth:?}"
                        );
                    }
                }
                // cmd_run reads the process environment, which a test must not change: file and
                // command line only (the environment is unset in the test run)
                if std::env::var_os("XONE_MINE").is_some()
                    || std::env::var_os("GETH_MINE").is_some()
                {
                    continue;
                }
                plan_in(&dd, PlanStatus::Staged, "first", &v1, &v0);
                let _ = fs::remove_file(&log);
                let mut a = vec!["run", "--datadir", dd_s, "--bin", &v0, "--"];
                a.extend(args.iter().map(String::as_str));
                let m = upgrade_matches(&a);
                let code = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
                let refused = code == ExitCode::from(MINE_REFUSED_EXIT_CODE);
                let want = match cli {
                    Some("--mine=false") => false,
                    Some(_) => true,
                    None => file == Some(true),
                };
                assert_eq!(refused, want, "file {file:?} cli {cli:?}");
                assert_eq!(
                    log.exists(),
                    !want,
                    "spawned only without --mine: {file:?} {cli:?}"
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// k upgrades in a row, each prepared while the one before is Active, always run with the
    /// first binary as `--bin`: each staged phase runs the binary that is active (not `--bin`),
    /// and the rollback target after each switch is that binary.
    #[test]
    fn a_chain_of_staged_upgrades_runs_the_active_binary_and_keeps_the_rollback_target() {
        for k in 2..=4usize {
            let dir = scratch(&format!("chain{k}"));
            let dd = dir.join("dd");
            let log = dir.join("argv.log");
            let bins: Vec<String> = (0..=k)
                .map(|i| stub(&dir, &format!("v{i}"), &log))
                .collect();
            plan_in(&dd, PlanStatus::Active, "u1", &bins[1], &bins[0]);
            let dd_s = dd.to_str().unwrap();
            for i in 2..=k {
                // the path the active plan runs: the original, then each staged copy
                let active = load_plan(&dd).unwrap().unwrap().binary;
                stage_as(&dd, &bins[i], &format!("u{i}")).unwrap();
                let staged = load_plan(&dd).unwrap().unwrap();
                assert_eq!(staged.previous_binary.as_deref(), Some(active.as_str()));
                let _ = fs::remove_file(&log);
                let m =
                    upgrade_matches(&["run", "--datadir", dd_s, "--bin", &bins[0], "--", "--foo"]);
                let _ = cmd_run(m.subcommand_matches("run").unwrap()).unwrap();
                let plan = load_plan(&dd).unwrap().unwrap();
                assert_eq!(plan.status, PlanStatus::Active, "k {k} step {i}");
                assert_eq!(
                    plan.previous_binary.as_deref(),
                    Some(active.as_str()),
                    "k {k} step {i}"
                );
                assert_eq!(
                    fs::read_to_string(&log).unwrap(),
                    format!("v{} --foo --halt.block 20\nv{i} --foo\n", i - 1),
                    "k {k} step {i}"
                );
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// A recorded previous binary that is gone is an error, not a silent fall back to `--bin`.
    #[test]
    fn staged_run_refuses_a_missing_previous_binary() {
        let dir = scratch("missing-prev");
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let (v0, v2) = (stub(&dir, "v0", &log), stub(&dir, "v2", &log));
        let gone = dir.join("v1").to_string_lossy().into_owned();
        plan_in(&dd, PlanStatus::Staged, "second", &v2, &gone);
        let m = upgrade_matches(&["run", "--datadir", dd.to_str().unwrap(), "--bin", &v0]);
        let err = cmd_run(m.subcommand_matches("run").unwrap()).unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
        assert!(!log.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Staging under the active plan's name would overwrite the running binary and record
    /// previousBinary == binary; it is refused and the active binary is untouched.
    #[test]
    fn staging_under_the_active_name_is_refused() {
        let dir = scratch("same-name");
        let dd = dir.join("dd");
        let log = dir.join("argv.log");
        let (v0, v2) = (stub(&dir, "v0", &log), stub(&dir, "v2", &log));
        let active_bin = upgrades_dir(&dd).join("first").join("xone");
        fs::create_dir_all(active_bin.parent().unwrap()).unwrap();
        fs::copy(&v0, &active_bin).unwrap();
        let before = fs::read(&active_bin).unwrap();
        plan_in(
            &dd,
            PlanStatus::Active,
            "first",
            active_bin.to_str().unwrap(),
            &v0,
        );
        let err = stage_as(&dd, &v2, "first").unwrap_err();
        assert!(err.contains("is the running (previous) binary"), "{err}");
        assert_eq!(fs::read(&active_bin).unwrap(), before);
        assert_eq!(load_plan(&dd).unwrap().unwrap().status, PlanStatus::Active);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The binary a staged plan runs until its halt (its previousBinary) is protected whatever the
    /// plan status: after a rollback to it (A), and with --force over a staged plan (B).
    #[test]
    fn staging_over_the_previous_binary_is_refused() {
        for (tag, status) in [
            ("rolled", PlanStatus::RolledBack),
            ("staged", PlanStatus::Staged),
        ] {
            let dir = scratch(tag);
            let dd = dir.join("dd");
            let log = dir.join("argv.log");
            let (v0, v2, v3) = (
                stub(&dir, "v0", &log),
                stub(&dir, "v2", &log),
                stub(&dir, "v3", &log),
            );
            let first = upgrades_dir(&dd).join("first").join("xone");
            fs::create_dir_all(first.parent().unwrap()).unwrap();
            fs::copy(&v0, &first).unwrap();
            let before = fs::read(&first).unwrap();
            plan_in(&dd, status, "second", &v2, first.to_str().unwrap());
            let m = upgrade_matches(&["prepare", &v3, "--at", "20", "--force"]);
            let s = m.subcommand_matches("prepare").unwrap();
            let tmp = first.with_file_name("xone.tmp");
            fs::copy(&v3, &tmp).unwrap();
            let stage_dir = first.parent().unwrap();
            let err = stage(
                s,
                &dd,
                &dd,
                stage_dir,
                &tmp,
                "first".to_owned(),
                20,
                String::new(),
            )
            .unwrap_err();
            assert!(
                err.contains("is the running (previous) binary"),
                "{tag}: {err}"
            );
            assert_eq!(fs::read(&first).unwrap(), before, "{tag}");
            assert!(!tmp.exists(), "{tag}");
            assert_eq!(load_plan(&dd).unwrap().unwrap().name, "second", "{tag}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn invalid_upgrade_name_is_refused() {
        assert!(valid_name("../evil").is_err());
        assert!(valid_name("a/b").is_err());
        assert!(valid_name("").is_err());
        assert!(valid_name("v0.2.1-rc1").is_ok());
    }
}
