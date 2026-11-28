//! `xone upgrade prepare|status|rollback|run` (#2313 / GAP-0463):
//! verify and stage an upgrade binary for a target block height, switch at `--halt.block`
//! when the running node exits cleanly (0), and support rollback without lowering `xone/safety/`.

use std::{
    fs::{self, File},
    io::{BufReader, Read, Write},
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use clap::ArgMatches;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.sync_all()
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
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
            .output()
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
    // SEC-1331: the status lines say which key signed and how far it is trusted; the exit status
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
        .output();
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

/// SEC-1331: a gpg `--status-fd` report accepts the release only with a `VALIDSIG` and no bad,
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

    let sig_raw = s.get_one::<String>("sig").ok_or_else(|| {
        "unsigned binary refused: --sig <file> is required to verify the release".to_owned()
    })?;
    let sig_path = Path::new(sig_raw);
    let keyring = s.get_one::<String>("keyring").map(Path::new);
    let sums = s.get_one::<String>("sums").map(Path::new);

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
    // SEC-1331: the copy that is staged is the file that is hashed and verified
    let stage_dir = upgrades_dir(&abs_datadir).join(&name);
    fs::create_dir_all(&stage_dir).map_err(|e| format!("{}: {e}", stage_dir.display()))?;
    let tmp_bin = stage_dir.join(format!("xone.tmp.{}", std::process::id()));
    fs::copy(bin_src, &tmp_bin).map_err(|e| format!("copy {}: {e}", bin_src.display()))?;
    let checked = check_release(s, &tmp_bin, bin_src, sig_path, keyring, sums);
    let actual_sha = match checked {
        Ok(sha) => sha,
        Err(e) => {
            let _ = fs::remove_file(&tmp_bin);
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

/// The digest of `copy` once its signature (or the signed `sums` entry for `named`'s file name) and
/// the optional `--sha256` match.
fn check_release(
    s: &ArgMatches,
    copy: &Path,
    named: &Path,
    sig_path: &Path,
    keyring: Option<&Path>,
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

    if let Some(sums_path) = sums {
        verify_gpg(sig_path, sums_path, keyring)?;
        verify_sums_entry(sums_path, named, &actual_sha)?;
    } else {
        verify_gpg(sig_path, copy, keyring)?;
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
    fs::set_permissions(tmp_bin, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod {}: {e}", tmp_bin.display()))?;
    let f = File::open(tmp_bin).map_err(|e| format!("{}: {e}", tmp_bin.display()))?;
    f.sync_all()
        .map_err(|e| format!("{}: {e}", tmp_bin.display()))?;
    drop(f);
    fs::rename(tmp_bin, &dest).map_err(|e| format!("rename {}: {e}", dest.display()))?;

    let prev = load_plan(abs_datadir)?.and_then(|p| match p.status {
        PlanStatus::Active => Some(p.binary),
        _ => p.previous_binary,
    });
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

fn cmd_run(s: &ArgMatches) -> Result<ExitCode, String> {
    let datadir = default_datadir(s);
    let auto_rollback = s.get_flag("auto-rollback");
    let initial_bin = resolve_initial_bin(s)?;
    let node_args: Vec<String> = s
        .get_many::<String>("args")
        .map(|it| it.cloned().collect())
        .unwrap_or_default();

    loop {
        let plan_opt = load_plan(&datadir)?;
        match plan_opt {
            Some(mut plan) if plan.status == PlanStatus::Staged => {
                let mut child_args = node_args.clone();
                if !has_halt_block(&child_args) {
                    child_args.push("--halt.block".to_owned());
                    child_args.push(plan.halt_block.to_string());
                }
                eprintln!(
                    "xone upgrade: running {} until halt block {}",
                    initial_bin, plan.halt_block
                );
                let status = Command::new(&initial_bin)
                    .args(&child_args)
                    .status()
                    .map_err(|e| format!("spawn {initial_bin}: {e}"))?;
                if !status.success() {
                    let code = status.code().unwrap_or(1);
                    return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
                }
                if !Path::new(&plan.binary).is_file() {
                    return Err(format!("staged binary missing: {}", plan.binary));
                }
                plan.previous_binary = Some(initial_bin.clone());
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
                let status = Command::new(&plan.binary)
                    .args(&node_args)
                    .status()
                    .map_err(|e| format!("spawn {}: {e}", plan.binary))?;
                if status.success() {
                    return Ok(ExitCode::SUCCESS);
                }
                let code = status.code().unwrap_or(1);
                if auto_rollback {
                    if let Some(prev) = plan
                        .previous_binary
                        .clone()
                        .filter(|p| Path::new(p).is_file())
                    {
                        eprintln!("xone upgrade: new binary exited {code}, rolling back to {prev}");
                        update_current_symlink(&datadir, Path::new(&prev))?;
                        plan.status = PlanStatus::RolledBack;
                        plan.rolled_back_at = Some(now_secs());
                        save_plan(&datadir, &plan)?;
                        continue;
                    }
                }
                return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
            }
            Some(plan) if plan.status == PlanStatus::RolledBack => {
                let bin = plan
                    .previous_binary
                    .as_deref()
                    .unwrap_or(initial_bin.as_str());
                let status = Command::new(bin)
                    .args(&node_args)
                    .status()
                    .map_err(|e| format!("spawn {bin}: {e}"))?;
                let code = status.code().unwrap_or(1);
                return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
            }
            _ => {
                let status = Command::new(&initial_bin)
                    .args(&node_args)
                    .status()
                    .map_err(|e| format!("spawn {initial_bin}: {e}"))?;
                let code = status.code().unwrap_or(1);
                return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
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
        let _ = fs::remove_dir_all(&dir);
    }

    /// SEC-1331: only a VALIDSIG passes, and without --keyring only from a trusted key.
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

    /// SEC-1331 with a real gpg (skipped when gpg is not installed): a key outside --keyring is
    /// refused, the key in it is accepted, and the staged copy has the verified digest.
    #[test]
    fn audit_sec1331_keyring_signatures_with_gpg() {
        if Command::new("gpg").arg("--version").output().is_err() {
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
                .output()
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
        prepare(&good).unwrap();
        let plan = load_plan(&dd).unwrap().unwrap();
        assert_eq!(plan.sha256, sha256_file(Path::new(&plan.binary)).unwrap());
        assert_eq!(plan.sha256, sha256_file(&bin).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_upgrade_name_is_refused() {
        assert!(valid_name("../evil").is_err());
        assert!(valid_name("a/b").is_err());
        assert!(valid_name("").is_err());
        assert!(valid_name("v0.2.1-rc1").is_ok());
    }
}
