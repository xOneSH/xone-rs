//! Builds the version stamp
//! `xone/v<semver>-<commit8>[-dirty]-<DDMMYYYY>/<os>-<arch>/rustc<version>`.

use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

fn run(cmd: &mut Command) -> Option<String> {
    let out = cmd.output().ok().filter(|o| o.status.success())?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// UTC date as DDMMYYYY (civil-from-days, Howard Hinnant).
fn ddmmyyyy(unix_secs: u64) -> String {
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{day:02}{month:02}{year:04}")
}

fn rerun_if_changed(p: &Path) {
    println!("cargo:rerun-if-changed={}", p.display());
}

/// Asks git for an absolute path; relative answers are resolved against the crate directory.
fn git_path(args: &[&str], manifest_dir: &Path) -> Option<PathBuf> {
    let p = PathBuf::from(run(Command::new("git")
        .current_dir(manifest_dir)
        .args(args))?);
    Some(if p.is_absolute() {
        p
    } else {
        manifest_dir.join(p)
    })
}

/// Re-run when anything the stamp depends on changes:
/// - the worktree's own `HEAD` and `index` (a linked worktree has its own git dir),
/// - the resolved branch ref (a commit on the current branch rewrites the ref file, not `HEAD`),
///   and `packed-refs` where refs may live after `git pack-refs`,
/// - workspace sources, so editing tracked files flips `-dirty` without a git operation.
///
/// Paths are only emitted when they exist: cargo treats a missing path as always stale.
fn watch_git_state() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace = manifest_dir.join("../..");
    for p in ["build.rs", "src"] {
        rerun_if_changed(&manifest_dir.join(p));
    }
    for p in ["Cargo.toml", "Cargo.lock", "crates", "bin"] {
        let p = workspace.join(p);
        if p.exists() {
            rerun_if_changed(&p);
        }
    }
    let Some(git_dir) = git_path(&["rev-parse", "--absolute-git-dir"], &manifest_dir) else {
        return;
    };
    let common_dir = git_path(
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        &manifest_dir,
    )
    .unwrap_or_else(|| git_dir.clone());
    let mut watched = vec![git_dir.join("HEAD"), git_dir.join("index")];
    if let Some(r) =
        run(Command::new("git")
            .current_dir(&manifest_dir)
            .args(["symbolic-ref", "-q", "HEAD"]))
    {
        // per-worktree refs live in the worktree's git dir, shared refs in the common dir
        watched.push(git_dir.join(&r));
        watched.push(common_dir.join(&r));
    }
    watched.push(common_dir.join("packed-refs"));
    watched.sort();
    watched.dedup();
    for p in watched.iter().filter(|p| p.exists()) {
        rerun_if_changed(p);
    }
}

fn main() {
    watch_git_state();

    // a tree without .git (cargo-mutants copies the sources to a scratch dir) takes the commit
    // GitHub Actions names, so the version stamp is not `unknown` there either
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    let commit = run(Command::new("git").args(["rev-parse", "--short=8", "HEAD"]))
        .filter(|c| !c.is_empty())
        .or_else(|| {
            env::var("GITHUB_SHA")
                .ok()
                .filter(|s| s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|s| s[..8].to_string())
        })
        .unwrap_or_else(|| "unknown".into());
    let dirty = commit != "unknown"
        && run(Command::new("git").args(["status", "--porcelain"])).is_some_and(|s| !s.is_empty());

    let secs = env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });

    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let rustc_version = run(Command::new(rustc).arg("--version"))
        .and_then(|v| v.split_whitespace().nth(1).map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());

    let stamp = format!(
        "xone/v{}-{}{}-{}/{}-{}/rustc{}",
        env::var("CARGO_PKG_VERSION").unwrap(),
        commit,
        if dirty { "-dirty" } else { "" },
        ddmmyyyy(secs),
        env::var("CARGO_CFG_TARGET_OS").unwrap(),
        env::var("CARGO_CFG_TARGET_ARCH").unwrap(),
        rustc_version,
    );
    println!("cargo:rustc-env=XONE_STAMP={stamp}");
}
