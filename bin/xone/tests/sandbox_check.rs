#![allow(clippy::unwrap_used, clippy::expect_used)]
//! The temp-datadir sandbox of the process tests checks itself.

mod sandbox;

use sandbox::{text, Sandbox};
use std::fs;

/// The sandbox itself: the binary sees only its PATH, HOME and TMPDIR, a forbidden command fails
/// and is recorded, and the temp root goes away with the sandbox.
#[test]
fn the_sandbox_keeps_a_run_inside_its_root() {
    let sb = Sandbox::new();
    let root = sb.root.clone();
    let out = sb.xone(&["--apothem", "--datadir", sb.datadir_str(), "checkconfig"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        fs::read_dir(&sb.home).unwrap().next().is_none(),
        "HOME untouched"
    );
    let probe = sb.root.join("probe.sh");
    fs::write(
        &probe,
        "echo \"$PATH|$HOME|$TMPDIR\"; systemctl stop xone; echo $?\n",
    )
    .unwrap();
    let o = std::process::Command::new(sb.bin.join("sh"))
        .arg(&probe)
        .env_clear()
        .env("PATH", &sb.bin)
        .env("HOME", &sb.home)
        .env("TMPDIR", &sb.tmp)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(
        said,
        format!(
            "{}|{}|{}\n{}\n",
            sb.bin.display(),
            sb.home.display(),
            sb.tmp.display(),
            sandbox::FORBIDDEN_EXIT
        )
    );
    assert_eq!(sb.forbidden_calls(), ["systemctl stop xone"]);
    drop(sb);
    assert!(!root.exists());
}
