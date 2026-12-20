#![cfg(all(unix, feature = "pq-devnet"))]
#![allow(
    clippy::unwrap_used,
    reason = "integration test: a panic is the failure report"
)]
//! `xone pq convert` as a process: the `--lightkdf` flag reaches the scrypt cost, and the error
//! text names the flag it belongs to.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};

const GP5: &str = include_str!("../../../crates/xone-consensus/tests/data/gp5-pq1-seal.json");

fn convert(
    dir: &Path,
    input: &str,
    password: &str,
    extra: &[&str],
) -> (Output, std::path::PathBuf) {
    let out = dir.join("out.json");
    let _ = std::fs::remove_file(&out);
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["pq", "convert", "--in", input, "--out"])
        .arg(&out)
        .args(["--password", password])
        .args(extra)
        .output()
        .unwrap();
    (o, out)
}

fn secret(dir: &Path, name: &str, body: &[u8]) -> String {
    let f = dir.join(name);
    std::fs::write(&f, body).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    f.to_str().unwrap().to_string()
}

fn scrypt_n(file: &Path) -> u64 {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    v["crypto"]["kdfparams"]["n"].as_u64().unwrap()
}

/// With `--lightkdf` the converted file uses scrypt N = 2^12; without it, 2^18.
#[test]
fn lightkdf_flag_sets_the_scrypt_cost() {
    let dir = tempfile::tempdir().unwrap();
    let v1 = secret(dir.path(), "v1.json", GP5.as_bytes());
    let pw = secret(dir.path(), "pw.txt", b"test-password\n");
    let (o, out) = convert(dir.path(), &v1, &pw, &["--lightkdf"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(scrypt_n(&out), 1 << 12);
    assert_eq!(
        std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (o, out) = convert(dir.path(), &v1, &pw, &[]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(scrypt_n(&out), 1 << 18);
}

/// The first line of stderr, exactly: a missing password file and a missing key file together
/// report the password; a key file alone reports `--in`.
#[test]
fn errors_name_their_flag_and_the_password_comes_first() {
    let dir = tempfile::tempdir().unwrap();
    let v1 = secret(dir.path(), "v1.json", GP5.as_bytes());
    let good = secret(dir.path(), "pw.txt", b"test-password\n");
    let bad = secret(dir.path(), "bad.txt", b"wrong\n");
    let (no_pw, no_in) = (
        dir.path().join("no-pw.txt").to_str().unwrap().to_string(),
        dir.path().join("no-in.json").to_str().unwrap().to_string(),
    );
    let first = |o: &Output| {
        let e = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success(), "{e}");
        e.lines().next().unwrap_or_default().to_string()
    };
    let e = first(&convert(dir.path(), &no_in, &no_pw, &["--lightkdf"]).0);
    assert!(e.starts_with("xone pq convert: --password: "), "{e}");
    assert!(!e.contains("--in"), "{e}");
    let e = first(&convert(dir.path(), &no_in, &good, &["--lightkdf"]).0);
    assert!(
        e.starts_with(&format!("xone pq convert: --in {no_in}: ")),
        "{e}"
    );
    let e = first(&convert(dir.path(), &v1, &bad, &["--lightkdf"]).0);
    assert!(
        e.starts_with(&format!("xone pq convert: --in {v1}: ")),
        "{e}"
    );
    assert!(!e.contains("--password"), "{e}");
}
