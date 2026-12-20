//! Smoke checks of the `xone-custody` binary.
#![allow(clippy::unwrap_used)] // test code: a panic is the failure report

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

/// A TCP listener logs its plain-HTTP warning through the tracing logger to stderr before the
/// key backend is opened; the missing module then stops it. The token never appears in the
/// output. The binary and this test need the `pkcs11` feature.
#[test]
fn a_warning_reaches_stderr_and_the_token_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let token = "custody-smoke-token-".repeat(3);
    let tok = dir.path().join("token");
    std::fs::File::create(&tok)
        .unwrap()
        .write_all(token.as_bytes())
        .unwrap();
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pin = dir.path().join("pin");
    std::fs::write(&pin, b"1234").unwrap();
    std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_xone-custody"))
        .args(["--listen", "127.0.0.1:0", "--auth-token-file"])
        .arg(&tok)
        .arg("--state-dir")
        .arg(dir.path().join("state"))
        .args([
            "--pkcs11.module",
            "/nonexistent/libnone.so",
            "--pkcs11.label",
            "k",
        ])
        .arg("--pkcs11.pin-file")
        .arg(&pin)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.lines()
            .any(|l| l.contains("WARN") && l.contains("TCP listener speaks plain HTTP")),
        "warning not on stderr: {err}"
    );
    assert!(err.contains("/nonexistent/libnone.so"), "{err}");
    assert!(!err.contains(&token), "token leaked: {err}");
    assert!(out.stdout.is_empty());
}

#[test]
fn tls_policy_accepts_four_names_and_refuses_removed_flags() {
    let error = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_xone-custody"))
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert!(error(&["--tls-policy", "compatible"]).contains("--state-dir"));
    for policy in ["tls13", "pq-only", "mlkem1024"] {
        let args = format!("--tls-policy={policy}");
        assert!(error(&[&args]).contains("--tls-policy needs --tls-cert"));
    }
    assert!(error(&["--tls-policy", "1.3"])
        .contains("expected compatible, tls13, pq-only or mlkem1024"));
    assert!(error(&["--tls-min-version", "1.3"]).contains("unknown flag --tls-min-version"));
}
