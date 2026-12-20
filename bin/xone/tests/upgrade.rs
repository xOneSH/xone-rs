#![allow(clippy::unwrap_used, clippy::expect_used)]
//! `xone upgrade prepare|status|rollback|run` end-to-end tests:
//! - unsigned and bad-signature binaries are refused
//! - devnet switch at `--at <block>` halts cleanly at height and launches the staged binary
//! - rollback restores the previous binary without touching `xone/safety/`

mod ports;
use ports::free_port;
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    os::unix::fs::PermissionsExt,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Value};

fn xone_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_xone"))
}

fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "xone-upgrade-it-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

fn rpc_call(port: u16, method: &str) -> Option<Value> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
    let req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).ok()?;
    let (_, json_part) = resp.split_once("\r\n\r\n")?;
    let v: Value = serde_json::from_str(json_part.trim()).ok()?;
    v.get("result").cloned()
}

fn eth_block_number(port: u16) -> Option<u64> {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#;
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let (_, json_body) = out.split_once("\r\n\r\n")?;
    let v: Value = serde_json::from_str(json_body).ok()?;
    let hex = v["result"].as_str()?;
    u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok()
}

fn make_gpg_key_and_sign(dir: &Path, target: &Path) -> (PathBuf, PathBuf) {
    let gpghome = dir.join("gnupg");
    fs::create_dir_all(&gpghome).unwrap();
    fs::set_permissions(&gpghome, fs::Permissions::from_mode(0o700)).unwrap();

    let batch = dir.join("gpg-batch");
    fs::write(
        &batch,
        "%no-protection\nKey-Type: eddsa\nKey-Curve: ed25519\nName-Real: xone-test\nName-Email: test@example.org\n%commit\n",
    )
    .unwrap();
    let gen = Command::new("gpg")
        .args(["--batch", "--homedir"])
        .arg(&gpghome)
        .arg("--gen-key")
        .arg(&batch)
        .output()
        .unwrap();
    assert!(
        gen.status.success(),
        "gpg gen-key: {}",
        String::from_utf8_lossy(&gen.stderr)
    );

    let pubkey = dir.join("release.pub.gpg");
    let exp = Command::new("gpg")
        .args(["--batch", "--homedir"])
        .arg(&gpghome)
        .args(["--export", "-o"])
        .arg(&pubkey)
        .arg("test@example.org")
        .output()
        .unwrap();
    assert!(exp.status.success());

    let sig = dir.join(format!(
        "{}.sig",
        target.file_name().unwrap().to_string_lossy()
    ));
    let sign = Command::new("gpg")
        .args(["--batch", "--yes", "--homedir"])
        .arg(&gpghome)
        .args(["--detach-sign", "-o"])
        .arg(&sig)
        .arg(target)
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "gpg sign: {}",
        String::from_utf8_lossy(&sign.stderr)
    );
    (pubkey, sig)
}

#[test]
fn bad_signature_and_tampered_binary_are_refused() {
    let dir = scratch("badsig");
    let dd = dir.join("dd");
    let bin = dir.join("xone-next");
    fs::write(&bin, b"#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

    let (pubkey, sig) = make_gpg_key_and_sign(&dir, &bin);

    // Tamper 1 byte after signing -> must be refused.
    fs::write(&bin, b"#!/bin/sh\necho evil\n").unwrap();
    let out = Command::new(xone_bin())
        .args(["upgrade", "prepare"])
        .arg(&bin)
        .args(["--at", "5", "--sig"])
        .arg(&sig)
        .args(["--gpg", "--keyring"])
        .arg(&pubkey)
        .args(["--datadir"])
        .arg(&dd)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "tampered binary unexpectedly accepted: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!dd.join("upgrades").join("upgrade-plan.json").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn devnet_upgrade_switches_at_halt_height_and_supports_rollback() {
    let dir = scratch("devswitch");
    let prod_dd = dir.join("prod");
    let dd = dir.join("dd");
    fs::create_dir_all(&dd).unwrap();

    // Start a seeded --dev producer node (halt.block is disallowed with --mine, so a follower
    // node syncs from this producer and exercises the full --halt.block -> binary swap flow).
    let prod_p2p = free_port();
    let prod_http = free_port();
    let mut prod = Command::new(xone_bin())
        .args([
            "--dev",
            "--dev.period",
            "1",
            "--dev.seed",
            "upgrade-test-seed",
            "--datadir",
        ])
        .arg(&prod_dd)
        .args(["--port"])
        .arg(prod_p2p.to_string())
        .args([
            "--nat",
            "extip:127.0.0.1",
            "--nodiscover",
            "--ipcdisable",
            "--http",
            "--http.port",
        ])
        .arg(prod_http.to_string())
        .args(["--http.api", "eth,admin"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let prod_deadline = Instant::now() + Duration::from_secs(30);
    let mut enode: Option<String> = None;
    let mut prod_height = 0u64;
    while Instant::now() < prod_deadline {
        if enode.is_none() {
            enode = rpc_call(prod_http, "admin_nodeInfo")
                .and_then(|v| v.get("enode").and_then(|e| e.as_str()).map(str::to_owned));
        }
        if let Some(n) = eth_block_number(prod_http) {
            prod_height = n;
        }
        if enode.is_some() && prod_height >= 5 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let enode = match enode {
        Some(e) if prod_height >= 5 => e,
        _ => {
            let _ = prod.kill();
            let _ = prod.wait();
            panic!("producer did not reach block 5 with enode (height={prod_height})");
        }
    };

    // Marker file proves the staged binary actually executed after block 3.
    let marker = dir.join("staged-ran.txt");
    let staged_src = dir.join("xone-vnext");
    let script = format!(
        "#!/bin/sh\necho \"staged:$*\" > \"{}\"\nexec \"{}\" \"$@\"\n",
        marker.display(),
        xone_bin().display()
    );
    fs::write(&staged_src, script).unwrap();
    fs::set_permissions(&staged_src, fs::Permissions::from_mode(0o755)).unwrap();

    let (pubkey, sig) = make_gpg_key_and_sign(&dir, &staged_src);
    let prep = Command::new(xone_bin())
        .args(["upgrade", "prepare"])
        .arg(&staged_src)
        .args(["--at", "3", "--name", "vnext", "--sig"])
        .arg(&sig)
        .args(["--gpg", "--keyring"])
        .arg(&pubkey)
        .args(["--datadir"])
        .arg(&dd)
        .args(["--json"])
        .output()
        .unwrap();
    assert!(
        prep.status.success(),
        "prepare failed: {}",
        String::from_utf8_lossy(&prep.stderr)
    );
    let plan: Value = serde_json::from_slice(&prep.stdout).unwrap();
    assert_eq!(plan["status"], json!("staged"));
    assert_eq!(plan["haltBlock"], json!(3));

    // Seed a safety sentinel file to prove rollback never touches xone/safety/.
    let safety_dir = dd.join("xone").join("safety");
    fs::create_dir_all(&safety_dir).unwrap();
    let sentinel = safety_dir.join("sentinel.keep");
    fs::write(&sentinel, b"do-not-lower").unwrap();

    let http = free_port();
    let mut sup = Command::new(xone_bin())
        .process_group(0)
        .args(["upgrade", "run", "--datadir"])
        .arg(&dd)
        .args(["--bin"])
        .arg(xone_bin())
        .args(["--", "--datadir"])
        .arg(&dd)
        .args(["--override.genesis"])
        .arg(prod_dd.join("dev").join("genesis.json"))
        .args(["--chainspec"])
        .arg(prod_dd.join("dev").join("forks.json"))
        .args([
            "--networkid",
            "1337",
            "--bootnodes",
            &enode,
            "--port",
            "0",
            "--nodiscover",
            "--ipcdisable",
            "--http",
            "--http.port",
        ])
        .arg(http.to_string())
        .args(["--http.api", "eth"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let sup_pgid = sup.id();

    // Wait until the staged wrapper ran AND follower chain head advanced past block 3 (to >= 5).
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut advanced = false;
    while Instant::now() < deadline {
        if marker.exists() {
            if let Some(n) = eth_block_number(http) {
                if n >= 5 {
                    advanced = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    // `--` is required: procps-ng `kill -9 -1234` reads `-1234` as an option and, keeping only its
    // first digit, sends SIGKILL to pid -1 (every process on the host). See strace of `kill -0 -1999999`.
    let _ = Command::new("kill")
        .args(["-s", "KILL", "--", &format!("-{sup_pgid}")])
        .status();
    let _ = sup.wait();
    let _ = prod.kill();
    let _ = prod.wait();

    assert!(marker.exists(), "staged binary wrapper did not execute");
    assert!(advanced, "chain did not advance past halt block 3 to >= 5");

    let status_out = Command::new(xone_bin())
        .args(["upgrade", "status", "--datadir"])
        .arg(&dd)
        .args(["--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let active_plan: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(active_plan["status"], json!("active"));
    assert_eq!(
        active_plan["previousBinary"],
        json!(xone_bin().to_string_lossy().as_ref())
    );

    // Explicit rollback restores previousBinary and leaves xone/safety/ intact.
    let rb = Command::new(xone_bin())
        .args(["upgrade", "rollback", "--datadir"])
        .arg(&dd)
        .args(["--json"])
        .output()
        .unwrap();
    assert!(
        rb.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rb.stderr)
    );
    let rb_plan: Value = serde_json::from_slice(&rb.stdout).unwrap();
    assert_eq!(rb_plan["status"], json!("rolled_back"));
    assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-lower");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn auto_rollback_restores_previous_binary_on_failing_upgrade() {
    let dir = scratch("autorollback");
    let dd = dir.join("dd");
    fs::create_dir_all(&dd).unwrap();

    let prev_marker = dir.join("prev-ran.txt");
    let prev_bin = dir.join("prev-xone.sh");
    // Prev exits 6 (the halt code) on halt.block (first run), and writes marker + exits 0 on rollback run.
    fs::write(
        &prev_bin,
        format!(
            "#!/bin/sh\necho \"$*\" >> \"{}\"\ncase \"$*\" in *--halt.block*) exit 6;; esac\n",
            prev_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&prev_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let bad_next = dir.join("bad-next.sh");
    fs::write(&bad_next, "#!/bin/sh\nexit 42\n").unwrap();
    fs::set_permissions(&bad_next, fs::Permissions::from_mode(0o755)).unwrap();

    let (pubkey, sig) = make_gpg_key_and_sign(&dir, &bad_next);
    let prep = Command::new(xone_bin())
        .args(["upgrade", "prepare"])
        .arg(&bad_next)
        .args(["--at", "10", "--sig"])
        .arg(&sig)
        .args(["--gpg", "--keyring"])
        .arg(&pubkey)
        .args(["--datadir"])
        .arg(&dd)
        .output()
        .unwrap();
    assert!(prep.status.success());

    let run = Command::new(xone_bin())
        .args(["upgrade", "run", "--auto-rollback", "--datadir"])
        .arg(&dd)
        .args(["--bin"])
        .arg(&prev_bin)
        .args(["--", "--version"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "auto-rollback failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let log = fs::read_to_string(&prev_marker).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0].contains("--halt.block 10"), "{lines:?}");
    assert!(!lines[1].contains("--halt.block"), "{lines:?}");

    let status_out = Command::new(xone_bin())
        .args(["upgrade", "status", "--datadir"])
        .arg(&dd)
        .args(["--json"])
        .output()
        .unwrap();
    let plan: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(plan["status"], json!("rolled_back"));

    let _ = fs::remove_dir_all(&dir);
}

/// a SIGTERM to the supervisor reaches the node, which stops below the halt; the plan
/// stays staged and the supervisor exits 0.
#[test]
fn supervisor_forwards_sigterm_and_a_stop_below_the_halt_stays_staged() {
    let dir = scratch("sigterm");
    let dd = dir.join("dd");
    let (ready, got) = (dir.join("ready"), dir.join("got-term"));
    let node = dir.join("node.sh");
    fs::write(
        &node,
        format!(
            "#!/bin/sh\ntrap 'echo term > \"{}\"; exit 0' TERM\ntouch \"{}\"\nwhile :; do sleep 0.1; done\n",
            got.display(),
            ready.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
    let staged = dir.join("vnext.sh");
    fs::write(&staged, "#!/bin/sh\nexit 0\n").unwrap();
    fs::create_dir_all(dd.join("upgrades")).unwrap();
    let plan = json!({
        "status": "staged", "name": "vnext", "haltBlock": 100000,
        "binary": staged, "sha256": "", "previousBinary": node, "stagedAt": 0
    });
    let plan_file = dd.join("upgrades").join("upgrade-plan.json");
    fs::write(&plan_file, plan.to_string()).unwrap();

    let mut sup = Command::new(xone_bin())
        .args(["upgrade", "run", "--datadir"])
        .arg(&dd)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready.exists(), "the node script did not start");
    let _ = Command::new("kill")
        .args(["-s", "TERM", "--", &sup.id().to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(st) = sup.try_wait().unwrap() {
            break st;
        }
        if Instant::now() > deadline {
            let _ = sup.kill();
            panic!("supervisor did not exit after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut err = String::new();
    sup.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(got.exists(), "SIGTERM did not reach the node: {err}");
    assert!(status.success(), "{status:?}: {err}");
    let plan: Value = serde_json::from_slice(&fs::read(&plan_file).unwrap()).unwrap();
    assert_eq!(plan["status"], json!("staged"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

/// A `minisign` stand-in: it accepts a signature file holding the verifying key and the SHA-256 of
/// the signed file, like minisign's key-id and digest checks.
const MINISIGN_STUB: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -m) m=$2; shift ;;
    -x) x=$2; shift ;;
    -P) key=$2; shift ;;
    -p) key=$(tail -n 1 "$2"); shift ;;
  esac
  shift
done
[ "$(sed -n 1p "$x")" = "$key" ] || exit 1
[ "$(sed -n 2p "$x")" = "$(sha256sum "$m" | cut -d' ' -f1)" ] || exit 1
"#;

/// `prepare` verifies SHA256SUMS.minisig against the pinned release keys (the primary and the first key). `minisign` is a
/// stub on PATH (it is not installed on every test host): it accepts a signature file holding the
/// verifying key and the SHA-256 of the signed file, like minisign's key-id and digest checks.
#[test]
fn minisign_signed_sums_stage_and_other_key_tampered_or_missing_minisign_are_refused() {
    let dir = scratch("minisign");
    let dd = dir.join("dd");
    let stub_dir = dir.join("stub");
    fs::create_dir_all(&stub_dir).unwrap();
    fs::write(stub_dir.join("minisign"), MINISIGN_STUB).unwrap();
    fs::set_permissions(stub_dir.join("minisign"), fs::Permissions::from_mode(0o755)).unwrap();
    let pinned = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../keys/xone-release.minisign.pub"),
    )
    .unwrap();
    let pinned = pinned.lines().last().unwrap().to_owned();
    let legacy = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../keys/xone-release-2026-v1.minisign.pub"),
    )
    .unwrap();
    let legacy = legacy.lines().last().unwrap().to_owned();
    assert_ne!(pinned, legacy, "the primary and the first key must differ");
    let other = "RWQOTHERKEYOTHERKEYOTHERKEYOTHERKEYOTHERKEYOTHERKEYOTHERK".to_owned();

    let bin = dir.join("xone-rs-v9.9.9-linux-amd64");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
    let sums = dir.join("SHA256SUMS");
    let digest = |p: &Path| {
        let o = Command::new("sha256sum").arg(p).output().unwrap();
        String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    fs::write(
        &sums,
        format!("{}  xone-rs-v9.9.9-linux-amd64\n", digest(&bin)),
    )
    .unwrap();
    let minisig = dir.join("SHA256SUMS.minisig");
    let sign = |key: &str| fs::write(&minisig, format!("{key}\n{}\n", digest(&sums))).unwrap();
    let path = format!("{}:/usr/bin:/bin", stub_dir.display());
    let prepare = |path: &str, extra: &[&str]| {
        Command::new(xone_bin())
            .env("PATH", path)
            .args(["upgrade", "prepare"])
            .arg(&bin)
            .args(["--at", "10", "--sums"])
            .arg(&sums)
            .args(extra)
            .args(["--datadir"])
            .arg(&dd)
            .output()
            .unwrap()
    };
    let refused = |out: std::process::Output, why: &str| {
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{why}: accepted");
        assert!(err.contains(why), "{why}: {err}");
        assert!(!dd.join("upgrades").exists(), "{why}: wrote state");
    };

    sign(&other);
    refused(prepare(&path, &[]), "bad signature");
    sign(&pinned);
    // a PATH with no minisign on it, even on a host that has one installed
    refused(
        prepare(stub_dir.parent().unwrap().to_str().unwrap(), &[]),
        "minisign is not on PATH",
    );
    fs::write(
        &sums,
        format!(
            "{}\n0000  extra\n",
            fs::read_to_string(&sums).unwrap().trim_end()
        ),
    )
    .unwrap();
    refused(prepare(&path, &[]), "bad signature");
    fs::write(
        &sums,
        format!("{}  xone-rs-v9.9.9-linux-amd64\n", digest(&bin)),
    )
    .unwrap();

    let out = prepare(&path, &["--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["status"], json!("staged"));

    // a signature by the first key (v0.2.13 and earlier) is accepted too
    let _ = fs::remove_dir_all(&dd);
    sign(&legacy);
    let out = prepare(&path, &["--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // --pubkey replaces the pinned keys
    let _ = fs::remove_dir_all(&dd);
    let key_file = dir.join("other.pub");
    fs::write(&key_file, format!("untrusted comment: test\n{other}\n")).unwrap();
    sign(&other);
    let out = prepare(&path, &["--pubkey", key_file.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Every mix of signer (pinned key, first key, another key, no signature file), sums file
/// (signed or changed after signing), `minisign` on PATH or not, and `--pubkey` or not: `prepare`
/// stages exactly when a present `minisign` accepts the signature, and writes nothing otherwise.
#[test]
fn prepare_stages_exactly_when_minisign_accepts_for_every_generated_case() {
    let dir = scratch("minisign-gen");
    let dd = dir.join("dd");
    let stub_dir = dir.join("stub");
    fs::create_dir_all(&stub_dir).unwrap();
    fs::write(stub_dir.join("minisign"), MINISIGN_STUB).unwrap();
    fs::set_permissions(stub_dir.join("minisign"), fs::Permissions::from_mode(0o755)).unwrap();
    let key = |f: &str| {
        let t = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../keys")
                .join(f),
        )
        .unwrap();
        t.lines().last().unwrap().to_owned()
    };
    let pinned = key("xone-release.minisign.pub");
    let first = key("xone-release-2026-v1.minisign.pub");
    let other = "RWQOTHERKEYOTHERKEYOTHERKEYOTHERKEYOTHERKEYOTHERKEYOTHERK".to_owned();
    let custom = dir.join("custom.pub");
    fs::write(&custom, format!("untrusted comment: test\n{other}\n")).unwrap();
    let bin = dir.join("xone-rs-v9.9.9-linux-amd64");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
    let sums = dir.join("SHA256SUMS");
    let sig = dir.join("SHA256SUMS.minisig");
    let digest = |p: &Path| {
        let o = Command::new("sha256sum").arg(p).output().unwrap();
        String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    let good = format!("{}  xone-rs-v9.9.9-linux-amd64\n", digest(&bin));
    let with_path = format!("{}:/usr/bin:/bin", stub_dir.display());
    let without = dir.to_str().unwrap().to_owned();
    for signer in [Some(&pinned), Some(&first), Some(&other), None] {
        for tampered in [false, true] {
            for on_path in [true, false] {
                for use_pubkey in [false, true] {
                    let _ = fs::remove_dir_all(&dd);
                    fs::write(&sums, &good).unwrap();
                    let _ = fs::remove_file(&sig);
                    if let Some(k) = signer {
                        fs::write(&sig, format!("{k}\n{}\n", digest(&sums))).unwrap();
                    }
                    if tampered {
                        fs::write(&sums, format!("{good}0000  extra\n")).unwrap();
                    }
                    let mut cmd = Command::new(xone_bin());
                    cmd.env("PATH", if on_path { &with_path } else { &without })
                        .args(["upgrade", "prepare"])
                        .arg(&bin)
                        .args(["--at", "10", "--sums"])
                        .arg(&sums);
                    if use_pubkey {
                        cmd.arg("--pubkey").arg(&custom);
                    }
                    let out = cmd.arg("--datadir").arg(&dd).output().unwrap();
                    let trusted: &[&String] = if use_pubkey {
                        &[&other]
                    } else {
                        &[&pinned, &first]
                    };
                    let want = on_path && !tampered && signer.is_some_and(|k| trusted.contains(&k));
                    let case = format!(
                        "signer {} tampered {tampered} on_path {on_path} pubkey {use_pubkey}: {}",
                        signer.map_or("none", |k| &k[..8]),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    assert_eq!(out.status.success(), want, "{case}");
                    assert_eq!(dd.join("upgrades").exists(), want, "wrote state: {case}");
                }
            }
        }
    }
    let _ = fs::remove_dir_all(&dir);
}
