//! `xone db clear` and `xone db drop --chain-data` against a disposable `--dev` node (tempdir
//! datadir only): a running node refuses a clear; after a stop, clearing the log index and a
//! restart leave `eth_getLogs` answering as an untouched copy does (the rebuild itself needs a
//! committed link that --dev lacks: crates/xone-sync/tests/retain_logs.rs covers it); a drop keeps the keys,
//! config and chain marker; a canonical table is refused with the allowed list.
mod fixture;

use alloy_primitives::Bytes;
use fixture::DevNode;
use std::path::Path;

const SEED: &[&str] = &["--dev.seed", "db-clear-devnet", "--dev.period", "1"];
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// `xone db <args> --datadir <dd>`: (success, stdout + stderr).
fn db(dd: &Path, args: &[&str]) -> (bool, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .arg("db")
        .args(args)
        .arg("--datadir")
        .arg(dd)
        .output()
        .unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.success(), s)
}

fn hexnum(v: &serde_json::Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn logs(n: &DevNode, to: u64) -> serde_json::Value {
    n.rpc(
        "eth_getLogs",
        &format!(r#"[{{"fromBlock":"0x1","toBlock":"{to:#x}"}}]"#),
    )
}

/// Rows of LogIndex, read from the refusal text of a clear without `--yes` (a stopped node).
fn log_rows(dd: &Path) -> u64 {
    let (_, out) = db(dd, &["clear", "LogIndex"]);
    out.split("would clear ")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no row count in {out:?}"))
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy_dir(&src, &dst);
        } else if e.file_name() != "xone.ipc" {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

/// Four blocks, each holding a transaction whose init code emits one log.
fn mined_with_logs(n: &DevNode) -> u64 {
    assert_eq!(n.rpc("evm_setAutomine", "[false]"), serde_json::json!(true));
    let chain = hexnum(&n.rpc("eth_chainId", "[]"));
    let price = u128::from(hexnum(&n.rpc("eth_gasPrice", "[]"))) * 2;
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(KEY)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    // PUSH0 PUSH0 LOG0 STOP: one log with no topic and no data
    let init = Bytes::from(alloy_primitives::hex::decode("5f5fa000").unwrap());
    for i in 0..4u64 {
        let raw = xone_node::build_bench::sign(&key, chain, i, None, price, 100_000, None, &init);
        let h = n.rpc(
            "eth_sendRawTransaction",
            &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
        );
        assert!(h.is_string(), "tx {i}: {h} {}", n.log_tail());
        // evm_mine can be satisfied by a block that was already being built: mine until
        // this transaction has its receipt
        let mut rec = serde_json::Value::Null;
        for _ in 0..20 {
            n.rpc("evm_mine", "[1]");
            rec = n.rpc(
                "eth_getTransactionReceipt",
                &format!(r#"["{}"]"#, h.as_str().unwrap()),
            );
            if rec.is_object() {
                break;
            }
        }
        assert_eq!(rec["logs"].as_array().map(Vec::len), Some(1), "{rec}");
    }
    hexnum(&n.rpc("eth_blockNumber", "[]"))
}

#[test]
fn clear_log_index_refused_while_running_then_logs_equal_the_control_after_a_restart() {
    let n = DevNode::start("clear-a", SEED).unwrap();
    let head = mined_with_logs(&n);
    let want = logs(&n, head);
    assert_eq!(want.as_array().map(Vec::len), Some(4), "{want}");

    // 1: refused while the node runs
    let (ok, out) = db(&n.datadir, &["clear", "LogIndex", "--yes"]);
    assert!(!ok && out.contains("node running"), "{out}");
    assert_eq!(logs(&n, head), want, "a refused clear changed the answer");

    // control: an untouched copy of the stopped datadir
    let datadir = n.kill_keep();
    let control = datadir.with_extension("control");
    let _ = std::fs::remove_dir_all(&control);
    copy_dir(&datadir, &control);
    let rows = log_rows(&datadir);
    assert!(rows > 0, "the dev chain has no log index rows");

    // 2: clear with --yes after the stop, restart, same answers as the control
    let (ok, out) = db(&datadir, &["clear", "LogIndex", "--yes"]);
    assert!(
        ok && out.contains(&format!("cleared {rows} row(s)")),
        "{out}"
    );
    assert_eq!(log_rows(&datadir), 0);
    let cleared = DevNode::start_in("clear-b", SEED, Some(&datadir)).unwrap();
    let ctl = DevNode::start_in("clear-c", SEED, Some(&control)).unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let a = logs(&cleared, head);
        if a == want && a == logs(&ctl, head) {
            break;
        }
        assert!(
            std::time::Instant::now() < end,
            "logs differ from the control 60 s after the restart:\n{a}\n{want}\n{}",
            cleared.log_tail()
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    // The node rebuilds the index once a committed (quorum certificate) link exists; a --dev
    // chain has none, so the `logindex_rebuild` row is still pending and the control has none.
    // The queries above were answered by scanning receipts, as a pending rebuild requires.
    let kept = cleared.kill_keep();
    let kept_ctl = ctl.kill_keep();
    let pending = |dd: &Path| {
        db(dd, &["inspect", "--table", "Meta"])
            .1
            .contains("0x6c6f67696e6465785f72656275696c64")
    };
    assert!(pending(&kept), "no rebuild row after the clear");
    assert!(!pending(&kept_ctl), "the control has a rebuild row");
    let _ = std::fs::remove_dir_all(kept);
    let _ = std::fs::remove_dir_all(kept_ctl);
    let _ = std::fs::remove_dir_all(control);
}

#[test]
fn drop_chain_data_keeps_keys_config_and_marker_and_canonical_tables_are_refused() {
    let n = DevNode::start("clear-d", SEED).unwrap();
    n.rpc("evm_mine", "[2]");
    let dd = n.kill_keep();
    let marker = dd.join(xone_node::datadir::MARKER);
    assert!(marker.exists(), "a dev datadir has a chain marker");
    let marker_bytes = std::fs::read(&marker).unwrap();
    std::fs::create_dir_all(dd.join("keystore")).unwrap();
    let kept = [
        dd.join("keystore").join("key.json"),
        dd.join("nodekey"),
        dd.join("config.toml"),
    ];
    for p in &kept {
        std::fs::write(p, b"keep").unwrap();
    }

    // 4: a canonical table is refused, with the allowed list
    for t in ["Headers", "Bodies", "State", "Meta"] {
        let (ok, out) = db(&dd, &["clear", t, "--yes"]);
        assert!(
            !ok && out.contains("cannot be cleared; allowed: "),
            "{t}: {out}"
        );
        for allowed in [
            "CodeAnalysis",
            "LogIndex",
            "SelectiveReceipts",
            "TxStateHist",
            "Witnesses",
            "Rewards",
        ] {
            assert!(out.contains(allowed), "{t}: {allowed} missing in {out}");
        }
    }
    assert!(dd.join("xone/chain.mdbx").exists());

    // 3: drop --chain-data removes the chain and keeps the keys, config and marker
    let (ok, out) = db(&dd, &["drop", "--chain-data"]);
    assert!(!ok && dd.join("xone/chain.mdbx").exists(), "{out}");
    let (ok, out) = db(&dd, &["drop", "--chain-data", "--yes"]);
    assert!(ok, "{out}");
    assert!(!dd.join("xone/chain.mdbx").exists());
    for p in &kept {
        assert_eq!(std::fs::read(p).unwrap(), b"keep", "{} lost", p.display());
    }
    assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);
    let _ = std::fs::remove_dir_all(dd);
}
