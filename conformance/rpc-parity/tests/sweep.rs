#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! The sweep is a gate: no recorded geth-XDC answer that xone-rpc can be replayed on may differ.

use serde_json::Value;
use std::process::Command;

fn sweep(net: &str) -> Value {
    let out = std::env::temp_dir().join(format!("rpc-parity-{net}-{}", std::process::id()));
    let st = Command::new(env!("CARGO_BIN_EXE_rpc-parity"))
        .args(["--network", net, "--out", out.to_str().unwrap()])
        .status()
        .unwrap();
    let rep: Value =
        serde_json::from_slice(&std::fs::read(out.join(format!("{net}.json"))).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    assert!(
        st.success(),
        "the sweep found a difference: {}",
        rep["summary"]
    );
    rep
}

#[test]
fn apothem_replay_window_has_no_difference_and_compares_real_rows() {
    let r = sweep("apothem");
    assert_eq!(r["summary"]["differ"], 0);
    // calls recorded with their prestate at 9 blocks from the first rows to after Prague (
    // state and block overrides): overrides, access lists, the struct logger and the native tracers
    let eq = |name: &str| {
        r["methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["method"] == name)
            .map_or(0, |x| x["equal"].as_u64().unwrap())
    };
    assert!(eq("debug_traceCall") >= 490, "{}", r["summary"]);
    assert!(
        eq("eth_call") >= 120 && eq("eth_estimateGas") >= 120,
        "{}",
        r["summary"]
    );
    assert!(eq("eth_createAccessList") >= 110, "{}", r["summary"]);
    // The V1 block signers and finality recorded from the archive are compared, not skipped
    for m in [
        "eth_getBlockSignersByNumber",
        "eth_getBlockSignersByHash",
        "eth_getBlockFinalityByNumber",
        "eth_getBlockFinalityByHash",
    ] {
        assert!(eq(m) >= 19, "{m}: {}", r["summary"]);
    }
    // eth_config: three nulls, as the archive
    assert!(r["methods"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["method"] == "eth_config" && x["equal"] == 1));
    assert!(
        r["summary"]["equal"].as_u64().unwrap() > 400,
        "{}",
        r["summary"]
    );
    // XDPoS_getBlockInfoByEpochNum: the 18 V1 rows recorded against live Apothem /
    // XDPoSChain v3.0.0 match xOne and are equal. The epoch-2 row (first block 1801)
    // is above the replayed tip and is not-backed. The pin-vs-v3 allowlist is gone.
    let rows = r["rows"].as_array().unwrap();
    let epoch_rows = |status: &str, note: &str| {
        rows.iter()
            .filter(|x| {
                x["method"] == "XDPoS_getBlockInfoByEpochNum"
                    && x["status"] == status
                    && x["note"].as_str().unwrap().contains(note)
            })
            .count()
    };
    assert_eq!(epoch_rows("allowlisted", ""), 0, "{}", r["summary"]);
    assert_eq!(epoch_rows("equal", ""), 18, "{}", r["summary"]);
    assert_eq!(
        epoch_rows(
            "not-backed",
            "above the replayed tip 1800: xOne answers epoch not reached"
        ),
        1
    );
    // Every method of the issue's list has at least one compared row or a stated reason.
    assert!(rows
        .iter()
        .all(|x| x["status"] != "not-backed" || !x["note"].as_str().unwrap().is_empty()));
}

#[test]
fn net2040_is_reported_not_backed_never_skipped() {
    let r = sweep("net2040");
    assert_eq!(r["summary"]["differ"], 0);
    assert!(r["summary"]["not_backed"].as_u64().unwrap() > 1000);
    // calls recorded with the state they read (prestate.py) are compared, not skipped
    let m = |name: &str| {
        r["methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["method"] == name)
            .map_or(0, |x| x["equal"].as_u64().unwrap())
    };
    assert!(m("eth_createAccessList") >= 100, "{}", r["summary"]);
    // the struct logger, byte for byte, on 96 calls
    assert!(m("debug_traceCall") >= 680, "{}", r["summary"]);
    // state and block overrides, 112 calls each
    assert!(m("eth_call") >= 100, "{}", r["summary"]);
    assert!(m("eth_estimateGas") >= 100, "{}", r["summary"]);
}
