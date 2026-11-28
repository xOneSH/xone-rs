//! #672: a `--dev` node pauses block production with `evm_setAutomine(false)` and mints exactly the
//! blocks `evm_mine` asks for.

mod fixture;

use std::{thread::sleep, time::Duration};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn num(v: &serde_json::Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap_or("0x0").trim_start_matches("0x"), 16).unwrap_or(0)
}

#[test]
fn pause_mine_and_resume() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let n = fixture::DevNode::start("dev-mining", &[]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(n.rpc("evm_setAutomine", "[false]"), serde_json::json!(true));
    sleep(Duration::from_secs(3)); // a block already being sealed lands
    let a = num(&n.rpc("eth_blockNumber", "[]"));
    sleep(Duration::from_secs(5));
    assert_eq!(
        num(&n.rpc("eth_blockNumber", "[]")),
        a,
        "a paused node made a block"
    );
    assert_eq!(n.rpc("evm_mine", "[2]"), serde_json::json!("0x0"));
    assert_eq!(num(&n.rpc("eth_blockNumber", "[]")), a + 2);
    sleep(Duration::from_secs(4));
    assert_eq!(
        num(&n.rpc("eth_blockNumber", "[]")),
        a + 2,
        "mined past the request"
    );
    let s = n.rpc("xone_devMiningStatus", "[]");
    assert_eq!(
        (s["automine"].as_bool(), s["pending"].as_u64()),
        (Some(false), Some(0)),
        "{s}"
    );
    let bad = n.rpc("evm_mine", "[0]");
    assert!(bad.get("error").is_some(), "{bad}");
    assert_eq!(n.rpc("evm_setAutomine", "[true]"), serde_json::json!(true));
    sleep(Duration::from_secs(6));
    assert!(
        num(&n.rpc("eth_blockNumber", "[]")) > a + 2,
        "automine did not resume"
    );
}

fn head_time(n: &fixture::DevNode) -> u64 {
    num(&n.rpc("eth_getBlockByNumber", r#"["latest", false]"#)["timestamp"])
}

fn wait_for_idle(n: &fixture::DevNode) {
    let mut last = num(&n.rpc("eth_blockNumber", "[]"));
    let mut quiet = 0;
    for _ in 0..60 {
        sleep(Duration::from_millis(500));
        let current = num(&n.rpc("eth_blockNumber", "[]"));
        if current == last {
            quiet += 1;
            if quiet == 4 {
                return;
            }
        } else {
            quiet = 0;
            last = current;
        }
    }
    panic!("dev chain did not become idle");
}

/// #738: `evm_setNextBlockTimestamp` gives the next block exactly that time, later blocks go on
/// from it, `evm_increaseTime` moves the clock forward, and a time before head + period is refused.
#[test]
fn next_block_time_and_increase() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let n = fixture::DevNode::start("dev-time", &[]).unwrap_or_else(|e| panic!("{e}"));
    n.rpc("evm_setAutomine", "[false]");
    wait_for_idle(&n);
    let t0 = head_time(&n);
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let target = t0.max(wall).saturating_add(10_000);
    assert_eq!(
        n.rpc("evm_setNextBlockTimestamp", &format!("[{target}]")),
        serde_json::json!(true)
    );
    assert_eq!(n.rpc("evm_mine", "[]"), serde_json::json!("0x0"));
    assert_eq!(head_time(&n), target);
    assert_eq!(n.rpc("evm_mine", "[]"), serde_json::json!("0x0"));
    let t2 = head_time(&n);
    assert!(t2 > target && t2 < target + 10, "{t2} vs {target}");
    let off = n.rpc("evm_increaseTime", "[3600]");
    assert!(off.as_u64().is_some_and(|o| o >= 3600 + 9_990), "{off}");
    assert_eq!(n.rpc("evm_mine", "[]"), serde_json::json!("0x0"));
    assert!(head_time(&n) >= t2 + 3600);
    let bad = n.rpc("evm_setNextBlockTimestamp", &format!("[{}]", head_time(&n)));
    assert!(bad.get("error").is_some(), "{bad}");
}

fn hash_at(n: &fixture::DevNode, k: u64) -> String {
    n.rpc("eth_getBlockByNumber", &format!(r#"["{k:#x}", false]"#))["hash"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// #669, #745: `evm_revert` takes the chain back to an `evm_snapshot` head and the node mines new
/// blocks at the same heights; a used snapshot is gone; `anvil_reset` goes back to genesis.
#[test]
fn snapshot_revert_and_reset() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let n = fixture::DevNode::start("dev-revert", &[]).unwrap_or_else(|e| panic!("{e}"));
    n.rpc("evm_setAutomine", "[false]");
    wait_for_idle(&n);
    assert_eq!(n.rpc("evm_mine", "[2]"), serde_json::json!("0x0"));
    let a = num(&n.rpc("eth_blockNumber", "[]"));
    let at_a = hash_at(&n, a);
    let id = n.rpc("evm_snapshot", "[]");
    assert!(id.is_string(), "{id}");
    assert_eq!(n.rpc("evm_mine", "[3]"), serde_json::json!("0x0"));
    let old = hash_at(&n, a + 1);
    assert_eq!(num(&n.rpc("eth_blockNumber", "[]")), a + 3);
    assert_eq!(
        n.rpc("evm_revert", &format!("[{id}]")),
        serde_json::json!(true)
    );
    assert_eq!(num(&n.rpc("eth_blockNumber", "[]")), a);
    assert_eq!(hash_at(&n, a), at_a);
    assert_eq!(
        n.rpc("evm_revert", &format!("[{id}]")),
        serde_json::json!(false),
        "a snapshot is used once"
    );
    // the heights above it are sealed again, as new blocks
    assert_eq!(n.rpc("evm_mine", "[2]"), serde_json::json!("0x0"));
    assert_eq!(num(&n.rpc("eth_blockNumber", "[]")), a + 2);
    assert_ne!(hash_at(&n, a + 1), old);
    assert_eq!(n.rpc("anvil_reset", "[]"), serde_json::json!(true));
    assert_eq!(num(&n.rpc("eth_blockNumber", "[]")), 0);
    let s = n.rpc("xone_devMiningStatus", "[]");
    assert_eq!(s["automine"].as_bool(), Some(true), "{s}");
    sleep(Duration::from_secs(6));
    assert!(
        num(&n.rpc("eth_blockNumber", "[]")) >= 1,
        "mining resumed after the reset"
    );
}
