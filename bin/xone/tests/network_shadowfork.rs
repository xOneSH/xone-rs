//! `xone network shadowfork` makes a private network whose genesis holds the head state of
//! a stopped source datadir, with the local masternodes in the 0x88 candidate list.
mod fixture;

use fixture::DevNode;

const SEED: &[&str] = &["--dev.seed", "shadowfork-fixture", "--dev.period", "1"];
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

fn hexnum(v: &serde_json::Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn shadowfork(
    source: &std::path::Path,
    out: &std::path::Path,
    chain: &str,
) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["network", "shadowfork", "--source"])
        .arg(source)
        .arg("--out")
        .arg(out)
        .args([
            "--masternodes",
            "2",
            "--chain-id",
            chain,
            "--base-port",
            "31700",
        ])
        .output()
        .unwrap()
}

/// A contract that stores 0x2a at slot 5 on a dev chain: (node, contract address).
fn source(name: &str) -> (DevNode, String) {
    let n = DevNode::start(name, SEED).unwrap();
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(KEY)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let price = u128::from(hexnum(&n.rpc("eth_gasPrice", "[]"))) * 2;
    // PUSH1 0x2a PUSH1 5 SSTORE, then RETURN(0, 1) of one zero byte: the account keeps code
    let init = alloy_primitives::Bytes::from(
        alloy_primitives::hex::decode("602a60055560016000f3").unwrap(),
    );
    let raw = xone_node::build_bench::sign(&key, n.chain_id, 0, None, price, 100_000, None, &init);
    let h = n.rpc(
        "eth_sendRawTransaction",
        &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
    );
    assert!(h.is_string(), "{h} {}", n.log_tail());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let addr = loop {
        let r = n.rpc("eth_getTransactionReceipt", &format!("[{h}]"));
        if let Some(a) = r["contractAddress"].as_str() {
            break a.to_lowercase();
        }
        assert!(
            std::time::Instant::now() < end,
            "not mined\n{}",
            n.log_tail()
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    (n, addr)
}

#[test]
fn a_shadow_fork_carries_the_source_state_and_names_the_local_masternodes() {
    let (n, contract) = source("sf-a");
    // a running source is refused: its head would move while it is read
    let out = n.dir.join("sf-running");
    let r = shadowfork(&n.datadir, &out, "7777");
    assert!(!r.status.success());
    assert!(
        String::from_utf8_lossy(&r.stderr).contains("is the node running"),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let datadir = n.kill_keep();
    let out = datadir.with_extension("sf");
    let _ = std::fs::remove_dir_all(&out);
    // the chain ids of XDC mainnet and Apothem are refused
    for id in ["50", "51"] {
        let r = shadowfork(&datadir, &out, id);
        assert!(!r.status.success(), "{id}");
        assert!(String::from_utf8_lossy(&r.stderr).contains("--chain-id"));
    }
    let r = shadowfork(&datadir, &out, "7777");
    let text = String::from_utf8_lossy(&r.stdout).to_string();
    assert!(
        r.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(text.contains("chain id 7777"), "{text}");
    let g: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("genesis.json")).unwrap()).unwrap();
    assert_eq!(g["config"]["chainId"], 7777);
    let c = &g["alloc"][contract.trim_start_matches("0x")];
    assert_eq!(
        c["storage"][format!("0x{:064x}", 5)],
        format!("0x{:064x}", 0x2a),
        "{c}"
    );
    assert_eq!(c["code"], "0x00", "{c}");
    // 0x88 slot 8: the candidate array holds the two local masternodes
    let v = &g["alloc"]["0000000000000000000000000000000000000088"]["storage"];
    assert_eq!(v[format!("0x{:064x}", 8)], format!("0x{:064x}", 2), "{v}");
    for k in 1..=2 {
        assert!(out.join(format!("node{k}/validator.key")).exists());
        assert!(out.join(format!("node{k}/config.toml")).exists());
    }
    // the genesis loads: the fork table carries its hash
    let t: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("forks.json")).unwrap()).unwrap();
    assert!(t["networks"]["dev"]["genesis"]["hash"].as_str().is_some());
    assert!(!out.join("source-state.jsonl").exists());
    let _ = std::fs::remove_dir_all(&out);
    let _ = std::fs::remove_dir_all(&datadir);
}
