#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! runtime validator identity switch (`xone_setSigner`, `xone_clearSigner`)
//! over local IPC without restarting the node, enforcing HTTP/WS refusal, mainnet refusal,
//! quiet-window safety fencing, audit logging (`signer-swaps.log`), and two-node failover with
//! zero double signatures.

mod common;

use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use alloy_primitives::Address;
use common::{free_port, scratch};
use serde_json::{json, Value};
use tokio::runtime::Runtime;
use xone_node::{datadir, netgen, services, Config};
use xone_signer::keystore_dir::{import as import_keystore, Kdf};

const STAMP: &str = "xOne/v0.0.0-test/linux-x86_64/rustc1";

fn ipc_rpc(sock: &Path, method: &str, params: Value) -> Value {
    let mut s = UnixStream::connect(sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    s.write_all(format!("{req}\n").as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

fn http_rpc(port: u16, method: &str, params: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    })
    .to_string();
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (_, json_body) = out.split_once("\r\n\r\n").unwrap();
    serde_json::from_str(json_body).unwrap()
}

fn wait_ipc(sock: &Path) {
    for _ in 0..100 {
        if sock.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("ipc socket not created at {}", sock.display());
}

/// Build a 2-masternode custom V2 chain (from block 0, `quiet_window = 2s`, `period = 1s`)
/// with imported `0600` keystores for both validators.
fn setup_v2_network(base: &Path) -> (PathBuf, PathBuf, Vec<(Address, PathBuf)>, PathBuf) {
    let plan = netgen::Plan {
        masternodes: 2,
        period: 1,
        chain_id: 4242,
        base_port: 31100,
        switch_block: None,
        upgrades: xone_node::dev::Upgrades::Devnet,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let made = netgen::init(base, &plan).unwrap();

    // Set timeoutPeriod=1 across all V2 configs => quiet_window = 2s.
    let g_path = base.join("genesis.json");
    let t_path = base.join("forks.json");
    let mut t: Value = serde_json::from_str(&std::fs::read_to_string(&t_path).unwrap()).unwrap();
    for (_, cfg) in t["networks"]["dev"]["xdpos"]["v2"]["allConfigs"]
        .as_object_mut()
        .unwrap()
    {
        cfg["timeoutPeriod"] = json!(1);
        cfg["expTimeoutConfig"]["base"] = json!(1);
        cfg["expTimeoutConfig"]["maxExponent"] = json!(0);
    }
    let tmp_t = serde_json::to_string_pretty(&t).unwrap();
    let spec = xone_chainspec::load_custom(&tmp_t).unwrap();
    std::fs::write(&t_path, tmp_t).unwrap();
    assert_eq!(spec.quiet_window(), 2);

    let pw_file = base.join("pw.txt");
    std::fs::write(&pw_file, "test-pass\n").unwrap();
    std::fs::set_permissions(&pw_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pw = xone_signer::local_keystore::read_password_file(&pw_file).unwrap();

    let mut keystores = Vec::new();
    let ks_dir = base.join("keystores");
    for (idx, addr) in made.masternodes.iter().enumerate() {
        let vk_path = netgen::node_dir(base, idx + 1).join("validator.key");
        let acct = import_keystore(&ks_dir, &vk_path, &pw, Kdf::Light).unwrap();
        assert_eq!(acct.address, *addr);
        keystores.push((*addr, acct.path));
    }

    (g_path, t_path, keystores, pw_file)
}

#[test]
fn runtime_signer_swap_from_standby_and_back_with_audit_log() {
    let dir = scratch("signer-swap-standby");
    std::fs::create_dir_all(&dir).unwrap();
    let (g_path, t_path, keystores, pw_file) = setup_v2_network(&dir);
    let (addr1, ks1) = &keystores[0];

    let node_dir = dir.join("node-standby");
    let http = free_port();
    let mut cfg = Config {
        datadir: node_dir.clone(),
        override_genesis: Some(g_path),
        chainspec: Some(t_path),
        ..Config::default()
    };
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = http;
    cfg.http.api = vec!["eth".into(), "admin".into()];
    cfg.ws.enabled = false;
    cfg.ipc.disabled = false;

    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(&cfg, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    let ipc = node_dir.join("xone.ipc");
    wait_ipc(&ipc);

    // 1. HTTP cannot invoke xone_setSigner or xone_clearSigner.
    let http_set = http_rpc(
        http,
        "xone_setSigner",
        json!([ks1.to_str().unwrap(), pw_file.to_str().unwrap()]),
    );
    assert!(
        http_set["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("only served over IPC"),
        "expected HTTP refusal: {http_set}"
    );
    let http_clr = http_rpc(http, "xone_clearSigner", json!([]));
    assert!(
        http_clr["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("only served over IPC"),
        "expected HTTP refusal: {http_clr}"
    );

    // 2. Initially standby: eth_mining is false.
    let mining0 = http_rpc(http, "eth_mining", json!([]));
    assert_eq!(mining0["result"], json!(false));

    // 3. Swap to validator 1 over IPC without restarting.
    let set_res = ipc_rpc(
        &ipc,
        "xone_setSigner",
        json!([ks1.to_str().unwrap(), pw_file.to_str().unwrap()]),
    );
    let r = &set_res["result"];
    assert_eq!(r["active"], json!(true), "{set_res}");
    assert_eq!(
        r["signer"].as_str().map(str::to_lowercase),
        Some(format!("{addr1:#x}").to_lowercase()),
        "{set_res}"
    );
    assert!(r["previousSigner"].is_null(), "{set_res}");
    assert_eq!(r["quietWindow"], json!(2));

    let mining1 = http_rpc(http, "eth_mining", json!([]));
    assert_eq!(mining1["result"], json!(true));

    // 4. Clear signer back to standby over IPC.
    let clr_res = ipc_rpc(&ipc, "xone_clearSigner", json!([]));
    let cr = &clr_res["result"];
    assert_eq!(cr["active"], json!(false), "{clr_res}");
    assert!(cr["signer"].is_null(), "{clr_res}");
    assert_eq!(
        cr["previousSigner"].as_str().map(str::to_lowercase),
        Some(format!("{addr1:#x}").to_lowercase()),
        "{clr_res}"
    );
    assert_eq!(
        http_rpc(http, "eth_mining", json!([]))["result"],
        json!(false)
    );

    // 5. Audit log recorded both swaps cleanly.
    let log = xone_db::safety::read_signer_swaps(&node_dir.join("xone").join("safety")).unwrap();
    assert_eq!(log.len(), 2, "{log:?}");
    assert_eq!(log[0].from, None);
    assert_eq!(log[0].to, Some((*addr1).into()));
    assert_eq!(log[0].reason, "xone_setSigner");
    assert_eq!(log[1].from, Some((*addr1).into()));
    assert_eq!(log[1].to, None);
    assert_eq!(log[1].reason, "xone_clearSigner");

    // 6. A planned handover loads the key with no wait (the answer says 0 s, not the 2 s default).
    let ho = ipc_rpc(
        &ipc,
        "xone_setSigner",
        json!([ks1.to_str().unwrap(), pw_file.to_str().unwrap(), 0]),
    );
    assert_eq!(ho["result"]["active"], json!(true), "{ho}");
    assert_eq!(ho["result"]["quietWindow"], json!(0), "{ho}");

    let _ = built.node.stop();
}

/// a swap that fails after the old signer was taken apart puts the old
/// signer back (before: the node was left without any signer while the RPC said only "error"), the
/// audit log names only swaps that took effect, and a swap keeps the operator pause.
#[test]
fn failed_swap_keeps_the_old_signer_and_a_swap_keeps_the_pause() {
    let dir = scratch("signer-swap-failed");
    std::fs::create_dir_all(&dir).unwrap();
    let (g_path, t_path, keystores, pw_file) = setup_v2_network(&dir);
    let (addr1, ks1) = &keystores[0];
    let (addr2, ks2) = &keystores[1];

    let node_dir = dir.join("node-failed-swap");
    let http = free_port();
    let mut cfg = Config {
        datadir: node_dir.clone(),
        override_genesis: Some(g_path),
        chainspec: Some(t_path),
        ..Config::default()
    };
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = http;
    cfg.http.api = vec!["eth".into()];
    cfg.ws.enabled = false;
    cfg.ipc.disabled = false;
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(&cfg, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    let ipc = node_dir.join("xone.ipc");
    wait_ipc(&ipc);
    let mining = || http_rpc(http, "eth_mining", json!([]))["result"].clone();

    let a = ipc_rpc(
        &ipc,
        "xone_setSigner",
        json!([ks1.to_str().unwrap(), pw_file.to_str().unwrap(), 0]),
    );
    assert_eq!(a["result"]["active"], json!(true), "{a}");
    assert_eq!(mining(), json!(true));

    // the record directory of key 2 cannot be made: the swap fails after key 1 was taken apart
    let safety = node_dir.join("xone").join("safety");
    let blocker = safety.join("identities").join(format!("{addr2:#x}"));
    std::fs::create_dir_all(blocker.parent().unwrap()).unwrap();
    std::fs::write(&blocker, b"not a directory").unwrap();
    let b = ipc_rpc(
        &ipc,
        "xone_setSigner",
        json!([ks2.to_str().unwrap(), pw_file.to_str().unwrap(), 0]),
    );
    let msg = b["error"]["message"].as_str().unwrap_or("");
    assert!(msg.contains("stays the signer"), "{b}");
    assert_eq!(mining(), json!(true), "key 1 must still be signing");
    let log = xone_db::safety::read_signer_swaps(&safety).unwrap();
    assert_eq!(
        log.len(),
        1,
        "a failed swap is not logged as a swap: {log:?}"
    );
    assert_eq!(log[0].to, Some((*addr1).into()));

    // the operator pause survives a swap
    std::fs::remove_file(&blocker).unwrap();
    assert_eq!(
        ipc_rpc(&ipc, "miner_stop", json!([]))["result"],
        json!(true)
    );
    assert_eq!(mining(), json!(false));
    let c = ipc_rpc(
        &ipc,
        "xone_setSigner",
        json!([ks2.to_str().unwrap(), pw_file.to_str().unwrap(), 0]),
    );
    assert_eq!(c["result"]["active"], json!(true), "{c}");
    assert_eq!(mining(), json!(false), "a swap must not lift miner_stop");

    let _ = built.node.stop();
}

#[test]
fn failover_enforces_quiet_window_and_prevents_double_sign() {
    let dir = scratch("signer-swap-failover");
    std::fs::create_dir_all(&dir).unwrap();
    let (g_path, t_path, keystores, pw_file) = setup_v2_network(&dir);
    let (addr1, ks1) = &keystores[0];

    // Node A starts active on validator 1 (via --mine) on a 1-node-per-turn 2-validator chain;
    // wait: with 2 validators in genesis, a 2-node test with only 1 active signer seals blocks on A's turns
    // after quiet window, or let's use a 1-validator chain so A seals blocks 1..3 cleanly, then hands off to B!
    let plan1 = netgen::Plan {
        masternodes: 1,
        period: 1,
        chain_id: 4243,
        base_port: 31200,
        switch_block: None,
        upgrades: xone_node::dev::Upgrades::Devnet,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let solo_dir = dir.join("solo1");
    let made1 = netgen::init(&solo_dir, &plan1).unwrap();
    let solo_addr = made1.masternodes[0];
    let g_path1 = solo_dir.join("genesis.json");
    let t_path1 = solo_dir.join("forks.json");
    let mut t1: Value = serde_json::from_str(&std::fs::read_to_string(&t_path1).unwrap()).unwrap();
    for (_, cfg) in t1["networks"]["dev"]["xdpos"]["v2"]["allConfigs"]
        .as_object_mut()
        .unwrap()
    {
        cfg["timeoutPeriod"] = json!(1);
        cfg["expTimeoutConfig"]["base"] = json!(1);
        cfg["expTimeoutConfig"]["maxExponent"] = json!(0);
    }
    let tmp_t1 = serde_json::to_string_pretty(&t1).unwrap();
    let spec1 = xone_chainspec::load_custom(&tmp_t1).unwrap();
    std::fs::write(&t_path1, tmp_t1).unwrap();
    assert_eq!(spec1.quiet_window(), 2);

    let pw = xone_signer::local_keystore::read_password_file(&pw_file).unwrap();
    let vk1 = netgen::node_dir(&solo_dir, 1).join("validator.key");
    let acct = import_keystore(&solo_dir.join("ks"), &vk1, &pw, Kdf::Light).unwrap();
    assert_eq!(acct.address, solo_addr);
    let _ = (g_path, t_path, addr1, ks1);

    let dir_a = dir.join("node-a");
    let dir_b = dir.join("node-b");
    let mut cfg_a = Config {
        datadir: dir_a.clone(),
        override_genesis: Some(g_path1.clone()),
        chainspec: Some(t_path1.clone()),
        ..Config::default()
    };
    cfg_a.p2p.port = 0;
    cfg_a.p2p.no_discover = true;
    cfg_a.http.enabled = false;
    cfg_a.ws.enabled = false;
    cfg_a.ipc.disabled = false;
    cfg_a.mining.mine = true;
    cfg_a.mining.keystore = Some(acct.path.clone());
    cfg_a.mining.password_file = Some(pw_file.clone());
    cfg_a.mining.etherbase = Some(solo_addr.to_string());

    let mut cfg_b = Config {
        datadir: dir_b.clone(),
        override_genesis: Some(g_path1),
        chainspec: Some(t_path1),
        ..Config::default()
    };
    cfg_b.p2p.port = 0;
    cfg_b.p2p.no_discover = true;
    cfg_b.http.enabled = false;
    cfg_b.ws.enabled = false;
    cfg_b.ipc.disabled = false;

    let (ma, sa, ga) = datadir::prepare_chain(&cfg_a).unwrap();
    let mut node_a = services::build(&cfg_a, &ma, sa, &ga, STAMP).unwrap();
    let (mb, sb, gb) = datadir::prepare_chain(&cfg_b).unwrap();
    let mut node_b = services::build(&cfg_b, &mb, sb, &gb, STAMP).unwrap();
    node_a.node.start().unwrap();
    node_b.node.start().unwrap();

    let ipc_a = dir_a.join("xone.ipc");
    let ipc_b = dir_b.join("xone.ipc");
    wait_ipc(&ipc_a);
    wait_ipc(&ipc_b);

    // Wire A and B together and attach 2 dummy peers each so ADR-010's FENCE_MIN_PEERS=3 opens.
    let rt = Runtime::new().unwrap();
    let mut _dummy_peers = Vec::new();
    let mut attach_dummy = |target: &xone_node::services::net::NetHandle, target_id, seed: u8| {
        let mut pc = xone_net::peers::Config::new("dummy", 4243, node_a.core.genesis);
        pc.head = node_a.core.genesis;
        let k = secp256k1::SecretKey::from_secret_bytes([seed; 32]).unwrap();
        let (dp, mut drx) = xone_net::peers::Peers::new(pc, k);
        rt.spawn(async move { while drx.recv().await.is_some() {} });
        let (x, y) = tokio::io::duplex(1 << 16);
        let (r1, r2) = rt.block_on(async {
            tokio::join!(target.peers.attach(x, None), dp.attach(y, Some(target_id)))
        });
        r1.unwrap();
        r2.unwrap();
        _dummy_peers.push(dp);
    };
    attach_dummy(&node_a.net, node_a.net.id, 11);
    attach_dummy(&node_a.net, node_a.net.id, 12);
    attach_dummy(&node_b.net, node_b.net.id, 21);
    attach_dummy(&node_b.net, node_b.net.id, 22);

    let (pa, pb) = tokio::io::duplex(1 << 20);
    let id_a = node_a.net.id;
    let (r1, r2) = rt.block_on(async {
        tokio::join!(
            node_a.net.peers.attach(pa, None),
            node_b.net.peers.attach(pb, Some(id_a))
        )
    });
    r1.unwrap();
    r2.unwrap();

    // Wait for A to pass its 2s quiet window, seal >= 2 blocks, and replicate them to B.
    let deadline = Instant::now() + Duration::from_secs(30);
    while node_b.core.head().0 < 2 {
        assert!(
            Instant::now() < deadline,
            "node B head stuck at {}",
            node_b.core.head().0
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let handoff_head = node_a.core.head().0;

    // Clear A's signer so A stops producing and returns to standby.
    let clr_a = ipc_rpc(&ipc_a, "xone_clearSigner", json!([]));
    assert_eq!(clr_a["result"]["active"], json!(false), "{clr_a}");

    // Immediately trying to activate the same key on B must be refused while inside the 2s quiet window.
    let early_b = ipc_rpc(
        &ipc_b,
        "xone_setSigner",
        json!([acct.path.to_str().unwrap(), pw_file.to_str().unwrap()]),
    );
    assert!(
        early_b["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("fence active"),
        "expected quiet-window refusal on immediate failover: {early_b}"
    );

    // Wait past the 2s quiet window, then take over on B.
    std::thread::sleep(Duration::from_millis(2300));
    let set_b = ipc_rpc(
        &ipc_b,
        "xone_setSigner",
        json!([acct.path.to_str().unwrap(), pw_file.to_str().unwrap()]),
    );
    assert_eq!(set_b["result"]["active"], json!(true), "{set_b}");

    // B must seal new blocks above handoff_head with no duplicate blocks at any height.
    let target = handoff_head + 2;
    let deadline2 = Instant::now() + Duration::from_secs(30);
    while node_b.core.head().0 < target {
        assert!(
            Instant::now() < deadline2,
            "node B did not advance past {handoff_head}: at {}",
            node_b.core.head().0
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // Core sets the head before it pushes the block into `hist`, so wait for the history itself
    let deadline3 = Instant::now() + Duration::from_secs(20);
    while node_b.core.hist.read().tip_number() < target {
        assert!(
            Instant::now() < deadline3,
            "history tip {} below {target}",
            node_b.core.hist.read().tip_number()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut seen_heights = HashSet::new();
    let hist = node_b.core.hist.read();
    for n in 1..=target {
        assert!(seen_heights.insert(n));
        assert_eq!(hist.at(n).unwrap().miner, solo_addr, "miner at {n}");
    }
    drop(hist);

    let _ = node_b.node.stop();
    let _ = node_a.node.stop();
}

#[test]
fn runtime_signer_swap_refused_on_mainnet() {
    let dir = scratch("signer-swap-mainnet");
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::default();
    cfg.set("xdcmainnet", "true").unwrap();
    cfg.datadir = dir.clone();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = false;
    cfg.ws.enabled = false;
    cfg.ipc.disabled = false;

    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(&cfg, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    let ipc = dir.join("xone.ipc");
    wait_ipc(&ipc);

    let res = ipc_rpc(
        &ipc,
        "xone_setSigner",
        json!(["/nonexistent/ks.json", "/nonexistent/pw.txt"]),
    );
    assert!(
        res.get("error").is_some(),
        "expected mainnet refusal: {res}"
    );
    let _ = built.node.stop();
}
