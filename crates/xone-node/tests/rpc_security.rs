#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! RPC transport security through the packaged entry point (`services::build`, the code `xone` runs): `--rpc.jwtsecret`
//! closes HTTP and the WebSocket upgrade before dispatch, a bad secret file stops the start without
//! echoing the file, and the IPC socket is the owner's only. The token checks themselves are in
//! `xone-rpc/tests/rpc.rs`.

mod common;

use std::{
    io::{Read, Write},
    net::TcpStream,
    os::unix::fs::PermissionsExt,
};

use common::{free_port, scratch};
use serde_json::{json, Value};
use xone_node::{datadir, services, Config};

const STAMP: &str = "xOne/v0.0.0-test/linux-x86_64/rustc1";

/// A JWT secret file the node accepts by mode (0600), whatever the umask, so a refusal
/// below is about the file's content or absence.
fn write_owner_only(path: &std::path::Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn cfg(dir: &std::path::Path, http: u16, ws: u16) -> Config {
    let mut cfg = Config::default();
    cfg.set("apothem", "true").unwrap();
    cfg.datadir = dir.to_owned();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = http;
    cfg.ws.enabled = true;
    cfg.ws.port = ws;
    cfg
}

fn post(port: u16, extra: &str) -> String {
    post_json(
        port,
        extra,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
    )
}

fn post_json(port: u16, extra: &str, body: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: localhost\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn simulate_returns_invalid_params_for_factory_owned_overrides() {
    let dir = scratch("rpc-factory-override");
    let port = free_port();
    let mut cfg = cfg(&dir, port, free_port());
    cfg.http.api = vec!["eth".into()];
    cfg.ws.enabled = false;
    cfg.ipc.disabled = true;
    let (marker, mut spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    spec.prague = xone_chainspec::ForkBlock::At(1);
    spec.eip7997_factory = Some(xone_chainspec::ForkBlock::At(1));
    let mut built = services::build(&cfg, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();

    let simulate = |account: Value| -> Value {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_simulateV1",
            "params": [{
                "blockStateCalls": [{
                    "calls": [],
                    "stateOverrides": {
                        "0x4e59b44847b379578588920ca78fbf26c0b4956c": account
                    }
                }]
            }, "latest"]
        });
        let response = post_json(port, "", &body.to_string());
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    for (account, field) in [
        (json!({"code": "0x"}), "code"),
        (json!({"nonce": "0x0"}), "the nonce"),
    ] {
        let response = simulate(account);
        assert_eq!(response["error"]["code"], -32602, "{response}");
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&format!(
                    "sets {field}, which the EIP-7997 factory install owns at block 1"
                )),
            "{response}"
        );
    }
    let response = simulate(json!({"nonce": "0x2", "balance": "0x1"}));
    assert_eq!(
        response["result"].as_array().map(Vec::len),
        Some(1),
        "{response}"
    );
    built.node.stop().unwrap();
    drop(built);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_node_entry_point_enforces_the_jwt_secret_and_the_ipc_mode() {
    let dir = scratch("rpcsec");
    std::fs::create_dir_all(&dir).unwrap();
    let secret = dir.join("jwt.hex");
    write_owner_only(&secret, &format!("0x{}\n", "ab".repeat(32)));
    let (http, ws) = (free_port(), free_port());
    let mut c = cfg(&dir, http, ws);
    c.set("rpc.jwtsecret", secret.to_str().unwrap()).unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();

    for extra in [
        "",
        "Authorization: Bearer a.b.c\r\n",
        "X-Forwarded-For: 127.0.0.1\r\n",
    ] {
        let out = post(http, extra);
        assert!(out.starts_with("HTTP/1.1 401"), "{extra:?}: {out}");
        assert!(!out.contains("result"), "{out}");
    }
    match tungstenite::connect(format!("ws://127.0.0.1:{ws}")) {
        Err(tungstenite::Error::Http(r)) => assert_eq!(r.status(), 401),
        other => panic!("upgrade not refused: {:?}", other.map(|_| ())),
    }
    let ipc = dir.join("xone.ipc");
    for _ in 0..50 {
        if ipc.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mode = std::fs::metadata(&ipc).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    built.node.stop().unwrap();
    drop(built);

    // a secret that is not 32 bytes of hex, or no file, stops the start; the content is not echoed
    for (name, content) in [("short.hex", Some("0xdeadbeefcafe")), ("absent.hex", None)] {
        let p = dir.join(name);
        if let Some(t) = content {
            write_owner_only(&p, t);
        }
        let mut c = cfg(&dir, free_port(), free_port());
        c.set("rpc.jwtsecret", p.to_str().unwrap()).unwrap();
        let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
        let e = services::build(&c, &marker, spec, &genesis, STAMP)
            .err()
            .expect("refused");
        let e = e.to_string();
        assert!(e.contains("--rpc.jwtsecret"), "{e}");
        assert!(!e.contains("deadbeef"), "{e}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// extra listeners are their own `Rpc`: each serves only its own namespaces, and a listener
/// that cannot bind releases every one that started before it.
#[test]
fn extra_endpoints_serve_their_own_namespaces_and_release_each_other_on_a_bind_failure() {
    use xone_node::config::Endpoint;
    let dir = scratch("extra-endpoints");
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (free_port(), free_port());
    let endpoint = |port: u16, api: &[&str]| Endpoint {
        port,
        api: api.iter().map(|s| (*s).to_owned()).collect(),
        ..Endpoint::default()
    };
    let mut c = cfg(&dir, free_port(), free_port());
    c.rpc_endpoints = vec![endpoint(a, &["eth"]), endpoint(b, &["eth", "net"])];
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    let v = |port: u16, m: &str| -> serde_json::Value {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{m}","params":[]}}"#);
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            s,
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap_or_default()).unwrap()
    };
    assert!(v(a, "eth_chainId")["result"].is_string());
    assert_eq!(v(a, "net_version")["error"]["code"], -32601);
    assert!(v(b, "net_version")["result"].is_string());
    built.node.stop().unwrap();
    drop(built);

    // the second extra port is taken: the start fails and the first extra port is free again
    let (first, taken) = (free_port(), free_port());
    let _holder = std::net::TcpListener::bind(("127.0.0.1", taken)).unwrap();
    let mut c = cfg(&dir, free_port(), free_port());
    c.rpc_endpoints = vec![endpoint(first, &["eth"]), endpoint(taken, &["eth"])];
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    let e = built.node.start().expect_err("the bind fails");
    assert!(e.to_string().contains("listen"), "{e}");
    drop(built);
    std::net::TcpListener::bind(("127.0.0.1", first)).expect("the first listener was released");
    // a bad kind or port 0 stops the build
    for bad in [
        Endpoint {
            kind: "grpc".into(),
            port: 1,
            ..Endpoint::default()
        },
        Endpoint::default(),
    ] {
        let mut c = cfg(&dir, free_port(), free_port());
        c.rpc_endpoints = vec![bad];
        let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
        let e = services::build(&c, &marker, spec, &genesis, STAMP)
            .err()
            .expect("refused");
        assert!(e.to_string().contains("rpc_endpoints[0]"), "{e}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--ipc.api` replaces the IPC namespace list. A listed namespace is served (`trace`, which
/// the default list does not carry), an unlisted one is not (`debug`), and an unknown one stops the
/// start.
#[test]
fn ipc_api_chooses_the_namespaces_served_over_ipc() {
    use std::os::unix::net::UnixStream;
    let call = |ipc: &std::path::Path, method: &str| {
        let mut s = UnixStream::connect(ipc).unwrap();
        writeln!(
            s,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{method}\",\"params\":[\"latest\"]}}"
        )
        .unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(s), &mut line).unwrap();
        line
    };
    let dir = scratch("ipcapi");
    std::fs::create_dir_all(&dir).unwrap();
    let mut c = cfg(&dir, free_port(), free_port());
    c.set("ipc.api", "eth,trace").unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    let ipc = dir.join("xone.ipc");
    for _ in 0..50 {
        if ipc.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let not_found = |r: &str| r.contains("-32601");
    assert!(!not_found(&call(&ipc, "eth_blockNumber")), "eth is listed");
    assert!(!not_found(&call(&ipc, "trace_block")), "trace is listed");
    assert!(
        not_found(&call(&ipc, "debug_getRawHeader")),
        "debug is not listed"
    );
    built.node.stop().unwrap();

    let mut bad = cfg(&dir, free_port(), free_port());
    bad.set("ipc.api", "eth,nope").unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&bad).unwrap();
    let r = services::build(&bad, &marker, spec, &genesis, STAMP)
        .and_then(|mut b| b.node.start().map_err(|e| e.to_string()));
    assert!(r.is_err(), "an unknown IPC namespace starts the node");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A hoodi config: the Engine API runs on Ethereum networks only.
fn eth_cfg(dir: &std::path::Path) -> Config {
    let mut c = Config::default();
    c.set("chain", "hoodi").unwrap();
    c.datadir = dir.to_owned();
    c.p2p.port = 0;
    c.p2p.no_discover = true;
    c.authrpc.addr = "127.0.0.1".into();
    c.authrpc.port = free_port();
    c
}

/// `--authrpc.ipc` serves `engine_*` on a second Unix socket (mode 0600, no JWT); off by default
/// it creates none; an XDC chain and the regular IPC path are refused; a forkchoice call returns
/// the same result as over the JWT HTTP port.
#[test]
fn engine_api_over_ipc_is_opt_in_and_mode_0600() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    let dir = scratch("engineipc");
    std::fs::create_dir_all(&dir).unwrap();
    let off = eth_cfg(&dir);
    let (marker, spec, genesis) = datadir::prepare_chain(&off).unwrap();
    let mut built = services::build(&off, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    assert!(
        !dir.join("engine.ipc").exists(),
        "flag off: no engine socket"
    );
    built.node.stop().unwrap();

    let dir = scratch("engineipc-on");
    std::fs::create_dir_all(&dir).unwrap();
    let engine = dir.join("engine.ipc");
    let mut c = eth_cfg(&dir);
    c.set("authrpc.ipc", "true").unwrap();
    c.check_values().unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    for _ in 0..50 {
        if engine.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mode = std::fs::metadata(&engine).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "engine socket mode");
    let fcu = r#"{"jsonrpc":"2.0","id":1,"method":"engine_forkchoiceUpdatedV3","params":[{"headBlockHash":"0x1111111111111111111111111111111111111111111111111111111111111111","safeBlockHash":"0x0000000000000000000000000000000000000000000000000000000000000000","finalizedBlockHash":"0x0000000000000000000000000000000000000000000000000000000000000000"},null]}"#;
    let mut s = UnixStream::connect(&engine).unwrap();
    writeln!(s, "{fcu}").unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(s), &mut line).unwrap();
    let over_ipc: serde_json::Value = serde_json::from_str(&line).unwrap();

    let secret = std::fs::read_to_string(dir.join("jwt.hex")).unwrap();
    let mut key = [0u8; 32];
    key.copy_from_slice(&alloy_primitives::hex::decode(secret.trim()).unwrap());
    let token = xone_rpc::policy::sign_jwt(&key, services::core::now());
    let mut t = TcpStream::connect(("127.0.0.1", c.authrpc.port)).unwrap();
    write!(
        t,
        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{fcu}",
        fcu.len()
    )
    .unwrap();
    let mut out = String::new();
    t.read_to_string(&mut out).unwrap();
    let over_http: serde_json::Value =
        serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap().trim()).unwrap();
    assert!(over_ipc["result"].is_object(), "{over_ipc}");
    assert_eq!(over_ipc, over_http, "IPC and HTTP answer alike");
    built.node.stop().unwrap();

    let mut clash = eth_cfg(&dir);
    clash.set("authrpc.ipc", "true").unwrap();
    clash
        .set("authrpc.ipcpath", dir.join("xone.ipc").to_str().unwrap())
        .unwrap();
    assert!(clash.check_values().unwrap_err().contains("regular IPC"));
    let mut xdc = cfg(&dir, free_port(), free_port());
    xdc.set("authrpc.ipc", "true").unwrap();
    assert!(xdc
        .check_values()
        .unwrap_err()
        .contains("Ethereum networks"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Starts a Hoodi node with `--authrpc.ipc` and waits for the engine socket.
fn start_engine_ipc(dir: &std::path::Path) -> (Config, services::Built, std::path::PathBuf) {
    let mut c = eth_cfg(dir);
    c.set("authrpc.ipc", "true").unwrap();
    c.check_values().unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    let engine = dir.join("engine.ipc");
    for _ in 0..100 {
        if engine.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(engine.exists(), "no engine socket at {}", engine.display());
    (c, built, engine)
}

/// One request on a fresh IPC connection: the reply line, or `None` when the node closes it.
fn ipc_once(path: &std::path::Path, body: &str) -> Option<String> {
    use std::io::BufRead;
    let mut s = std::os::unix::net::UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    s.write_all(body.as_bytes()).ok()?;
    s.write_all(b"\n").ok()?;
    let mut line = String::new();
    match std::io::BufReader::new(s).read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line),
    }
}

/// The engine IPC socket takes the Engine API body cap (128 MiB, as the JWT port), not the 5 MiB
/// public cap: a 6 MiB request is answered there, while the regular IPC socket still closes on it.
#[test]
fn engine_ipc_takes_a_request_above_the_public_body_cap() {
    let dir = scratch("engineipc-body");
    std::fs::create_dir_all(&dir).unwrap();
    let (_c, mut built, engine) = start_engine_ipc(&dir);
    let pad = "a".repeat(6 << 20);
    let big = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"engine_exchangeCapabilities","params":[["{pad}"]]}}"#
    );
    let over_engine = ipc_once(&engine, &big);
    let regular =
        format!(r#"{{"jsonrpc":"2.0","id":7,"method":"eth_chainId","params":["{pad}"]}}"#);
    let over_regular = ipc_once(&dir.join("xone.ipc"), &regular);
    built.node.stop().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let line = over_engine.expect("engine IPC closed a 6 MiB request");
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["id"], 7, "{v}");
    assert!(v["result"].is_array(), "{v}");
    assert!(
        over_regular.is_none(),
        "regular IPC keeps the public body cap"
    );
}

/// A consensus client catching up sends newPayload back to back: 16 calls on one engine IPC
/// connection get no `-32005 limit exceeded` (the public bucket and C3 concurrency would refuse most).
#[test]
fn engine_ipc_does_not_rate_limit_a_newpayload_burst() {
    use std::io::BufRead;
    let dir = scratch("engineipc-rate");
    std::fs::create_dir_all(&dir).unwrap();
    let (_c, mut built, engine) = start_engine_ipc(&dir);
    let np = r#"{"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[{},[],"0x0000000000000000000000000000000000000000000000000000000000000000"]}"#;
    let mut s = std::os::unix::net::UnixStream::connect(&engine).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let mut rd = std::io::BufReader::new(s.try_clone().unwrap());
    let mut limited = 0;
    let mut answered = 0;
    for _ in 0..16 {
        writeln!(s, "{np}").unwrap();
        let mut line = String::new();
        if rd.read_line(&mut line).unwrap() > 0 {
            answered += 1;
        }
        if line.contains("-32005") {
            limited += 1;
        }
    }
    drop(rd);
    drop(s);
    built.node.stop().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(answered, 16);
    assert_eq!(
        limited, 0,
        "engine IPC rate-limited {limited} of 16 newPayload calls"
    );
}

/// The service refuses the engine socket on an XDC chain even when `Config::check_values` was
/// skipped, so no caller of `services::build` opens it there.
#[test]
fn engine_ipc_is_refused_on_an_xdc_chain_without_check_values() {
    let dir = scratch("engineipc-xdc");
    std::fs::create_dir_all(&dir).unwrap();
    let mut c = cfg(&dir, free_port(), free_port());
    c.set("authrpc.ipc", "true").unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let r = services::build(&c, &marker, spec, &genesis, STAMP);
    let e = r
        .err()
        .expect("XDC chain with --authrpc.ipc must not build");
    assert!(e.to_string().contains("Ethereum-rules"), "{e}");
    assert!(!dir.join("engine.ipc").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// One JSON-RPC call over the IPC socket at `ipc`; the parsed reply.
fn ipc_call(ipc: &std::path::Path, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    serde_json::from_str(&ipc_once(ipc, &body.to_string()).expect("an IPC reply")).unwrap()
}

/// Waits for the IPC socket of a started node.
fn wait_ipc(dir: &std::path::Path) -> std::path::PathBuf {
    let ipc = dir.join("xone.ipc");
    for _ in 0..250 {
        if ipc.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    ipc
}

/// `admin_quit` over IPC answers `"stopping"` and then ends the run the way SIGTERM does:
/// `run_with` (the loop `xone` waits in) returns `Ok`, so the process exits 0, and the unclean-stop
/// record is popped, so the next start finds nothing to recover. A second call answers the same.
/// The default HTTP namespaces do not serve it.
#[test]
fn admin_quit_over_ipc_stops_the_node_cleanly() {
    let dir = scratch("admin-quit");
    std::fs::create_dir_all(&dir).unwrap();
    let http = free_port();
    let mut c = cfg(&dir, http, free_port());
    c.ws.enabled = false;
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    // never requested: only admin_quit can end this run
    let signal = xone_node::Shutdown::default();
    let (tx, rx) = std::sync::mpsc::channel();
    let run = std::thread::spawn(move || {
        let r = built.node.run_with(&signal, || {});
        drop(built);
        let _ = tx.send(r);
    });
    let ipc = wait_ipc(&dir);
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "admin_quit", "params": []});
    let out = post_json(http, "", &body.to_string());
    assert!(
        out.contains("-32601"),
        "admin_quit over default HTTP: {out}"
    );
    assert_eq!(
        ipc_call(&ipc, "admin_quit", json!([]))["result"],
        "stopping"
    );
    let again = ipc_once(
        &ipc,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "admin_quit", "params": []}).to_string(),
    );
    if let Some(line) = again {
        // the listener may already be closing; when it answers, it answers the same
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["result"], "stopping", "{v}");
    }
    let r = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("admin_quit ended the run");
    assert!(r.is_ok(), "a clean stop (exit 0): {r:?}");
    run.join().unwrap();
    let record = std::fs::read_to_string(dir.join(xone_node::unclean::FILE)).unwrap();
    assert_eq!(
        serde_json::from_str::<Vec<u64>>(&record).unwrap(),
        Vec::<u64>::new(),
        "no unclean-stop entry left"
    );

    // the next start opens the same datadir at once
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    built.node.stop().unwrap();
    drop(built);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The stop `admin_quit` starts waits until its reply has been written. An IPC
/// client queues about 1.8 MB of answers ahead of `admin_quit` and reads nothing for 1.5 s: the
/// node is still running then (a timer-based stop would have closed the socket and lost the
/// reply). Once the client reads, it receives "stopping" whole, and only then does `run_with` end,
/// cleanly.
#[test]
fn admin_quit_reply_reaches_a_slow_reader_before_the_node_stops() {
    use std::io::BufRead;
    let dir = scratch("admin-quit-slow");
    std::fs::create_dir_all(&dir).unwrap();
    let mut c = cfg(&dir, free_port(), free_port());
    c.http.enabled = false;
    c.ws.enabled = false;
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    let signal = xone_node::Shutdown::default();
    let (tx, rx) = std::sync::mpsc::channel();
    let run = std::thread::spawn(move || {
        let r = built.node.run_with(&signal, || {});
        drop(built);
        let _ = tx.send(r);
    });
    let ipc = wait_ipc(&dir);
    let s = std::os::unix::net::UnixStream::connect(&ipc).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let mut w = s.try_clone().unwrap();
    let batch: Vec<Value> = (0..100)
        .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "web3_clientVersion", "params": []}))
        .collect();
    let batch = Value::Array(batch).to_string();
    let writer = std::thread::spawn(move || {
        for _ in 0..400 {
            if writeln!(w, "{batch}").is_err() {
                return;
            }
        }
        let quit = json!({"jsonrpc": "2.0", "id": 7002, "method": "admin_quit", "params": []});
        let _ = writeln!(w, "{quit}");
    });
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert!(
        matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
        "the node stopped before the admin_quit reply was written"
    );
    let mut got = None;
    for line in std::io::BufReader::new(&s).lines() {
        let Ok(line) = line else { break };
        let v: Value = serde_json::from_str(&line).unwrap();
        if v["id"] == 7002 {
            got = Some(v);
            break;
        }
    }
    let got = got.expect("the admin_quit reply reached the client");
    assert_eq!(got["result"], "stopping", "{got}");
    let r = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("admin_quit ended the run");
    assert!(r.is_ok(), "a clean stop (exit 0): {r:?}");
    run.join().unwrap();
    let _ = writer.join();
    let record = std::fs::read_to_string(dir.join(xone_node::unclean::FILE)).unwrap();
    assert_eq!(
        serde_json::from_str::<Vec<u64>>(&record).unwrap(),
        Vec::<u64>::new()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A client that calls `admin_quit`, stays connected and never reads does not keep the
/// node up. Its IPC writer blocks behind about 0.75 MB of replies (more than the socket
/// buffers hold, less than the output queue cap, so admin_quit is read and answered); after `--http.writetimeout` (1 s
/// here) without progress the session is closed, which releases the pending stop, and the node
/// stops cleanly within the deadline plus a margin while the client is still connected.
#[test]
fn admin_quit_stops_the_node_when_the_client_never_reads() {
    let dir = scratch("aq-stuck");
    std::fs::create_dir_all(&dir).unwrap();
    let mut c = cfg(&dir, free_port(), free_port());
    c.http.enabled = false;
    c.ws.enabled = false;
    c.set("http.writetimeout", "1s").unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&c).unwrap();
    let mut built = services::build(&c, &marker, spec, &genesis, STAMP).unwrap();
    let signal = xone_node::Shutdown::default();
    let (tx, rx) = std::sync::mpsc::channel();
    let run = std::thread::spawn(move || {
        let r = built.node.run_with(&signal, || {});
        drop(built);
        let _ = tx.send(r);
    });
    let ipc = wait_ipc(&dir);
    // connected for the whole test, never read
    let s = std::os::unix::net::UnixStream::connect(&ipc).unwrap();
    let mut w = s.try_clone().unwrap();
    let batch: Vec<Value> = (0..100)
        .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "web3_clientVersion", "params": []}))
        .collect();
    let batch = Value::Array(batch).to_string();
    let quit = json!({"jsonrpc": "2.0", "id": 7002, "method": "admin_quit", "params": []});
    let t0 = std::time::Instant::now();
    let writer = std::thread::spawn(move || {
        for _ in 0..100 {
            if writeln!(w, "{batch}").is_err() {
                return;
            }
        }
        let _ = writeln!(w, "{quit}");
    });
    let r = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the node stops though the client never reads");
    assert!(r.is_ok(), "a clean stop (exit 0): {r:?}");
    let took = t0.elapsed();
    // the 1 s write timeout plus a margin for a loaded test host
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    run.join().unwrap();
    drop(s);
    let _ = writer.join();
    let record = std::fs::read_to_string(dir.join(xone_node::unclean::FILE)).unwrap();
    assert_eq!(
        serde_json::from_str::<Vec<u64>>(&record).unwrap(),
        Vec::<u64>::new()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
