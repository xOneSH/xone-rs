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
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;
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
