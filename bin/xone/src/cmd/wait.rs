//! `xone wait-ready` (issue #620): wait for an already running node to become ready, with a
//! bounded deadline, a network identity check and a machine-readable final status. Setup
//! automation runs it after starting a node; it never touches a datadir.
//!
//! Readiness is: the RPC answers, `eth_chainId` matches the expected network (when given),
//! `eth_syncing` is `false`, and, when `--readyz` is given, that endpoint answers 200.
//! Exit codes: 0 ready, 1 deadline reached, 2 wrong network, 3 bad arguments.

use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    process::ExitCode,
    time::{Duration, Instant},
};

use clap::ArgMatches;
use serde_json::{json, Value};
use xone_chainspec::Network;

/// `http://host:port/path` split into (host:port, path). Only plain HTTP: the node serves
/// its RPC and metrics without TLS.
pub(super) fn split_url(u: &str) -> Result<(String, String), String> {
    let rest = u
        .strip_prefix("http://")
        .ok_or_else(|| format!("{u}: only http:// endpoints are supported"))?;
    let (hp, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hp.is_empty() {
        return Err(format!("{u}: missing host"));
    }
    let hp = if hp.contains(':') {
        hp.to_string()
    } else {
        format!("{hp}:80")
    };
    Ok((hp, path.to_string()))
}

/// One HTTP/1.1 request with `Connection: close`; returns (status, body).
fn http(hp: &str, path: &str, body: Option<&str>, to: Duration) -> Result<(u16, String), String> {
    let addr = hp
        .to_socket_addrs()
        .map_err(|e| format!("{hp}: {e}"))?
        .next()
        .ok_or_else(|| format!("{hp}: no address"))?;
    let mut s = TcpStream::connect_timeout(&addr, to).map_err(|e| format!("{hp}: {e}"))?;
    s.set_read_timeout(Some(to)).ok();
    s.set_write_timeout(Some(to)).ok();
    let req = match body {
        Some(b) => format!(
            "POST {path} HTTP/1.1\r\nHost: {hp}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ),
        None => format!("GET {path} HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n"),
    };
    s.write_all(req.as_bytes())
        .map_err(|e| format!("{hp}: {e}"))?;
    let mut buf = Vec::new();
    // Bounded: a readiness answer is small; never buffer an unbounded response.
    s.take(1 << 20)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{hp}: {e}"))?;
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("{hp}: not an HTTP response"))?;
    // Chunked bodies: the node answers with Content-Length, but tolerate one chunk.
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body.split_once("\r\n")
            .map_or("", |(_, r)| r)
            .rsplit_once("\r\n0")
            .map_or(body, |(b, _)| b)
    } else {
        body
    };
    Ok((code, body.to_string()))
}

pub(super) fn rpc(hp: &str, path: &str, method: &str, to: Duration) -> Result<Value, String> {
    let req = json!({"jsonrpc":"2.0","id":1,"method":method,"params":[]}).to_string();
    post(hp, path, &req, to, method)
}

/// POST one JSON-RPC request body; the `result`, or the error named by `method`.
pub(super) fn post(
    hp: &str,
    path: &str,
    req: &str,
    to: Duration,
    method: &str,
) -> Result<Value, String> {
    let (code, body) = http(hp, path, Some(req), to)?;
    if code != 200 {
        return Err(format!("{method}: HTTP {code}"));
    }
    let v: Value = serde_json::from_str(&body).map_err(|e| format!("{method}: {e}"))?;
    if let Some(e) = v.get("error") {
        return Err(format!("{method}: {e}"));
    }
    Ok(v.get("result").cloned().unwrap_or(Value::Null))
}

/// Whether the node serves `method`: a call with no parameters answers `-32601` for a method it does not have
/// and anything else (a result, or invalid params) for one it has. Never sends parameters, so nothing changes state.
pub(super) fn status_of(hp: &str, path: &str, method: &str, to: Duration) -> Result<bool, String> {
    let req = json!({"jsonrpc":"2.0","id":1,"method":method,"params":[]}).to_string();
    let (code, body) = http(hp, path, Some(&req), to)?;
    if code != 200 {
        return Err(format!("{method}: HTTP {code}"));
    }
    let v: Value = serde_json::from_str(&body).map_err(|e| format!("{method}: {e}"))?;
    Ok(v.pointer("/error/code").and_then(Value::as_i64) != Some(-32601))
}

#[derive(Debug, PartialEq)]
enum Probe {
    Ready,
    NotReady(String),
    WrongNetwork(u64),
}

fn probe(
    rpc_ep: &(String, String),
    readyz: Option<&(String, String)>,
    want: Option<u64>,
    to: Duration,
) -> Probe {
    let id = match rpc(&rpc_ep.0, &rpc_ep.1, "eth_chainId", to) {
        Ok(v) => v
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()),
        Err(e) => return Probe::NotReady(format!("rpc unreachable: {e}")),
    };
    match (id, want) {
        (None, _) => return Probe::NotReady("eth_chainId: not a quantity".into()),
        (Some(got), Some(w)) if got != w => return Probe::WrongNetwork(got),
        _ => {}
    }
    match rpc(&rpc_ep.0, &rpc_ep.1, "eth_syncing", to) {
        Ok(Value::Bool(false)) => {}
        Ok(_) => return Probe::NotReady("syncing".into()),
        Err(e) => return Probe::NotReady(e),
    }
    if let Some((hp, path)) = readyz {
        match http(hp, path, None, to) {
            Ok((200, _)) => {}
            Ok((c, _)) => return Probe::NotReady(format!("readyz: HTTP {c}")),
            Err(e) => return Probe::NotReady(format!("readyz unreachable: {e}")),
        }
    }
    Probe::Ready
}

pub fn wait_ready(m: &ArgMatches) -> ExitCode {
    let s = |k: &str| m.get_one::<String>(k).map(String::as_str);
    let as_json = m.get_flag("json");
    let report = |status: &str, code: u8, detail: Value| -> ExitCode {
        if as_json {
            println!("{}", json!({"status": status, "detail": detail}));
        } else {
            eprintln!("wait-ready: {status}: {detail}");
        }
        ExitCode::from(code)
    };
    let parse = || -> Result<_, String> {
        let rpc_ep = split_url(s("rpc").unwrap_or("http://127.0.0.1:8545"))?;
        let readyz = s("readyz").map(split_url).transpose()?;
        let want = match (s("chain-id"), s("network")) {
            (Some(c), _) => Some(
                c.parse::<u64>()
                    .map_err(|_| "--chain-id: not a number".to_string())?,
            ),
            (None, Some(n)) => Some(
                n.parse::<Network>()
                    .map_err(|e| format!("--network: {e}"))?
                    .spec()
                    .chain_id,
            ),
            (None, None) => None,
        };
        let secs = |k: &str, d: u64| -> Result<u64, String> {
            s(k).map_or(Ok(d), |v| {
                v.parse().map_err(|_| format!("--{k}: not a number"))
            })
        };
        Ok((
            rpc_ep,
            readyz,
            want,
            secs("timeout", 300)?,
            secs("interval", 2)?.max(1),
        ))
    };
    let (rpc_ep, readyz, want, timeout, interval) = match parse() {
        Ok(p) => p,
        Err(e) => return report("invalid", 3, json!(e)),
    };
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(timeout);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let to = left
            .min(Duration::from_secs(5))
            .max(Duration::from_millis(200));
        let last = match probe(&rpc_ep, readyz.as_ref(), want, to) {
            Probe::Ready => {
                return report(
                    "ready",
                    0,
                    json!({"elapsed_secs": t0.elapsed().as_secs(), "chain_id": want}),
                )
            }
            Probe::WrongNetwork(got) => {
                return report(
                    "wrong-network",
                    2,
                    json!({"expected_chain_id": want, "chain_id": got}),
                )
            }
            Probe::NotReady(why) => why,
        };
        if Instant::now() + Duration::from_secs(interval) > deadline {
            return report(
                "timeout",
                1,
                json!({"elapsed_secs": t0.elapsed().as_secs(), "last": last}),
            );
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn urls() {
        assert_eq!(
            split_url("http://h:1/x").unwrap(),
            ("h:1".into(), "/x".into())
        );
        assert_eq!(split_url("http://h").unwrap(), ("h:80".into(), "/".into()));
        assert!(split_url("https://h").is_err());
    }

    fn serve(answers: Vec<&'static str>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for body in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let r = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(r.as_bytes()).unwrap();
            }
        });
        a
    }

    #[test]
    fn probes() {
        let to = Duration::from_secs(2);
        let a = serve(vec![r#"{"result":"0x33"}"#, r#"{"result":false}"#]);
        assert_eq!(probe(&(a, "/".into()), None, Some(51), to), Probe::Ready);
        let a = serve(vec![r#"{"result":"0x32"}"#]);
        assert_eq!(
            probe(&(a, "/".into()), None, Some(51), to),
            Probe::WrongNetwork(50)
        );
        let a = serve(vec![
            r#"{"result":"0x33"}"#,
            r#"{"result":{"currentBlock":"0x1"}}"#,
        ]);
        assert_eq!(
            probe(&(a, "/".into()), None, None, to),
            Probe::NotReady("syncing".into())
        );
    }
}
