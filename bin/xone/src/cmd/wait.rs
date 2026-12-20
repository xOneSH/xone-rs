//! `xone wait-ready`: wait for an already running node to become ready, with a
//! bounded deadline, a network identity check and a machine-readable final status. Setup
//! automation runs it after starting a node; it never touches a datadir.
//!
//! Readiness is: the RPC answers, `eth_chainId` matches the expected network (when given),
//! `eth_syncing` is `false`, and, when `--readyz` is given, that endpoint answers 200.
//! Exit codes: 0 ready, 1 deadline reached, 2 wrong network, 3 bad arguments.

use std::{
    process::ExitCode,
    time::{Duration, Instant},
};

use clap::ArgMatches;
use serde_json::{json, Value};
use xone_chainspec::Network;
use xone_rpc_client::{Client, Error};

/// `http[s]://host[:port]/path` split into (`scheme://host[:port]`, path). A https endpoint is
/// checked against the built-in web roots, so a node with a self-signed certificate is refused.
pub(super) fn split_url(u: &str) -> Result<(String, String), String> {
    let (scheme, rest) = u
        .split_once("://")
        .filter(|(s, _)| matches!(*s, "http" | "https"))
        .ok_or_else(|| format!("{u}: only http:// and https:// endpoints are supported"))?;
    let (hp, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hp.is_empty() {
        return Err(format!("{u}: missing host"));
    }
    Ok((format!("{scheme}://{hp}"), path.to_string()))
}

fn client(hp: &str, path: &str, to: Duration) -> Result<Client, String> {
    Client::new(&format!("{hp}{path}"))
        .map(|c| c.with_timeout(to))
        .map_err(|e| e.to_string())
}

/// One JSON-RPC call; the typed error, for a caller that tells a node error from a transport one.
pub(super) fn raw(
    hp: &str,
    path: &str,
    method: &str,
    params: Value,
    to: Duration,
) -> Result<Value, Error> {
    client(hp, path, to)
        .map_err(Error::Transport)?
        .raw(method, params)
}

pub(super) fn rpc(hp: &str, path: &str, method: &str, to: Duration) -> Result<Value, String> {
    post(hp, path, method, json!([]), to)
}

/// One JSON-RPC call; the `result`, or the error named by `method` (`HTTP 429` ends the text of a
/// rate limit).
pub(super) fn post(
    hp: &str,
    path: &str,
    method: &str,
    params: Value,
    to: Duration,
) -> Result<Value, String> {
    raw(hp, path, method, params, to).map_err(|e| format!("{method}: {e}"))
}

/// Whether the node serves `method`: a call with no parameters answers `-32601` for a method it does not have
/// and anything else (a result, or invalid params) for one it has. Never sends parameters, so nothing changes state.
pub(super) fn status_of(hp: &str, path: &str, method: &str, to: Duration) -> Result<bool, String> {
    match raw(hp, path, method, json!([]), to) {
        Err(Error::Rpc { code: -32601, .. }) => Ok(false),
        Ok(_) | Err(Error::Rpc { .. }) => Ok(true),
        Err(e) => Err(format!("{method}: {e}")),
    }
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
        match client(hp, path, to).and_then(|c| c.get_status().map_err(|e| e.to_string())) {
            Ok(200) => {}
            Ok(c) => return Probe::NotReady(format!("readyz: HTTP {c}")),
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
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn urls() {
        assert_eq!(
            split_url("http://h:1/x").unwrap(),
            ("http://h:1".into(), "/x".into())
        );
        assert_eq!(
            split_url("http://h").unwrap(),
            ("http://h".into(), "/".into())
        );
        assert_eq!(
            split_url("https://h/x").unwrap(),
            ("https://h".into(), "/x".into())
        );
        assert!(split_url("ftp://h").is_err());
        assert!(split_url("http://").is_err());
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
        let a = serve(vec![
            r#"{"id":1,"result":"0x33"}"#,
            r#"{"id":1,"result":false}"#,
        ]);
        assert_eq!(
            probe(&(format!("http://{a}"), "/".into()), None, Some(51), to),
            Probe::Ready
        );
        let a = serve(vec![r#"{"id":1,"result":"0x32"}"#]);
        assert_eq!(
            probe(&(format!("http://{a}"), "/".into()), None, Some(51), to),
            Probe::WrongNetwork(50)
        );
        let a = serve(vec![
            r#"{"id":1,"result":"0x33"}"#,
            r#"{"id":1,"result":{"currentBlock":"0x1"}}"#,
        ]);
        assert_eq!(
            probe(&(format!("http://{a}"), "/".into()), None, None, to),
            Probe::NotReady("syncing".into())
        );
    }

    /// A stub that answers each connection with the bytes in `raw`, in order.
    fn serve_raw(raw: Vec<Vec<u8>>) -> (String, String) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for r in raw {
                let (mut s, _) = l.accept().unwrap();
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let _ = s.write_all(&r);
            }
        });
        (format!("http://{a}"), "/".into())
    }

    const T: Duration = Duration::from_secs(5);

    #[test]
    fn a_reply_over_one_mib_is_read_whole() {
        let pad = "a".repeat(2 << 20);
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{pad}"}}"#);
        let r = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (hp, path) = serve_raw(vec![r.into_bytes()]);
        let v = rpc(&hp, &path, "m", T).unwrap();
        assert_eq!(v.as_str().unwrap().len(), 2 << 20);
    }

    #[test]
    fn a_chunked_reply_of_several_chunks_is_decoded() {
        let mut r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for part in [r#"{"jsonrpc":"2.0","#, r#""id":1,"result":""#, r#"0xabc"}"#] {
            r.extend(format!("{:x}\r\n{part}\r\n", part.len()).bytes());
        }
        r.extend(b"0\r\n\r\n");
        let (hp, path) = serve_raw(vec![r]);
        assert_eq!(rpc(&hp, &path, "m", T).unwrap(), json!("0xabc"));
    }

    #[test]
    fn a_rate_limit_keeps_the_http_429_ending_the_invariants_retry_matches() {
        let (hp, path) = serve_raw(vec![
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ]);
        let e = post(&hp, &path, "eth_call", json!([]), T).unwrap_err();
        assert_eq!(e, "eth_call: HTTP 429");
        assert!(e.ends_with("HTTP 429"));
    }

    #[test]
    fn status_of_tells_a_missing_method_from_a_bad_call() {
        let body = |code: i64| {
            let b =
                format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"x"}}}}"#);
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes()
        };
        let (hp, path) = serve_raw(vec![body(-32601), body(-32602)]);
        assert_eq!(status_of(&hp, &path, "m", T), Ok(false));
        assert_eq!(status_of(&hp, &path, "m", T), Ok(true));
        let (hp, path) = serve_raw(vec![b"HTTP/1.1 503 x\r\nContent-Length: 0\r\n\r\n".to_vec()]);
        assert_eq!(status_of(&hp, &path, "m", T).unwrap_err(), "m: HTTP 503");
    }

    #[test]
    fn readyz_is_a_get_that_wants_200() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
        let (hp, path) = serve_raw(vec![
            ok.clone(),
            b"HTTP/1.1 503 x\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ]);
        assert_eq!(client(&hp, &path, T).unwrap().get_status().unwrap(), 200);
        assert_eq!(client(&hp, &path, T).unwrap().get_status().unwrap(), 503);
    }

    #[test]
    fn an_https_endpoint_is_not_refused_up_front() {
        // nothing listens: the error is a transport one, not the old "only http://" refusal
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        drop(l);
        let (hp, path) = split_url(&format!("https://localhost:{}/", a.port())).unwrap();
        let e = rpc(&hp, &path, "m", T).unwrap_err();
        assert!(!e.contains("only http"), "{e}");
    }
}
