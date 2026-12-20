//! `xone rpc check`: one read-only pass over an RPC endpoint before an application uses it.
//! It reads the chain id, the client version and the module list, and probes each required method with
//! no parameters (`-32601` is "method not found"; any other answer, including invalid params, means the
//! method exists). Nothing is sent that changes state. Credentials in the URL (`user:pass@`) are not sent
//! and are never printed.
//! Exit codes: 0 integration ready, 1 unreachable or a required method is missing, 2 wrong chain, 3 bad arguments.

use std::{process::ExitCode, time::Duration};

use clap::ArgMatches;
use serde_json::Value;
use xone_chainspec::Network;

use super::wait::{split_url, status_of};

/// Methods an application needs by default.
const DEFAULT_REQUIRED: &str =
    "eth_chainId,eth_blockNumber,eth_getBlockByNumber,eth_getBalance,eth_call,eth_estimateGas,eth_getLogs,eth_sendRawTransaction,eth_getTransactionReceipt";

/// `http://user:pass@host:1/x` to (`http://host:1/x`, `http://***@host:1/x`): the URL to use and the URL to show.
pub(super) fn strip_credentials(u: &str) -> (String, String) {
    for scheme in ["http", "https"] {
        let Some(rest) = u.strip_prefix(&format!("{scheme}://")) else {
            continue;
        };
        let auth_end = rest.find('/').unwrap_or(rest.len());
        if let Some(at) = rest[..auth_end].rfind('@') {
            return (
                format!("{scheme}://{}", &rest[at + 1..]),
                format!("{scheme}://***@{}", &rest[at + 1..]),
            );
        }
    }
    (u.to_string(), u.to_string())
}

pub(super) struct Report {
    pub lines: Vec<String>,
    pub code: u8,
}

pub(super) fn check(
    ep: &(String, String),
    want: Option<u64>,
    required: &[String],
    to: Duration,
) -> Report {
    let mut lines = Vec::new();
    let call = |m: &str| super::wait::rpc(&ep.0, &ep.1, m, to);
    let chain = match call("eth_chainId") {
        Ok(v) => v
            .as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()),
        Err(e) => {
            return Report {
                lines: vec![format!("FAIL endpoint: {e}")],
                code: 1,
            }
        }
    };
    let Some(chain) = chain else {
        return Report {
            lines: vec!["FAIL eth_chainId: not a quantity".into()],
            code: 1,
        };
    };
    if let Some(w) = want {
        if w != chain {
            return Report {
                lines: vec![format!(
                    "FAIL wrong chain: expected {w}, the endpoint reports {chain}"
                )],
                code: 2,
            };
        }
    }
    lines.push(format!("ok   chain id {chain}"));
    if let Ok(v) = call("web3_clientVersion") {
        lines.push(format!("ok   client {}", v.as_str().unwrap_or("?")));
    }
    if let Ok(Value::Object(m)) = call("rpc_modules") {
        lines.push(format!(
            "ok   modules {}",
            m.keys().cloned().collect::<Vec<_>>().join(",")
        ));
    }
    let mut missing = Vec::new();
    for m in required {
        match status_of(&ep.0, &ep.1, m, to) {
            Ok(true) => {}
            Ok(false) => missing.push(m.clone()),
            Err(e) => {
                lines.push(format!("FAIL {m}: {e}"));
                return Report { lines, code: 1 };
            }
        }
    }
    if missing.is_empty() {
        lines.push(format!("ok   {} required methods present", required.len()));
    } else {
        lines.push(format!(
            "FAIL required methods not served: {}",
            missing.join(",")
        ));
    }
    let code = u8::from(!missing.is_empty());
    lines.push(if code == 0 {
        "report: integration ready".into()
    } else {
        "report: integration NOT ready".into()
    });
    Report { lines, code }
}

pub fn rpc_check(m: &ArgMatches) -> ExitCode {
    let s = |k: &str| m.get_one::<String>(k).map(String::as_str);
    let bad = |e: String| {
        eprintln!("rpc check: {e}");
        ExitCode::from(3)
    };
    let (use_url, shown) = strip_credentials(s("rpc").unwrap_or("http://127.0.0.1:8545"));
    let ep = match split_url(&use_url) {
        Ok(e) => e,
        Err(e) => return bad(e.replace(&use_url, &shown)),
    };
    let want = match (s("chain-id"), s("network")) {
        (Some(c), _) => match c.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => return bad("--chain-id: not a number".into()),
        },
        (None, Some(n)) => match n.parse::<Network>() {
            Ok(n) => Some(n.spec().chain_id),
            Err(e) => return bad(format!("--network: {e}")),
        },
        (None, None) => None,
    };
    let required: Vec<String> = s("require")
        .unwrap_or(DEFAULT_REQUIRED)
        .split(',')
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
        .collect();
    println!("rpc check: {shown}");
    let r = check(&ep, want, &required, Duration::from_secs(5));
    for l in &r.lines {
        println!("{}", l.replace(&use_url, &shown));
    }
    ExitCode::from(r.code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// A node that serves `chain` and knows only the methods in `known`; others are -32601.
    fn node(chain: &'static str, known: &'static [&'static str]) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                let mut b = vec![0u8; 8192];
                let n = s.read(&mut b).unwrap_or(0);
                let t = String::from_utf8_lossy(&b[..n]).to_string();
                let method = t
                    .split("\"method\":\"")
                    .nth(1)
                    .and_then(|x| x.split('"').next())
                    .unwrap_or("");
                let body = if method == "eth_chainId" {
                    format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{chain}"}}"#)
                } else if known.contains(&method) {
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"missing value for required argument 0"}}"#.to_string()
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"the method does not exist"}}"#.to_string()
                };
                let r = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(r.as_bytes());
            }
        });
        a
    }

    fn req(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn credentials_are_removed_and_masked() {
        assert_eq!(
            strip_credentials("http://u:p%40ss@h:1/x"),
            ("http://h:1/x".into(), "http://***@h:1/x".into())
        );
        assert_eq!(
            strip_credentials("http://h:1"),
            ("http://h:1".into(), "http://h:1".into())
        );
    }

    #[test]
    fn a_wrong_chain_is_reported_before_methods_are_probed() {
        let a = node("0x32", &["eth_call"]);
        let r = check(
            &(format!("http://{a}"), "/".into()),
            Some(51),
            &req(&["eth_call"]),
            Duration::from_secs(2),
        );
        assert_eq!(r.code, 2);
        assert!(
            r.lines[0].contains("expected 51") && r.lines[0].contains("reports 50"),
            "{:?}",
            r.lines
        );
    }

    #[test]
    fn a_missing_required_method_prevents_a_ready_report() {
        let a = node("0x33", &["eth_call"]);
        let r = check(
            &(format!("http://{a}"), "/".into()),
            Some(51),
            &req(&["eth_call", "eth_getLogs"]),
            Duration::from_secs(2),
        );
        assert_eq!(r.code, 1);
        assert!(
            r.lines
                .iter()
                .any(|l| l.contains("not served: eth_getLogs")),
            "{:?}",
            r.lines
        );
        assert!(!r.lines.iter().any(|l| l.contains("integration ready")));
    }

    #[test]
    fn all_required_methods_present_is_ready() {
        let a = node("0x33", &["eth_call", "eth_getLogs"]);
        let r = check(
            &(format!("http://{a}"), "/".into()),
            Some(51),
            &req(&["eth_call", "eth_getLogs"]),
            Duration::from_secs(2),
        );
        assert_eq!(r.code, 0, "{:?}", r.lines);
        assert!(r
            .lines
            .last()
            .is_some_and(|l| l.contains("integration ready")));
    }

    #[test]
    fn an_unreachable_endpoint_fails_without_the_credentials_in_the_message() {
        let (u, shown) = strip_credentials("http://user:secret@127.0.0.1:1/");
        let r = check(
            &split_url(&u).unwrap(),
            None,
            &req(&["eth_call"]),
            Duration::from_millis(500),
        );
        assert_eq!(r.code, 1);
        let all = r.lines.join("\n").replace(&u, &shown);
        assert!(!all.contains("secret"), "{all}");
    }
}
