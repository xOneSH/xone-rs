//! `xone attach`: a line REPL over IPC or HTTP that maps geth-console calls
//! (`eth.blockNumber`, `admin.peers`, `XDPoS.getMasternodes()`) to JSON-RPC.
//!
//! There is no JavaScript engine: only `namespace.method(literal, ...)` and a raw method name
//! are accepted. Expressions, `eth.accounts[0]`, and assignments are refused. `--exec` runs one
//! command and exits 1 on an RPC error.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::ArgMatches;
use serde_json::{json, Value};

use super::{fail, wait};

/// Default IPC path when neither `--rpc` nor `--ipcpath` is given.
fn default_ipc(datadir: &Path) -> PathBuf {
    datadir.join("xone.ipc")
}

pub fn attach(m: &ArgMatches) -> ExitCode {
    match run(m) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

fn run(m: &ArgMatches) -> Result<(), String> {
    let exec = m.get_one::<String>("exec").cloned();
    let endpoint = endpoint(m)?;
    if let Some(cmd) = exec {
        return exec_one(&endpoint, &cmd);
    }
    let stdin = io::stdin();
    let lines = stdin.lock().lines();
    eprint!("> ");
    let _ = io::stderr().flush();
    for line in lines {
        let line = line.map_err(|e| e.to_string())?;
        let line = line.trim();
        if line.is_empty() {
            eprint!("> ");
            let _ = io::stderr().flush();
            continue;
        }
        if matches!(line, "exit" | "quit" | ".exit") {
            break;
        }
        match eval(&endpoint, line) {
            Ok(Ok(v)) => println!("{}", pretty(&v)),
            Ok(Err(e)) | Err(e) => eprintln!("{e}"),
        }
        eprint!("> ");
        let _ = io::stderr().flush();
    }
    Ok(())
}

fn exec_one(endpoint: &Endpoint, cmd: &str) -> Result<(), String> {
    match eval(endpoint, cmd)? {
        Ok(v) => {
            println!("{}", pretty(&v));
            Ok(())
        }
        Err(e) => Err(e),
    }
}

enum Endpoint {
    Http(String),
    Ipc(PathBuf),
}

fn endpoint(m: &ArgMatches) -> Result<Endpoint, String> {
    if let Some(url) = m.get_one::<String>("rpc") {
        return Ok(Endpoint::Http(url.clone()));
    }
    if let Some(pos) = m.get_one::<String>("endpoint") {
        if pos.starts_with("http://") || pos.starts_with("https://") {
            return Ok(Endpoint::Http(pos.clone()));
        }
        return Ok(Endpoint::Ipc(PathBuf::from(pos)));
    }
    if let Some(p) = m.get_one::<String>("ipcpath") {
        return Ok(Endpoint::Ipc(PathBuf::from(p)));
    }
    let datadir = m
        .get_one::<String>("datadir")
        .map_or_else(|| PathBuf::from("xone-data"), PathBuf::from);
    Ok(Endpoint::Ipc(default_ipc(&datadir)))
}

fn eval(endpoint: &Endpoint, line: &str) -> Result<Result<Value, String>, String> {
    let (method, params) = parse(line)?;
    let req = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
    let v = match endpoint {
        Endpoint::Http(url) => call_http(url, &method, params)?,
        Endpoint::Ipc(path) => call_ipc(path, &req, &method)?,
    };
    if let Some(e) = v.get("error") {
        return Ok(Err(format!("{method}: {e}")));
    }
    Ok(Ok(v.get("result").cloned().unwrap_or(Value::Null)))
}

/// `eth.blockNumber` / `eth.getBalance("0x1","latest")` / `eth_blockNumber` → (method, params).
pub(crate) fn parse(line: &str) -> Result<(String, Value), String> {
    let s = line.trim().trim_end_matches(';').trim();
    if s.is_empty() {
        return Err("empty command".into());
    }
    let (name, args) = match s.find('(') {
        Some(i) if s.ends_with(')') => (&s[..i], Some(&s[i + 1..s.len() - 1])),
        Some(_) => return Err("unbalanced parentheses".into()),
        None => (s, None),
    };
    let name = name.trim();
    if name.is_empty() {
        return Err("missing method".into());
    }
    // A dotted name is the console form; a name already using `_` is sent as-is.
    let method = if name.contains('.') {
        let mut parts = name.split('.');
        let ns = parts.next().unwrap_or("");
        let rest: String = parts.collect::<Vec<_>>().join("_");
        if ns.is_empty() || rest.is_empty() {
            return Err(format!("{name}: expected namespace.method"));
        }
        format!("{ns}_{rest}")
    } else {
        name.to_string()
    };
    if !method
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!("{name}: not a method name"));
    }
    let params = match args {
        None | Some("") => json!([]),
        Some(a) => parse_args(a)?,
    };
    Ok((method, params))
}

/// Literal arguments: JSON, single-quoted strings, and bare 0x-hex words.
fn parse_args(src: &str) -> Result<Value, String> {
    let mut out = String::from("[");
    let mut i = 0;
    let mut in_string = false;
    let mut escape = false;
    let b = src.as_bytes();
    while i < b.len() {
        let c = b[i];
        if in_string {
            out.push(c as char);
            if escape {
                escape = false;
            } else if c == b'\\' {
                escape = true;
            } else if c == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == b'"' {
            in_string = true;
            out.push(c as char);
            i += 1;
            continue;
        }
        if c == b'\'' {
            if let Some((frag, n)) = single_quoted(&src[i..]) {
                out.push_str(&frag);
                i += n;
                continue;
            }
            return Err("unterminated string".into());
        }
        if c == b'0' && i + 1 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'X') {
            let start = i;
            i += 2;
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            out.push('"');
            out.push_str(&src[start..i]);
            out.push('"');
            continue;
        }
        out.push(c as char);
        i += 1;
    }
    out.push(']');
    serde_json::from_str(&out).map_err(|e| format!("arguments: {e}"))
}

fn single_quoted(s: &str) -> Option<(String, usize)> {
    let rest = s.strip_prefix('\'')?;
    let mut out = String::from("\"");
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\'' => {
                out.push('"');
                return Some((out, i + 2));
            }
            '\\' => match chars.next() {
                Some((_, q @ ('\'' | '\\'))) => out.push(q),
                Some((_, o)) => {
                    out.push('\\');
                    out.push(o);
                }
                None => return None,
            },
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    None
}

fn pretty(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()),
    }
}

fn call_http(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let (hp, path) = wait::split_url(url)?;
    match wait::raw(&hp, &path, method, params, Duration::from_secs(30)) {
        Ok(result) => Ok(json!({"jsonrpc":"2.0","id":1,"result":result})),
        // a node error: rebuild the envelope so --exec exits 1 with the node's error object
        Err(xone_rpc_client::Error::Rpc {
            code,
            message,
            data,
        }) => {
            let mut err = json!({"code": code, "message": message});
            if let Some(d) = data {
                err["data"] = d;
            }
            Ok(json!({"jsonrpc":"2.0","id":1,"error":err}))
        }
        Err(e) => Err(format!("{method}: {e}")),
    }
}

fn call_ipc(path: &Path, req: &str, method: &str) -> Result<Value, String> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let mut s = UnixStream::connect(path).map_err(|e| format!("{}: {e}", path.display()))?;
        s.set_read_timeout(Some(Duration::from_secs(30))).ok();
        s.set_write_timeout(Some(Duration::from_secs(30))).ok();
        s.write_all(req.as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut buf = Vec::new();
        BufReader::new(s.take(1 << 20))
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        while buf.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
            buf.pop();
        }
        serde_json::from_slice(&buf).map_err(|e| format!("{method}: {e}"))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, req, method);
        Err("attach: IPC is not supported on this platform; pass --rpc http://...".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn parse_console_and_raw_forms() {
        assert_eq!(
            parse("eth.blockNumber").unwrap(),
            ("eth_blockNumber".into(), json!([]))
        );
        assert_eq!(
            parse("eth.blockNumber()").unwrap(),
            ("eth_blockNumber".into(), json!([]))
        );
        assert_eq!(
            parse("net.peerCount;").unwrap(),
            ("net_peerCount".into(), json!([]))
        );
        assert_eq!(
            parse("admin.peers").unwrap(),
            ("admin_peers".into(), json!([]))
        );
        assert_eq!(
            parse("XDPoS.getMasternodes()").unwrap(),
            ("XDPoS_getMasternodes".into(), json!([]))
        );
        assert_eq!(
            parse(r#"eth.getBalance("0xabc", "latest")"#).unwrap(),
            ("eth_getBalance".into(), json!(["0xabc", "latest"]))
        );
        assert_eq!(
            parse("eth.getBalance(0xabc, 'latest')").unwrap(),
            ("eth_getBalance".into(), json!(["0xabc", "latest"]))
        );
        assert_eq!(
            parse("eth_blockNumber").unwrap(),
            ("eth_blockNumber".into(), json!([]))
        );
        assert_eq!(
            parse("eth.getBlockByNumber(\"latest\", false)").unwrap(),
            ("eth_getBlockByNumber".into(), json!(["latest", false]))
        );
        assert!(parse("eth.accounts[0]").is_err());
        assert!(parse("").is_err());
    }

    fn http_node() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                let mut b = vec![0u8; 8192];
                let n = s.read(&mut b).unwrap_or(0);
                let t = String::from_utf8_lossy(&b[..n]);
                let method = t
                    .split("\"method\":\"")
                    .nth(1)
                    .and_then(|x| x.split('"').next())
                    .unwrap_or("");
                let body = if method == "eth_blockNumber" {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x10"}"#.to_string()
                } else if method == "net_peerCount" {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x3"}"#.to_string()
                } else if method == "admin_peers" {
                    r#"{"jsonrpc":"2.0","id":1,"result":[]}"#.to_string()
                } else if method == "XDPoS_getMasternodes" {
                    r#"{"jsonrpc":"2.0","id":1,"result":["0x1"]}"#.to_string()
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
        format!("http://{a}/")
    }

    #[test]
    fn attach_no_longer_refuses_an_https_url() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let e = call_http(
            &format!("https://localhost:{port}/"),
            "eth_chainId",
            json!([]),
        )
        .unwrap_err();
        assert!(!e.contains("only http"), "{e}");
    }

    #[test]
    fn exec_runbook_commands_against_http() {
        let url = http_node();
        let ep = Endpoint::Http(url);
        for (cmd, want) in [
            ("eth.blockNumber", "0x10"),
            ("net.peerCount", "0x3"),
            ("admin.peers", "[\n  \n]"),
        ] {
            let v = eval(&ep, cmd).unwrap().unwrap();
            let got = pretty(&v);
            if cmd == "admin.peers" {
                assert_eq!(v, json!([]), "{got}");
            } else {
                assert_eq!(got, want, "{cmd}");
            }
        }
        let v = eval(&ep, "XDPoS.getMasternodes()").unwrap().unwrap();
        assert_eq!(v, json!(["0x1"]));
        let e = eval(&ep, "eth.missing").unwrap().unwrap_err();
        assert!(e.contains("eth_missing"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn exec_over_ipc_reads_a_newline_response() {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("xone-attach-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("xone.ipc");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut b = vec![0u8; 4096];
                let n = s.read(&mut b).unwrap_or(0);
                assert!(
                    String::from_utf8_lossy(&b[..n]).contains("eth_blockNumber"),
                    "{}",
                    String::from_utf8_lossy(&b[..n])
                );
                let _ = s.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x2a\"}\n");
            }
        });
        let v = eval(&Endpoint::Ipc(path.clone()), "eth.blockNumber")
            .unwrap()
            .unwrap();
        assert_eq!(v, json!("0x2a"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
