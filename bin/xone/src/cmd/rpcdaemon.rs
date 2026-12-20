//! `xone rpcdaemon`: a read-only JSON-RPC worker in a separate process.
//!
//! It talks to the node's authenticated pinned state service and never writes
//! the chain. Killing this process does not stop the node. Stale view IDs
//! after a reorg are refused. Missing history is returned as an error, not a
//! default.

use std::{
    io::{Read, Write},
    net::TcpListener,
    os::unix::net::UnixStream,
    path::PathBuf,
    process::ExitCode,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256};
use clap::ArgMatches;
use serde_json::{json, Value};
use xone_rpc::statesvc::{Client, Request, Response};

use super::fail;

pub fn rpcdaemon(m: &ArgMatches) -> ExitCode {
    match run(m) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

fn run(m: &ArgMatches) -> Result<(), String> {
    let url = m
        .get_one::<String>("rpc.state-url")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("xone rpcdaemon requires --rpc.state-url")?;
    let token = token(m)?;
    let addr = m
        .get_one::<String>("http.addr")
        .map(String::as_str)
        .unwrap_or("127.0.0.1");
    let port = m
        .get_one::<String>("http.port")
        .map(|s| s.parse::<u16>().map_err(|e| format!("--http.port: {e}")))
        .transpose()?
        .unwrap_or(8545);
    let bind = format!("{addr}:{port}");
    let listener = TcpListener::bind(&bind).map_err(|e| format!("{bind}: {e}"))?;
    eprintln!("rpcdaemon: read-only worker on {bind}, state service {url}");
    if !(url.contains('/') || url.starts_with('.')) {
        if let Some(w) = xone_rpc::statesvc::plaintext_warning("rpcdaemon", url) {
            eprintln!("{w}");
        }
    }
    // Refuse to start if the token is rejected.
    drop(connect(url, &token)?);
    serve(listener, url.into(), token.into());
    Ok(())
}

/// HTTP connections served at once; more are closed until one ends.
const MAX_CONNS: usize = 64;
/// a client that sends no request in this time is dropped.
const CLIENT_DEADLINE: Duration = Duration::from_secs(10);
/// a state service that does not answer in this time fails the call.
const STATE_DEADLINE: Duration = Duration::from_secs(30);

/// One busy slot, given back when the connection thread ends.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves each connection on its own thread, so one slow or silent client does not stop the
/// others.
fn serve(listener: TcpListener, url: Arc<str>, token: Arc<str>) {
    let busy = Arc::new(AtomicUsize::new(0));
    for inc in listener.incoming() {
        let Ok(mut s) = inc else { continue };
        if busy.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
            busy.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let slot = Slot(busy.clone());
        let _ = s.set_read_timeout(Some(CLIENT_DEADLINE));
        let _ = s.set_write_timeout(Some(CLIENT_DEADLINE));
        let (url, token) = (url.clone(), token.clone());
        // a failed spawn drops the closure, its slot and the stream
        let _ = std::thread::Builder::new()
            .name("rpcdaemon-conn".into())
            .spawn(move || {
                let _slot = slot;
                if let Err(e) = serve_http(&mut s, &url, &token) {
                    let body = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32000,\"message\":{}}}}}",
                        json!(e)
                    );
                    let _ = write_http(&mut s, 200, &body);
                }
            });
    }
}

fn token(m: &ArgMatches) -> Result<String, String> {
    if let Some(t) = m
        .get_one::<String>("rpc.state-token")
        .filter(|s| !s.is_empty())
    {
        return Ok(t.clone());
    }
    let datadir = m
        .get_one::<String>("datadir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("xone-data"));
    let path = datadir.join("rpc-state.token");
    let s = std::fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e} (pass --rpc.state-token)", path.display()))?;
    let s = s.trim().to_owned();
    if s.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(s)
}

fn connect(url: &str, token: &str) -> Result<Client<Box<dyn Stream>>, String> {
    let io: Box<dyn Stream> = if url.contains('/') || url.starts_with('.') {
        let s = UnixStream::connect(url).map_err(|e| format!("{url}: {e}"))?;
        let _ = s.set_read_timeout(Some(STATE_DEADLINE));
        let _ = s.set_write_timeout(Some(STATE_DEADLINE));
        Box::new(s)
    } else {
        let s = std::net::TcpStream::connect(url).map_err(|e| format!("{url}: {e}"))?;
        let _ = s.set_read_timeout(Some(STATE_DEADLINE));
        let _ = s.set_write_timeout(Some(STATE_DEADLINE));
        Box::new(s)
    };
    Client::connect(io, token).map_err(|e| format!("state service: {e}"))
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// largest request header block, and largest request body, that the daemon accepts.
const MAX_HEADERS: usize = 16 << 10;
const MAX_BODY: usize = 1 << 20;

/// Reads one HTTP request: headers up to CRLFCRLF, then exactly Content-Length body bytes.
/// `Ok(None)` is a client that closed without sending. `Err` is a status and a message.
fn read_request(
    s: &mut (impl Read + Write),
    deadline: Instant,
) -> Result<Option<Vec<u8>>, (u16, String)> {
    let late = || (408, "request took too long".to_string());
    let bad = |m: &str| (400, m.to_string());
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEADERS {
            return Err(bad("request headers too large"));
        }
        let n = s.read(&mut chunk).map_err(|e| bad(&e.to_string()))?;
        if Instant::now() > deadline {
            return Err(late());
        }
        if n == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(bad("incomplete HTTP request"))
            };
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| bad("request is not utf-8"))?;
    let (mut len, mut expect) = (None, false);
    for line in head.split("\r\n").skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            len = Some(v.parse::<usize>().map_err(|_| bad("bad Content-Length"))?);
        } else if k.eq_ignore_ascii_case("expect") && v.eq_ignore_ascii_case("100-continue") {
            expect = true;
        }
    }
    let len = len.ok_or((411, "Content-Length required".to_string()))?;
    if len > MAX_BODY {
        return Err((413, "request body too large".to_string()));
    }
    if expect && buf.len() - end < len {
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(|e| bad(&e.to_string()))?;
    }
    let mut body = buf.split_off(end);
    while body.len() < len {
        let n = s.read(&mut chunk).map_err(|e| bad(&e.to_string()))?;
        if Instant::now() > deadline {
            return Err(late());
        }
        if n == 0 {
            return Err(bad("incomplete HTTP request"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Ok(Some(body))
}

fn serve_http(s: &mut std::net::TcpStream, url: &str, token: &str) -> Result<(), String> {
    let body = match read_request(s, Instant::now() + CLIENT_DEADLINE) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(()),
        Err((status, msg)) => {
            let out = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":msg}});
            return write_http(s, status, &out.to_string()).map_err(|e| e.to_string());
        }
    };
    let req: Value = serde_json::from_slice(&body).map_err(|e| format!("json: {e}"))?;
    if req.is_array() {
        let out = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"batch not supported"}});
        return write_http(s, 200, &out.to_string()).map_err(|e| e.to_string());
    }
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!([]));
    let out = match call(url, token, method, &params) {
        Ok(r) => json!({"jsonrpc":"2.0","id":id,"result":r}),
        Err((code, msg)) => json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":msg}}),
    };
    write_http(s, 200, &out.to_string()).map_err(|e| e.to_string())
}

fn write_http(s: &mut impl Write, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        411 => "Length Required",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        _ => "Error",
    };
    write!(
        s,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn call(url: &str, token: &str, method: &str, params: &Value) -> Result<Value, (i64, String)> {
    let mut c = connect(url, token).map_err(|e| (-32000, e))?;
    match method {
        "eth_blockNumber" => match c
            .request(&Request::Head)
            .map_err(|e| (-32000, e.to_string()))?
        {
            Response::Head { number, .. } => Ok(json!(format!("0x{number:x}"))),
            Response::Error { code, message } => Err((-32000, format!("{code}: {message}"))),
            _ => Err((-32000, "unexpected head reply".into())),
        },
        "eth_getBalance" | "eth_getCode" | "eth_getStorageAt" => {
            let addr = params
                .get(0)
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .ok_or((-32602, "invalid address".into()))?;
            let block = block_param(params.get(1))?;
            let pin = c
                .request(&Request::Pin { block })
                .map_err(|e| (-32000, e.to_string()))?;
            let (view, generation, code_hash) = match pin {
                Response::Pinned {
                    view, generation, ..
                } => (view, generation, None::<B256>),
                Response::Error { code, message } => {
                    return Err(map_err(&code, &message));
                }
                _ => return Err((-32000, "unexpected pin reply".into())),
            };
            let _ = code_hash;
            let resp = match method {
                "eth_getBalance" => c
                    .request(&Request::Account {
                        view,
                        generation,
                        address: addr,
                    })
                    .map_err(|e| (-32000, e.to_string()))?,
                "eth_getStorageAt" => {
                    let slot = params
                        .get(2)
                        .and_then(Value::as_str)
                        .and_then(parse_b256)
                        .ok_or((-32602, "invalid slot".into()))?;
                    c.request(&Request::Storage {
                        view,
                        generation,
                        address: addr,
                        slot,
                    })
                    .map_err(|e| (-32000, e.to_string()))?
                }
                _ => {
                    // eth_getCode: account then code by hash
                    match c
                        .request(&Request::Account {
                            view,
                            generation,
                            address: addr,
                        })
                        .map_err(|e| (-32000, e.to_string()))?
                    {
                        Response::Account {
                            code_hash, present, ..
                        } if present => c
                            .request(&Request::Code {
                                view,
                                generation,
                                hash: code_hash,
                            })
                            .map_err(|e| (-32000, e.to_string()))?,
                        Response::Account { present: false, .. } => {
                            let _ = c.request(&Request::Unpin { view });
                            return Ok(json!("0x"));
                        }
                        Response::Error { code, message } => {
                            let _ = c.request(&Request::Unpin { view });
                            return Err(map_err(&code, &message));
                        }
                        other => other,
                    }
                }
            };
            let _ = c.request(&Request::Unpin { view });
            match resp {
                Response::Account { balance, .. } => Ok(json!(balance)),
                Response::Storage { value } => Ok(json!(format!("{value:#x}"))),
                Response::Code { code } => match code {
                    Some(b) => Ok(json!(format!("0x{}", alloy_primitives::hex::encode(b)))),
                    None => Ok(json!("0x")),
                },
                Response::Error { code, message } => Err(map_err(&code, &message)),
                _ => Err((-32000, "unexpected state reply".into())),
            }
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    }
}

fn map_err(code: &str, message: &str) -> (i64, String) {
    let c = match code {
        "stale-view" | "unknown-view" => -32001,
        "unauthenticated" => -32002,
        "missing-history" => -32003,
        _ => -32000,
    };
    (c, format!("{code}: {message}"))
}

fn block_param(v: Option<&Value>) -> Result<Option<B256>, (i64, String)> {
    match v.and_then(Value::as_str).unwrap_or("latest") {
        "latest" | "pending" | "finalized" | "safe" | "" => Ok(None),
        s if s.starts_with("0x") && s.len() == 66 => parse_b256(s)
            .map(Some)
            .ok_or((-32602, "invalid block hash".into())),
        // a quantity is not resolved here: the service pins by hash or latest
        s if s.starts_with("0x") => Err((
            -32602,
            "rpcdaemon pins by hash or latest; pass a block hash".into(),
        )),
        _ => Err((-32602, "invalid block".into())),
    }
}

fn parse_b256(s: &str) -> Option<B256> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let mut out = [0u8; 32];
    let b = alloy_primitives::hex::decode(s).ok()?;
    if b.len() != 32 {
        return None;
    }
    out.copy_from_slice(&b);
    Some(B256::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a client that connects and sends nothing does not stop the next client.
    #[test]
    fn audit_gap1316_a_silent_client_does_not_block_the_others() {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let at = l.local_addr().expect("addr");
        // no state service listens on port 1: the call answers with an error
        std::thread::spawn(move || serve(l, "127.0.0.1:1".into(), "t".into()));
        let _silent = std::net::TcpStream::connect(at).expect("connect");
        std::thread::sleep(Duration::from_millis(100));
        let mut c = std::net::TcpStream::connect(at).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#;
        write!(
            c,
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("write");
        let mut out = String::new();
        c.read_to_string(&mut out)
            .expect("a reply while the silent client is open");
        assert!(out.contains("\"jsonrpc\":\"2.0\""), "{out}");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4))]
        /// Property: with any number of silent clients open, below the connection
        /// cap, the next client still gets its reply.
        #[test]
        fn prop_silent_clients_never_block_the_next(silent in 1usize..8) {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind");
            let at = l.local_addr().expect("addr");
            std::thread::spawn(move || serve(l, "127.0.0.1:1".into(), "t".into()));
            let held: Vec<_> = (0..silent)
                .map(|_| std::net::TcpStream::connect(at).expect("connect"))
                .collect();
            std::thread::sleep(Duration::from_millis(100));
            let mut c = std::net::TcpStream::connect(at).expect("connect");
            c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
            let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#;
            write!(c, "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len()).expect("write");
            let mut out = String::new();
            proptest::prop_assert!(c.read_to_string(&mut out).is_ok());
            proptest::prop_assert!(out.contains("\"jsonrpc\":\"2.0\""), "{}", out);
            drop(held);
        }
    }

    fn roundtrip(parts: &[&[u8]]) -> String {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let at = l.local_addr().expect("addr");
        std::thread::spawn(move || serve(l, "127.0.0.1:1".into(), "t".into()));
        let mut c = std::net::TcpStream::connect(at).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        for p in parts {
            c.write_all(p).expect("write");
            c.flush().expect("flush");
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut out = String::new();
        c.read_to_string(&mut out).expect("reply");
        out
    }

    /// One byte per read, 30 ms apart: each read is fast, the whole request is not.
    struct Drip;
    impl Read for Drip {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(Duration::from_millis(30));
            b[0] = b'a';
            Ok(1)
        }
    }
    impl Write for Drip {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn audit_4447_slow_drip_hits_the_whole_request_deadline() {
        let r = read_request(&mut Drip, Instant::now() + Duration::from_millis(200));
        assert_eq!(r.unwrap_err().0, 408);
    }

    #[test]
    fn audit_4447_headers_and_body_in_separate_writes() {
        let body = r#"{"jsonrpc":"2.0","id":7,"method":"nope","params":[]}"#;
        let head = format!("POST / HTTP/1.1\r\ncontent-length: {}\r\n\r\n", body.len());
        let out = roundtrip(&[
            head.as_bytes(),
            &body.as_bytes()[..10],
            &body.as_bytes()[10..],
        ]);
        assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
        assert!(out.contains("\"id\":7"), "{out}");
    }

    #[test]
    fn audit_4447_error_statuses_and_reasons() {
        let big = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert!(roundtrip(&[big.as_bytes()]).starts_with("HTTP/1.1 413 Payload Too Large"));
        let none = roundtrip(&[b"POST / HTTP/1.1\r\nHost: x\r\n\r\n{}"]);
        assert!(none.starts_with("HTTP/1.1 411 Length Required"), "{none}");
        let bad = roundtrip(&[b"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n"]);
        assert!(bad.starts_with("HTTP/1.1 400 Bad Request"), "{bad}");
    }

    #[test]
    fn audit_4447_expect_continue_and_batch() {
        let body = b"[{\"id\":1}]";
        let head = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
            body.len()
        );
        let out = roundtrip(&[head.as_bytes(), body]);
        assert!(
            out.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK"),
            "{out}"
        );
        assert!(
            out.contains("-32600") && out.contains("batch not supported"),
            "{out}"
        );
    }
}
