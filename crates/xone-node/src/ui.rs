//! Read-only node web page (`--ui`).
//!
//! One embedded HTML page (no build step, no CDN). It polls the node's own HTTP RPC through a
//! same-origin `/rpc` proxy that forwards only the methods in [`ALLOWED`]; every other method,
//! and any batch, is refused here, before the node sees it. The page has no CORS header and
//! changes no node state. `/ui/api/{peers,txpool,blocks,logs}` answer JSON for GET only, by calling
//! the same allowlisted RPC internally (logs: the redacted ring buffer of `observe::logs::Tail`).
//! `/ui/api/events` is a `text/event-stream` of head, peers and tx pool every few seconds plus
//! new log lines.
//!
//! Every request must name a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`) in its `Host`
//! header; with `--ui.allow-remote` also an IP literal or a name listed in `--ui.vhosts`. Anything
//! else gets a 403, so a page on a rebinding DNS name cannot read the node page. `/rpc` and
//! `/ui/api/*` also refuse an `Origin` header that is not this same host.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::lifecycle::{Service, ServiceError};

/// The JSON-RPC methods the page may call. All of them only read.
const ALLOWED: &[&str] = &[
    "eth_blockNumber",
    "eth_chainId",
    "eth_gasPrice",
    "eth_syncing",
    "eth_getBlockByNumber",
    "net_peerCount",
    "web3_clientVersion",
    "admin_peers",
    "txpool_status",
    "XDPoS_getLatestPoolStatus",
    "XDPoS_getLiveness",
    "XDPoS_networkInformation",
];

/// Which `Host` header values the page answers to (see the module docs).
#[derive(Clone, Debug, Default)]
pub struct HostPolicy {
    /// `--ui.allow-remote`: also IP literals and [`Self::names`].
    pub remote: bool,
    /// `--ui.vhosts`: extra host names, used only with `remote`.
    pub names: Vec<String>,
}

impl HostPolicy {
    /// Whether a `Host` header value (name or address, optional port) is allowed.
    pub fn allows(&self, host: &str) -> bool {
        let Some(name) = host_name(host) else {
            return false;
        };
        let ip = name.parse::<std::net::IpAddr>().ok();
        if name.eq_ignore_ascii_case("localhost") || ip.is_some_and(|ip| ip.is_loopback()) {
            return true;
        }
        self.remote && (ip.is_some() || self.names.iter().any(|n| n.eq_ignore_ascii_case(name)))
    }
}

/// The host part of a `Host` header value: `name[:port]` or `[v6][:port]`. `None` when it is
/// empty or malformed.
fn host_name(host: &str) -> Option<&str> {
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let name = if let Some(rest) = host.strip_prefix('[') {
        let (n, tail) = rest.split_once(']')?;
        if !(tail.is_empty() || tail.strip_prefix(':').is_some_and(digits)) {
            return None;
        }
        n.parse::<std::net::Ipv6Addr>().ok()?;
        n
    } else {
        match host.split_once(':') {
            Some((n, p)) if digits(p) => n,
            Some(_) => return None,
            None => host,
        }
    };
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    ok.then_some(name)
}

/// The value of the only header `name`; `None` when it is absent or repeated.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let mut vals = head.split("\r\n").skip(1).filter_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    });
    let v = vals.next()?;
    vals.next().is_none().then_some(v)
}

/// `Ok` when the request may be served: an allowed `Host`, and for `/rpc` and `/ui/api/*` no
/// `Origin` or one equal to this same host.
fn admit(policy: &HostPolicy, head: &str, path: &str) -> Result<(), &'static str> {
    let host = header(head, "host").ok_or("missing or repeated Host header")?;
    if !policy.allows(host) {
        return Err("host not allowed (see --ui.vhosts)");
    }
    if (path == "/rpc" || path.starts_with("/ui/api/")) && crate::endpoints::origin_is_foreign(head)
    {
        return Err("cross-origin request refused");
    }
    Ok(())
}

pub struct Ui {
    addr: String,
    port: u16,
    rpc_hint: String,
    hosts: HostPolicy,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
    bound: Option<std::net::SocketAddr>,
}

impl Ui {
    pub fn new(addr: String, port: u16, rpc_hint: String) -> Self {
        Self {
            addr,
            port,
            rpc_hint,
            hosts: HostPolicy::default(),
            stop: Arc::default(),
            th: None,
            bound: None,
        }
    }

    /// The `Host` headers to answer besides loopback (`--ui.allow-remote`, `--ui.vhosts`).
    pub fn with_hosts(mut self, hosts: HostPolicy) -> Self {
        self.hosts = hosts;
        self
    }
}

impl Service for Ui {
    fn name(&self) -> &str {
        "ui"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        crate::endpoints::warn_unless_loopback("ui", &self.addr);
        let l = TcpListener::bind((self.addr.as_str(), self.port))
            .map_err(|e| ServiceError(format!("ui bind {}:{}: {e}", self.addr, self.port)))?;
        l.set_nonblocking(true)
            .map_err(|e| ServiceError(e.to_string()))?;
        let bound = l.local_addr().map_err(|e| ServiceError(e.to_string()))?;
        self.bound = Some(bound);
        crate::endpoints::record("ui", bound);
        eprintln!("ui: listening on http://{bound}/");
        let rpc = resolve_rpc(&self.rpc_hint);
        let stop = self.stop.clone();
        let hosts = Arc::new(self.hosts.clone());
        let slots = crate::endpoints::ConnSlots::new(16);
        let th = thread::Builder::new()
            .name("ui".into())
            .spawn(move || loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                match l.accept() {
                    Ok((s, _)) => {
                        let Some(slot) = slots.take() else { continue };
                        let (rpc, stop, hosts) = (rpc.clone(), stop.clone(), hosts.clone());
                        let _ = thread::Builder::new()
                            .name("ui-conn".into())
                            .spawn(move || {
                                let _slot = slot;
                                serve_one(s, &rpc, &stop, &hosts);
                            });
                    }
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

fn serve_one(mut s: TcpStream, rpc: &str, stop: &AtomicBool, hosts: &HostPolicy) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
    let Some(req) = read_request(&mut s, 64 * 1024) else {
        return;
    };
    if let Err(m) = admit(hosts, &req.head, &req.path) {
        reply(&mut s, "403 Forbidden", "text/plain", &format!("{m}\n"));
        return;
    }
    let (method, path, body) = (req.method, req.path, req.body);
    // a cross-site simple POST (form, text/plain) never reaches the allow-list
    if path == "/rpc" && !crate::endpoints::content_type_is_json(&req.head) {
        reply(
            &mut s,
            "415 Unsupported Media Type",
            "text/plain",
            "use Content-Type: application/json\n",
        );
        return;
    }
    match (method.as_str(), path.as_str()) {
        ("GET", "/" | "/index.html") => reply(&mut s, "200 OK", "text/html; charset=utf-8", PAGE),
        ("POST", "/rpc") => match check(&body) {
            Ok(()) => proxy(&mut s, rpc, &body),
            Err(m) => reply(&mut s, "403 Forbidden", "application/json", &refusal(&m)),
        },
        ("GET", "/ui/api/events") => events(&mut s, rpc, stop),
        ("GET", p) if p.starts_with("/ui/api/") => match api(rpc, &p[8..]) {
            Some(Ok(v)) => reply(&mut s, "200 OK", "application/json", &v.to_string()),
            Some(Err(m)) => reply(&mut s, "502 Bad Gateway", "text/plain", &format!("{m}\n")),
            None => reply(&mut s, "404 Not Found", "text/plain", "not found\n"),
        },
        (_, p) if p.starts_with("/ui/api/") => reply(
            &mut s,
            "405 Method Not Allowed",
            "text/plain",
            "read-only\n",
        ),
        _ => reply(&mut s, "404 Not Found", "text/plain", "not found\n"),
    }
}

/// One allowlisted read call to the node's own HTTP RPC; the `result` member.
fn call(rpc: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let body =
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
    check(body.as_bytes())?;
    if rpc.is_empty() {
        return Err("rpc not bound".into());
    }
    let addr = rpc.strip_prefix("http://").unwrap_or(rpc);
    let mut up = TcpStream::connect(addr).map_err(|_| "rpc unreachable".to_owned())?;
    let _ = up.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = up.set_write_timeout(Some(Duration::from_secs(5)));
    write!(
        up,
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|_| "rpc write failed".to_owned())?;
    let mut buf = Vec::new();
    let _ = up.read_to_end(&mut buf);
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("rpc gave no reply")?;
    let v: serde_json::Value = serde_json::from_slice(&buf[i + 4..]).map_err(|e| e.to_string())?;
    match v.get("error") {
        Some(e) => Err(format!(
            "{method}: {}",
            e["message"].as_str().unwrap_or("error")
        )),
        None => Ok(v["result"].clone()),
    }
}

/// The JSON of one `/ui/api/<name>`; `None` for an unknown name. A failed part is `null`.
fn api(rpc: &str, name: &str) -> Option<Result<serde_json::Value, String>> {
    let ok = |m: &str, p: serde_json::Value| call(rpc, m, p).unwrap_or_default();
    Some(match name {
        "peers" => call(rpc, "admin_peers", serde_json::json!([])),
        "txpool" => call(rpc, "txpool_status", serde_json::json!([])),
        "blocks" => Ok(serde_json::json!({
            "client": ok("web3_clientVersion", serde_json::json!([])),
            "head": ok("eth_blockNumber", serde_json::json!([])),
            "syncing": ok("eth_syncing", serde_json::json!([])),
            "gasPrice": ok("eth_gasPrice", serde_json::json!([])),
            "latest": ok("eth_getBlockByNumber", serde_json::json!(["latest", false])),
        })),
        "logs" => {
            let (lines, next) = crate::observe::logs::tail()
                .map(|t| t.since(0))
                .unwrap_or_default();
            Ok(serde_json::json!({"lines": lines, "next": next}))
        }
        _ => return None,
    })
}

/// SSE: a `status` event (blocks, peers, txpool) every 3 s and a `log` event per new line, until
/// the client leaves or the node stops.
fn events(s: &mut TcpStream, rpc: &str, stop: &AtomicBool) {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    if s.write_all(head.as_bytes()).is_err() {
        return;
    }
    let mut seen = 0;
    let mut tick = 0u32;
    while !stop.load(Ordering::SeqCst) {
        let mut out = String::new();
        if tick.is_multiple_of(6) {
            let st = serde_json::json!({
                "blocks": api(rpc, "blocks").and_then(Result::ok),
                "peers": api(rpc, "peers").and_then(Result::ok),
                "txpool": api(rpc, "txpool").and_then(Result::ok),
            });
            out.push_str(&format!("event: status\ndata: {st}\n\n"));
        }
        if let Some(t) = crate::observe::logs::tail() {
            let (lines, next) = t.since(seen);
            seen = next;
            for l in lines {
                out.push_str(&format!("event: log\ndata: {}\n\n", serde_json::json!(l)));
            }
        }
        if s.write_all(out.as_bytes())
            .and_then(|()| s.flush())
            .is_err()
        {
            return;
        }
        tick = tick.wrapping_add(1);
        thread::sleep(Duration::from_millis(500));
    }
}

/// `Ok` only for one JSON-RPC call whose method is in [`ALLOWED`].
fn check(body: &[u8]) -> Result<(), String> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "bad json".to_owned())?;
    let m = v
        .as_object()
        .ok_or("batch calls are refused")?
        .get("method")
        .and_then(|m| m.as_str())
        .ok_or("no method")?;
    if ALLOWED.contains(&m) {
        Ok(())
    } else {
        Err(format!("method {m} is not allowed on the read-only page"))
    }
}

fn refusal(msg: &str) -> String {
    serde_json::json!({"jsonrpc":"2.0","id":null,"error":{"code":-32601,"message":msg}}).to_string()
}

const PAGE: &str = include_str!("ui.html");

/// The node RPC to call: `hint` when it names a concrete `ip:port`, else the bound `http`
/// endpoint (resolves `:0`, a host name or a bare IPv6 address). The registry is process-wide,
/// so an earlier listener must not override an explicit address.
pub(crate) fn resolve_rpc(hint: &str) -> String {
    if hint
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.port() != 0)
    {
        return hint.to_owned();
    }
    for (k, a) in crate::endpoints::all() {
        if k == "http" {
            return a;
        }
    }
    hint.to_owned()
}

pub(crate) fn proxy(s: &mut TcpStream, rpc: &str, body: &[u8]) {
    if rpc.is_empty() {
        reply(s, "502 Bad Gateway", "text/plain", "rpc not bound\n");
        return;
    }
    let addr = rpc.strip_prefix("http://").unwrap_or(rpc);
    let Ok(mut up) = TcpStream::connect(addr) else {
        reply(s, "502 Bad Gateway", "text/plain", "rpc unreachable\n");
        return;
    };
    let _ = up.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = up.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if up.write_all(req.as_bytes()).is_err() || up.write_all(body).is_err() {
        reply(s, "502 Bad Gateway", "text/plain", "rpc write failed\n");
        return;
    }
    let mut buf = Vec::new();
    let _ = up.read_to_end(&mut buf);
    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        let body = &buf[i + 4..];
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(body);
    } else {
        reply(s, "502 Bad Gateway", "text/plain", "rpc empty\n");
    }
}

#[cfg(test)]
pub(crate) fn read_http(s: &mut TcpStream, max: usize) -> Option<(String, String, Vec<u8>)> {
    read_request(s, max).map(|r| (r.method, r.path, r.body))
}

/// One parsed request: method, path without the query, body, and the header block (request
/// line included, `\r\n`-separated) for callers that check headers.
pub(crate) struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub head: String,
}

/// Whole-request budget: the socket read timeout bounds each `read`, this bounds them all, so
/// a client sending one byte just under the read timeout cannot hold a connection slot.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

pub(crate) fn read_request(s: &mut TcpStream, max: usize) -> Option<Request> {
    read_request_until(s, max, Instant::now() + REQUEST_DEADLINE)
}

fn read_request_until(s: &mut TcpStream, max: usize, deadline: Instant) -> Option<Request> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        if buf.len() > max || Instant::now() > deadline {
            return None;
        }
        match s.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]);
            let mut lines = head.split("\r\n");
            let req = lines.next().unwrap_or("");
            let mut p = req.split(' ');
            let method = p.next().unwrap_or("").to_owned();
            let path = p
                .next()
                .unwrap_or("/")
                .split('?')
                .next()
                .unwrap_or("/")
                .to_owned();
            let mut len = 0usize;
            for line in lines {
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            if len > max {
                return None;
            }
            let mut body = buf[i + 4..].to_vec();
            while body.len() < len {
                if Instant::now() > deadline {
                    return None;
                }
                match s.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => body.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
            }
            body.truncate(len);
            let head = head.into_owned();
            return Some(Request {
                method,
                path,
                body,
                head,
            });
        }
    }
}

pub(crate) fn reply(s: &mut TcpStream, code: &str, ctype: &str, body: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn call(m: &str) -> Result<(), String> {
        check(format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{m}","params":[]}}"#).as_bytes())
    }

    #[test]
    fn allowlist_is_read_only() {
        for m in ALLOWED {
            assert!(call(m).is_ok(), "{m}");
        }
        for m in [
            "eth_sendRawTransaction",
            "eth_sendTransaction",
            "admin_addPeer",
            "admin_removePeer",
            "admin_clearTxpool",
            "debug_setHead",
            "personal_unlockAccount",
            "XDPoS_propose",
        ] {
            assert!(call(m).is_err(), "{m}");
        }
        assert!(check(br#"[{"method":"eth_blockNumber"}]"#).is_err());
        assert!(check(b"nope").is_err());
        assert!(check(br#"{"id":1}"#).is_err());
    }

    #[test]
    fn page_is_inline_only() {
        assert!(!PAGE.contains("http://") && !PAGE.contains("https://"));
    }

    #[test]
    fn serves_page_and_refuses_write_over_http() {
        let mut ui = Ui::new("127.0.0.1".into(), 0, String::new());
        ui.start().unwrap();
        let addr = ui.bound.unwrap().to_string();
        let req = |r: &str| {
            let mut c = TcpStream::connect(&addr).unwrap();
            c.write_all(r.as_bytes()).unwrap();
            let mut o = String::new();
            let _ = c.read_to_string(&mut o);
            o
        };
        let page = req("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(page.starts_with("HTTP/1.1 200") && !page.contains("Access-Control"));
        let b = r#"{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x"]}"#;
        let w = req(&format!(
            "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        ));
        assert!(w.starts_with("HTTP/1.1 403"), "{w}");
        ui.stop();
    }

    /// A fake node RPC: every call answers its own method name as the result.
    fn fake_rpc() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let Some((_, _, b)) = read_http(&mut c, 4096) else {
                    continue;
                };
                let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
                let r = serde_json::json!({"jsonrpc":"2.0","id":1,"result":v["method"]});
                reply(&mut c, "200 OK", "application/json", &r.to_string());
            }
        });
        a
    }

    #[test]
    fn api_endpoints_and_events_answer() {
        let mut ui = Ui::new("127.0.0.1".into(), 0, fake_rpc());
        ui.start().unwrap();
        let addr = ui.bound.unwrap().to_string();
        let req = |r: &str, until: &str| {
            let mut c = TcpStream::connect(&addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            c.write_all(r.as_bytes()).unwrap();
            let (mut o, mut b) = (String::new(), [0u8; 1024]);
            while !o.contains(until) {
                match c.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => o.push_str(&String::from_utf8_lossy(&b[..n])),
                }
            }
            o
        };
        for (p, want) in [
            ("peers", "admin_peers"),
            ("txpool", "txpool_status"),
            ("blocks", "eth_getBlockByNumber"),
            ("logs", "\"lines\""),
        ] {
            let r = req(
                &format!("GET /ui/api/{p} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
                want,
            );
            assert!(
                r.starts_with("HTTP/1.1 200") && r.contains(want),
                "{p}: {r}"
            );
            assert!(!r.contains("Access-Control"));
        }
        let w = req(
            "POST /ui/api/peers HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "\r\n\r\n",
        );
        assert!(w.starts_with("HTTP/1.1 405"), "{w}");
        let e = req(
            "GET /ui/api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "event: status",
        );
        assert!(e.starts_with("HTTP/1.1 200"), "{e}");
        assert!(
            e.contains("Content-Type: text/event-stream") && e.contains("event: status"),
            "{e}"
        );
        assert!(
            e.contains("admin_peers") && e.contains("txpool_status"),
            "{e}"
        );
        ui.stop();
    }

    #[test]
    fn off_by_default_and_loopback_guard() {
        let c = crate::config::Config::default();
        assert!(!c.ui.enabled && !c.ui_allow_remote);
        assert!(crate::endpoints::is_loopback(&c.ui.addr));
        let mut c = c;
        c.ui.enabled = true;
        c.ui.addr = "0.0.0.0".into();
        assert!(c.validate().is_err());
        c.ui_allow_remote = true;
        assert!(c.validate().is_ok());
    }

    #[test]
    fn host_policy_is_loopback_only_by_default() {
        let local = HostPolicy::default();
        for h in [
            "localhost",
            "LOCALHOST:8756",
            "127.0.0.1",
            "127.0.0.1:8756",
            "127.0.0.2:1",
            "[::1]",
            "[::1]:8756",
        ] {
            assert!(local.allows(h), "{h}");
        }
        for h in [
            "",
            "attacker.example",
            "attacker.example:8756",
            "localhost.attacker.example",
            "127.0.0.1.attacker.example",
            "192.168.1.1:8756",
            "[2001:db8::1]:8756",
            "::1",
            "[::1",
            "[::1]x",
            "localhost:x",
            "localhost:",
            "local host",
            "localhost\u{0}",
        ] {
            assert!(!local.allows(h), "{h:?}");
        }
        let remote = HostPolicy {
            remote: true,
            names: vec!["Node.Example".into()],
        };
        for h in [
            "node.example:8756",
            "192.168.1.1:8756",
            "[2001:db8::1]",
            "localhost",
        ] {
            assert!(remote.allows(h), "{h}");
        }
        for h in [
            "attacker.example",
            "sub.node.example",
            "node.example.attacker",
        ] {
            assert!(!remote.allows(h), "{h}");
        }
    }

    #[test]
    fn foreign_host_and_origin_are_refused() {
        let mut ui = Ui::new("127.0.0.1".into(), 0, fake_rpc());
        ui.start().unwrap();
        let addr = ui.bound.unwrap().to_string();
        let req = |r: &str| {
            let mut c = TcpStream::connect(&addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            c.write_all(r.as_bytes()).unwrap();
            let (mut o, mut b) = (String::new(), [0u8; 1024]);
            while !o.contains("\r\n\r\n") {
                match c.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => o.push_str(&String::from_utf8_lossy(&b[..n])),
                }
            }
            o
        };
        let b = r#"{"jsonrpc":"2.0","id":1,"method":"admin_peers","params":[]}"#;
        let post = |hdrs: &str| {
            req(&format!(
                "POST /rpc HTTP/1.1\r\n{hdrs}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            ))
        };
        // a rebinding name, a missing Host, a repeated Host: refused on every route
        for hdrs in [
            "Host: attacker.example\r\n".to_owned(),
            format!("Host: attacker.example:{}\r\n", ui.bound.unwrap().port()),
            String::new(),
            "Host: 127.0.0.1\r\nHost: attacker.example\r\n".to_owned(),
        ] {
            for path in [
                "/",
                "/index.html",
                "/ui/api/peers",
                "/ui/api/txpool",
                "/ui/api/blocks",
                "/ui/api/logs",
                "/ui/api/events",
            ] {
                let r = req(&format!("GET {path} HTTP/1.1\r\n{hdrs}\r\n"));
                assert!(r.starts_with("HTTP/1.1 403"), "{path} {hdrs:?}: {r}");
            }
            let r = post(&hdrs);
            assert!(r.starts_with("HTTP/1.1 403"), "/rpc {hdrs:?}: {r}");
        }
        // a foreign, null or repeated Origin is refused on /rpc and the API, the event stream included
        let host = format!("Host: {addr}\r\n");
        for origin in [
            "Origin: http://attacker.example\r\n".to_owned(),
            "Origin: null\r\n".to_owned(),
            format!("Origin: http://{addr}.attacker.example\r\n"),
            format!("Origin: http://{addr}\r\nOrigin: http://attacker.example\r\n"),
        ] {
            let r = post(&format!("{host}{origin}"));
            assert!(r.starts_with("HTTP/1.1 403"), "/rpc {origin:?}: {r}");
            for path in ["/ui/api/events", "/ui/api/peers"] {
                let r = req(&format!("GET {path} HTTP/1.1\r\n{host}{origin}\r\n"));
                assert!(r.starts_with("HTTP/1.1 403"), "{path} {origin:?}: {r}");
            }
        }
        // the page's own requests pass: same-origin Origin, or none
        for origin in [String::new(), format!("Origin: http://{addr}\r\n")] {
            let r = post(&format!("{host}{origin}"));
            assert!(r.starts_with("HTTP/1.1 200"), "{origin:?}: {r}");
            let r = req(&format!(
                "GET /ui/api/events HTTP/1.1\r\n{host}{origin}\r\n"
            ));
            assert!(r.starts_with("HTTP/1.1 200"), "{origin:?}: {r}");
        }
        let r = req("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        ui.stop();
    }

    /// `POST /rpc` needs `Content-Type: application/json`, so a cross-site
    /// simple POST cannot trigger the allow-listed calls.
    #[test]
    fn rpc_post_needs_json_content_type() {
        let mut ui = Ui::new("127.0.0.1".into(), 0, fake_rpc());
        ui.start().unwrap();
        let addr = ui.bound.unwrap().to_string();
        let b = r#"{"jsonrpc":"2.0","id":1,"method":"admin_peers","params":[]}"#;
        let post = |ct: &str| {
            let mut c = TcpStream::connect(&addr).unwrap();
            let ct = if ct.is_empty() {
                String::new()
            } else {
                format!("Content-Type: {ct}\r\n")
            };
            c.write_all(
                format!(
                    "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n{ct}Content-Length: {}\r\n\r\n{b}",
                    b.len()
                )
                .as_bytes(),
            )
            .unwrap();
            let mut o = String::new();
            let _ = c.read_to_string(&mut o);
            o
        };
        for ct in [
            "",
            "text/plain",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
        ] {
            let r = post(ct);
            assert!(r.starts_with("HTTP/1.1 415"), "{ct:?}: {r}");
        }
        let r = post("application/json");
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        ui.stop();
    }

    #[test]
    fn vhosts_answer_only_with_allow_remote() {
        let mut ui = Ui::new("127.0.0.1".into(), 0, fake_rpc()).with_hosts(HostPolicy {
            remote: true,
            names: vec!["node.example".into()],
        });
        ui.start().unwrap();
        let addr = ui.bound.unwrap().to_string();
        let get = |host: &str| {
            let mut c = TcpStream::connect(&addr).unwrap();
            c.write_all(format!("GET /ui/api/logs HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
                .unwrap();
            let mut o = String::new();
            let _ = c.read_to_string(&mut o);
            o
        };
        assert!(get("node.example:8756").starts_with("HTTP/1.1 200"));
        assert!(get("attacker.example").starts_with("HTTP/1.1 403"));
        ui.stop();
    }

    #[test]
    fn explicit_rpc_hint_beats_a_stale_registry_entry() {
        crate::endpoints::record("http", "127.0.0.1:1");
        assert_eq!(resolve_rpc("127.0.0.1:12345"), "127.0.0.1:12345");
        assert_ne!(resolve_rpc("127.0.0.1:0"), "127.0.0.1:0");
    }

    /// a client trickling bytes is cut off at the request deadline, not held
    /// for as long as each byte beats the per-read timeout.
    #[test]
    fn trickled_request_hits_deadline() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let d = done.clone();
        let tr = thread::spawn(move || {
            let mut c = TcpStream::connect(at).unwrap();
            for b in b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: "
                .iter()
                .cycle()
            {
                if d.load(Ordering::SeqCst) || c.write_all(&[*b]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let mut s = l.accept().unwrap().0;
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let t = Instant::now();
        let r = read_request_until(&mut s, 64 * 1024, t + Duration::from_millis(300));
        let took = t.elapsed();
        done.store(true, Ordering::SeqCst);
        drop(s);
        tr.join().unwrap();
        assert!(r.is_none());
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]
        /// Property over a loopback server: a generated `Host` and `Content-Type`.
        /// Every route answers 403 to a host that is not localhost or a loopback address, and
        /// `/rpc` answers 415 to any Content-Type that is not JSON.
        #[test]
        fn prop_ui_checks_host_and_content_type(
            host in "[a-z0-9.-]{1,12}(:[0-9]{1,5})?",
            ct in "[a-z]{1,8}/[a-z+-]{1,8}",
        ) {
            proptest::prop_assume!(!ct.starts_with("application/json"));
            let mut ui = Ui::new("127.0.0.1".into(), 0, fake_rpc());
            ui.start().unwrap();
            let addr = ui.bound.unwrap().to_string();
            let send = |r: String| {
                let mut c = TcpStream::connect(&addr).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                c.write_all(r.as_bytes()).unwrap();
                let mut o = String::new();
                let _ = c.read_to_string(&mut o);
                o
            };
            let name = host.split(':').next().unwrap();
            let loopback = name == "localhost" || name.parse::<std::net::IpAddr>().is_ok_and(|i| i.is_loopback());
            let r = send(format!("GET /ui/api/logs HTTP/1.1\r\nHost: {host}\r\n\r\n"));
            proptest::prop_assert_eq!(r.starts_with("HTTP/1.1 403"), !loopback, "{}: {}", host, r);
            let b = r#"{"jsonrpc":"2.0","id":1,"method":"admin_peers","params":[]}"#;
            let r = send(format!(
                "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            ));
            proptest::prop_assert!(r.starts_with("HTTP/1.1 415"), "{}: {}", ct, r);
            ui.stop();
        }
    }
}
