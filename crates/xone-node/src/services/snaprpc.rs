//! The HTTP RPC port while `--syncmode snap` fills an empty datadir.
//!
//! The node's RPC services start only after the snap install (no state method answers from a
//! partial state). Before this stub the port stayed closed for the whole download, so an operator
//! could not tell a slow download from a dead node. It binds the `--http` address at once and
//! answers what holds without a chain: the methods of [`SERVED`], `eth_syncing` with the download's
//! progress among them. Every other method is a JSON-RPC error that says the state is not
//! installed yet. The host, CORS, path prefix, JWT and ACL rules of `--http` apply as on the real
//! server. The stub serves plain HTTP/1.1 only: with `--http.tls.*` it does not run, and WS stays
//! closed until the install, so a health check during the download is HTTP `eth_syncing`.

use std::{net::SocketAddr, sync::Arc};

use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use xone_rpc::policy::{Policy, Refusal};
use xone_snap::gauge::{Progress, Snapshot};

use super::snapauth::{
    accept_backoff, busy, linger_close, read_line_capped, BODY_DEADLINE, HEAD_DEADLINE,
    IDLE_DEADLINE, MAX_BODY, MAX_CONNS,
};

/// Calls in one batch, as geth's default `BatchRequestLimit`.
const MAX_BATCH: usize = 1000;
/// The largest body of a refused request (404, 403, 401) that is read off to keep the connection;
/// a larger or chunked one is not waited for: the answer goes out and the connection closes.
const DRAIN_MAX: usize = 64 << 10;
/// What the stub answers from: no chain, only the snap view and the build.
pub(crate) struct Stub {
    pub chain_id: u64,
    pub network_id: u64,
    pub stamp: String,
    pub apis: Vec<String>,
    pub view: super::snapview::Handle,
}

/// The snap gauges one call reads.
struct Now {
    gauge: Snapshot,
    progress: Progress,
}

impl Now {
    fn read() -> Self {
        Self {
            gauge: xone_snap::gauge::snapshot(),
            progress: xone_snap::gauge::progress(),
        }
    }

    /// The stage: while no pivot is chosen it is the peer and pivot search, whatever ran before.
    fn stage(&self) -> &'static str {
        if self.gauge.pivot == 0 {
            return stage(0);
        }
        stage(self.gauge.phase)
    }
}

/// The answer of one served method.
type Served = fn(&Stub, &Now) -> Value;

/// The methods the stub serves during the download, and their answers. The startup line and the
/// "no snap/1 server" hint list these names ([`served_list`]).
const SERVED: [(&str, Served); 6] = [
    ("eth_syncing", syncing),
    ("eth_chainId", |s, _| hex(s.chain_id)),
    ("net_version", |s, _| json!(s.network_id.to_string())),
    ("net_peerCount", |s, _| hex(s.view.peer_count() as u64)),
    ("net_listening", |_, _| json!(true)),
    ("web3_clientVersion", |s, _| json!(s.stamp)),
];

/// The names of [`SERVED`] as prose: `a, b, ... and z`.
pub(crate) fn served_list() -> String {
    let names: Vec<&str> = SERVED.iter().map(|(m, _)| *m).collect();
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => (*last).to_owned(),
        None => String::new(),
    }
}

/// The name of a `xone_snap::gauge` phase.
fn stage(phase: u64) -> &'static str {
    usize::try_from(phase)
        .ok()
        .and_then(|p| p.checked_sub(1))
        .and_then(|i| xone_snap::gauge::PHASES.get(i).copied())
        .unwrap_or("finding a snap/1 peer and a pivot")
}

fn hex(n: u64) -> Value {
    json!(format!("{n:#x}"))
}

/// `eth_syncing`: the counters are those of the current pivot, each since the phase that counts it
/// began (`xone_snap::gauge::progress`); `pivotBlock` 0 always comes with zero counters, and
/// `healedTrienodes` is 0 before the heal phase.
fn syncing(s: &Stub, now: &Now) -> Value {
    let (g, p) = (&now.gauge, &now.progress);
    let head = s.view.head().map_or(0, |b| b.number).max(g.pivot);
    json!({
        "startingBlock": "0x0",
        "currentBlock": "0x0",
        "highestBlock": hex(head),
        "syncedAccounts": hex(p.accounts),
        "syncedStorage": hex(p.slots),
        "syncedBytecodes": hex(p.codes),
        "healedTrienodes": hex(p.heal_nodes),
        "pivotBlock": hex(g.pivot),
        "stage": now.stage(),
    })
}

impl Stub {
    /// The result of one call, or its `(code, message)`.
    pub(crate) fn answer(&self, method: &str, allowed: bool) -> Result<Value, (i64, String)> {
        self.answer_at(method, allowed, &Now::read())
    }

    fn answer_at(&self, method: &str, allowed: bool, now: &Now) -> Result<Value, (i64, String)> {
        let ns = method.split('_').next().unwrap_or("");
        if !self.apis.iter().any(|a| a.eq_ignore_ascii_case(ns)) {
            return Err((
                -32601,
                format!("the method {method} does not exist/is not available"),
            ));
        }
        // the per-principal ACL and JWT `methods` claim, as on the real server
        if !allowed {
            return Err((-32601, format!("method {method} is not allowed")));
        }
        match SERVED.iter().find(|(m, _)| *m == method) {
            Some((_, f)) => Ok(f(self, now)),
            None => Err((
                -32000,
                format!(
                    "{method} is not served yet: snap sync is downloading the state (stage: {}); \
                     eth_syncing reports progress, and every method answers once the state is installed",
                    now.stage()
                ),
            )),
        }
    }

    /// The reply to one request; `None` for a notification (a call without an `id` member), which
    /// JSON-RPC 2.0 answers with nothing.
    fn reply(&self, req: &Value, allow: &dyn Fn(&str) -> bool) -> Option<Value> {
        let method = req.get("method").and_then(Value::as_str);
        let Some(id) = req.get("id").cloned() else {
            // every method here only reads, so a notification has no effect and gets no answer;
            // a request without a method and without an id is invalid and answered with id null
            return match method {
                Some(_) => None,
                None => Some(
                    json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "invalid request"}}),
                ),
            };
        };
        let Some(method) = method else {
            return Some(
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32600, "message": "invalid request"}}),
            );
        };
        Some(match self.answer(method, allow(method)) {
            Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
            Err((code, message)) => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
            }
        })
    }

    /// A body: one call, or a batch of at most [`MAX_BATCH`]. `None` when nothing is answered: a
    /// notification, or a batch of notifications only.
    pub(crate) fn body(&self, body: &[u8], allow: &dyn Fn(&str) -> bool) -> Option<Value> {
        match serde_json::from_slice::<Value>(body) {
            Ok(Value::Array(calls)) if calls.is_empty() || calls.len() > MAX_BATCH => Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "empty or oversized batch"}}),
            ),
            Ok(Value::Array(calls)) => {
                let out: Vec<Value> = calls.iter().filter_map(|c| self.reply(c, allow)).collect();
                (!out.is_empty()).then_some(Value::Array(out))
            }
            Ok(req) => self.reply(&req, allow),
            Err(_) => Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}),
            ),
        }
    }
}

fn skip<T>(why: impl std::fmt::Display) -> Option<T> {
    eprintln!("snap: no sync-status RPC during the download: {why}");
    None
}

/// The first `--http.api` namespace the node's RPC server does not know, if any. The stub serves
/// its few methods whatever the list holds, but the real server refuses to start on an unknown one
/// after the install, so the start says so once.
fn unknown_api(apis: &[String]) -> Option<String> {
    match xone_rpc::policy::registry(apis) {
        Err(Refusal::UnknownNamespace(ns)) => Some(ns),
        _ => None,
    }
}

/// Binds the `--http` address and serves the stub on its own runtime until the runtime is shut down. `None` (with
/// the reason logged) when the stub must not or cannot run; the snap download goes on either way.
pub(crate) fn start(
    cfg: &crate::Config,
    stub: Stub,
) -> Option<(tokio::runtime::Runtime, SocketAddr)> {
    if !cfg.http.enabled {
        return None;
    }
    if cfg.http.tls_cert.is_some() {
        eprintln!("snap: --http.tls.cert is set: the HTTP RPC opens after the state download (the sync-status RPC serves plain HTTP only)");
        return None;
    }
    // the start already refused a secret others can read (`rpc::jwt_preflight`); this is the
    // same loader, for a file changed since
    let jwt = match cfg
        .http
        .jwt_secret
        .as_deref()
        .map(super::rpc::load_jwt_secret)
    {
        Some(Err(e)) => return skip(e),
        j => j.and_then(Result::ok),
    };
    let acl = match cfg.rpc_acl.as_deref().map(Policy::load_acl) {
        Some(Err(e)) => return skip(e),
        a => a.and_then(Result::ok).unwrap_or_default(),
    };
    if let Some(ns) = unknown_api(&stub.apis) {
        eprintln!(
            "WARN snap: --http.api names the unknown namespace `{ns}`: the sync-status RPC ignores it, \
             but the HTTP RPC refuses to start with it after the state download; fix --http.api"
        );
    }
    let policy = Policy {
        engine: false,
        vhosts: cfg.http.vhosts.clone(),
        origins: vec![],
        cors: cfg.http.cors.clone(),
        jwt,
        prefix: cfg.http.rpc_prefix.clone(),
        acl,
    };
    let at = match super::rpc::listen_addr(&cfg.http.addr, cfg.http.port) {
        Ok(a) => a,
        Err(e) => return skip(format!("--http.addr {e}")),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("xone-snap-rpc")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return skip(e),
    };
    let listener = match rt.block_on(TcpListener::bind(at)) {
        Ok(l) => l,
        Err(e) => return skip(format!("{at}: {e}")),
    };
    let bound = listener.local_addr().unwrap_or(at);
    rt.spawn(serve(listener, Arc::new(policy), Arc::new(stub)));
    eprintln!(
        "snap: HTTP RPC {bound} answers {} during the download; state methods return an error \
         and WS stays closed until the state is installed",
        served_list()
    );
    Some((rt, bound))
}

async fn serve(listener: TcpListener, policy: Arc<Policy>, stub: Arc<Stub>) {
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    let mut failures = 0u32;
    loop {
        let sock = match listener.accept().await {
            Ok((sock, _)) => {
                failures = 0;
                sock
            }
            Err(_) => {
                failures = failures.saturating_add(1);
                tokio::time::sleep(accept_backoff(failures)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            // one non-blocking write into a fresh socket's send buffer, so the client learns why
            busy(&sock);
            drop(sock);
            continue;
        };
        let (policy, stub) = (policy.clone(), stub.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let _ = conn(sock, &policy, &stub).await;
        });
    }
}

/// How the request body is framed.
#[derive(Default, PartialEq, Eq, Debug)]
pub(super) enum Framing {
    #[default]
    Length,
    Chunked,
    /// A `Transfer-Encoding` other than `chunked` alone: answered 501 (RFC 9112 6.1), then closed.
    Unsupported,
}

/// The request line and the header fields the stub reads.
#[derive(Default)]
pub(super) struct Head {
    method: String,
    path: String,
    len: usize,
    pub(super) framing: Framing,
    pub(super) auth: Option<String>,
    host: Option<String>,
    origin: Option<String>,
    /// `Connection: close`, or HTTP/1.0 without keep-alive: answer, then close.
    pub(super) close: bool,
}

pub(super) async fn read_head<R: AsyncBufRead + Unpin>(
    r: &mut R,
    first: &str,
) -> std::io::Result<Head> {
    let mut it = first.split_whitespace();
    let mut h = Head {
        method: it.next().unwrap_or("").to_owned(),
        path: it.next().unwrap_or("/").to_owned(),
        close: it.next() == Some("HTTP/1.0"),
        ..Head::default()
    };
    let (mut line, mut length) = (String::new(), false);
    for _ in 0..=super::snapauth::MAX_HEADERS {
        line.clear();
        if read_line_capped(r, &mut line).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let l = line.trim_end();
        if l.is_empty() {
            if h.framing != Framing::Length && length {
                // both framings (RFC 9112 6.1: Transfer-Encoding wins; the connection is not reused)
                h.close = true;
            }
            return Ok(h);
        }
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim().to_owned();
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => {
                    length = true;
                    h.len = v.parse().unwrap_or(usize::MAX);
                }
                "transfer-encoding" => {
                    h.framing = if v.eq_ignore_ascii_case("chunked") {
                        Framing::Chunked
                    } else {
                        Framing::Unsupported
                    };
                }
                "authorization" => h.auth = Some(v),
                "host" => h.host = Some(v),
                "origin" => h.origin = Some(v),
                "connection" => h.close = v.eq_ignore_ascii_case("close"),
                _ => {}
            }
        }
    }
    Err(std::io::ErrorKind::InvalidData.into())
}

/// Why a body was not read.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum BodyError {
    /// Over [`MAX_BODY`]: answered 413.
    TooLarge,
    /// Bad framing or a closed connection: closed without an answer.
    Io,
}

impl From<std::io::Error> for BodyError {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

/// The most a kept body's buffer grows by in one step beyond what already arrived: the buffer at
/// most doubles what was received, plus this much, and never passes what is left to read.
pub(super) const BODY_GROW: usize = 16 << 10;

/// `n` body bytes into `keep`, or read off and dropped when `keep` is `None` (a refused request).
/// The buffer grows only as bytes arrive, never to the announced size first: its capacity stays
/// within twice the bytes received plus [`BODY_GROW`], so a peer that announces 64 MiB and sends
/// nothing costs nothing, and one that sends `k` bytes costs at most about `2k`.
async fn read_part<R: AsyncBufRead + Unpin>(
    r: &mut R,
    n: usize,
    keep: Option<&mut Vec<u8>>,
) -> Result<(), BodyError> {
    let Some(body) = keep else {
        let got = tokio::io::copy(&mut r.take(n as u64), &mut tokio::io::sink()).await?;
        return if got == n as u64 {
            Ok(())
        } else {
            Err(BodyError::Io)
        };
    };
    let mut left = n;
    while left > 0 {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Err(BodyError::Io);
        }
        let got = buf.len().min(left);
        if body.capacity() - body.len() < got {
            // grow by what has arrived so far (amortised doubling), never by the announced size
            body.reserve_exact(body.len().max(BODY_GROW).max(got).min(left));
        }
        body.extend_from_slice(&buf[..got]);
        r.consume(got);
        left -= got;
    }
    Ok(())
}

/// A `Transfer-Encoding: chunked` body (RFC 9112 7.1): hex sizes (extensions ignored), each chunk
/// followed by CRLF, a zero chunk, then trailer fields up to an empty line (read and dropped). The
/// total is capped at [`MAX_BODY`] before a chunk is read.
async fn read_chunked<R: AsyncBufRead + Unpin>(
    r: &mut R,
    mut keep: Option<&mut Vec<u8>>,
) -> Result<(), BodyError> {
    let mut total = 0usize;
    let mut line = String::new();
    loop {
        line.clear();
        if read_line_capped(r, &mut line).await? == 0 {
            return Err(BodyError::Io);
        }
        let size = line.trim_end().split(';').next().unwrap_or("").trim();
        let n = usize::from_str_radix(size, 16).map_err(|_| BodyError::Io)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > MAX_BODY {
            return Err(BodyError::TooLarge);
        }
        read_part(r, n, keep.as_deref_mut()).await?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(BodyError::Io);
        }
    }
    for _ in 0..=super::snapauth::MAX_HEADERS {
        line.clear();
        if read_line_capped(r, &mut line).await? == 0 {
            return Err(BodyError::Io);
        }
        if line.trim_end().is_empty() {
            return Ok(());
        }
    }
    Err(BodyError::Io)
}

/// The body of `h`, kept in `keep` or read off and dropped.
pub(super) async fn read_body<R: AsyncBufRead + Unpin>(
    r: &mut R,
    h: &Head,
    keep: Option<&mut Vec<u8>>,
) -> Result<(), BodyError> {
    if h.framing == Framing::Chunked {
        return read_chunked(r, keep).await;
    }
    if h.len > MAX_BODY {
        return Err(BodyError::TooLarge);
    }
    read_part(r, h.len, keep).await
}

/// HTTP/1.1 keep-alive, one JSON-RPC body (a call or a batch) per POST.
async fn conn(sock: TcpStream, policy: &Policy, stub: &Stub) -> std::io::Result<()> {
    let to = |_| std::io::Error::from(std::io::ErrorKind::TimedOut);
    let mut r = BufReader::new(sock);
    loop {
        let mut first = String::new();
        let n = tokio::time::timeout(IDLE_DEADLINE, read_line_capped(&mut r, &mut first))
            .await
            .map_err(to)??;
        if n == 0 {
            return Ok(());
        }
        let h = tokio::time::timeout(HEAD_DEADLINE, read_head(&mut r, &first))
            .await
            .map_err(to)??;
        if h.framing == Framing::Unsupported {
            r.get_mut()
                .write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            linger_close(&mut r).await;
            return Ok(());
        }
        // path, host and JWT are checked on the head, before the body: a refused request's body is
        // read off and dropped, never kept
        let refused = if !policy.check_path(&h.path) {
            Some(("404 Not Found", "not found".to_owned()))
        } else if let Err(e @ Refusal::InvalidHost) = policy.check_host(h.host.as_deref()) {
            Some(("403 Forbidden", e.to_string()))
        } else {
            None
        };
        let who = match (&refused, h.method.as_str()) {
            (None, "POST") => Some(policy.check_auth(h.auth.as_deref())),
            _ => None,
        };
        let mut body = Vec::new();
        let keep = matches!(who, Some(Ok(_))).then_some(&mut body);
        // a refused request with a large or chunked body is answered without waiting for the body,
        // and the connection is closed after a short bounded drain (`linger_close`); a small one is
        // read off so the connection can be reused
        let mut close = h.close;
        let skip = keep.is_none() && (h.framing == Framing::Chunked || h.len > DRAIN_MAX);
        let read = if skip {
            close = true;
            Ok(())
        } else {
            tokio::time::timeout(BODY_DEADLINE, read_body(&mut r, &h, keep))
                .await
                .map_err(to)?
        };
        match read {
            Ok(()) => {}
            Err(BodyError::TooLarge) => {
                r.get_mut()
                    .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await?;
                linger_close(&mut r).await;
                return Ok(());
            }
            Err(BodyError::Io) => return Ok(()),
        }
        let allow = policy.cors_allow(h.origin.as_deref());
        let (status, ctype, out) = match (refused, h.method.as_str(), who) {
            (Some((s, why)), _, _) => (s, "text/plain", why),
            (None, "OPTIONS", _) => ("204 No Content", "text/plain", String::new()),
            (None, "POST", Some(Err(e))) => ("401 Unauthorized", "text/plain", e.to_string()),
            (None, "POST", Some(Ok(who))) => {
                let allow = |m: &str| policy.allows(m, who.as_ref());
                // notifications only: 200 with an empty body, as geth answers them over HTTP
                let v = stub.body(&body, &allow);
                (
                    "200 OK",
                    "application/json",
                    v.map_or_else(String::new, |v| v.to_string()),
                )
            }
            _ => (
                "503 Service Unavailable",
                "text/plain",
                "snap sync in progress: POST eth_syncing for its progress".to_owned(),
            ),
        };
        let cors = allow.map_or_else(String::new, |o| {
            format!("Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\n")
        });
        let close_head = if close { "Connection: close\r\n" } else { "" };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{cors}{close_head}Content-Length: {}\r\n\r\n",
            out.len()
        );
        r.get_mut().write_all((head + &out).as_bytes()).await?;
        if skip {
            linger_close(&mut r).await;
        }
        if close {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::time::Duration;

    fn stub(apis: &[&str]) -> Stub {
        Stub {
            chain_id: 51,
            network_id: 51,
            stamp: "xone/v0-test".into(),
            apis: apis.iter().map(|a| (*a).to_owned()).collect(),
            view: super::super::snapview::Handle::new(),
        }
    }

    #[test]
    fn sync_status_answers_and_state_methods_are_errors() {
        let s = stub(&["eth", "net", "web3"]);
        assert_eq!(s.answer("eth_chainId", true).unwrap(), "0x33");
        assert_eq!(s.answer("net_version", true).unwrap(), "51");
        assert_eq!(
            s.answer("web3_clientVersion", true).unwrap(),
            "xone/v0-test"
        );
        assert_eq!(s.answer("net_peerCount", true).unwrap(), "0x0");
        let sync = s.answer("eth_syncing", true).unwrap();
        assert_eq!(sync["currentBlock"], "0x0");
        assert!(sync["stage"].is_string(), "{sync}");
        // nothing answers from a partial state, eth_blockNumber included (no chain yet)
        for m in [
            "eth_getBalance",
            "eth_call",
            "eth_blockNumber",
            "eth_getBlockByNumber",
        ] {
            let (code, msg) = s.answer(m, true).unwrap_err();
            assert_eq!(code, -32000, "{m}");
            assert!(msg.contains("snap sync is downloading the state"), "{msg}");
        }
        // a namespace outside --http.api and an ACL refusal are method-not-found, as on the server
        assert_eq!(
            stub(&["eth"])
                .answer("web3_clientVersion", true)
                .unwrap_err()
                .0,
            -32601
        );
        assert_eq!(s.answer("eth_syncing", false).unwrap_err().0, -32601);
        let b = s
            .body(
                br#"[{"jsonrpc":"2.0","id":1,"method":"eth_chainId"},{"jsonrpc":"2.0","id":2,"method":"eth_getCode"}]"#,
                &|_| true,
            )
            .unwrap();
        assert_eq!(b[0]["result"], "0x33");
        assert_eq!(b[1]["error"]["code"], -32000);
        assert_eq!(s.body(b"{", &|_| true).unwrap()["error"]["code"], -32700);
    }

    /// The served methods come from one table: each answers, the startup line and the snap/1 hint
    /// name all six, and nothing outside the table answers a value.
    #[test]
    fn the_served_list_is_the_table() {
        let s = stub(&["eth", "net", "web3"]);
        assert_eq!(
            served_list(),
            "eth_syncing, eth_chainId, net_version, net_peerCount, net_listening and web3_clientVersion"
        );
        for (m, _) in SERVED {
            assert!(s.answer(m, true).is_ok(), "{m}");
        }
        assert_eq!(s.answer("net_listening", true).unwrap(), true);
        assert_eq!(s.answer("eth_blockNumber", true).unwrap_err().0, -32000);
    }

    /// No pivot: the stage is the pivot search and the counters are zero, whatever a gap walk of a
    /// dropped pivot stored and whatever phase it last set.
    #[test]
    fn eth_syncing_without_a_pivot_reports_no_rows() {
        let s = stub(&["eth"]);
        let dropped = Now {
            gauge: Snapshot {
                phase: 3,
                slots: 0x1612,
                codes: 2,
                ..Snapshot::default()
            },
            progress: Progress::default(),
        };
        let v = s.answer_at("eth_syncing", true, &dropped).unwrap();
        assert_eq!(v["pivotBlock"], "0x0", "{v}");
        assert_eq!(v["syncedStorage"], "0x0", "{v}");
        assert_eq!(v["syncedBytecodes"], "0x0", "{v}");
        assert_eq!(v["stage"], "finding a snap/1 peer and a pivot", "{v}");
        let running = Now {
            gauge: Snapshot {
                phase: 3,
                pivot: 0x1000,
                slots: 0x1612 + 5,
                ..Snapshot::default()
            },
            progress: Progress {
                slots: 5,
                ..Progress::default()
            },
        };
        let v = s.answer_at("eth_syncing", true, &running).unwrap();
        assert_eq!(
            (&v["pivotBlock"], &v["syncedStorage"], &v["stage"]),
            (&json!("0x1000"), &json!("0x5"), &json!("storage")),
            "{v}"
        );
    }

    /// JSON-RPC 2.0 notifications (no `id` member) get no answer, alone or in a batch; `id: null`
    /// is a request and is answered; a batch of notifications only gets nothing.
    #[test]
    fn notifications_get_no_answer() {
        let s = stub(&["eth", "net", "web3"]);
        let all = |_: &str| true;
        assert_eq!(
            s.body(br#"{"jsonrpc":"2.0","method":"eth_chainId"}"#, &all),
            None
        );
        assert_eq!(
            s.body(
                br#"[{"jsonrpc":"2.0","method":"eth_chainId"},{"jsonrpc":"2.0","method":"eth_call"}]"#,
                &all
            ),
            None
        );
        let b = s
            .body(
                br#"[{"jsonrpc":"2.0","method":"eth_chainId"},{"jsonrpc":"2.0","id":4,"method":"net_version"}]"#,
                &all,
            )
            .unwrap();
        assert_eq!(b.as_array().map(Vec::len), Some(1), "{b}");
        assert_eq!(b[0]["id"], 4);
        let n = s
            .body(
                br#"{"jsonrpc":"2.0","id":null,"method":"eth_chainId"}"#,
                &all,
            )
            .unwrap();
        assert_eq!((&n["id"], &n["result"]), (&Value::Null, &json!("0x33")));
        // no method and no id is an invalid request, answered with id null
        let e = s.body(br#"{"jsonrpc":"2.0"}"#, &all).unwrap();
        assert_eq!(e["error"]["code"], -32600);
    }

    /// A batch over [`MAX_BATCH`] is one -32600 error; [`MAX_BATCH`] calls are each answered.
    #[test]
    fn an_oversize_batch_is_refused() {
        let s = stub(&["eth"]);
        let batch = |n: usize| {
            let calls: Vec<Value> = (0..n)
                .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "eth_chainId"}))
                .collect();
            serde_json::to_vec(&calls).unwrap()
        };
        let over = s.body(&batch(MAX_BATCH + 1), &|_| true).unwrap();
        assert_eq!(over["error"]["code"], -32600, "{over}");
        assert!(over["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("oversized")));
        let full = s.body(&batch(MAX_BATCH), &|_| true).unwrap();
        assert_eq!(full.as_array().map(Vec::len), Some(MAX_BATCH));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(8))]
        /// With no snap peer and no chain, `start` binds the HTTP port for any request id: the sync
        /// status answers and echoes the id, and a state method never gets a result, only an error.
        #[test]
        fn the_stub_binds_the_port_and_serves_status_but_never_state(
            id in proptest::prelude::any::<u32>(),
            method in "eth_get[A-Z][a-z]{2,10}",
        ) {
            let mut cfg = crate::Config::default();
            cfg.http.enabled = true;
            cfg.http.addr = "127.0.0.1".into();
            cfg.http.port = 0;
            cfg.http.api = vec!["eth".into(), "net".into(), "web3".into()];
            cfg.http.vhosts = vec!["localhost".into()];
            let (rt, at) = start(&cfg, stub(&["eth", "net", "web3"])).expect("bound");
            let r = post(at, "localhost", &format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"eth_syncing"}}"#));
            proptest::prop_assert!(r.starts_with("HTTP/1.1 200"), "{r}");
            proptest::prop_assert!(r.contains(&format!(r#""id":{id}"#)) && r.contains("currentBlock"), "{r}");
            let r = post(at, "localhost", &format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}"}}"#));
            proptest::prop_assert!(r.contains(r#""error""#) && !r.contains(r#""result""#), "{r}");
            rt.shutdown_timeout(std::time::Duration::from_secs(2));
        }
    }

    #[test]
    fn an_unknown_http_api_is_named() {
        let l = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(unknown_api(&l(&["eth", "net", "web3"])), None);
        assert_eq!(
            unknown_api(&l(&["eth", "nosuchapi"])),
            Some("nosuchapi".into())
        );
    }

    fn post(at: SocketAddr, host: &str, body: &str) -> String {
        post_with(at, host, "", body)
    }

    /// A POST with extra header lines (each ending in CRLF).
    fn post_with(at: SocketAddr, host: &str, extra: &str, body: &str) -> String {
        send(
            at,
            &format!(
                "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    /// One raw request; the reply up to its Content-Length (or the close).
    fn send(at: SocketAddr, req: &str) -> String {
        let mut c = std::net::TcpStream::connect(at).unwrap();
        c.write_all(req.as_bytes()).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        // the whole reply: the head, then Content-Length bytes
        let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
        loop {
            let n = c.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if body.len() >= len || n == 0 {
                    return text;
                }
            }
            assert!(n > 0, "closed early: {text}");
        }
    }

    /// `start` binds the `--http` port (no chain, no snap peer) and serves the stub with
    /// the vhost rule of `--http.vhosts`; dropping the runtime frees the port for the real server.
    #[test]
    fn start_binds_the_http_port_and_frees_it() {
        let mut cfg = crate::Config::default();
        cfg.http.enabled = true;
        cfg.http.addr = "127.0.0.1".into();
        cfg.http.port = 0;
        cfg.http.api = vec!["eth".into(), "net".into(), "web3".into()];
        cfg.http.vhosts = vec!["localhost".into()];
        let (rt, at) = start(&cfg, stub(&["eth", "net", "web3"])).expect("bound");
        let r = post(
            at,
            "localhost",
            r#"{"jsonrpc":"2.0","id":7,"method":"eth_syncing"}"#,
        );
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains(r#""startingBlock":"0x0""#), "{r}");
        let r = post(
            at,
            "localhost",
            r#"{"jsonrpc":"2.0","id":8,"method":"eth_getBalance"}"#,
        );
        assert!(r.contains(r#""code":-32000"#), "{r}");
        let r = post(
            at,
            "evil.example",
            r#"{"jsonrpc":"2.0","id":9,"method":"eth_chainId"}"#,
        );
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        // `Connection: close` is answered and closed at once, not held for the next request
        let mut c = std::net::TcpStream::connect(at).unwrap();
        let body = r#"{"jsonrpc":"2.0","id":10,"method":"net_version"}"#;
        let req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        c.write_all(req.as_bytes()).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut all = String::new();
        c.read_to_string(&mut all).expect("closed within 5 s");
        assert!(all.contains(r#""result":"51""#), "{all}");
        rt.shutdown_timeout(std::time::Duration::from_secs(2));
        std::net::TcpListener::bind(at).expect("the port is free after the stub");
    }

    /// The stub serves plain HTTP only: with `--http.tls.cert` it does not run and the port stays
    /// closed until the install (no plain-text listener on a port meant for TLS).
    #[test]
    fn disabled_http_or_tls_runs_no_stub() {
        let mut cfg = crate::Config::default();
        cfg.http.enabled = false;
        assert!(start(&cfg, stub(&["eth"])).is_none());
        cfg.http.enabled = true;
        cfg.http.addr = "127.0.0.1".into();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.http.port = free.local_addr().unwrap().port();
        drop(free);
        cfg.http.tls_cert = Some("/nonexistent.pem".into());
        assert!(start(&cfg, stub(&["eth"])).is_none());
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", cfg.http.port)).is_err(),
            "nothing listens on the TLS port during the download"
        );
    }

    fn local_cfg() -> crate::Config {
        let mut cfg = crate::Config::default();
        cfg.http.enabled = true;
        cfg.http.addr = "127.0.0.1".into();
        cfg.http.port = 0;
        cfg.http.api = vec!["eth".into(), "net".into(), "web3".into()];
        cfg.http.vhosts = vec!["localhost".into()];
        cfg
    }

    fn b64url(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, x)| n | (u32::from(*x) << (16 - 8 * i)));
            for i in 0..=c.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            }
        }
        out
    }

    /// An HS256 bearer token with `claims` (an `iat` of now is added).
    fn token(secret: &[u8; 32], claims: &str) -> String {
        use hmac::{Hmac, Mac};
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let msg = format!(
            "{}.{}",
            b64url(br#"{"alg":"HS256","typ":"JWT"}"#),
            b64url(format!(r#"{{"iat":{now}{claims}}}"#).as_bytes())
        );
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
        mac.update(msg.as_bytes());
        format!("{msg}.{}", b64url(&mac.finalize().into_bytes()))
    }

    /// `--rpc.jwtsecret` and `--rpc.acl` over the stub's HTTP path, as on the real server: no or
    /// a bad token is 401, an unknown principal is 401, a known one gets only its methods.
    #[cfg(unix)]
    #[test]
    fn jwt_and_acl_apply_over_http() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-snaprpc-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (jwt, acl) = (dir.join("jwt.hex"), dir.join("acl.json"));
        std::fs::write(&jwt, "22".repeat(32)).unwrap();
        std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&acl, r#"{"monitor":["eth_syncing","net_*"]}"#).unwrap();
        let mut cfg = local_cfg();
        cfg.http.jwt_secret = Some(jwt);
        cfg.rpc_acl = Some(acl);
        let (rt, at) = start(&cfg, stub(&["eth", "net", "web3"])).expect("bound");
        let secret = [0x22u8; 32];
        let call = |auth: &str, method: &str| {
            post_with(
                at,
                "localhost",
                auth,
                &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#),
            )
        };
        assert!(call("", "eth_syncing").starts_with("HTTP/1.1 401"));
        let wrong = token(&[0x33u8; 32], r#","sub":"monitor""#);
        assert!(
            call(&format!("Authorization: Bearer {wrong}\r\n"), "eth_syncing")
                .starts_with("HTTP/1.1 401")
        );
        let stranger = token(&secret, r#","sub":"someone""#);
        assert!(call(
            &format!("Authorization: Bearer {stranger}\r\n"),
            "eth_syncing"
        )
        .starts_with("HTTP/1.1 401"));
        let monitor = format!(
            "Authorization: Bearer {}\r\n",
            token(&secret, r#","sub":"monitor""#)
        );
        let r = call(&monitor, "eth_syncing");
        assert!(
            r.starts_with("HTTP/1.1 200") && r.contains("startingBlock"),
            "{r}"
        );
        let r = call(&monitor, "net_version");
        assert!(r.contains(r#""result":"51""#), "{r}");
        let r = call(&monitor, "web3_clientVersion");
        assert!(
            r.contains(r#""code":-32601"#) && r.contains("not allowed"),
            "{r}"
        );
        rt.shutdown_timeout(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Framing over HTTP: a chunked body is decoded, another transfer coding is 501, a body over
    /// the batch limit is one error, and a notification gets 200 with an empty body.
    #[test]
    fn chunked_bodies_batches_and_notifications_over_http() {
        let (rt, at) = start(&local_cfg(), stub(&["eth", "net", "web3"])).expect("bound");
        let (a, b) = (r#"{"jsonrpc":"2.0","id":5,"#, r#""method":"eth_chainId"}"#);
        let r = send(
            at,
            &format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=1\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\nX-Trailer: 1\r\n\r\n",
                a.len(),
                b.len()
            ),
        );
        assert!(
            r.starts_with("HTTP/1.1 200") && r.contains(r#""result":"0x33""#),
            "{r}"
        );
        let r = send(
            at,
            "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        );
        assert!(r.starts_with("HTTP/1.1 501"), "{r}");
        let calls: Vec<Value> = (0..=MAX_BATCH)
            .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "eth_chainId"}))
            .collect();
        let r = post(at, "localhost", &Value::Array(calls).to_string());
        assert!(
            r.starts_with("HTTP/1.1 200") && r.contains("oversized batch"),
            "{r}"
        );
        let r = post(
            at,
            "localhost",
            r#"{"jsonrpc":"2.0","method":"eth_chainId"}"#,
        );
        assert!(
            r.starts_with("HTTP/1.1 200") && r.contains("Content-Length: 0\r\n\r\n"),
            "{r}"
        );
        assert!(!r.contains("result"), "{r}");
        rt.shutdown_timeout(Duration::from_secs(2));
    }

    /// Over [`MAX_CONNS`] a connection gets a 503 at once and is closed, while the held ones stay.
    #[test]
    fn a_connection_over_the_limit_gets_503() {
        let (rt, at) = start(&local_cfg(), stub(&["eth"])).expect("bound");
        let held: Vec<_> = (0..MAX_CONNS)
            .map(|_| std::net::TcpStream::connect(at).unwrap())
            .collect();
        let mut extra = std::net::TcpStream::connect(at).unwrap();
        extra
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut got = String::new();
        extra.read_to_string(&mut got).expect("answered and closed");
        assert!(got.starts_with("HTTP/1.1 503"), "{got}");
        assert!(
            got.ends_with("too many connections; retry later\n"),
            "{got}"
        );
        drop(held);
        rt.shutdown_timeout(Duration::from_secs(2));
    }

    /// A chunk announced at the cap with one byte sent grows the buffer by what arrived, not by
    /// the announced 64 MiB; a refused part is read off without a buffer.
    #[test]
    fn an_announced_chunk_allocates_only_what_arrives() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut body = Vec::new();
            let mut src: &[u8] = b"x";
            let r = read_part(&mut src, MAX_BODY - 1, Some(&mut body)).await;
            assert_eq!(r, Err(BodyError::Io), "a short chunk is an error");
            assert_eq!(body.len(), 1);
            assert!(body.capacity() <= 64 << 10, "{}", body.capacity());
            let mut src: &[u8] = b"abc";
            assert_eq!(read_part(&mut src, 3, None).await, Ok(()));
            let mut src: &[u8] = b"abcdef";
            let mut body = Vec::new();
            assert_eq!(read_part(&mut src, 4, Some(&mut body)).await, Ok(()));
            assert_eq!(body, b"abcd");
        });
    }

    /// Memory stays bounded across the connection limit: [`MAX_CONNS`] connections at once each
    /// announce a chunk at the cap (64 MiB) and send nothing or a little. Every kept buffer holds
    /// at most twice what arrived plus [`BODY_GROW`], and the sum over all connections is a few
    /// MiB, not the ~4 GiB the announced sizes would reserve.
    #[test]
    fn announced_chunks_across_the_connection_limit_stay_bounded() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut held = Vec::new();
            let mut readers = Vec::new();
            for i in 0..MAX_CONNS {
                let (mut client, server) = tokio::io::duplex(64 << 10);
                // most send nothing after the size line; some send a little, one byte past the
                // first growth step (a buffer that grew faster than 2x would pass the bound
                // there), or a few hundred KiB
                let sent = match i % 8 {
                    0..=3 => 0,
                    4 | 5 => 1 + i,
                    6 => BODY_GROW + 1,
                    _ => 300 << 10,
                };
                held.push(tokio::spawn(async move {
                    client
                        .write_all(format!("{:X}\r\n", MAX_BODY - 1).as_bytes())
                        .await
                        .unwrap();
                    client.write_all(&vec![b'x'; sent]).await.unwrap();
                    // keep the connection open and silent until the test ends
                    std::future::pending::<()>().await;
                }));
                readers.push(tokio::spawn(async move {
                    let mut r = BufReader::new(server);
                    let h = Head {
                        framing: Framing::Chunked,
                        ..Head::default()
                    };
                    let mut body = Vec::new();
                    let read = tokio::time::timeout(
                        Duration::from_millis(500),
                        read_body(&mut r, &h, Some(&mut body)),
                    )
                    .await;
                    assert!(
                        read.is_err(),
                        "{i}: a silent chunk must still be waited for"
                    );
                    (sent, body.len(), body.capacity())
                }));
            }
            let mut total_cap = 0usize;
            for r in readers {
                let (sent, len, cap) = r.await.unwrap();
                assert_eq!(len, sent, "every byte sent is kept");
                if sent == 0 {
                    assert_eq!(cap, 0, "nothing arrived, nothing reserved");
                }
                assert!(
                    cap <= 2 * len + BODY_GROW,
                    "capacity {cap} for {len} bytes received"
                );
                total_cap += cap;
            }
            assert!(
                total_cap <= 16 << 20,
                "{total_cap} bytes reserved across {MAX_CONNS} connections"
            );
            for h in held {
                h.abort();
            }
        });
    }

    /// The JWT is checked on the head: a request without a token that announces a 64 MiB chunk
    /// and sends nothing more is answered 401 at once, and the connection closes; a small refused
    /// body is read off and the connection serves the next request.
    #[cfg(unix)]
    #[test]
    fn auth_is_checked_before_the_body() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-snaprpc-preauth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let jwt = dir.join("jwt.hex");
        std::fs::write(&jwt, "66".repeat(32)).unwrap();
        std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut cfg = local_cfg();
        cfg.http.jwt_secret = Some(jwt);
        let (rt, at) = start(&cfg, stub(&["eth"])).expect("bound");
        let mut c = std::net::TcpStream::connect(at).unwrap();
        c.write_all(
            b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3FFFFFF\r\nx",
        )
        .unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = String::new();
        c.read_to_string(&mut got)
            .expect("answered and closed at once");
        assert!(got.starts_with("HTTP/1.1 401"), "{got}");
        assert!(got.contains("Connection: close"), "{got}");
        // a small refused body keeps the connection: two requests on one socket
        let mut c = std::net::TcpStream::connect(at).unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}"#;
        let req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        c.write_all(format!("{req}{req}").as_bytes()).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (mut all, mut buf) = (String::new(), [0u8; 4096]);
        while all.matches("HTTP/1.1 401").count() < 2 {
            let n = c.read(&mut buf).unwrap();
            assert!(n > 0, "closed after one refusal: {all}");
            all.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        rt.shutdown_timeout(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refused request whose body is not read is answered, the write side is shut, and what the
    /// client already sent is read off before the close, so the answer is not lost to a reset.
    #[test]
    fn a_skipped_body_is_drained_before_the_close() {
        let (rt, at) = start(&local_cfg(), stub(&["eth"])).expect("bound");
        let mut c = std::net::TcpStream::connect(at).unwrap();
        c.write_all(b"POST / HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 1048576\r\n\r\n")
            .unwrap();
        c.write_all(&[b' '; 32 << 10]).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let t = std::time::Instant::now();
        let mut got = String::new();
        c.read_to_string(&mut got)
            .expect("the answer, then an orderly end");
        assert!(got.starts_with("HTTP/1.1 403"), "{got}");
        assert!(got.contains("Connection: close"), "{got}");
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        rt.shutdown_timeout(Duration::from_secs(2));
    }
}
