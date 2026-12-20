//! A blocking JSON-RPC client for xOneRS and other XDC nodes.
//!
//! [`Client::raw`] and [`Client::batch`] return the `result` as JSON, over HTTP/1.1 with only the
//! standard library; `https://` URLs go through rustls (aws-lc-rs provider, webpki roots, an extra
//! CA by [`Client::with_ca_pem`]). Every failure is a typed [`Error`]: the transport, an HTTP
//! status, the node's JSON-RPC error with its code and data, a response that does not decode, a
//! response over the size limit, or a timeout. The caller decodes the result: XDC accounts
//! can hold more than 2^256 - 1 wei, so a balance is not a `U256`.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
pub use xone_tls::Policy;

use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
};
use serde_json::{json, Value};

/// A failed call.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("transport: {0}")]
    Transport(String),
    #[error("HTTP {status}")]
    Http { status: u16 },
    #[error("rpc error {code}: {message}")]
    Rpc {
        code: i64,
        message: String,
        data: Option<Value>,
    },
    #[error("{method}: unexpected response: {detail}")]
    Decode { method: String, detail: String },
    #[error("response over {limit} bytes")]
    TooLarge { limit: usize },
    #[error("timed out")]
    Timeout,
}

/// The JSON-RPC `error` object as an [`Error::Rpc`]; a missing field is `0`, empty or `None`.
fn rpc_error(e: &Value) -> Error {
    Error::Rpc {
        code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
        message: e
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        data: e.get("data").cloned(),
    }
}

/// TLS to the endpoint: the server name to check and the trust.
#[derive(Clone)]
struct Tls {
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
    /// Extra trusted CAs and the policy `config` was built from, so either can change alone.
    extra: Vec<CertificateDer<'static>>,
    policy: Policy,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls").field("name", &self.name).finish()
    }
}

fn resolve(host: &str) -> Result<Vec<SocketAddr>, Error> {
    let addrs: Vec<_> = host
        .to_socket_addrs()
        .map_err(|e| Error::Transport(format!("{host}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(Error::Transport(format!("{host}: no address")));
    }
    Ok(addrs)
}

fn tls_config(
    extra: &[CertificateDer<'static>],
    policy: Policy,
) -> Result<Arc<ClientConfig>, Error> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for c in extra {
        roots
            .add(c.clone())
            .map_err(|e| Error::Transport(format!("cannot trust the CA: {e}")))?;
    }
    let cfg = xone_tls::client_builder(policy)
        .map_err(|e| Error::Transport(format!("unsupported TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// The socket of one call: each read waits at most [`Client::POLL`] at a time and fails with
/// `TimedOut` once the call deadline has passed.
/// rustls loops inside one `complete_io` or record read while bytes keep arriving, so the
/// deadline has to live here, under TLS, and not in the caller's loop.
struct Bounded {
    tcp: TcpStream,
    end: Instant,
}

impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::ErrorKind;
        loop {
            let left = self.end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            self.tcp.set_read_timeout(Some(left.min(Client::POLL)))?;
            match self.tcp.read(buf) {
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                r => return r,
            }
        }
    }
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// A client of one node endpoint (`http://host:port/path` or `https://host:port/path`).
#[derive(Debug)]
pub struct Client {
    host: String,
    tls: Option<Tls>,
    /// Every address `host` resolved to, in resolver order; refreshed after a full connect failure.
    addrs: Mutex<Vec<SocketAddr>>,
    path: String,
    timeout: Duration,
    max_response: usize,
    id: AtomicU64,
}

impl Client {
    /// The longest a single socket read waits before the call deadline is checked again.
    const POLL: Duration = Duration::from_millis(50);

    /// `url` is `http[s]://host[:port][/path]`; the port defaults to 80, or 443 for https. The
    /// certificate of an https host is checked against the webpki roots (and [`Self::with_ca_pem`]).
    pub fn new(url: &str) -> Result<Self, Error> {
        let (secure, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(Error::Transport(format!(
                "{url}: only http:// and https:// URLs are supported"
            )));
        };
        let (host, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if host.is_empty() {
            return Err(Error::Transport(format!("{url}: no host")));
        }
        let host = if host.contains(':') {
            host.to_owned()
        } else {
            format!("{host}:{}", if secure { 443 } else { 80 })
        };
        let tls = if secure {
            let bare = host.rsplit_once(':').map_or(host.as_str(), |(h, _)| h);
            let name = ServerName::try_from(bare.to_owned())
                .map_err(|e| Error::Transport(format!("{bare}: not a valid TLS name: {e}")))?;
            Some(Tls {
                name,
                config: tls_config(&[], Policy::default())?,
                extra: Vec::new(),
                policy: Policy::default(),
            })
        } else {
            None
        };
        let addrs = resolve(&host)?;
        Ok(Self {
            host,
            tls,
            addrs: Mutex::new(addrs),
            path: path.to_owned(),
            timeout: Duration::from_secs(30),
            max_response: 64 << 20,
            id: AtomicU64::new(1),
        })
    }

    /// Trust the certificates in `pem` as well as the webpki roots (a private CA). Refused for an
    /// http:// endpoint, where it would do nothing.
    pub fn with_ca_pem(mut self, pem: &[u8]) -> Result<Self, Error> {
        let Some(tls) = self.tls.as_mut() else {
            return Err(Error::Transport(
                "a CA file needs an https:// endpoint".into(),
            ));
        };
        let certs = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Error::Transport(format!("cannot read the CA file: {e}")))?;
        if certs.is_empty() {
            return Err(Error::Transport("the CA file has no certificate".into()));
        }
        tls.config = tls_config(&certs, tls.policy)?;
        tls.extra = certs;
        Ok(self)
    }

    /// Offer only the TLS versions and key exchange groups of `policy` (default
    /// [`Policy::Compatible`]: TLS 1.3 and 1.2, hybrid group first, classical groups kept).
    /// `Policy::PqOnly` makes a server without `X25519MLKEM768` fail the call instead of
    /// falling back to X25519 or P-256. Refused for an http:// endpoint.
    pub fn with_tls_policy(mut self, policy: Policy) -> Result<Self, Error> {
        let Some(tls) = self.tls.as_mut() else {
            return Err(Error::Transport(
                "a TLS policy needs an https:// endpoint".into(),
            ));
        };
        tls.config = tls_config(&tls.extra, policy)?;
        tls.policy = policy;
        Ok(self)
    }

    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    /// Any method: the `result` as JSON.
    pub fn raw(&self, method: &str, params: Value) -> Result<Value, Error> {
        let id = self.id.fetch_add(1, Ordering::Relaxed);
        let body =
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        let (status, resp) = self.send("POST", Some(&body))?;
        if status != 200 {
            return Err(Error::Http { status });
        }
        let v: Value = serde_json::from_slice(&resp).map_err(|e| Error::Decode {
            method: method.to_owned(),
            detail: e.to_string(),
        })?;
        if let Some(e) = v.get("error") {
            return Err(rpc_error(e));
        }
        if v.get("id") != Some(&json!(id)) {
            return Err(Error::Decode {
                method: method.to_owned(),
                detail: "response id does not match the request".into(),
            });
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Several calls in one JSON-RPC batch. The answers come back in the order of `calls`; a call
    /// that failed is an `Err` at its place. The whole batch fails on a transport or HTTP error.
    pub fn batch(&self, calls: &[(&str, Value)]) -> Result<Vec<Result<Value, Error>>, Error> {
        if calls.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<u64> = calls
            .iter()
            .map(|_| self.id.fetch_add(1, Ordering::Relaxed))
            .collect();
        let body = Value::Array(
            calls
                .iter()
                .zip(&ids)
                .map(|((m, p), id)| json!({"jsonrpc": "2.0", "id": id, "method": m, "params": p}))
                .collect(),
        )
        .to_string();
        let (status, resp) = self.send("POST", Some(&body))?;
        if status != 200 {
            return Err(Error::Http { status });
        }
        let v: Value = serde_json::from_slice(&resp).map_err(|e| Error::Decode {
            method: "batch".to_owned(),
            detail: e.to_string(),
        })?;
        let items = match v {
            Value::Array(items) => items,
            // a server that refuses batches answers with one error object
            other => {
                return Err(match other.get("error") {
                    Some(e) => rpc_error(e),
                    None => Error::Decode {
                        method: "batch".to_owned(),
                        detail: "the answer is not a list".into(),
                    },
                })
            }
        };
        Ok(calls
            .iter()
            .zip(&ids)
            .map(|((method, _), id)| {
                let id = json!(id);
                let Some(item) = items.iter().find(|x| x.get("id") == Some(&id)) else {
                    return Err(Error::Decode {
                        method: (*method).to_owned(),
                        detail: "no answer for this call in the batch".into(),
                    });
                };
                if let Some(e) = item.get("error") {
                    return Err(rpc_error(e));
                }
                Ok(item.get("result").cloned().unwrap_or(Value::Null))
            })
            .collect())
    }

    /// The HTTP status of a plain `GET` of the endpoint path (a readiness URL), whatever the body.
    pub fn get_status(&self) -> Result<u16, Error> {
        self.send("GET", None).map(|(status, _)| status)
    }

    fn send(&self, verb: &str, body: Option<&str>) -> Result<(u16, Vec<u8>), Error> {
        let start = Instant::now();
        let t = |e: std::io::Error| Error::Transport(e.to_string());
        let tcp = self.connect(start)?;
        tcp.set_write_timeout(Some(self.timeout)).map_err(t)?;
        let req = match body {
            Some(b) => format!(
                "{verb} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                self.path,
                self.host,
                b.len()
            ),
            None => format!(
                "{verb} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                self.path, self.host
            ),
        };
        // Every read of the plain body, the TLS handshake and each TLS record goes through this
        // stream, so a server dripping bytes cannot hold the call past the deadline.
        let io = Bounded {
            tcp,
            end: start + self.timeout,
        };
        let buf = match &self.tls {
            None => self.exchange(io, req.as_bytes())?,
            Some(tls) => {
                let mut conn = ClientConnection::new(tls.config.clone(), tls.name.clone())
                    .map_err(|e| Error::Transport(format!("TLS: {e}")))?;
                let mut io = io;
                while conn.is_handshaking() {
                    conn.complete_io(&mut io).map_err(|e| {
                        self.io_error(e, |e| format!("TLS handshake with {}: {e}", self.host))
                    })?;
                }
                static CLASSICAL: xone_tls::WarnOnce = xone_tls::WarnOnce::new(false);
                xone_tls::report("rpc client", &CLASSICAL, &conn);
                self.exchange(StreamOwned::new(conn, io), req.as_bytes())?
            }
        };
        parse_http(&buf, self.max_response)
    }

    /// Connects to the first cached address that answers, within the call deadline. When none
    /// does, resolves the host again (the endpoint may have moved), keeps the new list and tries it
    /// once.
    fn connect(&self, start: Instant) -> Result<TcpStream, Error> {
        let try_all = |addrs: &[SocketAddr]| {
            let mut last = Error::Transport(format!("{}: no address", self.host));
            for a in addrs {
                let left = (start + self.timeout).saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Error::Timeout);
                }
                match TcpStream::connect_timeout(a, left) {
                    Ok(tcp) => return Ok(tcp),
                    Err(e) => last = Error::Transport(e.to_string()),
                }
            }
            Err(last)
        };
        let cached = self.addrs.lock().unwrap_or_else(|p| p.into_inner()).clone();
        match try_all(&cached) {
            Err(Error::Transport(_)) => {
                let fresh = resolve(&self.host)?;
                let r = try_all(&fresh);
                *self.addrs.lock().unwrap_or_else(|p| p.into_inner()) = fresh;
                r
            }
            r => r,
        }
    }

    /// An I/O error, as `Timeout` when [`Bounded`] stopped the read.
    fn io_error(&self, e: std::io::Error, msg: impl Fn(&std::io::Error) -> String) -> Error {
        if e.kind() == std::io::ErrorKind::TimedOut {
            Error::Timeout
        } else {
            Error::Transport(msg(&e))
        }
    }

    /// Writes the request and reads until the server closes the connection.
    fn exchange<S: Read + Write>(&self, mut s: S, req: &[u8]) -> Result<Vec<u8>, Error> {
        let t = |e: std::io::Error| self.io_error(e, ToString::to_string);
        s.write_all(req).map_err(t)?;
        s.flush().map_err(t)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > self.max_response.saturating_add(16 * 1024) {
                        return Err(Error::TooLarge {
                            limit: self.max_response,
                        });
                    }
                }
                // A TLS server that closes the socket without close_notify: what was read is all
                // there is; a cut body shows up as a short or undecodable response.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => break,
                Err(e) => return Err(t(e)),
            }
        }
        Ok(buf)
    }
}

/// Whether a header block has `Transfer-Encoding` with `chunked` as the last coding (RFC 9112
/// 6.1): the name in any case, any spacing, a list such as `gzip, chunked`.
fn is_chunked(head: &str) -> bool {
    head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(n, v)| {
            n.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.rsplit(',')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("chunked"))
        })
    })
}

/// Status and body of an HTTP/1.1 response (Content-Length or chunked).
fn parse_http(buf: &[u8], limit: usize) -> Result<(u16, Vec<u8>), Error> {
    let bad = |d: &str| Error::Transport(format!("not an HTTP response: {d}"));
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| bad("no header end"))?;
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| bad("no status"))?;
    let mut body = buf[end + 4..].to_vec();
    if is_chunked(&head) {
        let mut out = Vec::new();
        let mut rest = &body[..];
        loop {
            let nl = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or_else(|| bad("chunk size"))?;
            let size = usize::from_str_radix(
                String::from_utf8_lossy(&rest[..nl])
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim(),
                16,
            )
            .map_err(|_| bad("chunk size"))?;
            if size == 0 {
                break;
            }
            // Refuse a size above the remaining limit before adding offsets, and
            // use checked addition so a size near usize::MAX cannot overflow.
            if size > limit || out.len() > limit.saturating_sub(size) {
                return Err(Error::TooLarge { limit });
            }
            let start = nl.checked_add(2).ok_or_else(|| bad("chunk size"))?;
            let data_end = start.checked_add(size).ok_or_else(|| bad("chunk size"))?;
            let data = rest
                .get(start..data_end)
                .ok_or_else(|| bad("short chunk"))?;
            out.extend_from_slice(data);
            let next = data_end.checked_add(2).ok_or_else(|| bad("short chunk"))?;
            rest = rest.get(next..).unwrap_or(&[]);
        }
        body = out;
    }
    if body.len() > limit {
        return Err(Error::TooLarge { limit });
    }
    Ok((status, body))
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // a panic is the failure report
mod tests {
    use super::*;

    /// A local address nothing listens on.
    fn dead_addr() -> SocketAddr {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    fn serve_once() -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = r#"{"jsonrpc":"2.0","id":1,"result":"0x33"}"#;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        });
        addr
    }

    #[test]
    fn a_dead_first_address_falls_through_to_the_next() {
        let live = serve_once();
        let c = Client::new(&format!("http://{live}/")).unwrap();
        *c.addrs.lock().unwrap() = vec![dead_addr(), live];
        assert_eq!(c.raw("eth_chainId", json!([])).unwrap(), json!("0x33"));
    }

    #[test]
    fn when_every_cached_address_fails_the_host_is_resolved_again_once() {
        let live = serve_once();
        let c = Client::new(&format!("http://{live}/")).unwrap();
        *c.addrs.lock().unwrap() = vec![dead_addr(), dead_addr()];
        assert_eq!(c.raw("eth_chainId", json!([])).unwrap(), json!("0x33"));
        assert_eq!(*c.addrs.lock().unwrap(), vec![live]);
    }

    #[test]
    fn a_full_failure_after_the_re_resolve_is_a_transport_error() {
        let dead = dead_addr();
        let c = Client::new(&format!("http://{dead}/")).unwrap();
        *c.addrs.lock().unwrap() = vec![dead_addr()];
        assert!(matches!(
            c.raw("eth_chainId", json!([])),
            Err(Error::Transport(_))
        ));
        assert_eq!(*c.addrs.lock().unwrap(), vec![dead]);
    }

    #[test]
    fn rpc_error_decodes_each_field_and_defaults_the_missing_ones() {
        let full = json!({"code": -32005, "message": "busy", "data": [1]});
        assert!(
            matches!(rpc_error(&full), Error::Rpc { code: -32005, message, data: Some(d) }
            if message == "busy" && d == json!([1]))
        );
        assert!(matches!(
            rpc_error(&json!({"message": "m"})),
            Error::Rpc {
                code: 0,
                data: None,
                ..
            }
        ));
        assert!(
            matches!(rpc_error(&json!({"code": 3})), Error::Rpc { code: 3, message, data: None }
            if message.is_empty())
        );
        assert!(matches!(
            rpc_error(&json!({"code": "x"})),
            Error::Rpc { code: 0, .. }
        ));
    }

    #[test]
    fn a_chunked_body_with_a_huge_declared_size_is_refused() {
        let buf = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nffffffffffffffff\r\n";
        let result = std::panic::catch_unwind(|| parse_http(buf, 1 << 20));
        match result {
            Ok(Err(Error::TooLarge { limit: 1_048_576 })) => {}
            Ok(other) => panic!("expected TooLarge, got {other:?}"),
            Err(_) => panic!("parse_http panicked on a huge declared chunk size"),
        }
    }

    #[test]
    fn a_chunked_body_at_usize_max_with_a_matching_limit_is_refused() {
        // When the declared size equals the limit at usize::MAX, the size-above-limit
        // guard does not fire; the data-end offset must still be added without overflow.
        let buf = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nffffffffffffffff\r\n";
        let result = std::panic::catch_unwind(|| parse_http(buf, usize::MAX));
        match result {
            Ok(Err(_)) => {}
            Ok(other) => panic!("expected an error, got {other:?}"),
            Err(_) => panic!("parse_http panicked when adding a usize::MAX chunk size"),
        }
    }

    #[test]
    fn the_chunked_header_may_be_spaced_cased_or_listed() {
        for h in [
            "Transfer-Encoding:chunked",
            "TRANSFER-ENCODING :  Chunked ",
            "Transfer-Encoding: gzip, chunked",
        ] {
            let buf = format!("HTTP/1.1 200 OK\r\n{h}\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
            match parse_http(buf.as_bytes(), 1 << 20) {
                Ok((200, body)) if body == b"hello" => {}
                other => panic!("{h}: {other:?}"),
            }
        }
        // a header that only mentions chunked is not chunked
        assert!(!is_chunked(
            "HTTP/1.1 200 OK\r\nX-Note: transfer-encoding: chunked"
        ));
        assert!(!is_chunked(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip"
        ));
    }

    #[test]
    fn a_well_formed_chunked_body_is_decoded() {
        let buf = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        match parse_http(buf, 1 << 20) {
            Ok((200, body)) if body == b"hello world" => {}
            other => panic!("expected the decoded body, got {other:?}"),
        }
    }

    #[test]
    fn a_chunk_just_over_the_response_limit_is_refused() {
        let buf = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n";
        match parse_http(buf, 15) {
            Err(Error::TooLarge { limit: 15 }) => {}
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    /// P6: for any declared chunk size (including usize-wrapping ones) and any remaining
    /// bytes, `parse_http` never panics, and a body it returns fits the response and the limit.
    mod prop {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2048))]

            #[test]
            fn chunked_bodies_stay_within_the_input_and_limit(
                size in prop_oneof![any::<u64>(), 0..64u64, (u64::MAX - 8)..=u64::MAX],
                tail in proptest::collection::vec(any::<u8>(), 0..80),
                limit in prop_oneof![Just(usize::MAX), 0..100usize],
            ) {
                let mut buf = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
                buf.extend(format!("{size:x}\r\n").bytes());
                buf.extend(&tail);
                if let Ok((_, body)) = parse_http(&buf, limit) {
                    prop_assert!(body.len() <= buf.len() && body.len() <= limit);
                }
            }

            /// Model check: any body split into any chunks (sizes in either hex case, optional
            /// chunk extensions) decodes to the body when it fits the limit and is refused with
            /// `TooLarge` when it does not; the plain (unchunked) body follows the same rule.
            /// Generalises an earlier fix: the chunk walk must neither panic nor wrap.
            #[test]
            fn chunked_and_plain_bodies_decode_to_the_sent_body_or_too_large(
                status in 100u16..600,
                chunks in proptest::collection::vec(
                    proptest::collection::vec(any::<u8>(), 1..40), 0..6),
                upper in any::<bool>(),
                ext in any::<bool>(),
                limit in prop_oneof![Just(usize::MAX), 0..200usize],
            ) {
                let body: Vec<u8> = chunks.concat();
                let mut chunked = format!("HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes();
                for c in &chunks {
                    let size = if upper { format!("{:X}", c.len()) } else { format!("{:x}", c.len()) };
                    chunked.extend(size.bytes());
                    if ext { chunked.extend(b";name=value"); }
                    chunked.extend(b"\r\n");
                    chunked.extend(c);
                    chunked.extend(b"\r\n");
                }
                chunked.extend(b"0\r\n\r\n");
                let mut plain = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n", body.len()).into_bytes();
                plain.extend(&body);
                for buf in [chunked, plain] {
                    match parse_http(&buf, limit) {
                        Ok((s, b)) => {
                            prop_assert!(body.len() <= limit);
                            prop_assert_eq!(s, status);
                            prop_assert_eq!(&b, &body);
                        }
                        Err(Error::TooLarge { limit: l }) => {
                            prop_assert!(body.len() > limit);
                            prop_assert_eq!(l, limit);
                        }
                        Err(e) => prop_assert!(false, "well-formed response refused: {e:?}"),
                    }
                }
            }
        }
    }
}
