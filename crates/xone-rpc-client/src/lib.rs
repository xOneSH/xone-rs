//! A typed, blocking JSON-RPC client for xOneRS and other XDC nodes.
//!
//! Standard `eth_*` reads and submission and the XDC `XDPoS_*` methods, over HTTP/1.1 with only
//! the standard library; `https://` URLs go through rustls (ring provider, webpki roots, an extra
//! CA by [`Client::with_ca_pem`]). Every failure is a typed [`Error`]: the transport, an HTTP status, the
//! node's JSON-RPC error with its code and data, a response that does not decode as the method's
//! documented type, a response over the size limit, or a cancellation. Balances are
//! [`WideBalance`]: XDC accounts can hold more than 2^256 - 1 wei, so a quantity is decoded at
//! full width, never truncated to a `U256`.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use alloy_primitives::{Address, Bytes, B256};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use xone_primitives::WideBalance;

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
    #[error("cancelled")]
    Cancelled,
    #[error("timed out")]
    Timeout,
}

/// A block selector: `latest`, `pending`, `earliest`, `finalized`, `safe` or a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockId {
    Latest,
    Pending,
    Earliest,
    Finalized,
    Safe,
    Number(u64),
}

impl BlockId {
    fn json(self) -> Value {
        match self {
            Self::Latest => json!("latest"),
            Self::Pending => json!("pending"),
            Self::Earliest => json!("earliest"),
            Self::Finalized => json!("finalized"),
            Self::Safe => json!("safe"),
            Self::Number(n) => json!(format!("{n:#x}")),
        }
    }
}

/// `XDPoS_networkInformation`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInformation {
    pub network_id: u64,
    pub xdc_validators: Address,
    pub epoch: u64,
    #[serde(default)]
    pub v2_switch_block: Option<u64>,
}

/// A cancellation flag shared with the code that may cancel; it is read while waiting for the
/// node, at least every [`Client::POLL`].
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// TLS to the endpoint: the server name to check and the trust.
#[derive(Clone)]
struct Tls {
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls").field("name", &self.name).finish()
    }
}

fn tls_config(extra: &[CertificateDer<'static>]) -> Result<Arc<ClientConfig>, Error> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for c in extra {
        roots
            .add(c.clone())
            .map_err(|e| Error::Transport(format!("cannot trust the CA: {e}")))?;
    }
    let cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Transport(format!("unsupported TLS versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// The socket of one call: each read waits at most [`Client::POLL`] at a time, fails with
/// `TimedOut` once the call deadline has passed and with `Other` once cancelled.
/// rustls loops inside one `complete_io` or record read while bytes keep arriving, so the
/// deadline has to live here, under TLS, and not in the caller's loop.
struct Bounded<'a> {
    tcp: TcpStream,
    end: Instant,
    cancel: &'a Cancel,
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::{Error as IoError, ErrorKind};
        loop {
            if self.cancel.is_cancelled() {
                return Err(IoError::other("cancelled"));
            }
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

impl Write for Bounded<'_> {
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
    addr: SocketAddr,
    path: String,
    timeout: Duration,
    max_response: usize,
    cancel: Cancel,
    id: AtomicU64,
}

impl Client {
    /// How often a waiting call looks at its [`Cancel`].
    pub const POLL: Duration = Duration::from_millis(50);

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
                config: tls_config(&[])?,
            })
        } else {
            None
        };
        let addr = host
            .to_socket_addrs()
            .map_err(|e| Error::Transport(format!("{host}: {e}")))?
            .next()
            .ok_or_else(|| Error::Transport(format!("{host}: no address")))?;
        Ok(Self {
            host,
            tls,
            addr,
            path: path.to_owned(),
            timeout: Duration::from_secs(30),
            max_response: 64 << 20,
            cancel: Cancel::default(),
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
        tls.config = tls_config(&certs)?;
        Ok(self)
    }

    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    pub fn with_max_response(mut self, bytes: usize) -> Self {
        self.max_response = bytes;
        self
    }

    pub fn with_cancel(mut self, c: Cancel) -> Self {
        self.cancel = c;
        self
    }

    /// Any method: the `result` decoded as `T`.
    pub fn request<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, Error> {
        let v = self.raw(method, params)?;
        serde_json::from_value(v).map_err(|e| Error::Decode {
            method: method.to_owned(),
            detail: e.to_string(),
        })
    }

    /// Any method: the `result` as JSON.
    pub fn raw(&self, method: &str, params: Value) -> Result<Value, Error> {
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let id = self.id.fetch_add(1, Ordering::Relaxed);
        let body =
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        let (status, resp) = self.post(&body)?;
        if status != 200 {
            return Err(Error::Http { status });
        }
        let v: Value = serde_json::from_slice(&resp).map_err(|e| Error::Decode {
            method: method.to_owned(),
            detail: e.to_string(),
        })?;
        if let Some(e) = v.get("error") {
            return Err(Error::Rpc {
                code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                message: e
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                data: e.get("data").cloned(),
            });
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
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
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
        let (status, resp) = self.post(&body)?;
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
                    Some(e) => Error::Rpc {
                        code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                        message: e
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        data: e.get("data").cloned(),
                    },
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
                    return Err(Error::Rpc {
                        code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                        message: e
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        data: e.get("data").cloned(),
                    });
                }
                Ok(item.get("result").cloned().unwrap_or(Value::Null))
            })
            .collect())
    }

    fn post(&self, body: &str) -> Result<(u16, Vec<u8>), Error> {
        let start = Instant::now();
        let t = |e: std::io::Error| Error::Transport(e.to_string());
        let tcp = TcpStream::connect_timeout(&self.addr, self.timeout).map_err(t)?;
        tcp.set_write_timeout(Some(self.timeout)).map_err(t)?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.path,
            self.host,
            body.len()
        );
        // Every read of the plain body, the TLS handshake and each TLS record goes through this
        // stream, so a server dripping bytes cannot hold the call past the deadline.
        let io = Bounded {
            tcp,
            end: start + self.timeout,
            cancel: &self.cancel,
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
                self.exchange(StreamOwned::new(conn, io), req.as_bytes())?
            }
        };
        parse_http(&buf, self.max_response)
    }

    /// An I/O error, as `Cancelled` or `Timeout` when [`Bounded`] stopped the read.
    fn io_error(&self, e: std::io::Error, msg: impl Fn(&std::io::Error) -> String) -> Error {
        if self.cancel.is_cancelled() {
            Error::Cancelled
        } else if e.kind() == std::io::ErrorKind::TimedOut {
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

    pub fn chain_id(&self) -> Result<u64, Error> {
        self.quantity("eth_chainId", json!([]))
    }

    pub fn block_number(&self) -> Result<u64, Error> {
        self.quantity("eth_blockNumber", json!([]))
    }

    /// The exact balance, wide balances included.
    pub fn balance(&self, a: Address, at: BlockId) -> Result<WideBalance, Error> {
        let m = "eth_getBalance";
        let s: String = self.request(m, json!([a, at.json()]))?;
        wide(&s).ok_or_else(|| Error::Decode {
            method: m.into(),
            detail: format!("not a quantity: {s}"),
        })
    }

    pub fn transaction_count(&self, a: Address, at: BlockId) -> Result<u64, Error> {
        self.quantity("eth_getTransactionCount", json!([a, at.json()]))
    }

    pub fn code(&self, a: Address, at: BlockId) -> Result<Bytes, Error> {
        self.request("eth_getCode", json!([a, at.json()]))
    }

    pub fn storage_at(&self, a: Address, slot: B256, at: BlockId) -> Result<B256, Error> {
        self.request("eth_getStorageAt", json!([a, slot, at.json()]))
    }

    /// `eth_call` with a call object as JSON (`{"to": .., "data": ..}`).
    pub fn call(&self, call: Value, at: BlockId) -> Result<Bytes, Error> {
        self.request("eth_call", json!([call, at.json()]))
    }

    pub fn send_raw_transaction(&self, raw: &[u8]) -> Result<B256, Error> {
        self.request(
            "eth_sendRawTransaction",
            json!([Bytes::copy_from_slice(raw)]),
        )
    }

    /// `XDPoS_getSigners`: the snapshot signers at a block.
    pub fn xdpos_signers(&self, at: BlockId) -> Result<Vec<Address>, Error> {
        self.request("XDPoS_getSigners", json!([at.json()]))
    }

    /// `XDPoS_getMasternodesByNumber` as JSON (its shape differs between V1 and V2 blocks).
    pub fn xdpos_masternodes_by_number(&self, at: BlockId) -> Result<Value, Error> {
        self.raw("XDPoS_getMasternodesByNumber", json!([at.json()]))
    }

    pub fn xdpos_network_information(&self) -> Result<NetworkInformation, Error> {
        self.request("XDPoS_networkInformation", json!([]))
    }

    fn quantity(&self, m: &str, params: Value) -> Result<u64, Error> {
        let s: String = self.request(m, params)?;
        s.strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .ok_or_else(|| Error::Decode {
                method: m.into(),
                detail: format!("not a u64 quantity: {s}"),
            })
    }
}

/// A `0x` hex quantity at any width.
pub fn wide(s: &str) -> Option<WideBalance> {
    let h = s.strip_prefix("0x")?;
    if h.is_empty() || h.len() > 128 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let padded = if h.len() % 2 == 1 {
        format!("0{h}")
    } else {
        h.to_owned()
    };
    let bytes = alloy_primitives::hex::decode(padded).ok()?;
    Some(WideBalance::from_be_bytes(&bytes))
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
    if head.contains("transfer-encoding: chunked") {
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
mod tests {
    use super::*;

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
}
