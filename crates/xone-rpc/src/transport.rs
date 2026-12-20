//! HTTP (hyper), WebSocket (tokio-tungstenite) and IPC (a Unix socket carrying a JSON stream).
//! Each listener bounds its connections (ADR-007 Q12-Q14), and every request goes through
//! [`Rpc::serve`], so the quotas, deadlines and cancellation are the same on all three. A request
//! whose connection closes is cancelled: its future is dropped and the cancel flag is set.

use crate::graphql::OrDefault;
use crate::{
    outbox::{Inbox, Outbox, Overflow, MAX_QUEUE_BYTES},
    server::{Conn, Rpc},
    subscriptions::{syncing_status, SubRefused},
    types::RpcError,
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Bytes, header::HeaderValue, service::service_fn, upgrade::OnUpgrade, Method, Request,
    Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use std::{
    convert::Infallible,
    future::Future,
    path::Path,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, UnixListener},
    sync::{Notify, Semaphore},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse, Request as WsRequest, Response as WsResponse},
    protocol::{
        frame::{coding::CloseCode, CloseFrame},
        WebSocketConfig,
    },
    Error as WsError, Message,
};

/// Incoming RPC stream: plain TCP or a completed TLS handshake.
enum WsIo {
    Plain(tokio::net::TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>),
}

impl AsyncRead for WsIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

struct HttpState {
    rpc: Arc<Rpc>,
    in_flight: Arc<Semaphore>,
    waiting: AtomicUsize,
}

/// Responses shorter than this go out plain: gzip framing would cost more than it saves.
pub const GZIP_MIN_BYTES: usize = 1024;
/// Above this the compression runs on a blocking thread, off the runtime.
const GZIP_INLINE_MAX: usize = 64 << 10;

/// Whether an `Accept-Encoding` value admits gzip (RFC 9110 12.5.3): `gzip` or `*` with a
/// non-zero quality; an explicit `gzip;q=0` refuses it, whatever `*` says.
pub fn accepts_gzip(header: Option<&str>) -> bool {
    let Some(h) = header else {
        return false;
    };
    let (mut gzip, mut star) = (None, None);
    for item in h.split(',') {
        let mut parts = item.split(';');
        let name = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = true;
        for p in parts {
            if let Some((k, v)) = p.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    q = v.trim().parse::<f64>().is_ok_and(|x| x > 0.0);
                }
            }
        }
        match name.as_str() {
            "gzip" | "x-gzip" => gzip = Some(q),
            "*" => star = Some(q),
            _ => {}
        }
    }
    gzip.or(star).unwrap_or(false)
}

fn gzip(body: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write;
    let mut z = flate2::write::GzEncoder::new(
        Vec::with_capacity(body.len() / 4),
        flate2::Compression::fast(),
    );
    z.write_all(body).ok()?;
    z.finish().ok()
}

/// The body to send and whether it is gzip-encoded. The response limits apply before this, to the
/// JSON itself; compression only shrinks it.
async fn encode(body: Vec<u8>, gz: bool) -> (Vec<u8>, bool) {
    if !gz || body.len() < GZIP_MIN_BYTES {
        return (body, false);
    }
    let z = if body.len() <= GZIP_INLINE_MAX {
        gzip(&body)
    } else {
        let b = body.clone();
        tokio::task::spawn_blocking(move || gzip(&b))
            .await
            .unwrap_or(None)
    };
    match z {
        Some(z) => (z, true),
        None => (body, false),
    }
}

fn http_reply(status: StatusCode, body: Vec<u8>, retry: Option<u64>) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = status;
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/json"),
    );
    if let Some(s) = retry {
        if let Ok(v) = hyper::header::HeaderValue::from_str(&s.to_string()) {
            r.headers_mut().insert("retry-after", v);
        }
    }
    r
}

/// geth `acceptedContentTypes`: the media type, without its parameters, compared case-blind.
/// A missing or malformed header is refused, as geth's `mime.ParseMediaType` error is.
fn json_media_type(ct: Option<&str>) -> bool {
    let Some(ct) = ct else {
        return false;
    };
    let mt = ct.split(';').next().unwrap_or("").trim();
    [
        "application/json",
        "application/json-rpc",
        "application/jsonrequest",
    ]
    .iter()
    .any(|a| mt.eq_ignore_ascii_case(a))
}

/// Decrements the waiting count when the waiter ends, also when its connection drops it.
struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A stream whose writes fail with `TimedOut` after `limit` without progress, so a client that
/// stops reading cannot hold a connection slot (and its response) for ever.
struct WriteDeadline<T> {
    io: T,
    limit: Duration,
    stall: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<T> WriteDeadline<T> {
    fn new(io: T, limit: Duration) -> Self {
        Self {
            io,
            limit,
            stall: None,
        }
    }

    fn check<R>(
        &mut self,
        cx: &mut Context<'_>,
        p: Poll<std::io::Result<R>>,
    ) -> Poll<std::io::Result<R>> {
        if p.is_ready() {
            self.stall = None;
            return p;
        }
        let limit = self.limit;
        let s = self
            .stall
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        match s.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.stall = None;
                Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteDeadline<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteDeadline<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let p = Pin::new(&mut self.io).poll_write(cx, buf);
        self.check(cx, p)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let p = Pin::new(&mut self.io).poll_flush(cx);
        self.check(cx, p)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let p = Pin::new(&mut self.io).poll_shutdown(cx);
        self.check(cx, p)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let p = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.check(cx, p)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

async fn http_handle(
    st: Arc<HttpState>,
    conn: Arc<Conn>,
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    // `/graphql` is a separate handler on the HTTP mux; it is not under `--http.rpcprefix`.
    let graphql = st.rpc.graphql && crate::graphql::is_path(req.uri().path());
    if !graphql && !st.rpc.policy.check_path(req.uri().path()) {
        return Ok(http_reply(
            StatusCode::NOT_FOUND,
            b"404 page not found\n".to_vec(),
            None,
        ));
    }
    if crate::graphql::is_path(req.uri().path()) && !st.rpc.graphql {
        return Ok(http_reply(
            StatusCode::NOT_FOUND,
            b"404 page not found\n".to_vec(),
            None,
        ));
    }
    let host = req.headers().get("host").and_then(|h| h.to_str().ok());
    if let Err(e) = st.rpc.policy.check_host(host) {
        return Ok(http_reply(
            StatusCode::FORBIDDEN,
            e.to_string().into_bytes(),
            None,
        ));
    }
    // authentication before anything else is read or dispatched
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok());
    let who = match st.rpc.policy.check_auth(auth) {
        Ok(w) => w,
        Err(e) => {
            return Ok(http_reply(
                StatusCode::UNAUTHORIZED,
                e.to_string().into_bytes(),
                None,
            ))
        }
    };
    *conn
        .principal
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = who.clone();
    let _auth = crate::policy::bind_principal(who);
    // geth wraps the CORS handler inside the vhost and JWT handlers: CORS comes after both.
    let policy = &st.rpc.policy;
    if policy.cors.is_empty() {
        return http_dispatch(st.clone(), conn, req).await;
    }
    let origin = req
        .headers()
        .get("origin")
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned);
    if req.method() == Method::OPTIONS
        && req.headers().contains_key("access-control-request-method")
    {
        // A preflight never reaches dispatch, so it runs no method and shows no namespace.
        return Ok(preflight(policy, origin.as_deref(), req.headers()));
    }
    let method_ok = matches!(*req.method(), Method::POST | Method::GET);
    let mut r = http_dispatch(st.clone(), conn, req).await?;
    let h = r.headers_mut();
    h.append("vary", hyper::header::HeaderValue::from_static("Origin"));
    if method_ok {
        if let Some(v) = policy
            .cors_allow(origin.as_deref())
            .and_then(|o| hyper::header::HeaderValue::from_str(&o).ok())
        {
            h.insert("access-control-allow-origin", v);
        }
    }
    Ok(r)
}

/// `rs/cors` preflight with geth's options (methods POST and GET, any header, max age 600): 204,
/// `Vary` on the three request headers, and permission headers only for an allowed origin and
/// method. A denied preflight gets no permission header.
fn preflight(
    policy: &crate::policy::Policy,
    origin: Option<&str>,
    req: &hyper::HeaderMap,
) -> Response<Full<Bytes>> {
    use hyper::header::HeaderValue;
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = StatusCode::NO_CONTENT;
    let h = r.headers_mut();
    for v in [
        "Origin",
        "Access-Control-Request-Method",
        "Access-Control-Request-Headers",
    ] {
        h.append("vary", HeaderValue::from_static(v));
    }
    let method = req
        .get("access-control-request-method")
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_uppercase);
    let (Some(allow), Some(method)) = (policy.cors_allow(origin), method) else {
        return r;
    };
    if method != "POST" && method != "GET" {
        return r;
    }
    let (Ok(allow), Ok(method)) = (
        HeaderValue::from_str(&allow),
        HeaderValue::from_str(&method),
    ) else {
        return r;
    };
    h.insert("access-control-allow-origin", allow);
    h.insert("access-control-allow-methods", method);
    if let Some(v) = req.get("access-control-request-headers") {
        h.insert("access-control-allow-headers", v.clone());
    }
    h.insert("access-control-max-age", HeaderValue::from_static("600"));
    r
}

fn graphql_http_error(body: Option<&[u8]>) -> bool {
    let Some(v) = body.and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok()) else {
        return false;
    };
    if v.get("errors")
        .is_none_or(|e| e.as_array().is_none_or(Vec::is_empty))
    {
        return false;
    }
    match v.get("data") {
        None => true,
        Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Object(m)) if m.is_empty() => true,
        _ => false,
    }
}

async fn graphql_dispatch(
    st: Arc<HttpState>,
    conn: Arc<Conn>,
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let limits = &st.rpc.limits;
    let method = req.method().clone();
    let uri = req.uri().clone();
    let gz = accepts_gzip(
        req.headers()
            .get("accept-encoding")
            .and_then(|h| h.to_str().ok()),
    );
    let body = if method == Method::GET {
        // `GET /graphql?query=...`
        uri.query()
            .and_then(|q| {
                q.split('&').find_map(|p| {
                    let (k, v) = p.split_once('=')?;
                    (k == "query").then_some(v)
                })
            })
            .map(|q| urlencoding_decode(q).into_bytes())
            .or_default_value()
    } else if method == Method::POST {
        let ct = req
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok());
        if !json_media_type(ct)
            && !ct.is_some_and(|s| s.to_ascii_lowercase().starts_with("application/graphql"))
        {
            return Ok(http_reply(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                b"invalid content type, only application/json is supported".to_vec(),
                None,
            ));
        }
        match tokio::time::timeout(
            limits.http_body_timeout,
            Limited::new(req.into_body(), limits.body_bytes.saturating_add(1)).collect(),
        )
        .await
        {
            Ok(Ok(b)) => {
                let v = b.to_bytes();
                if v.len() > limits.body_bytes {
                    return Ok(http_reply(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        b"request body too large".to_vec(),
                        None,
                    ));
                }
                v.to_vec()
            }
            Ok(Err(_)) => return Ok(http_reply(StatusCode::PAYLOAD_TOO_LARGE, vec![], None)),
            Err(_) => return Ok(http_reply(StatusCode::REQUEST_TIMEOUT, vec![], None)),
        }
    } else {
        return Ok(http_reply(StatusCode::METHOD_NOT_ALLOWED, vec![], None));
    };
    if body.is_empty() {
        return Ok(http_reply(
            StatusCode::BAD_REQUEST,
            b"missing query".to_vec(),
            None,
        ));
    }
    // off the async worker, under its class deadline, like a JSON-RPC call
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // a client that drops the request drops this future: the resolvers stop too
    let _guard = crate::server::CancelOnDrop(cancel.clone());
    // the document is parsed once, on the blocking pool, which reports its class for the deadline
    let start = tokio::time::Instant::now();
    let (class_tx, class_rx) = tokio::sync::oneshot::channel();
    let task = tokio::task::spawn_blocking({
        let (rpc, conn, cancel) = (st.rpc.clone(), conn.clone(), cancel.clone());
        move || {
            crate::graphql::serve_classed(&rpc, &conn, body, &cancel, |c| {
                let _ = class_tx.send(c);
            })
        }
    });
    // no class means the request ended before its document parsed; any deadline will do. The
    // wait for the class (a saturated blocking pool) is bounded by the largest deadline, C3: past
    // it the queued task is aborted, so it never parses, charges or takes a permit, and the
    // request is answered as timed out.
    let c3 = start + st.rpc.limits.deadline[crate::server::Cost::C3.index()];
    let out = match tokio::time::timeout_at(c3, class_rx).await {
        Ok(c) => {
            let class = c.unwrap_or(crate::server::Cost::C1);
            tokio::time::timeout_at(start + st.rpc.limits.deadline[class.index()], task).await
        }
        Err(e) => {
            task.abort();
            Err(e)
        }
    };
    let reply = match out {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => crate::server::Reply {
            body: Some(br#"{"errors":[{"message":"internal error"}]}"#.to_vec()),
            retry_after: None,
            after: Default::default(),
        },
        Err(_) => {
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            crate::server::Reply {
                body: Some(br#"{"errors":[{"message":"request timed out"}]}"#.to_vec()),
                retry_after: None,
                after: Default::default(),
            }
        }
    };
    // geth answers GraphQL validation errors with HTTP 400 and successful queries with 200.
    let status = if reply.retry_after.is_some() {
        StatusCode::TOO_MANY_REQUESTS
    } else if graphql_http_error(reply.body.as_deref()) {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let (body, zipped) = encode(reply.body.or_default_value(), gz).await;
    let mut r = http_reply(status, body, reply.retry_after);
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/json"),
    );
    r.headers_mut().insert(
        "vary",
        hyper::header::HeaderValue::from_static("Accept-Encoding"),
    );
    if zipped {
        r.headers_mut().insert(
            "content-encoding",
            hyper::header::HeaderValue::from_static("gzip"),
        );
    }
    Ok(r)
}

fn urlencoding_decode(s: &str) -> String {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// No body: no `Content-Length` (or 0) and no `Transfer-Encoding`.
fn empty_body(req: &Request<hyper::body::Incoming>) -> bool {
    let h = req.headers();
    !h.contains_key("transfer-encoding")
        && h.get("content-length")
            .and_then(|v| v.to_str().ok())
            .is_none_or(|v| v.trim() == "0")
}

/// The client health endpoints (`http_health`): Besu `/liveness` and `/readiness`,
/// Nethermind `/health`, Erigon `/health` with `X-ERIGON-HEALTHCHECK` headers or a JSON body.
async fn health_dispatch(
    st: Arc<HttpState>,
    req: Request<hyper::body::Incoming>,
) -> Response<Full<Bytes>> {
    use crate::http_health as hh;
    let method = req.method().clone();
    if method != Method::GET && method != Method::POST {
        return http_reply(StatusCode::METHOD_NOT_ALLOWED, vec![], None);
    }
    let path = req.uri().path().to_ascii_lowercase();
    let query = req.uri().query().map(str::to_owned);
    let erigon: Vec<String> = req
        .headers()
        .get_all("x-erigon-healthcheck")
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    let with_body = !empty_body(&req);
    // Erigon reads at most 4 KiB of a check body
    let body = if path == "/health" && erigon.is_empty() && (with_body || method == Method::POST) {
        match tokio::time::timeout(
            st.rpc.limits.http_body_timeout,
            Limited::new(req.into_body(), 4 << 10).collect(),
        )
        .await
        {
            Ok(Ok(b)) => Some(b.to_bytes().to_vec()),
            Ok(Err(_)) => return http_reply(StatusCode::PAYLOAD_TOO_LARGE, vec![], None),
            Err(_) => return http_reply(StatusCode::REQUEST_TIMEOUT, vec![], None),
        }
    } else {
        None
    };
    let rpc = st.rpc.clone();
    let task = tokio::task::spawn_blocking(move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        match path.as_str() {
            "/liveness" => hh::besu_liveness(),
            "/readiness" => hh::besu_readiness(&hh::Facts::of(&rpc.be), query.as_deref()),
            _ if !erigon.is_empty() => hh::erigon_headers(&hh::Facts::of(&rpc.be), &erigon, now),
            _ => match body {
                Some(b) => hh::erigon_body(&hh::Facts::of(&rpc.be), &b),
                None => hh::nethermind(&hh::Facts::of(&rpc.be)),
            },
        }
    });
    match task.await {
        Ok((code, body)) => http_reply(
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            body,
            None,
        ),
        Err(_) => http_reply(StatusCode::INTERNAL_SERVER_ERROR, vec![], None),
    }
}

/// The request after the Host and JWT checks (and CORS, when it is on).
async fn http_dispatch(
    st: Arc<HttpState>,
    conn: Arc<Conn>,
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let limits = &st.rpc.limits;
    if st.rpc.graphql && crate::graphql::is_path(req.uri().path()) {
        return graphql_dispatch(st, conn, req).await;
    }
    if crate::http_health::is_path(req.uri().path()) {
        return Ok(health_dispatch(st, req).await);
    }
    if req.method() == Method::GET && req.uri().query().is_none() && empty_body(&req) {
        // geth `validateRequest`: an empty GET is a health probe and gets 200 with no body
        return Ok(http_reply(StatusCode::OK, vec![], None));
    }
    // geth takes a GET with a body or query through the same content-type check as a POST
    if req.method() != Method::POST && req.method() != Method::GET {
        return Ok(http_reply(StatusCode::METHOD_NOT_ALLOWED, vec![], None));
    }
    // geth `rpc/http.go` validateRequest: the media type must be a JSON one, before any body is
    // read or a method runs. Simple form and text types (a browser's no-preflight POST) fail.
    let ct = req
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok());
    if !json_media_type(ct) {
        return Ok(http_reply(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            b"invalid content type, only application/json is supported".to_vec(),
            None,
        ));
    }
    let gz = accepts_gzip(
        req.headers()
            .get("accept-encoding")
            .and_then(|h| h.to_str().ok()),
    );
    // ADR-007 Q12: at most `http_waiting` requests wait for one of `http_in_flight` slots.
    let permit = match st.in_flight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            if st.waiting.fetch_add(1, Ordering::Relaxed) >= limits.http_waiting {
                st.waiting.fetch_sub(1, Ordering::Relaxed);
                let e = json!({"jsonrpc": "2.0", "id": null, "error": RpcError::limit(json!(1)).to_value()});
                return Ok(http_reply(
                    StatusCode::TOO_MANY_REQUESTS,
                    e.to_string().into_bytes(),
                    Some(1),
                ));
            }
            let waiting = Waiting(&st.waiting);
            let queued = st.rpc.methods.waiting();
            let p = st.in_flight.clone().acquire_owned().await;
            drop(queued);
            drop(waiting);
            match p {
                Ok(p) => p,
                Err(_) => return Ok(http_reply(StatusCode::SERVICE_UNAVAILABLE, vec![], None)),
            }
        }
    };
    // A stalled body holds the work slot at most `http_body_timeout`.
    let body = match tokio::time::timeout(
        limits.http_body_timeout,
        Limited::new(req.into_body(), limits.body_bytes).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes().to_vec(),
        Ok(Err(_)) => return Ok(http_reply(StatusCode::PAYLOAD_TOO_LARGE, vec![], None)),
        Err(_) => return Ok(http_reply(StatusCode::REQUEST_TIMEOUT, vec![], None)),
    };
    let reply = st.rpc.serve(&conn, body).await;
    drop(permit);
    let status = if reply.retry_after.is_some() {
        StatusCode::TOO_MANY_REQUESTS
    } else {
        StatusCode::OK
    };
    let crate::server::Reply {
        body,
        retry_after,
        after,
    } = reply;
    let close = !after.is_empty();
    // after-reply actions (`admin_quit`) wait for this connection to end: the response says
    // `Connection: close`, so hyper writes and flushes it, shuts the socket down, and the
    // connection's `Conn` drops with them
    conn.after_written(u64::MAX, after);
    let (body, zipped) = encode(body.unwrap_or_else(Vec::new), gz).await;
    let mut r = http_reply(status, body, retry_after);
    if close {
        r.headers_mut().insert(
            hyper::header::CONNECTION,
            hyper::header::HeaderValue::from_static("close"),
        );
    }
    // the representation depends on Accept-Encoding: caches must key on it
    r.headers_mut().insert(
        "vary",
        hyper::header::HeaderValue::from_static("Accept-Encoding"),
    );
    if zipped {
        r.headers_mut().insert(
            "content-encoding",
            hyper::header::HeaderValue::from_static("gzip"),
        );
    }
    Ok(r)
}

/// What an accept loop does after `accept` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptFailure {
    /// The failure belonged to one incoming connection (reset or aborted before it was taken):
    /// accept the next one at once.
    Next,
    /// The process or system is out of a resource (descriptors, buffers, memory): wait before
    /// trying again, so the loop does not spin on the same error.
    Wait(Duration),
    /// The listener itself is unusable (closed or not a listening socket): stop serving.
    Stop,
}

/// First and last delay after consecutive resource failures; doubles in between.
const ACCEPT_BACKOFF_FIRST: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_LAST: Duration = Duration::from_secs(1);

/// Backoff state of one accept loop: the delay grows while `accept` keeps failing for lack of
/// resources and is reset by the next accepted connection.
#[derive(Debug, Default)]
struct AcceptBackoff {
    delay: Option<Duration>,
}

impl AcceptBackoff {
    fn accepted(&mut self) {
        self.delay = None;
    }

    fn failed(&mut self, e: &std::io::Error) -> AcceptFailure {
        use std::io::ErrorKind as K;
        let listener_gone = matches!(e.kind(), K::InvalidInput | K::NotConnected)
            || e.raw_os_error().is_some_and(is_bad_listener_errno);
        if listener_gone {
            return AcceptFailure::Stop;
        }
        if matches!(
            e.kind(),
            K::ConnectionAborted
                | K::ConnectionReset
                | K::ConnectionRefused
                | K::Interrupted
                | K::WouldBlock
                | K::TimedOut
                | K::PermissionDenied
        ) {
            return AcceptFailure::Next;
        }
        let d = self
            .delay
            .map_or(ACCEPT_BACKOFF_FIRST, |d| (d * 2).min(ACCEPT_BACKOFF_LAST));
        self.delay = Some(d);
        AcceptFailure::Wait(d)
    }

    /// Handles one failed `accept`: sleeps when needed. False means the loop must stop.
    async fn on_error(&mut self, kind: &str, e: &std::io::Error) -> bool {
        match self.failed(e) {
            AcceptFailure::Next => true,
            AcceptFailure::Wait(d) => {
                if d == ACCEPT_BACKOFF_LAST {
                    tracing::warn!("rpc: {kind} accept failing ({e}); retrying every {d:?}");
                }
                tokio::time::sleep(d).await;
                true
            }
            AcceptFailure::Stop => {
                tracing::error!("rpc: {kind} listener stopped: {e}");
                false
            }
        }
    }
}

/// EBADF and ENOTSOCK: the descriptor is no longer a usable listener.
fn is_bad_listener_errno(code: i32) -> bool {
    const EBADF: i32 = 9;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const ENOTSOCK: i32 = 38;
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
    const ENOTSOCK: i32 = 88;
    code == EBADF || code == ENOTSOCK
}

/// Serves HTTP on `listener` until the future is dropped. Beyond `http_connections` open
/// connections a new one is closed at once. Dropping the future also aborts every open
/// connection, idle or partly read ones included. Each connection has the header, body and
/// write-stall deadlines of [`crate::server::Limits`].
pub async fn serve_http(rpc: Arc<Rpc>, listener: TcpListener) {
    serve_http_tls(rpc, listener, None).await
}

/// Same as [`serve_http`], with optional TLS. A handshake failure is dropped; the listener
/// stays up. The acceptor is built at start, so an invalid cert never reaches this function.
pub async fn serve_http_tls(rpc: Arc<Rpc>, listener: TcpListener, tls: Option<TlsAcceptor>) {
    let conns = Arc::new(Semaphore::new(rpc.limits.http_connections));
    let st = Arc::new(HttpState {
        in_flight: Arc::new(Semaphore::new(rpc.limits.http_in_flight)),
        waiting: AtomicUsize::new(0),
        rpc: rpc.clone(),
    });
    let mut tasks = JoinSet::new();
    let mut backoff = AcceptBackoff::default();
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let stream = match accepted {
            Ok((stream, peer)) => {
                backoff.accepted();
                (stream, peer.ip())
            }
            Err(e) => {
                if backoff.on_error("http", &e).await {
                    continue;
                }
                return;
            }
        };
        let Ok(slot) = conns.clone().try_acquire_owned() else {
            continue;
        };
        let (stream, peer) = stream;
        let (st, conn) = (st.clone(), Arc::new(rpc.new_conn_from(1, Some(peer))));
        let write_timeout = rpc.limits.http_write_timeout;
        let header_timeout = rpc.limits.http_header_timeout;
        let tls = tls.clone();
        tasks.spawn(async move {
            let svc = service_fn(move |req| http_handle(st.clone(), conn.clone(), req));
            let run = async {
                if let Some(acc) = tls {
                    // the handshake shares the request-head deadline
                    let stream = crate::tls::accept(&acc, stream, header_timeout).await?;
                    let io = TokioIo::new(WriteDeadline::new(stream, write_timeout));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_timeout)
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let io = TokioIo::new(WriteDeadline::new(stream, write_timeout));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_timeout)
                        .serve_connection(io, svc)
                        .await;
                }
                Some(())
            };
            let _ = run.await;
            drop(slot);
        });
    }
}

/// One WebSocket or IPC connection: subscriptions, and requests with the in-flight bound.
struct Session {
    rpc: Arc<Rpc>,
    conn: Arc<Conn>,
    out: Outbox,
    tasks: JoinSet<()>,
}

impl Session {
    fn new(
        rpc: &Arc<Rpc>,
        in_flight: usize,
        who: Option<crate::policy::Principal>,
        peer: Option<std::net::IpAddr>,
    ) -> (Self, Inbox) {
        let (out, rx) =
            Outbox::channel(rpc.limits.ws_out_buffer, MAX_QUEUE_BYTES, Overflow::Refuse);
        let conn = rpc.new_conn_from(in_flight, peer);
        *conn
            .principal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = who;
        (
            Self {
                rpc: rpc.clone(),
                conn: Arc::new(conn),
                out,
                tasks: JoinSet::new(),
            },
            rx,
        )
    }

    /// Whether `v` is an `eth_subscribe` or `eth_unsubscribe` request.
    fn is_sub(v: &Value) -> bool {
        matches!(
            v.get("method").and_then(Value::as_str),
            Some(
                "eth_subscribe"
                    | "eth_unsubscribe"
                    | "admin_peerEvents"
                    | "admin_subscribe"
                    | "admin_unsubscribe"
                    | "debug_subscribe"
                    | "debug_unsubscribe"
            )
        )
    }

    /// One `eth_subscribe` or `eth_unsubscribe` request through the same admission as other
    /// methods: the JSON-RPC envelope, the transport's namespaces, the token buckets, and the
    /// subscription bounds. The reply (`None` for a notification) and the subscription to activate
    /// once the reply is queued.
    fn subscription(&self, msg: &Value) -> (Option<Value>, Option<String>) {
        let who = self
            .conn
            .principal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let _auth = crate::policy::bind_principal(who);
        let id = msg.get("id").cloned();
        let reply = |r: Result<Value, RpcError>| {
            let id = id.clone().unwrap_or(Value::Null);
            Some(match r {
                Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
                Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": e.to_value()}),
            })
        };
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return (
                reply(Err(RpcError::invalid_request("invalid request"))),
                None,
            );
        }
        // Nethermind `admin_subscribe(name, args?)` / `admin_unsubscribe(id)`: the
        // subscription manager of `eth_subscribe` behind the admin namespace; `peerEvents` is the
        // stream of `admin_peerEvents`
        let need = if method.starts_with("admin_") {
            "admin"
        } else if method.starts_with("debug_") {
            "debug"
        } else {
            "eth"
        };
        if !self.rpc.reg.has_namespace(need) {
            return (reply(Err(RpcError::method_not_found(method))), None);
        }
        // the per-principal ACL and JWT `methods` claim, as `call_inner` applies them
        if !self.rpc.policy.allow_method(method) {
            return (
                reply(Err(RpcError::new(
                    -32601,
                    format!("method {method} is not allowed"),
                ))),
                None,
            );
        }
        if let Err(secs) = self.rpc.take_subscription(&self.conn) {
            return (reply(Err(RpcError::limit(json!(secs)))), None);
        }
        let notification = id.is_none();
        let params: &[Value] = msg
            .get("params")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice);
        if matches!(
            method,
            "eth_unsubscribe" | "admin_unsubscribe" | "debug_unsubscribe"
        ) {
            let done = params
                .first()
                .and_then(Value::as_str)
                .is_some_and(|s| self.rpc.hub.unsubscribe(self.conn.id, s));
            return (
                if notification {
                    None
                } else {
                    reply(Ok(json!(done)))
                },
                None,
            );
        }
        // a subscription nobody can learn the id of is not created
        if notification {
            return (None, None);
        }
        let kind = if method == "debug_subscribe" {
            match self.trace_chain_kind(params) {
                Ok(k) => k,
                Err(e) => return (reply(Err(e)), None),
            }
        } else if method == "admin_peerEvents"
            || (method == "admin_subscribe"
                && params.first().and_then(Value::as_str) == Some("peerEvents"))
        {
            crate::subscriptions::Kind::PeerEvents
        } else {
            // Nethermind passes the subscription arguments as a JSON string
            let decoded: Vec<Value>;
            let params = match (method, params.get(1)) {
                ("admin_subscribe", Some(Value::String(a))) => {
                    match serde_json::from_str::<Value>(a) {
                        Ok(v) => {
                            decoded = vec![params[0].clone(), v];
                            decoded.as_slice()
                        }
                        Err(_) => {
                            return (reply(Err(RpcError::invalid_params("invalid args"))), None)
                        }
                    }
                }
                _ => params,
            };
            match crate::subscriptions::parse_kind_with(params, self.rpc.limits.log_query_limit) {
                Ok(crate::subscriptions::Kind::Receipts { hashes, .. }) => {
                    crate::subscriptions::Kind::Receipts {
                        hashes,
                        chain_id: self.rpc.be.chain.spec().chain_id,
                    }
                }
                Ok(k) => k,
                Err(e) => return (reply(Err(e)), None),
            }
        };
        let lim = &self.rpc.limits;
        match self.rpc.hub.subscribe_bounded(
            self.conn.id,
            kind,
            self.out.clone(),
            lim.subs_per_conn,
            lim.subs_total,
        ) {
            Ok(sid) => (reply(Ok(json!(sid))), Some(sid)),
            Err(r) => {
                let why = match r {
                    SubRefused::PerConnection(n) => {
                        format!("too many subscriptions on this connection (max {n})")
                    }
                    SubRefused::Total(n) => format!("too many subscriptions (max {n})"),
                    SubRefused::WitnessOff => {
                        return (
                            reply(Err(RpcError::server(
                                "executionWitnesses needs --witness.precompute",
                            ))),
                            None,
                        )
                    }
                };
                (reply(Err(RpcError::limit(json!(why)))), None)
            }
        }
    }

    /// `debug_subscribe("traceChain", start, end, config?)` (geth `API.TraceChain`): the
    /// range is resolved once against the head; `end` may not be before `start`.
    fn trace_chain_kind(&self, params: &[Value]) -> Result<crate::subscriptions::Kind, RpcError> {
        match params.first().and_then(Value::as_str) {
            Some("traceChain") => {}
            // same kind and refusal as `eth_subscribe`
            Some("executionWitnesses") => {
                return Ok(crate::subscriptions::Kind::ExecutionWitnesses)
            }
            Some(other) => {
                return Err(RpcError::new(
                    -32601,
                    format!("no \"{other}\" subscription in debug namespace"),
                ))
            }
            None => {
                return Err(RpcError::invalid_params(
                    "missing value for required argument 0",
                ))
            }
        }
        let c = &self.rpc.be.chain;
        let (head, head_hash) = c.head();
        let p = crate::types::Params {
            v: &params[1..],
            head,
            head_hash,
            finalized: c.finalized(),
            safe: c.safe(),
            earliest: c.earliest().into(),
        };
        if params.len() < 3 {
            return Err(RpcError::invalid_params(
                "traceChain needs a start and an end block",
            ));
        }
        let (start, end) = (p.number_or_latest(0)?, p.number_or_latest(1)?);
        if end < start {
            return Err(RpcError::invalid_params("end block before start block"));
        }
        if end > head {
            return Err(RpcError::invalid_params(format!(
                "end block {end} is above the head {head}"
            )));
        }
        Ok(crate::subscriptions::Kind::TraceChain {
            start,
            end,
            config: params.get(3).filter(|v| !v.is_null()).cloned(),
        })
    }

    /// One feed per new `traceChain` subscription of `ids`: block by block, each through
    /// the full admission of a `debug_traceChain` request for that one block (namespace, ACL, cost
    /// class, deadline), pushed as a `debug_subscription` notification `{block, traces}` in order.
    /// It stops on unsubscribe, a closed connection (the `JoinSet` drops it) or the first error,
    /// which is sent as `{block, error}`; the subscription ends after `end`.
    fn trace_feeds(&mut self, ids: &[String]) {
        for id in ids {
            let Some((start, end, config)) = self.rpc.hub.trace_chain(id) else {
                continue;
            };
            let (rpc, conn, out, id) = (
                self.rpc.clone(),
                self.conn.clone(),
                self.out.clone(),
                id.clone(),
            );
            self.tasks.spawn(async move {
                let note = |result: Value| {
                    json!({"jsonrpc": "2.0", "method": "debug_subscription", "params": {"subscription": id, "result": result}})
                        .to_string()
                };
                for n in start..=end {
                    if rpc.hub.trace_chain(&id).is_none() {
                        return;
                    }
                    let q = format!("{n:#x}");
                    let mut params = vec![json!(q), json!(q)];
                    params.extend(config.clone());
                    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "debug_traceChain", "params": params});
                    let r = rpc.serve(&conn, req.to_string().into_bytes()).await;
                    let v: Value = r
                        .body
                        .and_then(|b| serde_json::from_slice(&b).ok())
                        .unwrap_or(Value::Null);
                    let msg = match v.get("result").and_then(|r| r.get(0)) {
                        Some(b) => note(b.clone()),
                        None => {
                            let e = v.get("error").cloned().unwrap_or(json!({"code": -32603, "message": "no trace"}));
                            let _ = out.send(note(json!({"block": q, "error": e}))).await;
                            rpc.hub.unsubscribe(conn.id, &id);
                            return;
                        }
                    };
                    if out.send(msg).await.is_err() {
                        return;
                    }
                }
                rpc.hub.unsubscribe(conn.id, &id);
            });
        }
    }

    /// Queues `reply`, then starts the notifications of `activate`: no event precedes the
    /// subscription's reply.
    async fn answer(&self, reply: Option<Value>, activate: Vec<String>) {
        let reply = reply.map(|r| r.to_string());
        if activate.is_empty() {
            if let Some(r) = reply {
                let _ = self.out.send(r).await;
            }
            return;
        }
        // the reply and the activation are one step under the hub's lock
        let _ = self
            .rpc
            .hub
            .reply_then_activate(self.conn.id, &activate, &self.out, reply);
    }

    async fn on_message(&mut self, text: String) {
        while self.tasks.try_join_next().is_some() {}
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            match &v {
                Value::Object(_) if Self::is_sub(&v) => {
                    let (reply, act) = self.subscription(&v);
                    let act: Vec<String> = act.into_iter().collect();
                    self.answer(reply, act.clone()).await;
                    self.trace_feeds(&act);
                    self.syncing_feeds(act);
                    return;
                }
                // a batch with subscription requests: each one admitted like a single one; the
                // other members run as one batch through `serve` (its quotas and reply cap), and
                // one array reply holds both (geth `handleBatch`; JSON-RPC 2.0 lets a batch
                // reply come in any order, clients match by id)
                Value::Array(items)
                    if !items.is_empty()
                        && items.len() <= self.rpc.limits.batch_items
                        && items.iter().any(Self::is_sub) =>
                {
                    let (mut replies, mut act) = (vec![], vec![]);
                    let mut rest = vec![];
                    for it in items {
                        if Self::is_sub(it) {
                            let (r, a) = self.subscription(it);
                            replies.extend(r);
                            act.extend(a);
                        } else {
                            rest.push(it.clone());
                        }
                    }
                    // the rest runs off the reader like any request, so a slow member does not
                    // stop Pong, Close and the next requests from being read; the reply and the
                    // activation follow from the task, still before any notification. The task
                    // takes an in-flight permit even with no rest: its reply may wait on a full
                    // output queue, and without the cap a client that never reads would spawn
                    // one blocked task per batch
                    let Ok(permit) = self.conn.in_flight.clone().acquire_owned().await else {
                        return;
                    };
                    let mut s = Session {
                        rpc: self.rpc.clone(),
                        conn: self.conn.clone(),
                        out: self.out.clone(),
                        tasks: JoinSet::new(),
                    };
                    self.tasks.spawn(async move {
                        let mut after = crate::server::AfterReply::default();
                        if !rest.is_empty() {
                            let body = Value::Array(rest).to_string().into_bytes();
                            let r = s.rpc.serve(&s.conn, body).await;
                            after = r.after;
                            match r
                                .body
                                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                            {
                                Some(Value::Array(a)) => replies.extend(a),
                                Some(v) => replies.push(v),
                                None => {}
                            }
                        }
                        // the reply waits for room like a plain one (it may be large and the
                        // queue busy); events raised meanwhile are buffered by the hub and follow
                        // it. A closed connection drops its new subscriptions
                        if !replies.is_empty() {
                            let r = Value::Array(replies).to_string();
                            let Ok(seq) = s.out.send_seq(r).await else {
                                for id in &act {
                                    s.rpc.hub.unsubscribe(s.conn.id, id);
                                }
                                return;
                            };
                            s.conn.after_written(seq, after);
                        }
                        s.answer(None, act.clone()).await;
                        drop(permit);
                        s.trace_feeds(&act);
                        s.syncing_feeds(act);
                        // the feeds live in this task; closing the connection drops it and them
                        while s.tasks.join_next().await.is_some() {}
                    });
                    return;
                }
                _ => {}
            }
        }
        // ADR-007 Q13/Q14: with the in-flight count full this waits, so the connection is not read.
        let Ok(permit) = self.conn.in_flight.clone().acquire_owned().await else {
            return;
        };
        let (rpc, conn, out) = (self.rpc.clone(), self.conn.clone(), self.out.clone());
        self.tasks.spawn(async move {
            let r = rpc.serve(&conn, text.into_bytes()).await;
            if let Some(b) = r.body {
                // after-reply actions run once the writer has written this message
                if let Ok(seq) = out.send_seq(String::from_utf8_lossy(&b).into_owned()).await {
                    conn.after_written(seq, r.after);
                }
            }
            // the permit is held until the answer is queued, so a slow writer stops the
            // reader after `in_flight` answers instead of letting finished tasks pile up behind
            // the full output queue
            drop(permit);
        });
    }

    /// geth `DownloaderAPI.eventLoop` for each new `syncing` subscription of `ids`: the progress
    /// every 60 s while syncing, then `false` once (at once when already in sync). A feed ends on
    /// unsubscribe or when the connection closes (the `JoinSet` drops it).
    fn syncing_feeds(&mut self, ids: Vec<String>) {
        for id in ids.into_iter().filter(|i| self.rpc.hub.is_syncing(i)) {
            let (rpc, out) = (self.rpc.clone(), self.out.clone());
            self.tasks.spawn(async move {
                while rpc.hub.is_syncing(&id) {
                    let s = rpc.be.chain.syncing();
                    let msg = json!({"jsonrpc": "2.0", "method": "eth_subscription", "params": {"subscription": id, "result": syncing_status(s)}});
                    if out.send(msg.to_string()).await.is_err() || s.is_none() {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                }
            });
        }
    }

    /// Closing the connection cancels what runs (the `JoinSet` drops) and its subscriptions.
    fn close(self) {
        self.rpc.hub.drop_conn(self.conn.id);
    }
}

pub async fn serve_ws(rpc: Arc<Rpc>, listener: TcpListener) {
    serve_ws_tls(rpc, listener, None).await
}

/// Same as [`serve_ws`], with optional TLS. A handshake failure is dropped.
pub async fn serve_ws_tls(rpc: Arc<Rpc>, listener: TcpListener, tls: Option<TlsAcceptor>) {
    let conns = Arc::new(Semaphore::new(rpc.limits.ws_connections));
    let mut backoff = AcceptBackoff::default();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok((stream, peer)) => {
                backoff.accepted();
                (stream, Some(peer.ip()))
            }
            Err(e) => {
                if backoff.on_error("ws", &e).await {
                    continue;
                }
                return;
            }
        };
        let Ok(slot) = conns.clone().try_acquire_owned() else {
            continue;
        };
        let rpc = rpc.clone();
        let tls = tls.clone();
        let handshake = rpc.limits.http_header_timeout;
        tokio::spawn(async move {
            // TLS first, then the WebSocket upgrade, so a failed handshake never reaches tungstenite.
            let stream = match tls {
                // the handshake and the upgrade each get the request-head deadline
                Some(acc) => match crate::tls::accept(&acc, stream, handshake).await {
                    Some(s) => WsIo::Tls(Box::new(s)),
                    None => return,
                },
                None => WsIo::Plain(stream),
            };
            if rpc.limits.ws_compression {
                let slot = Arc::new(slot);
                let write_timeout = rpc.limits.http_write_timeout;
                let io = TokioIo::new(WriteDeadline::new(stream, write_timeout));
                let svc = service_fn(move |req| {
                    let rpc = rpc.clone();
                    let slot = slot.clone();
                    async move { Ok::<_, Infallible>(ws_upgrade_standalone(rpc, slot, peer, req)) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(handshake)
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
                return;
            }
            let who = std::sync::Mutex::new(None);
            // geth `wsHandshakeValidator`: a refused origin never gets a WebSocket.
            #[allow(
                clippy::result_large_err,
                reason = "the error type is tungstenite's callback contract"
            )]
            // With `--rpc.jwtsecret` the upgrade itself carries the token; a refused upgrade gets no
            // WebSocket, so no later frame on it is ever read.
            let check = |req: &WsRequest, resp: WsResponse| {
                let hdr = |n: &str| req.headers().get(n).and_then(|o| o.to_str().ok());
                if !rpc.policy.check_path(req.uri().path()) {
                    let mut r = ErrorResponse::new(Some("404 page not found".into()));
                    *r.status_mut() = StatusCode::NOT_FOUND;
                    return Err(r);
                }
                let refused = match rpc.policy.check_origin(hdr("origin")) {
                    Err(e) => Some((StatusCode::FORBIDDEN, e)),
                    Ok(()) => match rpc.policy.check_auth(hdr("authorization")) {
                        Ok(w) => {
                            *who.lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(w);
                            None
                        }
                        Err(e) => Some((StatusCode::UNAUTHORIZED, e)),
                    },
                };
                match refused {
                    None => Ok(resp),
                    Some((status, e)) => {
                        let mut r = ErrorResponse::new(Some(e.to_string()));
                        *r.status_mut() = status;
                        Err(r)
                    }
                }
            };
            // a message or frame is bounded like an HTTP body (tungstenite's own default is 64 MiB).
            let cfg = WebSocketConfig::default()
                .max_message_size(Some(rpc.limits.body_bytes))
                .max_frame_size(Some(rpc.limits.body_bytes));
            // as on the other WebSocket paths: a write without progress for the write timeout
            // fails and ends the session
            let stream = WriteDeadline::new(stream, rpc.limits.http_write_timeout);
            let Ok(Ok(ws)) = tokio::time::timeout(
                handshake,
                tokio_tungstenite::accept_hdr_async_with_config(stream, check, Some(cfg)),
            )
            .await
            else {
                return;
            };
            let who = who
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .flatten();
            drive_ws(rpc, ws, who, None, peer).await;
            drop(slot);
        });
    }
}

async fn wait_ws_stop(ctl: &Option<SharedCtl>) {
    let Some(c) = ctl else {
        std::future::pending::<()>().await;
        return;
    };
    let notified = c.ws_stop.notified();
    if !c.ws_on() {
        return;
    }
    notified.await;
}

/// Runs one upgraded WebSocket session until it closes (the shared HTTP and WebSocket port uses this for the HTTP path too).
async fn drive_ws<S>(
    rpc: Arc<Rpc>,
    ws: tokio_tungstenite::WebSocketStream<S>,
    who: Option<crate::policy::Principal>,
    ctl: Option<SharedCtl>,
    peer: Option<std::net::IpAddr>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut stream) = ws.split();
    let (mut s, rx) = Session::new(&rpc, rpc.limits.ws_in_flight, who, peer);
    let wconn = s.conn.clone();
    // an oversized message is answered with close code 1009 by the writer, the one
    // owner of the sink
    let (close_tx, mut close_rx) = tokio::sync::oneshot::channel::<CloseFrame>();
    // the writer pings the client every `ws_ping_interval`; the reader counts
    // the Pongs, and a Ping whose Pong does not come in time ends the connection. Only a
    // Pong frame counts: other client traffic does not answer a Ping.
    let pongs = Arc::new(AtomicU64::new(0));
    let (ping_every, pong_wait) = (rpc.limits.ws_ping_interval, rpc.limits.ws_pong_timeout);
    let writer_pongs = pongs.clone();
    let mut writer = tokio::spawn(async move {
        let mut next_ping = tokio::time::Instant::now() + ping_every;
        // the unanswered Ping: (Pong count when it was sent, deadline)
        let mut ping: Option<(u64, tokio::time::Instant)> = None;
        loop {
            if ping.is_some_and(|(at, _)| writer_pongs.load(Ordering::Acquire) != at) {
                ping = None;
            }
            let wake = ping.map_or(next_ping, |(_, deadline)| deadline);
            // the close first: when the reader stops it sends the close and then drops the
            // session, so both arms can be ready, and a closed queue must not win
            tokio::select! {
                biased;
                c = &mut close_rx => {
                    if let Ok(c) = c {
                        let _ = sink.send(Message::Close(Some(c))).await;
                        let _ = sink.flush().await;
                    }
                    break;
                }
                m = rx.recv() => match m {
                    Some(m) => {
                        // `send` flushes the frame
                        if sink.send(Message::text(m)).await.is_err() {
                            break;
                        }
                        wconn.wrote(1);
                    }
                    None => break,
                },
                _ = tokio::time::sleep_until(wake) => {
                    if let Some((at, _)) = ping {
                        if writer_pongs.load(Ordering::Acquire) == at {
                            // no Pong in time: the client is gone or stuck
                            let _ = sink.send(Message::Close(Some(CloseFrame {
                                code: CloseCode::Policy,
                                reason: "ping timeout".into(),
                            }))).await;
                            break;
                        }
                        ping = None;
                    }
                    let now = tokio::time::Instant::now();
                    if now < next_ping {
                        continue;
                    }
                    if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                    ping = Some((writer_pongs.load(Ordering::Acquire), now + pong_wait));
                    next_ping = now + ping_every;
                }
            }
        }
    });
    let mut close_tx = Some(close_tx);
    // a writer that stops (the sink failed) ends the session: the reader stops
    // instead of serving requests whose answers can never be delivered
    let mut writer_done = false;
    loop {
        let r = tokio::select! {
            r = stream.next() => r,
            _ = &mut writer => {
                writer_done = true;
                break;
            }
            _ = wait_ws_stop(&ctl) => break,
        };
        let Some(r) = r else {
            break;
        };
        match r {
            Ok(Message::Text(t)) => s.on_message(t.as_str().to_owned()).await,
            // geth reads JSON from text and binary messages alike (gorilla `ReadJSON`)
            Ok(Message::Binary(b)) => match String::from_utf8(b.to_vec()) {
                Ok(t) => s.on_message(t).await,
                Err(_) => {
                    if let Some(tx) = close_tx.take() {
                        let _ = tx.send(CloseFrame {
                            code: CloseCode::Invalid,
                            reason: "binary message is not UTF-8 JSON".into(),
                        });
                    }
                    break;
                }
            },
            Ok(Message::Close(_)) => break,
            Ok(Message::Pong(_)) => {
                pongs.fetch_add(1, Ordering::AcqRel);
            }
            Ok(_) => {}
            // a frame or the reassembled message is above body_bytes: tungstenite refuses
            // it before it is buffered whole, nothing reaches the JSON parser
            Err(WsError::Capacity(_)) => {
                if let Some(tx) = close_tx.take() {
                    let _ = tx.send(CloseFrame {
                        code: CloseCode::Size,
                        reason: "message too big".into(),
                    });
                }
                break;
            }
            Err(_) => break,
        }
    }
    s.close();
    if close_tx.is_none() && !writer_done {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), &mut writer).await;
    }
    writer.abort();
}

/// Per-protocol enable flags for a shared HTTP+WebSocket listener.
///
/// `admin_stopHTTP` / `admin_stopWS` flip one flag so the other protocol keeps serving.
/// Open WebSocket sessions close when WS is stopped. The accept loop stays up until both
/// flags are off; the caller then aborts the server task.
#[derive(Clone)]
pub struct SharedCtl {
    http: Arc<AtomicBool>,
    ws: Arc<AtomicBool>,
    ws_stop: Arc<Notify>,
}

impl SharedCtl {
    pub fn new() -> Self {
        Self::with(true, true)
    }
    pub fn with(http: bool, ws: bool) -> Self {
        Self {
            http: Arc::new(AtomicBool::new(http)),
            ws: Arc::new(AtomicBool::new(ws)),
            ws_stop: Arc::new(Notify::new()),
        }
    }
    pub fn http_on(&self) -> bool {
        self.http.load(Ordering::Acquire)
    }
    pub fn ws_on(&self) -> bool {
        self.ws.load(Ordering::Acquire)
    }
    pub fn both_off(&self) -> bool {
        !self.http_on() && !self.ws_on()
    }
    /// Returns whether HTTP was on (and is now off).
    pub fn stop_http(&self) -> bool {
        self.http.swap(false, Ordering::AcqRel)
    }
    /// Returns whether WS was on (and is now off), and wakes open sessions so they close.
    pub fn stop_ws(&self) -> bool {
        let was = self.ws.swap(false, Ordering::AcqRel);
        if was {
            self.ws_stop.notify_waiters();
        }
        was
    }
    pub fn start_http(&self) {
        self.http.store(true, Ordering::Release);
    }
    pub fn start_ws(&self) {
        self.ws.store(true, Ordering::Release);
    }
}

impl Default for SharedCtl {
    fn default() -> Self {
        Self::new()
    }
}

/// Serves HTTP and WebSocket RPC on one listener, each with its own policy and connection
/// budget. A WebSocket upgrade is denied when the WS budget is exhausted; HTTP
/// requests still go through, and the reverse.
pub async fn serve_http_and_ws(http: Arc<Rpc>, ws: Arc<Rpc>, listener: TcpListener) {
    serve_http_and_ws_tls(http, ws, listener, None, SharedCtl::new()).await
}

/// Same as [`serve_http_and_ws`], with optional TLS on the shared listener.
/// `ctl` is the per-protocol stop/start switch used by `admin_stopHTTP` / `admin_stopWS`.
pub async fn serve_http_and_ws_tls(
    http: Arc<Rpc>,
    ws: Arc<Rpc>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    ctl: SharedCtl,
) {
    let http_conns = Arc::new(Semaphore::new(http.limits.http_connections));
    let ws_conns = Arc::new(Semaphore::new(ws.limits.ws_connections));
    let st = Arc::new(HttpState {
        in_flight: Arc::new(Semaphore::new(http.limits.http_in_flight)),
        waiting: AtomicUsize::new(0),
        rpc: http.clone(),
    });
    let mut tasks = JoinSet::new();
    let mut backoff = AcceptBackoff::default();
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let stream = match accepted {
            Ok((stream, peer)) => {
                backoff.accepted();
                (stream, peer.ip())
            }
            Err(e) => {
                if backoff.on_error("http+ws", &e).await {
                    continue;
                }
                return;
            }
        };
        if ctl.both_off() {
            return;
        }
        let (st, http_conns, ws_conns, ws, ctl) = (
            st.clone(),
            http_conns.clone(),
            ws_conns.clone(),
            ws.clone(),
            ctl.clone(),
        );
        let write_timeout = http.limits.http_write_timeout;
        let header_timeout = http.limits.http_header_timeout;
        let tls = tls.clone();
        let (stream, peer) = stream;
        tasks.spawn(async move {
            let assigned = Arc::new(std::sync::Mutex::new(Assigned::None));
            // one Conn (token bucket) per TCP connection, as on the dedicated listener
            let http_conn: Arc<std::sync::Mutex<Option<Arc<crate::server::Conn>>>> = Arc::default();
            let svc = service_fn({
                let st = st.clone();
                let assigned = assigned.clone();
                let ctl = ctl.clone();
                move |req| {
                    shared_handle(
                        st.clone(),
                        http_conns.clone(),
                        (ws.clone(), ws_conns.clone(), peer),
                        assigned.clone(),
                        http_conn.clone(),
                        ctl.clone(),
                        req,
                    )
                }
            });
            let run = async {
                let stream = if let Some(acc) = tls {
                    let s = crate::tls::accept(&acc, stream, header_timeout).await?;
                    WsIo::Tls(Box::new(s))
                } else {
                    WsIo::Plain(stream)
                };
                let io = TokioIo::new(WriteDeadline::new(stream, write_timeout));
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(header_timeout)
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
                Some(())
            };
            let _ = run.await;
            drop(assigned);
        });
    }
}

enum Assigned {
    None,
    Http(#[allow(dead_code)] tokio::sync::OwnedSemaphorePermit),
    Ws,
}

fn is_websocket_upgrade(req: &Request<hyper::body::Incoming>) -> bool {
    req.method() == Method::GET
        && req
            .headers()
            .get("upgrade")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("websocket"))
}

async fn shared_handle(
    st: Arc<HttpState>,
    http_conns: Arc<Semaphore>,
    (ws_rpc, ws_conns, peer): (Arc<Rpc>, Arc<Semaphore>, std::net::IpAddr),
    assigned: Arc<std::sync::Mutex<Assigned>>,
    http_conn: Arc<std::sync::Mutex<Option<Arc<crate::server::Conn>>>>,
    ctl: SharedCtl,
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if is_websocket_upgrade(&req) {
        if !ctl.ws_on() {
            return Ok(http_reply(
                StatusCode::SERVICE_UNAVAILABLE,
                b"websocket disabled\n".to_vec(),
                Some(1),
            ));
        }
        return Ok(ws_upgrade(ws_rpc, ws_conns, peer, assigned, ctl, req));
    }
    if !ctl.http_on() {
        return Ok(http_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            b"http disabled\n".to_vec(),
            Some(1),
        ));
    }
    {
        let mut g = assigned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*g, Assigned::None) {
            let Ok(slot) = http_conns.try_acquire_owned() else {
                return Ok(http_reply(
                    StatusCode::TOO_MANY_REQUESTS,
                    b"too many connections
"
                    .to_vec(),
                    Some(1),
                ));
            };
            *g = Assigned::Http(slot);
        } else if matches!(*g, Assigned::Ws) {
            return Ok(http_reply(
                StatusCode::CONFLICT,
                b"connection already upgraded
"
                .to_vec(),
                None,
            ));
        }
    }
    let conn = once_per_connection(&http_conn, || st.rpc.new_conn_from(1, Some(peer)));
    http_handle(st, conn, req).await
}

/// The value made by the first request on a connection, shared by the later ones, so a
/// kept-alive connection keeps one token bucket.
fn once_per_connection<T>(
    slot: &std::sync::Mutex<Option<Arc<T>>>,
    make: impl FnOnce() -> T,
) -> Arc<T> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(|| Arc::new(make()))
        .clone()
}

#[cfg(test)]
mod shared_conn_tests {
    use super::once_per_connection;
    use std::sync::{Arc, Mutex};

    /// the second request on a shared-port connection reuses the first one's Conn.
    #[test]
    fn later_requests_reuse_the_first_conn() {
        let slot = Mutex::new(None);
        let mut made = 0;
        let a = once_per_connection(&slot, || {
            made += 1;
            1u8
        });
        let b = once_per_connection(&slot, || 2u8);
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!((*b, made), (1, 1));
    }
}

fn ws_upgrade(
    rpc: Arc<Rpc>,
    ws_conns: Arc<Semaphore>,
    peer: std::net::IpAddr,
    assigned: Arc<std::sync::Mutex<Assigned>>,
    ctl: SharedCtl,
    req: Request<hyper::body::Incoming>,
) -> Response<Full<Bytes>> {
    let hdr = |n: &str| req.headers().get(n).and_then(|o| o.to_str().ok());
    if !rpc.policy.check_path(req.uri().path()) {
        return http_reply(
            StatusCode::NOT_FOUND,
            b"404 page not found\n".to_vec(),
            None,
        );
    }
    if let Err(e) = rpc.policy.check_origin(hdr("origin")) {
        return http_reply(StatusCode::FORBIDDEN, e.to_string().into_bytes(), None);
    }
    let who = match rpc.policy.check_auth(hdr("authorization")) {
        Ok(w) => w,
        Err(e) => return http_reply(StatusCode::UNAUTHORIZED, e.to_string().into_bytes(), None),
    };
    if req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .is_none()
    {
        return http_reply(
            StatusCode::BAD_REQUEST,
            b"missing sec-websocket-key
"
            .to_vec(),
            None,
        );
    };
    let mut ws_slot = None;
    {
        let mut g = assigned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*g, Assigned::None) {
            let Ok(slot) = ws_conns.try_acquire_owned() else {
                return http_reply(
                    StatusCode::TOO_MANY_REQUESTS,
                    b"too many connections
"
                    .to_vec(),
                    Some(1),
                );
            };
            *g = Assigned::Ws;
            ws_slot = Some(slot);
        } else if matches!(*g, Assigned::Http(_)) {
            return http_reply(
                StatusCode::CONFLICT,
                b"connection already used for HTTP
"
                .to_vec(),
                None,
            );
        }
    }
    finish_ws_upgrade(rpc, who, Some(ctl), Some(peer), req, Box::new(ws_slot))
}

fn ws_upgrade_standalone(
    rpc: Arc<Rpc>,
    slot: Arc<tokio::sync::OwnedSemaphorePermit>,
    peer: Option<std::net::IpAddr>,
    req: Request<hyper::body::Incoming>,
) -> Response<Full<Bytes>> {
    if !is_websocket_upgrade(&req) {
        return http_reply(
            StatusCode::BAD_REQUEST,
            b"WebSocket upgrade required
"
            .to_vec(),
            None,
        );
    }
    let hdr = |n: &str| req.headers().get(n).and_then(|o| o.to_str().ok());
    if !rpc.policy.check_path(req.uri().path()) {
        return http_reply(
            StatusCode::NOT_FOUND,
            b"404 page not found
"
            .to_vec(),
            None,
        );
    }
    if let Err(e) = rpc.policy.check_origin(hdr("origin")) {
        return http_reply(StatusCode::FORBIDDEN, e.to_string().into_bytes(), None);
    }
    let who = match rpc.policy.check_auth(hdr("authorization")) {
        Ok(w) => w,
        Err(e) => return http_reply(StatusCode::UNAUTHORIZED, e.to_string().into_bytes(), None),
    };
    if req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .is_none()
    {
        return http_reply(
            StatusCode::BAD_REQUEST,
            b"missing sec-websocket-key
"
            .to_vec(),
            None,
        );
    }
    finish_ws_upgrade(rpc, who, None, peer, req, Box::new(slot))
}

fn finish_ws_upgrade(
    rpc: Arc<Rpc>,
    who: Option<crate::policy::Principal>,
    ctl: Option<SharedCtl>,
    peer: Option<std::net::IpAddr>,
    mut req: Request<hyper::body::Incoming>,
    guard: Box<dyn Send + Sync>,
) -> Response<Full<Bytes>> {
    let key = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    let deflate = if rpc.limits.ws_compression {
        crate::ws_deflate::negotiate_permessage_deflate(req.headers())
    } else {
        None
    };
    let mut resp = Response::new(Full::new(Bytes::new()));
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = resp.headers_mut();
    h.insert("upgrade", HeaderValue::from_static("websocket"));
    h.insert("connection", HeaderValue::from_static("Upgrade"));
    if let Ok(v) = HeaderValue::from_str(&accept) {
        h.insert("sec-websocket-accept", v);
    }
    if let Some(ref ext) = deflate {
        if let Ok(v) = HeaderValue::from_str(ext) {
            h.insert("sec-websocket-extensions", v);
        }
    }
    let on_upgrade = req.extensions_mut().remove::<OnUpgrade>();
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(rpc.limits.body_bytes))
        .max_frame_size(Some(rpc.limits.body_bytes));
    tokio::spawn(async move {
        let Some(on_upgrade) = on_upgrade else {
            return;
        };
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let io = TokioIo::new(upgraded);
        if deflate.is_some() {
            drive_ws_deflate(rpc, io, who, ctl, peer).await;
        } else {
            let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                io,
                tokio_tungstenite::tungstenite::protocol::Role::Server,
                Some(cfg),
            )
            .await;
            drive_ws(rpc, ws, who, ctl, peer).await;
        }
        drop(guard);
    });
    resp
}

async fn drive_ws_deflate<S>(
    rpc: Arc<Rpc>,
    io: S,
    who: Option<crate::policy::Principal>,
    ctl: Option<SharedCtl>,
    peer: Option<std::net::IpAddr>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use crate::ws_deflate::{DeflateReader, DeflateWriter, FrameErr, WsIn};
    let (rd, wr) = tokio::io::split(io);
    let mut reader = DeflateReader::new(rd, rpc.limits.body_bytes);
    let mut writer = DeflateWriter::new(wr);
    let (mut s, rx) = Session::new(&rpc, rpc.limits.ws_in_flight, who, peer);
    let wconn = s.conn.clone();
    let (close_tx, mut close_rx) = tokio::sync::oneshot::channel::<CloseFrame>();
    let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Bytes>(8);
    let pongs = Arc::new(AtomicU64::new(0));
    let (ping_every, pong_wait) = (rpc.limits.ws_ping_interval, rpc.limits.ws_pong_timeout);
    let writer_pongs = pongs.clone();
    let mut writer_task = tokio::spawn(async move {
        let mut next_ping = tokio::time::Instant::now() + ping_every;
        let mut ping: Option<(u64, tokio::time::Instant)> = None;
        loop {
            if ping.is_some_and(|(at, _)| writer_pongs.load(Ordering::Acquire) != at) {
                ping = None;
            }
            let wake = ping.map_or(next_ping, |(_, deadline)| deadline);
            tokio::select! {
                biased;
                c = &mut close_rx => {
                    if let Ok(c) = c {
                        let _ = writer.send_close(Some(c)).await;
                    }
                    break;
                }
                p = pong_rx.recv() => match p {
                    Some(payload) => {
                        if writer.send_pong(payload).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                m = rx.recv() => match m {
                    Some(m) => {
                        if writer.send_text(m).await.is_err() {
                            break;
                        }
                        // `send_text` flushes the frame
                        wconn.wrote(1);
                    }
                    None => break,
                },
                _ = tokio::time::sleep_until(wake) => {
                    if let Some((at, _)) = ping {
                        if writer_pongs.load(Ordering::Acquire) == at {
                            let _ = writer.send_close(Some(CloseFrame {
                                code: CloseCode::Policy,
                                reason: "ping timeout".into(),
                            })).await;
                            break;
                        }
                        ping = None;
                    }
                    let now = tokio::time::Instant::now();
                    if now < next_ping {
                        continue;
                    }
                    if writer.send_ping().await.is_err() {
                        break;
                    }
                    ping = Some((writer_pongs.load(Ordering::Acquire), now + pong_wait));
                    next_ping = now + ping_every;
                }
            }
        }
    });
    let mut close_tx = Some(close_tx);
    let mut writer_done = false;
    loop {
        let r = tokio::select! {
            r = reader.next_message() => r,
            _ = &mut writer_task => {
                writer_done = true;
                break;
            }
            _ = wait_ws_stop(&ctl) => break,
        };
        match r {
            Ok(Some(WsIn::Text(t))) => s.on_message(t).await,
            Ok(Some(WsIn::Ping(p))) => {
                let _ = pong_tx.try_send(p);
            }
            Ok(Some(WsIn::Pong)) => {
                pongs.fetch_add(1, Ordering::AcqRel);
            }
            Ok(Some(WsIn::Close)) | Ok(None) => break,
            Err(FrameErr::TooBig) => {
                if let Some(tx) = close_tx.take() {
                    let _ = tx.send(DeflateWriter::<tokio::io::WriteHalf<S>>::close_size_err());
                }
                break;
            }
            Err(FrameErr::Protocol) => {
                if let Some(tx) = close_tx.take() {
                    let _ = tx.send(DeflateWriter::<tokio::io::WriteHalf<S>>::close_protocol_err());
                }
                break;
            }
            Err(FrameErr::Io) => break,
        }
    }
    s.close();
    if close_tx.is_none() && !writer_done {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), &mut writer_task).await;
    }
    writer_task.abort();
}

/// Binds the IPC socket at `path`, owner-only (0600) from the moment it is reachable there.
///
/// geth `rpc/ipc_unix.go`: the socket is the owner's only; IPC serves every namespace. The socket
/// is bound inside a fresh 0700 directory next to `path`, set to 0600 and then renamed into place,
/// so there is no window in which another user can connect between bind and chmod. A stale socket
/// left by a killed node is replaced; a live one (something answers on it) or a path that is not a
/// socket is refused, and nothing is removed. Must run inside a Tokio runtime.
pub fn bind_ipc(path: &Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use std::{fs, io};
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("{}: another process is listening", path.display()),
                ));
            }
            fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{}: exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // sun_path holds 107 bytes and a NUL; geth's listen fails above that too.
    const SUN_PATH_MAX: usize = 107;
    if path.as_os_str().len() > SUN_PATH_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}: IPC path is {} bytes, the limit is {SUN_PATH_MAX}; set a shorter --ipcpath",
                path.display(),
                path.as_os_str().len()
            ),
        ));
    }
    let parent = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "IPC path has no file name"))?;
    let tmp = parent.join(format!(
        ".{}.{}.bind",
        name.to_string_lossy(),
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::DirBuilder::new().mode(0o700).create(&tmp)?;
    let inner = tmp.join("s");
    let bound = (|| {
        // The private directory makes the bound path ~15 bytes longer than `path`. When that no
        // longer fits sun_path, Linux binds through the directory's descriptor instead.
        #[cfg(target_os = "linux")]
        let dir = fs::File::open(&tmp)?;
        #[cfg(target_os = "linux")]
        let at = if inner.as_os_str().len() > SUN_PATH_MAX {
            use std::os::fd::AsRawFd;
            std::path::PathBuf::from(format!("/proc/self/fd/{}/s", dir.as_raw_fd()))
        } else {
            inner.clone()
        };
        #[cfg(not(target_os = "linux"))]
        let at = inner.clone();
        let l = UnixListener::bind(&at).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("IPC bind {} (via {}): {e}", path.display(), at.display()),
            )
        })?;
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o600))?;
        fs::rename(&inner, path)?;
        Ok(l)
    })();
    let _ = fs::remove_dir_all(&tmp);
    bound
}

/// IPC: a Unix socket carrying a stream of JSON values (geth `rpc/ipc.go`). Requests need no
/// framing; every response and notification is written as one line ending in `\n`, as geth's
/// `json.Encoder` does, so line-oriented clients see each complete message. Compact JSON has
/// no raw newlines, so a batch response also occupies exactly one line.
pub async fn serve_ipc(rpc: Arc<Rpc>, path: &Path) -> std::io::Result<()> {
    serve_ipc_on(rpc, bind_ipc(path)?).await
}

/// [`serve_ipc`] on a listener from [`bind_ipc`], so the caller reports a bind failure at start.
pub async fn serve_ipc_on(rpc: Arc<Rpc>, listener: UnixListener) -> std::io::Result<()> {
    let conns = Arc::new(Semaphore::new(rpc.limits.ipc_connections));
    let mut backoff = AcceptBackoff::default();
    loop {
        // a transient failure (descriptor exhaustion, an aborted peer) is retried with backoff;
        // only an unusable listener ends the loop, returned to the caller as its stop reason
        let stream = match listener.accept().await {
            Ok((stream, _)) => {
                backoff.accepted();
                stream
            }
            Err(e) => match backoff.failed(&e) {
                AcceptFailure::Next => continue,
                AcceptFailure::Wait(d) => {
                    tokio::time::sleep(d).await;
                    continue;
                }
                AcceptFailure::Stop => return Err(e),
            },
        };
        let Ok(slot) = conns.clone().try_acquire_owned() else {
            continue;
        };
        let rpc = rpc.clone();
        tokio::spawn(async move {
            let (mut rd, wr) = stream.into_split();
            // a client that stays connected and stops reading must not hold a reply (and the
            // after-reply actions waiting for it, `admin_quit`) for ever: a write that makes no
            // progress for the write timeout fails, which ends the session, and dropping the
            // session runs those actions
            let mut wr = WriteDeadline::new(wr, rpc.limits.http_write_timeout);
            let (mut s, rx) = Session::new(&rpc, rpc.limits.ipc_in_flight, None, None);
            let wconn = s.conn.clone();
            let mut writer = tokio::spawn(async move {
                let mut line = Vec::new();
                while let Some(m) = rx.recv().await {
                    line.clear();
                    line.reserve(m.len() + 1);
                    line.extend_from_slice(m.as_bytes());
                    line.push(b'\n');
                    if wr.write_all(&line).await.is_err() || wr.flush().await.is_err() {
                        break;
                    }
                    wconn.wrote(1);
                }
            });
            let mut framer = Framer::default();
            let mut chunk = vec![0u8; 8192];
            'conn: loop {
                // a writer that stopped on a failed write ends the session too
                let r = tokio::select! {
                    r = rd.read(&mut chunk) => r,
                    _ = &mut writer => break,
                };
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => framer.push(&chunk[..n]),
                }
                // each byte is scanned once; a message is parsed once, when complete
                loop {
                    match framer.next_frame() {
                        Ok(Some(frame)) => match serde_json::from_slice::<Value>(&frame) {
                            Ok(v) => s.on_message(v.to_string()).await,
                            Err(_) => break 'conn,
                        },
                        Ok(None) => break,
                        Err(()) => break 'conn,
                    }
                }
                if framer.pending() > rpc.limits.body_bytes {
                    break;
                }
            }
            s.close();
            writer.abort();
            drop(slot);
        });
    }
}

/// Splits an IPC byte stream into top-level JSON values without parsing: it tracks the
/// nesting depth and string/escape state from where the last scan stopped, so a message that
/// arrives in many reads is scanned once and parsed once. A top-level value must be an object or
/// an array (a JSON-RPC request or batch); anything else is malformed.
#[derive(Default)]
struct Framer {
    buf: Vec<u8>,
    /// Scanned up to here.
    pos: usize,
    /// Start of the value being scanned, once its first byte is seen.
    start: Option<usize>,
    depth: usize,
    in_str: bool,
    esc: bool,
}

impl Framer {
    fn push(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// Bytes held for the value not yet complete.
    fn pending(&self) -> usize {
        self.buf.len() - self.start.unwrap_or(self.pos)
    }

    /// The next complete value; `Ok(None)` when more bytes are needed; `Err` on a byte that cannot
    /// start or continue a JSON-RPC message.
    fn next_frame(&mut self) -> Result<Option<Vec<u8>>, ()> {
        while self.pos < self.buf.len() {
            let c = self.buf[self.pos];
            self.pos += 1;
            if self.start.is_none() {
                match c {
                    b' ' | b'\t' | b'\r' | b'\n' => continue,
                    b'{' | b'[' => {
                        self.start = Some(self.pos - 1);
                        self.depth = 1;
                        continue;
                    }
                    _ => return Err(()),
                }
            }
            if self.in_str {
                if self.esc {
                    self.esc = false;
                } else if c == b'\\' {
                    self.esc = true;
                } else if c == b'"' {
                    self.in_str = false;
                }
                continue;
            }
            match c {
                b'"' => self.in_str = true,
                b'{' | b'[' => self.depth += 1,
                b'}' | b']' => {
                    self.depth -= 1;
                    if self.depth == 0 {
                        let start = self.start.take().unwrap_or(0);
                        let frame = self.buf[start..self.pos].to_vec();
                        self.buf.drain(..self.pos);
                        self.pos = 0;
                        return Ok(Some(frame));
                    }
                }
                _ => {}
            }
        }
        if self.start.is_none() {
            // only whitespace so far
            self.buf.clear();
            self.pos = 0;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod framer_tests {
    use super::Framer;

    fn frames(chunks: &[&[u8]]) -> Result<Vec<String>, ()> {
        let mut f = Framer::default();
        let mut out = vec![];
        for c in chunks {
            f.push(c);
            while let Some(x) = f.next_frame()? {
                out.push(String::from_utf8(x).unwrap());
            }
        }
        Ok(out)
    }

    #[test]
    fn adjacent_and_split_messages_frame_separately() {
        let m = br#" {"a":"}]{\"\\","b":[1,{"c":2}]}[{"id":1}]
{"x":1}"#;
        let all = frames(&[m]).unwrap();
        assert_eq!(
            all,
            [
                r#"{"a":"}]{\"\\","b":[1,{"c":2}]}"#,
                r#"[{"id":1}]"#,
                r#"{"x":1}"#
            ]
        );
        // one byte at a time gives the same frames
        let bytes: Vec<&[u8]> = m.chunks(1).collect();
        assert_eq!(frames(&bytes).unwrap(), all);
        for x in &all {
            serde_json::from_str::<serde_json::Value>(x).unwrap();
        }
    }

    #[test]
    fn a_fragmented_large_message_is_scanned_once() {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"m","params":["{}"]}}"#,
            "a".repeat(1 << 20)
        );
        let mut f = Framer::default();
        let mut scanned = 0;
        let mut got = None;
        for c in body.as_bytes().chunks(8192) {
            f.push(c);
            let before = f.pos;
            if let Some(x) = f.next_frame().unwrap() {
                got = Some(x);
            } else {
                scanned += f.pos - before;
            }
        }
        assert_eq!(got.unwrap().len(), body.len());
        // linear: every byte before the last read is looked at once
        let last = body.len() - (body.len() - 1) / 8192 * 8192;
        assert_eq!(scanned, body.len() - last);
    }

    #[test]
    fn malformed_starts_fail_and_pending_counts_the_open_message() {
        assert!(frames(&[b"  x"]).is_err());
        assert!(frames(&[b"{}1"]).is_err());
        let mut f = Framer::default();
        f.push(b"   ");
        assert_eq!(f.next_frame(), Ok(None));
        assert_eq!(f.pending(), 0);
        f.push(b"{\"a\":\"");
        assert_eq!(f.next_frame(), Ok(None));
        assert_eq!(f.pending(), 6);
    }
}

#[cfg(test)]
mod accept_backoff_tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn exhaustion_backs_off_and_recovers() {
        let mut b = AcceptBackoff::default();
        // EMFILE: too many open files
        let emfile = Error::from_raw_os_error(24);
        let mut last = Duration::ZERO;
        for _ in 0..20 {
            let AcceptFailure::Wait(d) = b.failed(&emfile) else {
                panic!("descriptor exhaustion must wait");
            };
            assert!(d >= last && d <= ACCEPT_BACKOFF_LAST);
            last = d;
        }
        assert_eq!(last, ACCEPT_BACKOFF_LAST);
        // an accepted connection resets the delay
        b.accepted();
        assert_eq!(b.failed(&emfile), AcceptFailure::Wait(ACCEPT_BACKOFF_FIRST));
    }

    #[test]
    fn per_connection_errors_continue_and_a_dead_listener_stops() {
        let mut b = AcceptBackoff::default();
        for k in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
        ] {
            assert_eq!(b.failed(&Error::from(k)), AcceptFailure::Next);
        }
        assert_eq!(b.failed(&Error::from_raw_os_error(9)), AcceptFailure::Stop);
        assert_eq!(
            b.failed(&Error::from(ErrorKind::InvalidInput)),
            AcceptFailure::Stop
        );
    }
}

#[cfg(test)]
mod gzip_tests {
    use super::*;

    #[test]
    fn accept_encoding_is_negotiated_as_rfc_9110_says() {
        assert!(!accepts_gzip(None));
        assert!(!accepts_gzip(Some("")));
        assert!(!accepts_gzip(Some("identity, br")));
        assert!(accepts_gzip(Some("gzip")));
        assert!(accepts_gzip(Some("deflate, GZIP;q=0.5")));
        assert!(accepts_gzip(Some("*")));
        assert!(!accepts_gzip(Some("gzip;q=0")));
        assert!(!accepts_gzip(Some("*, gzip;q=0")));
        assert!(!accepts_gzip(Some("gzip;q=0.000, *;q=1")));
        assert!(!accepts_gzip(Some("*;q=0")));
    }

    #[tokio::test]
    async fn small_or_refused_bodies_go_out_plain() {
        let small = vec![b'x'; GZIP_MIN_BYTES - 1];
        assert_eq!(encode(small.clone(), true).await, (small, false));
        let big = vec![b'x'; 200 << 10];
        assert_eq!(encode(big.clone(), false).await, (big.clone(), false));
        let (z, zipped) = encode(big.clone(), true).await;
        assert!(zipped && z.len() < big.len() / 10);
        let mut out = vec![];
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&z[..]), &mut out).unwrap();
        assert_eq!(out, big);
    }
}
