//! The Engine API port while `--syncmode snap` fills an empty datadir under Ethereum rules.
//!
//! The node's RPC services start only after the snap install, so a consensus client would see the
//! execution engine offline for the whole download, stop importing, and its finalized block (the
//! snap pivot source) would go stale. geth answers SYNCING during snap sync; this does the same:
//! every `engine_newPayload*` and `engine_forkchoiceUpdated*` is SYNCING, `eth_syncing` reports
//! genesis, and the JWT is checked as on the real authrpc.

use std::{sync::Arc, time::Duration};

use super::snaprpc::{read_body, read_head, BodyError, Framing};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

/// A Sepolia `engine_newPayload*` with its block access list is above 1 MiB; a refused body must
/// not be a silent close (the consensus client reads that as an offline engine and stalls).
pub(super) const MAX_BODY: usize = 64 << 20;

/// Open connections; a consensus client uses one or two.
pub(super) const MAX_CONNS: usize = 64;
/// Open connections from one remote address, so one peer cannot take every slot of [`MAX_CONNS`].
pub(super) const MAX_PER_PEER: usize = 8;
/// One request or header line.
pub(super) const MAX_LINE: usize = 8 << 10;
/// Header lines in one request.
pub(super) const MAX_HEADERS: usize = 64;
/// The rest of the head after its first line, and the body.
pub(super) const HEAD_DEADLINE: Duration = Duration::from_secs(30);
pub(super) const BODY_DEADLINE: Duration = Duration::from_secs(120);
/// The keep-alive idle limit: how long a connection waits for the first line of its next request.
pub(super) const IDLE_DEADLINE: Duration = Duration::from_secs(120);

/// The reply to one JSON-RPC call; `None` is "method not found".
pub(crate) fn answer(method: &str, params: &Value, chain_id: u64, stamp: &str) -> Option<Value> {
    let syncing = json!({"status": "SYNCING", "latestValidHash": null, "validationError": null});
    Some(match method {
        m if m.starts_with("engine_newPayloadV") => syncing,
        m if m.starts_with("engine_forkchoiceUpdatedV") => {
            json!({"payloadStatus": syncing, "payloadId": null})
        }
        "engine_exchangeCapabilities" => Value::Array(
            params
                .get(0)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|m| {
                    m.as_str().is_some_and(|m| {
                        m.starts_with("engine_newPayloadV")
                            || m.starts_with("engine_forkchoiceUpdatedV")
                            || m == "engine_getClientVersionV1"
                    })
                })
                .cloned()
                .collect(),
        ),
        "engine_getClientVersionV1" => json!([{
            "code": "XO", "name": "xone", "version": stamp, "commit": "0x00000000"
        }]),
        "eth_syncing" => {
            json!({"startingBlock": "0x0", "currentBlock": "0x0", "highestBlock": "0x0"})
        }
        "eth_chainId" => json!(format!("{chain_id:#x}")),
        "eth_blockNumber" => json!("0x0"),
        _ => return None,
    })
}

fn reply(req: &Value, chain_id: u64, stamp: &str) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    match answer(method, &params, chain_id, stamp) {
        Some(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        None => json!({"jsonrpc": "2.0", "id": id, "error": {
            "code": -32601, "message": format!("the method {method} is not available while snap sync runs")
        }}),
    }
}

/// The pause after a failed `accept` (out of file descriptors, a reset before accept), doubled
/// up to [`ACCEPT_BACKOFF_MAX`] while it keeps failing, so a stub's worker never spins.
pub(super) const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(5);
pub(super) const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
/// The answer to a connection over [`MAX_CONNS`]; it is written once without waiting, then closed.
const BUSY: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 34\r\nConnection: close\r\n\r\ntoo many connections; retry later\n";

/// The pause after `failures` failed `accept` calls in a row: doubled from
/// [`ACCEPT_BACKOFF_MIN`], at most [`ACCEPT_BACKOFF_MAX`].
pub(super) fn accept_backoff(failures: u32) -> Duration {
    ACCEPT_BACKOFF_MIN
        .saturating_mul(1u32 << failures.saturating_sub(1).min(16))
        .min(ACCEPT_BACKOFF_MAX)
}

/// Open connections per remote address; a [`PeerSlot`] gives its count back on drop.
#[derive(Clone, Default)]
pub(super) struct PeerSlots(
    Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
);

pub(super) struct PeerSlot(PeerSlots, std::net::IpAddr);

impl PeerSlots {
    /// A slot for `ip`, or `None` when it already holds [`MAX_PER_PEER`].
    pub(super) fn try_acquire(&self, ip: std::net::IpAddr) -> Option<PeerSlot> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_insert(0);
        if *n >= MAX_PER_PEER {
            return None;
        }
        *n += 1;
        Some(PeerSlot(self.clone(), ip))
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut m = (self.0).0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// Both limits for a fresh connection: its address's slot, then a global one; `None` is a 503.
pub(super) fn admit(
    sock: &TcpStream,
    peers: &PeerSlots,
    slots: &Arc<Semaphore>,
) -> Option<(PeerSlot, tokio::sync::OwnedSemaphorePermit)> {
    let ip = sock.peer_addr().ok()?.ip();
    let peer = peers.try_acquire(ip)?;
    Some((peer, slots.clone().try_acquire_owned().ok()?))
}

/// The 503 of a connection over [`MAX_CONNS`], never waited for: the accept loop goes on (both snap-sync stubs).
pub(super) fn busy(sock: &TcpStream) {
    let _ = sock.try_write(BUSY);
}

/// Serves until the returned task is aborted.
pub(crate) async fn serve(listener: TcpListener, secret: [u8; 32], chain_id: u64, stamp: String) {
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    let peers = PeerSlots::default();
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
        let Some(slot) = admit(&sock, &peers, &slots) else {
            busy(&sock);
            drop(sock);
            continue;
        };
        let stamp = stamp.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = conn(sock, secret, chain_id, &stamp).await;
        });
    }
}

/// One line of at most `MAX_LINE` bytes; a longer one is an error.
pub(super) async fn read_line_capped<R: AsyncBufRead + Unpin>(
    r: &mut R,
    line: &mut String,
) -> std::io::Result<usize> {
    let n = (&mut *r).take(MAX_LINE as u64).read_line(line).await?;
    if n == MAX_LINE && !line.ends_with('\n') {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(n)
}

/// After an answer that leaves body bytes unread (a refusal answered at once, 413, 501): the most
/// read off before the close, and how long that may take. A close with unread bytes sends a TCP
/// reset, which can make the client drop the answer before reading it.
pub(super) const LINGER_MAX: u64 = 64 << 10;
pub(super) const LINGER: Duration = Duration::from_secs(1);

/// Closes a connection whose request body was not read: the write side first (the client sees the
/// answer, then the end), then at most [`LINGER_MAX`] bytes for at most [`LINGER`] are read off and
/// dropped, then the socket closes.
pub(super) async fn linger_close(r: &mut BufReader<TcpStream>) {
    let _ = r.get_mut().shutdown().await;
    let _ = tokio::time::timeout(
        LINGER,
        tokio::io::copy(&mut (&mut *r).take(LINGER_MAX), &mut tokio::io::sink()),
    )
    .await;
}

/// HTTP/1.1 keep-alive, one JSON-RPC request per POST (the consensus client does not batch). The
/// head and body are read as on the sync-status RPC: a chunked body is decoded, another transfer
/// coding is 501.
async fn conn(
    sock: TcpStream,
    secret: [u8; 32],
    chain_id: u64,
    stamp: &str,
) -> std::io::Result<()> {
    let mut r = BufReader::new(sock);
    loop {
        let mut line = String::new();
        if tokio::time::timeout(IDLE_DEADLINE, read_line_capped(&mut r, &mut line))
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)??
            == 0
        {
            return Ok(());
        }
        let h = tokio::time::timeout(HEAD_DEADLINE, read_head(&mut r, &line))
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)??;
        if h.framing == Framing::Unsupported {
            r.get_mut()
                .write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            linger_close(&mut r).await;
            return Ok(());
        }
        let now = super::core::now();
        let token = h.auth.as_deref().and_then(|v| v.strip_prefix("Bearer "));
        let authorized = token.is_some_and(|t| xone_rpc::policy::verify_jwt(&secret, t, now));
        let mut body = Vec::new();
        // The JWT is checked on the head, before any body byte is read. A refused chunked body is
        // not read at all: the 401 goes out at once and the connection closes after a short
        // bounded drain, as on the sync-status RPC. A refused body with a length is read off (not
        // kept) so a consensus client with a stale token still gets its 401 rather than a reset.
        let skip = !authorized && h.framing == Framing::Chunked;
        let read = if skip {
            Ok(())
        } else {
            tokio::time::timeout(
                BODY_DEADLINE,
                read_body(&mut r, &h, authorized.then_some(&mut body)),
            )
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)?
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
        let (status, out) = if !authorized {
            (
                "401 Unauthorized",
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32000, "message": "invalid or missing JWT"}}),
            )
        } else {
            match serde_json::from_slice::<Value>(&body) {
                Ok(req) => ("200 OK", reply(&req, chain_id, stamp)),
                Err(_) => (
                    "200 OK",
                    json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}),
                ),
            }
        };
        let out = out.to_string();
        let close = h.close || skip;
        let close_head = if close { "Connection: close\r\n" } else { "" };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{close_head}Content-Length: {}\r\n\r\n",
            out.len()
        );
        let w = r.get_mut();
        w.write_all(head.as_bytes()).await?;
        w.write_all(out.as_bytes()).await?;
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
    /// Connection `i` from its own loopback address, so the per-address limit does not hide the
    /// global one: every [`MAX_PER_PEER`] connections use the next address.
    async fn connect_from(at: std::net::SocketAddr, i: usize) -> TcpStream {
        let src = std::net::Ipv4Addr::new(127, 0, 1, 1 + (i / MAX_PER_PEER) as u8);
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind((src, 0).into()).unwrap();
        sock.connect(at).await.unwrap()
    }
    use super::*;

    #[test]
    fn a_failing_accept_backs_off_within_bounds() {
        assert_eq!(accept_backoff(1), ACCEPT_BACKOFF_MIN);
        assert_eq!(accept_backoff(2), ACCEPT_BACKOFF_MIN * 2);
        let mut last = Duration::ZERO;
        for f in 1..100 {
            let d = accept_backoff(f);
            assert!(d >= last && d <= ACCEPT_BACKOFF_MAX, "{f}: {d:?}");
            last = d;
        }
        assert_eq!(accept_backoff(u32::MAX), ACCEPT_BACKOFF_MAX);
    }

    #[test]
    fn engine_calls_are_syncing_and_others_not_found() {
        let p = json!([[
            "engine_newPayloadV4",
            "engine_getPayloadV5",
            "engine_forkchoiceUpdatedV3"
        ]]);
        assert_eq!(
            answer("engine_newPayloadV4", &Value::Null, 1, "s").unwrap()["status"],
            "SYNCING"
        );
        assert_eq!(
            answer("engine_forkchoiceUpdatedV3", &Value::Null, 1, "s").unwrap()["payloadStatus"]
                ["status"],
            "SYNCING"
        );
        assert_eq!(
            answer("engine_exchangeCapabilities", &p, 1, "s").unwrap(),
            json!(["engine_newPayloadV4", "engine_forkchoiceUpdatedV3"])
        );
        assert_eq!(
            answer("eth_chainId", &Value::Null, 560048, "s").unwrap(),
            "0x88bb0"
        );
        assert!(answer("engine_getPayloadV5", &Value::Null, 1, "s").is_none());
    }

    /// A body above 1 MiB (a Sepolia payload with its access list) is read and answered, here
    /// with the 401 of a missing JWT; it was a silent close that left the consensus client
    /// seeing an offline engine.
    #[tokio::test]
    async fn a_body_above_one_mib_gets_an_answer() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let task = tokio::spawn(serve(l, [7; 32], 1, "s".into()));
        let mut c = TcpStream::connect(at).await.unwrap();
        let body = vec![b' '; 2 << 20];
        let head = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", body.len());
        c.write_all(head.as_bytes()).await.unwrap();
        c.write_all(&body).await.unwrap();
        let mut got = vec![0; 64];
        c.read_exact(&mut got).await.unwrap();
        assert!(
            got.starts_with(b"HTTP/1.1 401"),
            "{:?}",
            String::from_utf8_lossy(&got)
        );
        task.abort();
    }

    /// an endless header line closes the connection, and connections above the cap
    /// get a 503 and are closed at once.
    #[tokio::test]
    async fn audit_gap1326_head_and_connections_are_capped() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let task = tokio::spawn(serve(l, [7; 32], 1, "s".into()));

        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(b"POST / HTTP/1.1\r\nX-Long: ").await.unwrap();
        let _ = c.write_all(&vec![b'a'; MAX_LINE * 2]).await;
        let mut got = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got)).await;
        assert!(n.is_ok(), "a long header line must close the connection");
        drop(c);

        let mut held = Vec::new();
        for i in 0..MAX_CONNS {
            held.push(connect_from(at, i).await);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut extra = TcpStream::connect(at).await.unwrap();
        let mut got = Vec::new();
        let r = tokio::time::timeout(Duration::from_secs(5), extra.read_to_end(&mut got)).await;
        assert!(r.is_ok(), "a connection above the cap must be closed");
        assert!(
            got.is_empty() || got.starts_with(b"HTTP/1.1 503"),
            "{:?}",
            String::from_utf8_lossy(&got)
        );
        drop(held);
        task.abort();
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(3))]
        /// Property: with every slot held, any number of further connections is
        /// answered 503 or closed at once and never served.
        #[test]
        fn prop_connections_over_the_cap_are_never_served(extra in 1usize..6) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let at = l.local_addr().unwrap();
                let task = tokio::spawn(serve(l, [7; 32], 1, "s".into()));
                let mut held = Vec::new();
                for i in 0..MAX_CONNS {
                    held.push(connect_from(at, i).await);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                for _ in 0..extra {
                    let mut c = TcpStream::connect(at).await.unwrap();
                    let mut got = Vec::new();
                    let r = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got)).await;
                    proptest::prop_assert!(r.is_ok(), "an extra connection must be closed");
                    proptest::prop_assert!(got.is_empty() || got.starts_with(b"HTTP/1.1 503"));
                }
                drop(held);
                task.abort();
                Ok(())
            })?;
        }
    }

    /// Over [`MAX_CONNS`] the Engine API stub answers a new connection 503 at once and closes it,
    /// as the HTTP sync-status stub does, while the held connections stay.
    #[tokio::test]
    async fn a_connection_over_the_limit_gets_503() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let task = tokio::spawn(serve(l, [7; 32], 1, "s".into()));
        let mut held = Vec::new();
        for i in 0..MAX_CONNS {
            held.push(connect_from(at, i).await);
        }
        let mut extra = TcpStream::connect(at).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), extra.read_to_end(&mut got))
            .await
            .expect("answered and closed")
            .unwrap();
        let got = String::from_utf8_lossy(&got);
        assert!(got.starts_with("HTTP/1.1 503"), "{got}");
        drop(held);
        task.abort();
    }

    /// The JWT is checked before any body byte is read: a request without a token that announces
    /// a 64 MiB chunk and sends one byte gets its 401 at once and the connection closes, while
    /// every connection slot is held by such requests.
    #[tokio::test]
    async fn a_chunked_body_without_a_jwt_is_refused_before_it_is_read() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let task = tokio::spawn(serve(l, [7; 32], 1, "s".into()));
        let req = format!(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{:X}\r\nx",
            MAX_BODY - 1
        );
        let t = std::time::Instant::now();
        let mut conns = Vec::new();
        for i in 0..MAX_CONNS {
            let mut c = connect_from(at, i).await;
            c.write_all(req.as_bytes()).await.unwrap();
            conns.push(c);
        }
        for mut c in conns {
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got))
                .await
                .expect("answered and closed without the body")
                .unwrap();
            let got = String::from_utf8_lossy(&got);
            assert!(got.starts_with("HTTP/1.1 401"), "{got}");
            assert!(got.contains("Connection: close"), "{got}");
        }
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        task.abort();
    }

    /// A chunked body is decoded as on the sync-status RPC; another transfer coding is 501.
    #[tokio::test]
    async fn a_chunked_body_is_read_and_another_coding_is_501() {
        let secret = [7; 32];
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let task = tokio::spawn(serve(l, secret, 1, "s".into()));
        let token = xone_rpc::policy::sign_jwt(&secret, super::super::core::now());
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}"#;
        let (a, b) = body.split_at(10);
        let req = format!(
            "POST / HTTP/1.1\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        );
        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got))
            .await
            .expect("answered and closed")
            .unwrap();
        let got = String::from_utf8_lossy(&got);
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert!(got.contains(r#""result":"0x1""#), "{got}");

        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(
            format!("POST / HTTP/1.1\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: gzip\r\n\r\nxx")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got))
            .await
            .expect("answered and closed")
            .unwrap();
        let got = String::from_utf8_lossy(&got);
        assert!(got.starts_with("HTTP/1.1 501"), "{got}");
        task.abort();
    }

    /// Per-address slots (P7): for any script of acquires and releases from a few addresses, an
    /// address never holds more than [`MAX_PER_PEER`] slots, a refusal happens exactly at the limit,
    /// one address's load never refuses another, and with every slot dropped the map is empty.
    #[test]
    fn peer_slots_never_exceed_the_limit_and_always_release() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        // (address, true = acquire, false = release the oldest held slot of that address)
        runner
            .run(
                &proptest::collection::vec((0u8..3, any::<bool>()), 1..120),
                |script| {
                    let peers = PeerSlots::default();
                    let mut held: Vec<Vec<PeerSlot>> = (0..3).map(|_| Vec::new()).collect();
                    for (a, acquire) in script {
                        let ip = std::net::IpAddr::from([10, 0, 0, a]);
                        let mine = &mut held[a as usize];
                        if acquire {
                            let got = peers.try_acquire(ip);
                            prop_assert_eq!(got.is_some(), mine.len() < MAX_PER_PEER);
                            mine.extend(got);
                        } else if !mine.is_empty() {
                            mine.remove(0);
                        }
                        prop_assert!(mine.len() <= MAX_PER_PEER);
                    }
                    held.clear();
                    prop_assert!(peers.0.lock().unwrap().is_empty());
                    Ok(())
                },
            )
            .unwrap();
    }

    /// One address cannot take every connection slot: it is refused at [`MAX_PER_PEER`] with a 503
    /// while another address is still served.
    #[tokio::test]
    async fn one_address_cannot_fill_the_connection_slots() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let task = tokio::spawn(serve(l, [7; 32], 1, "s".into()));
        let mut held = Vec::new();
        for _ in 0..MAX_PER_PEER {
            held.push(connect_from(at, 0).await);
        }
        let mut extra = connect_from(at, 0).await;
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), extra.read_to_end(&mut got))
            .await
            .expect("answered and closed")
            .unwrap();
        assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 503"));
        let mut other = connect_from(at, MAX_PER_PEER).await;
        let mut buf = [0u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), other.read(&mut buf))
                .await
                .is_err(),
            "another address is held open, not refused"
        );
        drop(held);
        task.abort();
    }
}
