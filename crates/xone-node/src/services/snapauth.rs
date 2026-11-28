//! The Engine API port while `--syncmode snap` fills an empty datadir under Ethereum rules.
//!
//! The node's RPC services start only after the snap install, so a consensus client would see the
//! execution engine offline for the whole download, stop importing, and its finalized block (the
//! snap pivot source) would go stale. geth answers SYNCING during snap sync; this does the same:
//! every `engine_newPayload*` and `engine_forkchoiceUpdated*` is SYNCING, `eth_syncing` reports
//! genesis, and the JWT is checked as on the real authrpc.

use std::{sync::Arc, time::Duration};

use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

/// A Sepolia `engine_newPayload*` with its block access list is above 1 MiB; a refused body must
/// not be a silent close (the consensus client reads that as an offline engine and stalls).
const MAX_BODY: usize = 64 << 20;

/// Open connections; a consensus client uses one or two (GAP-1326).
const MAX_CONNS: usize = 64;
/// One request or header line.
const MAX_LINE: usize = 8 << 10;
/// Header lines in one request.
const MAX_HEADERS: usize = 64;
/// The rest of the head after its first line, and the body.
const HEAD_DEADLINE: Duration = Duration::from_secs(30);
const BODY_DEADLINE: Duration = Duration::from_secs(120);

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
            "code": "XR", "name": "xone", "version": stamp, "commit": "0x00000000"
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

/// Serves until the returned task is aborted.
pub(crate) async fn serve(listener: TcpListener, secret: [u8; 32], chain_id: u64, stamp: String) {
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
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
async fn read_line_capped(
    r: &mut BufReader<TcpStream>,
    line: &mut String,
) -> std::io::Result<usize> {
    let n = (&mut *r).take(MAX_LINE as u64).read_line(line).await?;
    if n == MAX_LINE && !line.ends_with('\n') {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(n)
}

/// The header fields after the first line: (content length, bearer token).
async fn read_headers(r: &mut BufReader<TcpStream>) -> std::io::Result<(usize, Option<String>)> {
    let (mut len, mut token) = (0usize, None);
    let mut line = String::new();
    for _ in 0..=MAX_HEADERS {
        line.clear();
        if read_line_capped(r, &mut line).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let l = line.trim_end();
        if l.is_empty() {
            return Ok((len, token));
        }
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(usize::MAX),
                "authorization" => token = v.trim().strip_prefix("Bearer ").map(str::to_owned),
                _ => {}
            }
        }
    }
    Err(std::io::ErrorKind::InvalidData.into())
}

/// HTTP/1.1 keep-alive, one JSON-RPC request per POST (the consensus client does not batch).
async fn conn(
    sock: TcpStream,
    secret: [u8; 32],
    chain_id: u64,
    stamp: &str,
) -> std::io::Result<()> {
    let mut r = BufReader::new(sock);
    loop {
        let mut line = String::new();
        if tokio::time::timeout(
            Duration::from_secs(120),
            read_line_capped(&mut r, &mut line),
        )
        .await
        .map_err(|_| std::io::ErrorKind::TimedOut)??
            == 0
        {
            return Ok(());
        }
        let (len, token) = tokio::time::timeout(HEAD_DEADLINE, read_headers(&mut r))
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)??;
        if len > MAX_BODY {
            let w = r.get_mut();
            w.write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
            return Ok(());
        }
        let now = super::core::now();
        let authorized = token.is_some_and(|t| xone_rpc::policy::verify_jwt(&secret, &t, now));
        let mut body = Vec::new();
        // A refused body is read off the socket (so the 401 reaches the client) but not kept.
        let read = tokio::time::timeout(BODY_DEADLINE, async {
            let mut part = (&mut r).take(len as u64);
            if authorized {
                part.read_to_end(&mut body).await.map(|n| n as u64)
            } else {
                tokio::io::copy(&mut part, &mut tokio::io::sink()).await
            }
        })
        .await
        .map_err(|_| std::io::ErrorKind::TimedOut)??;
        if read != len as u64 {
            return Ok(());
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
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            out.len()
        );
        let w = r.get_mut();
        w.write_all(head.as_bytes()).await?;
        w.write_all(out.as_bytes()).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// GAP-1326: an endless header line closes the connection, and connections above the cap
    /// are closed at once.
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
        for _ in 0..MAX_CONNS {
            held.push(TcpStream::connect(at).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut extra = TcpStream::connect(at).await.unwrap();
        let mut b = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut b)).await;
        assert!(
            matches!(r, Ok(Ok(0)) | Ok(Err(_))),
            "a connection above the cap must be closed"
        );
        drop(held);
        task.abort();
    }
}
