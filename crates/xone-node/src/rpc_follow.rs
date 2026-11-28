//! #2311 `--debug.rpc-consensus-url`: follow the Ethereum head of a trusted RPC endpoint without a
//! consensus client, as Reth `--debug.rpc-consensus-url`. For tests and debugging only.
//!
//! Each step reads the upstream `latest`, `safe` and `finalized` blocks, finds where the local chain
//! and the upstream chain agree (a reorg goes back at most [`MAX_REORG`] blocks), and sends the
//! missing blocks to this node's own Engine API port: `debug_getRawBlock` from upstream, then
//! `reth_newPayload` and `reth_forkchoiceUpdated` on the authrpc with an HS256 JWT. The node runs
//! the same path a consensus client drives, and it still executes and checks every block; only the
//! choice of head is trusted.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::Duration;

use alloy_primitives::{keccak256, B256};
use serde_json::{json, Value};

use crate::observe::wire;

/// The deepest reorg the follower walks back.
pub const MAX_REORG: u64 = 64;
/// Blocks sent per step.
pub const BATCH: u64 = 256;
/// Time between steps when the node is at the upstream head.
pub const INTERVAL: Duration = Duration::from_secs(2);
const MAX_ANSWER: u64 = 64 << 20;

/// A JSON-RPC endpoint.
pub trait Endpoint: Send {
    fn call(&self, method: &str, params: Value) -> Result<Value, String>;
}

/// JSON-RPC over HTTP(S), with a fresh JWT on each call when a secret is set.
pub struct Http {
    target: wire::Target,
    jwt: Option<[u8; 32]>,
}

impl Http {
    pub fn new(url: &str, jwt: Option<[u8; 32]>) -> Result<Self, String> {
        Ok(Self {
            target: wire::parse_target(url, ["https", "http"], "/")?,
            jwt,
        })
    }

    /// Whether the URL is plain HTTP to a host that is not loopback.
    pub fn plaintext_remote(&self) -> bool {
        !self.target.tls && !matches!(self.target.host.as_str(), "localhost" | "127.0.0.1" | "::1")
    }
}

impl Endpoint for Http {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
        let t = &self.target;
        let (mut s, _) =
            wire::connect(t, true, Duration::from_secs(10)).map_err(|e| e.to_string())?;
        let auth = self.jwt.map_or(String::new(), |k| {
            format!(
                "Authorization: Bearer {}\r\n",
                xone_rpc::policy::sign_jwt(&k, crate::services::core::now())
            )
        });
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            t.path,
            t.authority(),
            body.len()
        );
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        let r = (&mut s).take(MAX_ANSWER + 1).read_to_end(&mut raw);
        if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_ANSWER {
            return Err(format!("{method}: answer above {MAX_ANSWER} bytes"));
        }
        if raw.is_empty() {
            return Err(r.err().map_or("empty answer".into(), |e| e.to_string()));
        }
        let v = crate::fork::http_json(&raw).map_err(|e| format!("{method}: {e}"))?;
        if let Some(e) = v.get("error") {
            let msg = e.get("message").and_then(Value::as_str).unwrap_or("error");
            return Err(format!("{method}: {msg}"));
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| format!("{method}: no result"))
    }
}

/// What one step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The node was at the upstream head; only the forkchoice was sent.
    Idle { head: u64 },
    /// Blocks `from..=to` were sent; `more` when the upstream head is further on.
    Followed { from: u64, to: u64, more: bool },
}

/// The follower: upstream reads, Engine API writes.
pub struct Follower<U: Endpoint, E: Endpoint> {
    pub up: U,
    pub engine: E,
    pub batch: u64,
}

fn hex_n(n: u64) -> String {
    format!("{n:#x}")
}

fn block_ref(e: &dyn Endpoint, tag: &str) -> Result<Option<(u64, B256)>, String> {
    let v = e.call("eth_getBlockByNumber", json!([tag, false]))?;
    if v.is_null() {
        return Ok(None);
    }
    let n = v
        .get("number")
        .and_then(Value::as_str)
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .ok_or_else(|| format!("block {tag}: no number"))?;
    let h = v
        .get("hash")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<B256>().ok())
        .ok_or_else(|| format!("block {tag}: no hash"))?;
    Ok(Some((n, h)))
}

fn hash_at(e: &dyn Endpoint, n: u64) -> Result<Option<B256>, String> {
    Ok(block_ref(e, &hex_n(n))?.map(|(_, h)| h))
}

/// The hash of the header inside a block's RLP `[header, transactions, ...]`.
pub fn header_hash(raw: &[u8]) -> Result<B256, String> {
    let mut b = raw;
    let outer = alloy_rlp::Header::decode(&mut b).map_err(|e| e.to_string())?;
    if !outer.list {
        return Err("block RLP is not a list".into());
    }
    let start = b;
    let inner = alloy_rlp::Header::decode(&mut b).map_err(|e| e.to_string())?;
    let len = (start.len() - b.len()).saturating_add(inner.payload_length);
    let h = start.get(..len).ok_or("short block RLP")?;
    Ok(keccak256(h))
}

fn status_of(v: &Value) -> &str {
    v.get("status").and_then(Value::as_str).unwrap_or("")
}

impl<U: Endpoint, E: Endpoint> Follower<U, E> {
    pub fn new(up: U, engine: E) -> Self {
        Self {
            up,
            engine,
            batch: BATCH,
        }
    }

    /// One step: send what the node is missing, then the forkchoice.
    pub fn step(&mut self) -> Result<Step, String> {
        let (up_n, _) = block_ref(&self.up, "latest")?.ok_or("upstream has no head")?;
        let (local_n, local_hash) = block_ref(&self.engine, "latest")?.ok_or("node has no head")?;
        // where the two chains agree
        let mut base = local_n.min(up_n);
        while base > 0 {
            let l = hash_at(&self.engine, base)?;
            if l.is_some() && l == hash_at(&self.up, base)? {
                break;
            }
            if local_n.saturating_sub(base) >= MAX_REORG {
                return Err(format!(
                    "upstream and node differ for more than {MAX_REORG} blocks below {local_n}"
                ));
            }
            base -= 1;
        }
        let to = up_n.min(base.saturating_add(self.batch));
        let mut head = if base == local_n {
            local_hash
        } else {
            hash_at(&self.engine, base)?.ok_or("node lost its base block")?
        };
        let mut sent = base;
        for n in base + 1..=to {
            let raw = self.up.call("debug_getRawBlock", json!([hex_n(n)]))?;
            let raw_s = raw.as_str().ok_or("debug_getRawBlock: not hex")?;
            let bytes = alloy_primitives::hex::decode(raw_s)
                .map_err(|e| format!("debug_getRawBlock {n}: {e}"))?;
            let hash = header_hash(&bytes).map_err(|e| format!("block {n}: {e}"))?;
            let st = self.engine.call("reth_newPayload", json!([raw_s]))?;
            match status_of(&st) {
                "VALID" | "ACCEPTED" => {}
                "SYNCING" => break,
                other => {
                    let why = st
                        .get("validationError")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    return Err(format!("block {n} {hash}: {other} {why}"));
                }
            }
            head = hash;
            sent = n;
        }
        let head_n = sent;
        let tag = |t: &str| -> B256 {
            match block_ref(&self.up, t) {
                Ok(Some((n, h))) if n <= head_n => h,
                _ => B256::ZERO,
            }
        };
        let (safe, finalized) = (tag("safe"), tag("finalized"));
        let fc = self.engine.call(
            "reth_forkchoiceUpdated",
            json!([{
                "headBlockHash": head,
                "safeBlockHash": safe,
                "finalizedBlockHash": finalized,
            }]),
        )?;
        let st = fc.get("payloadStatus").map_or("", status_of);
        if st == "INVALID" {
            return Err(format!("forkchoice {head}: INVALID"));
        }
        Ok(if sent > base {
            Step::Followed {
                from: base + 1,
                to: sent,
                more: sent < up_n,
            }
        } else {
            Step::Idle { head: local_n }
        })
    }
}

/// Start the follower thread against this node's authrpc at `engine`.
pub fn spawn(url: &str, engine: SocketAddr, jwt: [u8; 32]) -> Result<(), String> {
    let up = Http::new(url, None).map_err(|e| format!("--debug.rpc-consensus-url: {e}"))?;
    if up.plaintext_remote() {
        tracing::warn!(target: "xone::rpc_follow", "--debug.rpc-consensus-url is plain HTTP to a remote host");
    }
    let host = if engine.ip().is_unspecified() {
        SocketAddr::from(([127, 0, 0, 1], engine.port()))
    } else {
        engine
    };
    let eng = Http::new(&format!("http://{host}"), Some(jwt))?;
    let mut f = Follower::new(up, eng);
    std::thread::Builder::new()
        .name("xone-rpc-follow".into())
        .spawn(move || loop {
            match f.step() {
                Ok(Step::Followed { from, to, more }) => {
                    tracing::info!(target: "xone::rpc_follow", from, to, "followed upstream blocks");
                    if more {
                        continue;
                    }
                }
                Ok(Step::Idle { .. }) => {}
                Err(e) => tracing::warn!(target: "xone::rpc_follow", error = %e, "upstream follow step failed"),
            }
            std::thread::sleep(INTERVAL);
        })
        .map_err(|e| e.to_string())?;
    eprintln!(
        "debug: following the head of a trusted RPC endpoint (no consensus client; for tests only)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rlp::Encodable;

    fn block(parent: B256, n: u64) -> Vec<u8> {
        let mut header = Vec::new();
        alloy_rlp::encode_list::<_, dyn Encodable>(&[&parent as &dyn Encodable, &n], &mut header);
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: header.len() + 2,
        }
        .encode(&mut out);
        out.extend_from_slice(&header);
        out.extend_from_slice(&[0xc0, 0xc0]);
        out
    }

    #[test]
    fn header_hash_is_the_hash_of_the_first_item() {
        let raw = block(B256::repeat_byte(1), 5);
        let mut header = Vec::new();
        alloy_rlp::encode_list::<_, dyn Encodable>(
            &[&B256::repeat_byte(1) as &dyn Encodable, &5u64],
            &mut header,
        );
        assert_eq!(header_hash(&raw).unwrap(), keccak256(&header));
        assert!(header_hash(&[0x80]).is_err());
        assert!(header_hash(&raw[..10]).is_err());
    }

    #[test]
    fn plaintext_remote_is_flagged() {
        assert!(Http::new("http://10.0.0.1:8545", None)
            .unwrap()
            .plaintext_remote());
        assert!(!Http::new("http://127.0.0.1:8545", None)
            .unwrap()
            .plaintext_remote());
        assert!(!Http::new("https://rpc.example", None)
            .unwrap()
            .plaintext_remote());
        assert!(Http::new("http://user:pw@host", None).is_err());
    }
}
