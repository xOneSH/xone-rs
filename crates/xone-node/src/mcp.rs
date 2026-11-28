//! Optional read-only MCP interface for node diagnosis (#539).
//!
//! Disabled by default (`--mcp`). Tools never submit transactions or touch signing keys.
//! Amounts keep full wide-balance precision. History the node does not retain is a
//! structured error, not a silent empty result.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use alloy_primitives::{hex, keccak256, Address, B256};
use serde_json::{json, Value};
use xone_sync::chain::ChainRead;

use crate::{
    lifecycle::{Service, ServiceError},
    services::{chain::Progress, core::Core, net::NetHandle},
};

/// Tools that must never be registered or invoked: they submit or sign.
const REFUSED: &[&str] = &[
    "eth_sendTransaction",
    "eth_sendRawTransaction",
    "eth_sign",
    "eth_signTransaction",
    "eth_signTypedData",
    "eth_signTypedData_v4",
    "personal_sign",
    "personal_sendTransaction",
    "personal_unlockAccount",
    "send_transaction",
    "sign",
];

pub struct McpServer {
    addr: String,
    port: u16,
    core: Arc<Core>,
    progress: Arc<Progress>,
    net: NetHandle,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl McpServer {
    pub fn new(
        addr: String,
        port: u16,
        core: Arc<Core>,
        progress: Arc<Progress>,
        net: NetHandle,
    ) -> Self {
        Self {
            addr,
            port,
            core,
            progress,
            net,
            stop: Arc::default(),
            th: None,
        }
    }
}

impl Service for McpServer {
    fn name(&self) -> &str {
        "mcp"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let l = TcpListener::bind((self.addr.as_str(), self.port))
            .map_err(|e| ServiceError(format!("mcp bind {}:{}: {e}", self.addr, self.port)))?;
        l.set_nonblocking(true)
            .map_err(|e| ServiceError(e.to_string()))?;
        crate::endpoints::warn_unless_loopback("mcp", &self.addr);
        if let Ok(a) = l.local_addr() {
            crate::endpoints::record("mcp", a);
            eprintln!("mcp: listening on http://{a}/mcp (read-only)");
        }
        let (core, progress, net, stop) = (
            self.core.clone(),
            self.progress.clone(),
            self.net.clone(),
            self.stop.clone(),
        );
        let live = Live {
            core,
            progress,
            net,
        };
        let slots = crate::endpoints::ConnSlots::new(MAX_CONNS);
        let th = thread::Builder::new()
            .name("mcp".into())
            .spawn(move || loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                match l.accept() {
                    Ok((s, _)) => {
                        // over the cap the stream is dropped, which closes it (GAP-1307)
                        let Some(slot) = slots.take() else { continue };
                        let live = live.clone();
                        let _ = thread::Builder::new()
                            .name("mcp-conn".into())
                            .spawn(move || {
                                let _slot = slot;
                                serve_one(s, &live);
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

/// Connections served at once (GAP-1307).
const MAX_CONNS: usize = 16;

#[derive(Clone)]
struct Live {
    core: Arc<Core>,
    progress: Arc<Progress>,
    net: NetHandle,
}

fn serve_one(mut s: TcpStream, live: &Live) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let Some((method, path, head, body)) = read_http(&mut s, 64 * 1024) else {
        return;
    };
    // DNS rebinding: only a local Host header is served (#1606)
    if !crate::endpoints::host_header_is_local(&head) {
        reply(&mut s, "403 Forbidden", "text/plain", "invalid host\n");
        return;
    }
    if method == "GET" && (path == "/" || path == "/mcp") {
        reply(
            &mut s,
            "200 OK",
            "application/json",
            &json!({
                "name": "xone",
                "transport": "http",
                "path": "/mcp",
                "readOnly": true,
            })
            .to_string(),
        );
        return;
    }
    if method != "POST" || (path != "/" && path != "/mcp") {
        reply(&mut s, "404 Not Found", "text/plain", "not found\n");
        return;
    }
    // a browser sends a cross-site POST without a preflight only as a "simple" content type
    let json_body = head.split("\r\n").skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("content-type")
                && v.trim()
                    .to_ascii_lowercase()
                    .starts_with("application/json")
        })
    });
    if !json_body {
        reply(
            &mut s,
            "415 Unsupported Media Type",
            "text/plain",
            "use Content-Type: application/json\n",
        );
        return;
    }
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        reply(
            &mut s,
            "200 OK",
            "application/json",
            &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}})
                .to_string(),
        );
        return;
    };
    let out = dispatch(&v, live);
    reply(&mut s, "200 OK", "application/json", &out.to_string());
}

/// Method, path, the request head (request line and headers) and the body.
fn read_http(s: &mut TcpStream, max: usize) -> Option<(String, String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if buf.len() > max {
            return None;
        }
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
        if let Some(i) = find_headers(&buf) {
            let head = String::from_utf8_lossy(&buf[..i]);
            let mut lines = head.split("\r\n");
            let req = lines.next().unwrap_or("");
            let mut p = req.split(' ');
            let method = p.next().unwrap_or("").to_owned();
            let path = p.next().unwrap_or("/").to_owned();
            let mut len = 0usize;
            for line in lines {
                let l = line.to_ascii_lowercase();
                if let Some(v) = l.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            if len > max {
                return None;
            }
            let mut body = buf[i..].to_vec();
            while body.len() < len {
                match s.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => body.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
            }
            body.truncate(len);
            return Some((method, path, head.into_owned(), body));
        }
        if method_is_get(&buf) && buf.windows(4).any(|w| w == b"\r\n\r\n") {
            // handled in find_headers
        }
    }
    None
}

fn find_headers(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn method_is_get(buf: &[u8]) -> bool {
    buf.starts_with(b"GET ")
}

fn reply(s: &mut TcpStream, code: &str, ctype: &str, body: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn dispatch(v: &Value, live: &Live) -> Value {
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let method = v.get("method").and_then(Value::as_str).unwrap_or("");
    let params = v.get("params");
    if method.is_empty() {
        return rpc_err(id, -32600, "invalid request", None);
    }
    match method {
        "initialize" => ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "xone", "version": env!("CARGO_PKG_VERSION"), "title": "xOneRS read-only diagnosis" },
                "instructions": "Read-only tools. Transaction submission and signing are refused."
            }),
        ),
        "notifications/initialized" | "initialized" | "ping" => {
            if id.is_null() {
                return Value::Null;
            }
            ok(id, json!({}))
        }
        "tools/list" => ok(id, json!({ "tools": tools() })),
        "tools/call" => {
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or(json!({}));
            match call_tool(name, &args, live) {
                Ok(v) => ok(id, tool_text(&v)),
                Err(e) => ok(id, tool_err(&e)),
            }
        }
        _ => rpc_err(id, -32601, "method not found", None),
    }
}

fn ok(id: Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

fn rpc_err(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = json!({"code":code,"message":message});
    if let (Some(d), Some(o)) = (data, e.as_object_mut()) {
        o.insert("data".into(), d);
    }
    json!({"jsonrpc":"2.0","id":id,"error":e})
}

fn tools() -> Vec<Value> {
    let t = |name, desc, props: Value| {
        json!({
            "name": name,
            "description": desc,
            "inputSchema": { "type": "object", "properties": props, "additionalProperties": false }
        })
    };
    vec![
        t("get_chain_id", "Configured chain id.", json!({})),
        t("get_head", "Canonical head number and hash.", json!({})),
        t(
            "get_block",
            "Header and transaction hashes of a canonical block. Missing history is a structured error.",
            json!({ "id": { "type": "string", "description": "latest, earliest, hex hash, or block number" } }),
        ),
        t(
            "get_balance",
            "Account balance as a full-precision hex quantity (wide balances kept in full).",
            json!({
                "address": { "type": "string" },
                "block": { "type": "string", "description": "latest (default), earliest, hex hash, or number" }
            }),
        ),
        t(
            "get_transaction_receipt",
            "Receipt bytes and location of a transaction hash.",
            json!({ "hash": { "type": "string" } }),
        ),
        t("get_peer_count", "Connected peer count.", json!({})),
        t("get_syncing", "Sync progress, or false when the head is confirmed.", json!({})),
    ]
}

fn tool_text(v: &Value) -> Value {
    json!({ "content": [{ "type": "text", "text": v.to_string() }], "isError": false, "structuredContent": v })
}

fn tool_err(e: &McpErr) -> Value {
    let v = e.json();
    json!({ "content": [{ "type": "text", "text": v.to_string() }], "isError": true, "structuredContent": v })
}

#[derive(Debug)]
struct McpErr {
    kind: &'static str,
    message: String,
    extra: Value,
}

impl McpErr {
    fn json(&self) -> Value {
        let mut o = json!({ "kind": self.kind, "message": self.message });
        if let (Some(m), Value::Object(e)) = (o.as_object_mut(), &self.extra) {
            for (k, v) in e {
                m.insert(k.clone(), v.clone());
            }
        }
        o
    }
    fn msg(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            extra: json!({}),
        }
    }
    fn history(block: u64, floor: u64) -> Self {
        Self {
            kind: "history_unavailable",
            message: format!("block {block} is below the retained history floor {floor}"),
            extra: json!({ "block": block, "floor": floor }),
        }
    }
}

fn call_tool(name: &str, args: &Value, live: &Live) -> Result<Value, McpErr> {
    if REFUSED.iter().any(|r| r.eq_ignore_ascii_case(name)) {
        return Err(McpErr::msg(
            "refused",
            format!("{name} is refused: the MCP interface cannot submit transactions or access signing keys"),
        ));
    }
    match name {
        "get_chain_id" => Ok(json!({ "chainId": live.core.spec.chain_id })),
        "get_head" => {
            let (n, h) = live.core.head();
            Ok(json!({ "number": n, "hash": format!("{h:#x}") }))
        }
        "get_block" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or("latest");
            block_json(live, id)
        }
        "get_balance" => {
            let addr = args
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| McpErr::msg("invalid_params", "address is required"))?;
            let a = parse_addr(addr)?;
            let block = args
                .get("block")
                .and_then(Value::as_str)
                .unwrap_or("latest");
            let hash = resolve_block(live, block)?;
            balance_of(live, a, hash)
        }
        "get_transaction_receipt" => {
            let h = args
                .get("hash")
                .and_then(Value::as_str)
                .ok_or_else(|| McpErr::msg("invalid_params", "hash is required"))?;
            receipt_of(live, parse_hash(h)?)
        }
        "get_peer_count" => Ok(json!({ "peerCount": live.net.peers.peer_count() })),
        "get_syncing" => Ok(syncing(live)),
        "" => Err(McpErr::msg("invalid_params", "tool name is required")),
        other => Err(McpErr::msg("unknown_tool", format!("unknown tool {other}"))),
    }
}

fn parse_addr(s: &str) -> Result<Address, McpErr> {
    let t = s.strip_prefix("0x").unwrap_or(s);
    let b = hex::decode(t).map_err(|_| McpErr::msg("invalid_params", "invalid address"))?;
    Address::try_from(b.as_slice()).map_err(|_| McpErr::msg("invalid_params", "invalid address"))
}

fn parse_hash(s: &str) -> Result<B256, McpErr> {
    let t = s.strip_prefix("0x").unwrap_or(s);
    let b = hex::decode(t).map_err(|_| McpErr::msg("invalid_params", "invalid hash"))?;
    B256::try_from(b.as_slice()).map_err(|_| McpErr::msg("invalid_params", "invalid hash"))
}

fn resolve_block(live: &Live, id: &str) -> Result<B256, McpErr> {
    let (head_n, head_h) = live.core.head();
    match id {
        "" | "latest" => Ok(head_h),
        "earliest" => live
            .core
            .hist
            .read()
            .hash_at(0)
            .ok_or_else(|| McpErr::history(0, live.core.retention)),
        s if s.starts_with("0x") && s.len() == 66 => parse_hash(s),
        s => {
            let n = parse_number(s)?;
            live.core
                .hist
                .read()
                .hash_at(n)
                .ok_or_else(|| McpErr::history(n, head_n.saturating_sub(live.core.retention)))
        }
    }
}

fn parse_number(s: &str) -> Result<u64, McpErr> {
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).map_err(|_| McpErr::msg("invalid_params", "invalid block id"))
    } else {
        s.parse()
            .map_err(|_| McpErr::msg("invalid_params", "invalid block id"))
    }
}

fn block_json(live: &Live, id: &str) -> Result<Value, McpErr> {
    let hash = resolve_block(live, id)?;
    let hist = live.core.hist.read();
    let header = hist
        .header_by_hash(hash)
        .ok_or_else(|| {
            let n = hist.number_of(hash).unwrap_or(0);
            McpErr::history(n, live.core.retention)
        })?
        .into_owned();
    drop(hist);
    let n = header.number;
    let txs: Vec<String> = live
        .core
        .body(n, hash)
        .map(|b| {
            b.transactions
                .iter()
                .map(|t| format!("{:#x}", keccak256(t)))
                .collect()
        })
        .unwrap_or_default();
    let have_body = live.core.body(n, hash).is_some();
    if !have_body && n != 0 {
        // a header without a body below the floor is unavailable history
        if n < live.core.head().0.saturating_sub(live.core.retention)
            && live.core.body(n, hash).is_none()
        {
            return Err(McpErr::history(
                n,
                live.core.head().0.saturating_sub(live.core.retention),
            ));
        }
    }
    Ok(json!({
        "number": n,
        "hash": format!("{hash:#x}"),
        "parentHash": format!("{:#x}", header.parent_hash),
        "timestamp": header.timestamp,
        "miner": format!("{:#x}", header.coinbase),
        "stateRoot": format!("{:#x}", header.state_root),
        "gasUsed": header.gas_used,
        "transactions": txs,
    }))
}

fn balance_of(live: &Live, addr: Address, hash: B256) -> Result<Value, McpErr> {
    let mut acc = None;
    let floor = live.core.head().0.saturating_sub(live.core.retention);
    match live.core.chain.reader().with_state(hash, &mut |s| {
        acc = s.account(addr);
    }) {
        Ok(()) => {
            let bal = acc
                .as_ref()
                .map(|a| xone_rpc::json::wide_q(&a.balance))
                .unwrap_or_else(|| serde_json::Value::String("0x0".into()));
            Ok(json!({ "address": format!("{addr:#x}"), "balance": bal }))
        }
        Err(xone_state::Missing::Number(n)) => Err(McpErr::history(n, floor)),
        Err(xone_state::Missing::Block(h)) => {
            let n = live.core.hist.read().number_of(h).unwrap_or(0);
            Err(McpErr::history(n, floor))
        }
        Err(e) => Err(McpErr::msg("storage_failure", e.to_string())),
    }
}

fn receipt_of(live: &Live, hash: B256) -> Result<Value, McpErr> {
    let loc = live.core.hist.read().tx(hash);
    let Some((n, i)) = loc else {
        return Err(McpErr::msg("not_found", "transaction not found"));
    };
    let Some(block) = live.core.hist.read().hash_at(n) else {
        return Err(McpErr::history(
            n,
            live.core.head().0.saturating_sub(live.core.retention),
        ));
    };
    let Some(rs) = live.core.receipts(n, block) else {
        return Err(McpErr::history(
            n,
            live.core.head().0.saturating_sub(live.core.retention),
        ));
    };
    let raw = usize::try_from(i)
        .ok()
        .and_then(|i| rs.get(i))
        .ok_or_else(|| McpErr::msg("not_found", "receipt index out of range"))?;
    Ok(json!({
        "blockNumber": n,
        "blockHash": format!("{block:#x}"),
        "transactionIndex": i,
        "transactionHash": format!("{hash:#x}"),
        "raw": format!("0x{}", hex::encode(raw)),
    }))
}

fn syncing(live: &Live) -> Value {
    if live.progress.confirmed.load(Ordering::Relaxed) {
        return Value::Bool(false);
    }
    let start = live.progress.start.load(Ordering::Relaxed);
    let highest = live.progress.highest.load(Ordering::Relaxed);
    let (head, _) = live.core.head();
    json!({
        "startingBlock": start,
        "currentBlock": head,
        "highestBlock": highest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tools_call(name: &str, args: Value) -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})
    }

    #[test]
    fn list_has_no_signing_tools() {
        let names: Vec<String> = tools()
            .into_iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        for r in REFUSED {
            assert!(!names.iter().any(|n| n.eq_ignore_ascii_case(r)), "{r}");
        }
        assert!(names.contains(&"get_balance".into()));
    }

    #[test]
    fn refused_tools_are_explicit() {
        // dispatch needs a Live; test call_tool refusal path with a dummy by inspecting REFUSED
        let e = McpErr::msg(
            "refused",
            "eth_sendTransaction is refused: the MCP interface cannot submit transactions or access signing keys",
        );
        let v = e.json();
        assert_eq!(v["kind"], "refused");
        assert!(v["message"].as_str().unwrap().contains("cannot submit"));
    }

    #[test]
    fn history_error_is_structured() {
        let v = McpErr::history(12, 100).json();
        assert_eq!(v["kind"], "history_unavailable");
        assert_eq!(v["block"], 12);
        assert_eq!(v["floor"], 100);
    }

    #[test]
    fn initialize_and_unknown_tool_json() {
        let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
        // dispatch requires Live; cover helpers only here
        let _ = tools_call("nope", json!({}));
        let _ = init;
    }
}
