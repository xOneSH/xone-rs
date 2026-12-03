//! Local block explorer for a `--dev` network.
//!
//! `--dev.explorer` serves a loopback UI that talks to the node's HTTP RPC
//! through a same-origin `/rpc` proxy. Restarting the explorer does not touch
//! the datadir or the chain. Unsupported Otterscan methods are listed at
//! `/capabilities`.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::lifecycle::{Service, ServiceError};

/// Otterscan methods this node serves (see `xone_rpc::ots`).
const OTS_SUPPORTED: &[&str] = &[
    "ots_getApiLevel",
    "ots_hasCode",
    "ots_getBlockDetails",
    "ots_getBlockDetailsByHash",
    "ots_getBlockTransactions",
    "ots_getInternalOperations",
    "ots_getTransactionError",
    "ots_traceTransaction",
    "ots_getTransactionBySenderAndNonce",
    "ots_getContractCreator",
    "ots_searchTransactionsBefore",
    "ots_searchTransactionsAfter",
];

/// Common Otterscan methods this node does not serve: the UI must treat them as missing.
pub struct Explorer {
    addr: String,
    port: u16,
    rpc_hint: String,
    rpc: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl Explorer {
    pub fn new(addr: String, port: u16, rpc_hint: String) -> Self {
        Self {
            addr,
            port,
            rpc_hint,
            rpc: Arc::new(Mutex::new(None)),
            stop: Arc::default(),
            th: None,
        }
    }
}

impl Service for Explorer {
    fn name(&self) -> &str {
        "explorer"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let l = TcpListener::bind((self.addr.as_str(), self.port))
            .map_err(|e| ServiceError(format!("explorer bind {}:{}: {e}", self.addr, self.port)))?;
        l.set_nonblocking(true)
            .map_err(|e| ServiceError(e.to_string()))?;
        let bound = l.local_addr().map_err(|e| ServiceError(e.to_string()))?;
        crate::endpoints::record("explorer", bound);
        eprintln!("explorer: listening on http://{bound}/");

        let rpc = resolve_rpc(&self.rpc_hint);
        *self.rpc.lock().unwrap_or_else(|p| p.into_inner()) = Some(rpc.clone());
        let stop = self.stop.clone();
        let rpc_slot = self.rpc.clone();
        let slots = crate::endpoints::ConnSlots::new(16);
        let th = thread::Builder::new()
            .name("explorer".into())
            .spawn(move || loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                match l.accept() {
                    Ok((s, _)) => {
                        // over the cap the stream is dropped, which closes it
                        let Some(slot) = slots.take() else { continue };
                        let rpc = rpc_slot
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .clone()
                            .unwrap_or_default();
                        let _ =
                            thread::Builder::new()
                                .name("explorer-conn".into())
                                .spawn(move || {
                                    let _slot = slot;
                                    serve_one(s, &rpc);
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

fn serve_one(mut s: TcpStream, rpc: &str) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
    let Some(req) = read_request(&mut s, 2 * 1024 * 1024) else {
        return;
    };
    // DNS rebinding: only a local Host header is served
    if !crate::endpoints::host_header_is_local(&req.head) {
        reply(&mut s, "403 Forbidden", "text/plain", "invalid host\n");
        return;
    }
    let (method, path, body) = (req.method, req.path, req.body);
    if method == "POST" && !crate::endpoints::content_type_is_json(&req.head) {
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
        ("GET", "/capabilities") => reply(
            &mut s,
            "200 OK",
            "application/json",
            &capabilities().to_string(),
        ),
        ("POST", "/rpc") => match rpc_allowed(&req.head, &body) {
            Ok(()) => proxy(&mut s, rpc, &body),
            Err(e) => reply(&mut s, "403 Forbidden", "text/plain", &format!("{e}\n")),
        },
        _ => reply(&mut s, "404 Not Found", "text/plain", "not found\n"),
    }
}

/// The read-only methods the page calls; Otterscan reads ([`OTS_SUPPORTED`]) pass too.
const PAGE_METHODS: &[&str] = &[
    "eth_blockNumber",
    "eth_getBlockByHash",
    "eth_getBlockByNumber",
    "eth_getTransactionByHash",
    "eth_getTransactionReceipt",
];

/// `/rpc` takes a same-origin (or no) `Origin` and one call of a read-only method, so the
/// proxy never forwards a state-changing or admin method of the node behind it.
fn rpc_allowed(head: &str, body: &[u8]) -> Result<(), String> {
    if crate::endpoints::origin_is_foreign(head) {
        return Err("cross-origin request refused".into());
    }
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "bad json")?;
    let m = v
        .as_object()
        .ok_or("batch calls are refused")?
        .get("method")
        .and_then(|m| m.as_str())
        .ok_or("no method")?;
    if PAGE_METHODS.contains(&m) || OTS_SUPPORTED.contains(&m) {
        Ok(())
    } else {
        Err(format!("method {m} is not allowed on the explorer"))
    }
}

fn capabilities() -> serde_json::Value {
    serde_json::json!({
        "supportedOtterscan": OTS_SUPPORTED,
        "unsupportedOtterscan": [
            "ots_searchTransactionsBeforePage",
            "ots_getAllOperations",
            "ots_getContractCreatorBatch"
        ],
        "note": "A method not in supportedOtterscan is treated as missing. Restarting this UI does not reset the chain."
    })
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

const PAGE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>xone explorer</title>
<style>
body{font:14px/1.4 system-ui,sans-serif;margin:1.5rem;max-width:960px}
input{padding:.3rem .5rem;min-width:28rem}
button{padding:.3rem .7rem}
pre{background:#111;color:#eee;padding:1rem;overflow:auto}
.err{color:#a00}
.note{color:#555}
</style>
</head>
<body>
<h1>xone local explorer</h1>
<p class="note">This UI is for a <code>--dev</code> node. Restarting it does not reset the chain.
Transfers show their receipt and logs. <a href="/capabilities">Indexing capabilities</a>.</p>
<p>Head: <span id="head">…</span></p>
<form id="q"><input id="id" placeholder="block number, block hash, or tx hash"/><button>Lookup</button></form>
<pre id="out"></pre>
<script>
const out=document.getElementById('out');
async function rpc(method,params){
  const r=await fetch('/rpc',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
  const j=await r.json();
  if(j.error) throw new Error(j.error.message||JSON.stringify(j.error));
  return j.result;
}
async function head(){
  try{
    const n=await rpc('eth_blockNumber',[]);
    document.getElementById('head').textContent=n+' ('+parseInt(n,16)+')';
  }catch(e){document.getElementById('head').textContent=e.message}
}
async function lookup(id){
  out.textContent='…';
  try{
    let block=null, tx=null, receipt=null;
    if(/^0x[0-9a-fA-F]{64}$/.test(id)){
      tx=await rpc('eth_getTransactionByHash',[id]);
      if(tx){receipt=await rpc('eth_getTransactionReceipt',[id]);}
      else{block=await rpc('eth_getBlockByHash',[id,true]);}
    }else{
      const n=id.startsWith('0x')?id:'0x'+Number(id).toString(16);
      block=await rpc('eth_getBlockByNumber',[n,true]);
    }
    out.textContent=JSON.stringify({block,transaction:tx,receipt,logs:receipt&&receipt.logs},null,2);
  }catch(e){out.className='err';out.textContent=e.message}
}
document.getElementById('q').onsubmit=e=>{e.preventDefault();lookup(document.getElementById('id').value.trim());};
head();setInterval(head,2000);
</script>
</body></html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_rpc_hint_beats_a_stale_registry_entry() {
        crate::endpoints::record("http", "127.0.0.1:1");
        assert_eq!(resolve_rpc("127.0.0.1:12345"), "127.0.0.1:12345");
        assert_ne!(resolve_rpc("127.0.0.1:0"), "127.0.0.1:0");
    }

    #[test]
    fn capabilities_mark_unsupported_explicitly() {
        let v = capabilities();
        let sup = v["supportedOtterscan"].as_array().unwrap();
        assert!(sup.iter().any(|x| x == "ots_getBlockTransactions"));
        let uns = v["unsupportedOtterscan"].as_array().unwrap();
        assert!(!uns.is_empty());
        for s in uns {
            assert!(!OTS_SUPPORTED.contains(&s.as_str().unwrap()));
        }
    }

    /// a foreign Host or Origin, a non-JSON POST or a method the page does not read never
    /// reaches the RPC proxy.
    #[test]
    fn rpc_proxy_refuses_foreign_host_origin_simple_content_type_and_writes() {
        let ask = |req: &str| {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = l.local_addr().unwrap();
            let th = thread::spawn(move || serve_one(l.accept().unwrap().0, ""));
            let mut c = TcpStream::connect(at).unwrap();
            c.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = c.read_to_string(&mut out);
            th.join().unwrap();
            out
        };
        let call = |m: &str, extra: &str| {
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{m}","params":[]}}"#);
            format!(
                "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let post = |host: &str, ct: &str| {
            call("eth_blockNumber", "")
                .replace("127.0.0.1:3000", host)
                .replace("application/json", ct)
        };
        assert!(ask(&post("evil.example", "application/json")).starts_with("HTTP/1.1 403"));
        assert!(ask(&post("127.0.0.1:3000", "text/plain")).starts_with("HTTP/1.1 415"));
        // a method the page does not read, a batch and a foreign Origin never reach the node
        for m in [
            "anvil_reset",
            "eth_sendTransaction",
            "admin_addPeer",
            "debug_setHead",
        ] {
            assert!(ask(&call(m, "")).starts_with("HTTP/1.1 403"), "{m}");
        }
        let batch = call("eth_blockNumber", "").replace(r#"{"jsonrpc""#, r#"[{"jsonrpc""#);
        assert!(ask(&batch).starts_with("HTTP/1.1 403"));
        let foreign = call("eth_blockNumber", "Origin: http://attacker.example\r\n");
        assert!(ask(&foreign).starts_with("HTTP/1.1 403"));
        // passes every check; the proxy then answers that no RPC is bound
        assert!(ask(&call("eth_blockNumber", "")).starts_with("HTTP/1.1 502"));
        let same = call("ots_getApiLevel", "Origin: http://127.0.0.1:3000\r\n");
        assert!(ask(&same).starts_with("HTTP/1.1 502"));
        assert!(ask("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n").starts_with("HTTP/1.1 403"));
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

    #[test]
    fn page_mentions_receipts_and_no_reset() {
        assert!(PAGE.contains("receipt and logs") || PAGE.contains("receipt"));
        assert!(PAGE.contains("does not reset the chain"));
    }
}
