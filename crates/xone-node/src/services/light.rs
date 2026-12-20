//! Light-follow service: a bounded JSON-RPC view over a verified header and QC
//! chain. It does not produce blocks and does not claim full validation.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Encodable;
use serde_json::{json, Value};
use xone_sync::light::{refuses_production, Light, LightError};

use crate::{
    lifecycle::{Service, ServiceError},
    observe::wire::{connect, parse_target},
};

pub struct LightService {
    light: Arc<Mutex<Light>>,
    chain_id: u64,
    addr: String,
    port: u16,
    enabled: bool,
    upstream: Option<String>,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl LightService {
    pub fn new(
        datadir: &Path,
        checkpoint: B256,
        chain_id: u64,
        addr: String,
        port: u16,
        enabled: bool,
        upstream: Option<String>,
    ) -> Result<Self, String> {
        let store = datadir.join("xone");
        let light = Light::open(&store, checkpoint).map_err(|e| e.to_string())?;
        eprintln!(
            "light: following from checkpoint {checkpoint} (not full validation; production disabled)"
        );
        Ok(Self {
            light: Arc::new(Mutex::new(light)),
            chain_id,
            addr,
            port,
            enabled,
            upstream,
            stop: Arc::new(AtomicBool::new(false)),
            th: None,
        })
    }
}

fn post_json(url: &str, body: &str) -> Result<Value, LightError> {
    let t = parse_target(url, ["https", "http"], "/").map_err(LightError::Invalid)?;
    let (mut s, _) =
        connect(&t, !t.tls, Duration::from_secs(10)).map_err(|e| LightError::Io(e.to_string()))?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        t.path,
        t.authority(),
        body.len()
    );
    s.write_all(req.as_bytes())
        .and_then(|_| s.flush())
        .map_err(|e| LightError::Io(e.to_string()))?;
    let mut raw = Vec::new();
    s.take(4 * 1024 * 1024)
        .read_to_end(&mut raw)
        .map_err(|e| LightError::Io(e.to_string()))?;
    let text = String::from_utf8_lossy(&raw);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .ok_or_else(|| LightError::Invalid("malformed HTTP response from upstream".into()))?;
    serde_json::from_str(body).map_err(|e| LightError::Invalid(e.to_string()))
}

fn parse_u256_hex(v: &Value) -> Result<U256, LightError> {
    let s = v
        .as_str()
        .ok_or_else(|| LightError::Invalid("expected hex quantity".into()))?;
    U256::from_str_radix(s.trim_start_matches("0x"), 16)
        .map_err(|e| LightError::Invalid(e.to_string()))
}

fn parse_u64_hex(v: &Value) -> Result<u64, LightError> {
    let s = v
        .as_str()
        .ok_or_else(|| LightError::Invalid("expected hex u64".into()))?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16)
        .map_err(|e| LightError::Invalid(e.to_string()))
}

fn parse_b256_hex(v: &Value) -> Result<B256, LightError> {
    let s = v
        .as_str()
        .ok_or_else(|| LightError::Invalid("expected 32-byte hex".into()))?;
    s.parse::<B256>()
        .map_err(|e| LightError::Invalid(e.to_string()))
}

fn verified_account_proof(
    light: &Light,
    url: &str,
    params: &Value,
) -> Result<(U256, Value), LightError> {
    let tip = light.tip().ok_or(LightError::NoCheckpoint)?;
    let addr_str = params
        .get(0)
        .and_then(Value::as_str)
        .ok_or_else(|| LightError::Invalid("missing address parameter".into()))?;
    let addr: Address = addr_str
        .parse()
        .map_err(|_| LightError::Invalid("invalid address".into()))?;
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getProof",
        "params": [format!("{addr:#x}"), [], format!("0x{:x}", tip.number)]
    });
    let resp = post_json(url, &req.to_string())?;
    let result = resp
        .get("result")
        .cloned()
        .ok_or(LightError::MissingWitness)?;
    let nonce = parse_u64_hex(&result["nonce"])?;
    let balance = parse_u256_hex(&result["balance"])?;
    let storage_hash = parse_b256_hex(&result["storageHash"])?;
    let code_hash = parse_b256_hex(&result["codeHash"])?;
    let nodes_val = result["accountProof"]
        .as_array()
        .ok_or(LightError::MissingWitness)?;
    let mut nodes = Vec::with_capacity(nodes_val.len());
    for n in nodes_val {
        let s = n
            .as_str()
            .ok_or_else(|| LightError::Invalid("invalid proof node".into()))?;
        let bytes = hex::decode(s.trim_start_matches("0x"))
            .map_err(|e| LightError::Invalid(e.to_string()))?;
        nodes.push(Bytes::from(bytes));
    }
    let empty_trie = alloy_trie::EMPTY_ROOT_HASH;
    let empty_code = keccak256([]);
    let is_empty =
        nonce == 0 && balance.is_zero() && storage_hash == empty_trie && code_hash == empty_code;
    let encoded = if is_empty {
        None
    } else {
        let acct = alloy_trie::TrieAccount {
            nonce,
            balance,
            storage_root: storage_hash,
            code_hash,
        };
        let mut out = Vec::new();
        acct.encode(&mut out);
        Some(out)
    };
    light.verify_state_proof(tip.state_root, addr, encoded.as_deref(), &nodes)?;
    Ok((balance, result))
}

/// One JSON-RPC method. Production methods are always refused.
pub fn dispatch(
    light: &Light,
    chain_id: u64,
    method: &str,
    params: &Value,
) -> Result<Value, LightError> {
    dispatch_with(light, chain_id, method, params, None)
}

/// [`dispatch`] with an optional `--light.upstream` archive URL used to fetch and verify proofs.
pub fn dispatch_with(
    light: &Light,
    chain_id: u64,
    method: &str,
    params: &Value,
    upstream: Option<&str>,
) -> Result<Value, LightError> {
    if refuses_production(method) || method == "miner_setEtherbase" {
        return Err(LightError::ProductionForbidden);
    }
    match method {
        "eth_blockNumber" => {
            let n = light.tip().map(|c| c.number).unwrap_or(0);
            Ok(Value::String(format!("0x{n:x}")))
        }
        "eth_chainId" | "eth_protocolVersion" if method == "eth_chainId" => {
            Ok(Value::String(format!("0x{chain_id:x}")))
        }
        "eth_syncing" => Ok(Value::Bool(light.tip().is_none())),
        "eth_getBlockByHash" | "eth_getBlockByNumber" => {
            let tip = light.tip().ok_or(LightError::NoCheckpoint)?;
            Ok(json!({
                "number": format!("0x{:x}", tip.number),
                "hash": tip.hash,
                "parentHash": tip.parent_hash,
                "stateRoot": tip.state_root,
                "receiptsRoot": tip.receipt_root,
            }))
        }
        "web3_clientVersion" => Ok(Value::String("xone/light".into())),
        "eth_getBalance" => match upstream {
            Some(url) => {
                let (balance, _) = verified_account_proof(light, url, params)?;
                Ok(Value::String(format!("0x{balance:x}")))
            }
            None => Err(LightError::MissingWitness),
        },
        "eth_getProof" => match upstream {
            Some(url) => {
                let (_, proof) = verified_account_proof(light, url, params)?;
                Ok(proof)
            }
            None => Err(LightError::MissingWitness),
        },
        "eth_getCode" | "eth_getStorageAt" | "eth_getTransactionReceipt" => {
            Err(LightError::MissingWitness)
        }
        other => Err(LightError::Invalid(format!(
            "{other} is not served in light mode"
        ))),
    }
}

fn reply_err(id: &Value, err: LightError) -> Value {
    let code = match err {
        LightError::ProductionForbidden => -32000,
        LightError::MissingWitness | LightError::NoCheckpoint => -32001,
        _ => -32000,
    };
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":err.to_string()}})
}

fn handle_body(light: &Light, chain_id: u64, body: &str, upstream: Option<&str>) -> Value {
    let v: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            return json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}});
        }
    };
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = v.get("method").and_then(Value::as_str) else {
        return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":"invalid request"}});
    };
    let params = v.get("params").cloned().unwrap_or(Value::Array(vec![]));
    match dispatch_with(light, chain_id, method, &params, upstream) {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err(e) => reply_err(&id, e),
    }
}

/// Connections served at once.
const MAX_CONNS: usize = 64;
/// Whole time a client has to send its request.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

fn serve_one(mut s: TcpStream, light: &Arc<Mutex<Light>>, chain_id: u64, upstream: Option<&str>) {
    let deadline = std::time::Instant::now() + REQUEST_DEADLINE;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            return;
        }
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if buf.len() > 1_000_000 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
    let light = light.lock().unwrap_or_else(|e| e.into_inner());
    let out = handle_body(&light, chain_id, body, upstream);
    let payload = out.to_string();
    let _ = write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
}

impl Service for LightService {
    fn name(&self) -> &str {
        "light"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        if !self.enabled {
            eprintln!("light: HTTP RPC is off (start with --http to serve the bounded view)");
            return Ok(());
        }
        let l = TcpListener::bind((self.addr.as_str(), self.port))
            .map_err(|e| ServiceError(format!("light bind {}:{}: {e}", self.addr, self.port)))?;
        l.set_nonblocking(true)
            .map_err(|e| ServiceError(e.to_string()))?;
        if let Ok(a) = l.local_addr() {
            eprintln!("light: JSON-RPC on http://{a} (bounded view; not full validation)");
        }
        let stop = self.stop.clone();
        let light = self.light.clone();
        let chain_id = self.chain_id;
        let upstream = self.upstream.clone();
        let th = thread::Builder::new()
            .name("light-rpc".into())
            .spawn(move || {
                let slots = crate::endpoints::ConnSlots::new(MAX_CONNS);
                while !stop.load(Ordering::SeqCst) {
                    match l.accept() {
                        Ok((s, _)) => {
                            // over the cap the stream is dropped, which closes it
                            let Some(slot) = slots.take() else { continue };
                            let _ = s.set_nonblocking(false);
                            let (light, stop, upstream) =
                                (light.clone(), stop.clone(), upstream.clone());
                            let _ = thread::Builder::new().name("light-rpc-conn".into()).spawn(
                                move || {
                                    let _slot = slot;
                                    if stop.load(Ordering::SeqCst) {
                                        return;
                                    }
                                    serve_one(s, &light, chain_id, upstream.as_deref());
                                },
                            );
                        }
                        Err(_) => thread::sleep(Duration::from_millis(20)),
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use xone_primitives::Header;
    use xone_sync::light::LightError;

    fn tmp() -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "xone-light-svc-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("tmp");
        p
    }

    #[test]
    fn production_methods_are_refused_and_proofs_need_witnesses() {
        let dir = tmp();
        let header = Header {
            number: 5,
            gas_limit: 1,
            ..Header::default()
        };
        let ckpt = header.hash();
        let mut light = Light::open(&dir, ckpt).expect("open");
        light.install_anchor(&header, vec![]).expect("anchor");
        assert!(!light.production_allowed());
        match dispatch(&light, 51, "eth_sendTransaction", &Value::Array(vec![])) {
            Err(LightError::ProductionForbidden) => {}
            other => panic!("{other:?}"),
        }
        match dispatch(&light, 51, "miner_start", &Value::Null) {
            Err(LightError::ProductionForbidden) => {}
            other => panic!("{other:?}"),
        }
        match dispatch(&light, 51, "eth_getBalance", &Value::Array(vec![])) {
            Err(LightError::MissingWitness) => {}
            other => panic!("{other:?}"),
        }
        let n = dispatch(&light, 51, "eth_blockNumber", &Value::Null).expect("n");
        assert_eq!(n, Value::String("0x5".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upstream_proof_verifies_valid_balance_and_rejects_forged_proof() {
        use alloy_trie::{HashBuilder, Nibbles};

        let dir = tmp();
        let addr = Address::repeat_byte(0x11);
        let acct = alloy_trie::TrieAccount {
            nonce: 1,
            balance: U256::from(42u64),
            storage_root: alloy_trie::EMPTY_ROOT_HASH,
            code_hash: keccak256([]),
        };
        let mut acct_rlp = Vec::new();
        acct.encode(&mut acct_rlp);

        let retainer =
            alloy_trie::proof::ProofRetainer::new(vec![Nibbles::unpack(keccak256(addr))]);
        let mut hb = HashBuilder::default().with_proof_retainer(retainer);
        hb.add_leaf(Nibbles::unpack(keccak256(addr)), &acct_rlp);
        let state_root = hb.root();
        let nodes = hb.take_proof_nodes();
        let proof_hex: Vec<String> = nodes
            .values()
            .map(|b| format!("0x{}", hex::encode(b)))
            .collect();

        let header = Header {
            number: 5,
            gas_limit: 1,
            state_root,
            ..Header::default()
        };
        let ckpt = header.hash();
        let mut light = Light::open(&dir, ckpt).expect("open");
        light.install_anchor(&header, vec![]).expect("anchor");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let proof_clone = proof_hex.clone();
        let srv = thread::spawn(move || {
            for (idx, stream) in listener.incoming().take(2).enumerate() {
                let mut s = stream.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let bal = if idx == 0 { "0x2a" } else { "0x999" };
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "nonce": "0x1",
                        "balance": bal,
                        "storageHash": format!("{:#x}", alloy_trie::EMPTY_ROOT_HASH),
                        "codeHash": format!("{:#x}", keccak256([])),
                        "accountProof": proof_clone,
                    }
                })
                .to_string();
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });

        let params = json!([format!("{addr:#x}"), "latest"]);
        let ok = dispatch_with(&light, 51, "eth_getBalance", &params, Some(&upstream)).unwrap();
        assert_eq!(ok, Value::String("0x2a".into()));

        // Tampered balance (0x999) against the valid proof must be refused.
        let forged = dispatch_with(&light, 51, "eth_getBalance", &params, Some(&upstream));
        assert_eq!(forged, Err(LightError::InvalidStateProof));

        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
