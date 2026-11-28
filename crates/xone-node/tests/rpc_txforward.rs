#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! #2333 `--rpc.txforward` end to end through the packaged entry point: a `--dev` node with its HTTP
//! server, and a stub upstream on loopback. With `--rpc.txforward.local=false` an accepted
//! transaction reaches the upstream and the upstream hash comes back, but the local pool stays empty.
//! A transaction the pool refuses never reaches the upstream. With the default (local=true) the
//! transaction is forwarded and also kept.

mod common;

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
};

use alloy_primitives::{hex, keccak256, Address, Bytes, U256};
use alloy_rlp::Encodable;
use common::{free_port, scratch};
use serde_json::{json, Value};
use xone_node::{datadir, dev, services, Config};

const STAMP: &str = "xOne/v0.0.0-test/linux-x86_64/rustc1";
const UP_HASH: &str = "0x00000000000000000000000000000000000000000000000000000000000000aa";

/// A JSON-RPC upstream on loopback: records each `params[0]`, answers with [`UP_HASH`].
fn upstream(seen: Arc<Mutex<Vec<String>>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let l = line.trim_end().to_ascii_lowercase();
                if l.is_empty() {
                    break;
                }
                if let Some(v) = l.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let req: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(req["method"], "eth_sendRawTransaction");
            seen.lock()
                .unwrap()
                .push(req["params"][0].as_str().unwrap().to_owned());
            let out = json!({"jsonrpc":"2.0","id":req["id"],"result":UP_HASH}).to_string();
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{out}",
                out.len()
            );
        }
    });
    url
}

/// The whole JSON-RPC answer (result or error).
fn ask(port: u16, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap()
}

/// A signed EIP-155 legacy transfer of 1 wei from `key`.
fn transfer(key: &[u8], nonce: u64) -> String {
    let sk = k256::ecdsa::SigningKey::from_slice(key).unwrap();
    let (price, gas, to) = (
        U256::from(1_000_000_000_000u64),
        21_000u64,
        Address::repeat_byte(0x42),
    );
    let chain = dev::CHAIN_ID;
    let fields = |out: &mut Vec<u8>, tail: &[&dyn Encodable]| {
        let head: [&dyn Encodable; 6] =
            [&nonce, &price, &gas, &to, &U256::from(1u8), &Bytes::new()];
        let len: usize = head.iter().chain(tail).map(|f| f.length()).sum();
        alloy_rlp::Header {
            list: true,
            payload_length: len,
        }
        .encode(out);
        for f in head.iter().chain(tail) {
            f.encode(out);
        }
    };
    let mut pre = Vec::new();
    fields(&mut pre, &[&chain, &0u8, &0u8]);
    let (sig, rec) = sk
        .sign_prehash_recoverable(keccak256(&pre).as_slice())
        .unwrap();
    let v = chain * 2 + 35 + u64::from(rec.to_byte());
    let b = sig.to_bytes();
    let (r, s) = (U256::from_be_slice(&b[..32]), U256::from_be_slice(&b[32..]));
    let mut raw = Vec::new();
    fields(&mut raw, &[&v, &r, &s]);
    format!("0x{}", hex::encode(raw))
}

fn start(dir: &std::path::Path, http: u16, up: &str, local: bool) -> services::Built {
    let mut cfg = Config::default();
    cfg.dev.enabled = true;
    cfg.datadir = dir.to_owned();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = http;
    cfg.http.api = vec!["eth".into()];
    cfg.ws.enabled = false;
    cfg.ipc.disabled = true;
    cfg.set("rpc.txforward", up).unwrap();
    cfg.set("rpc.txforward.local", if local { "true" } else { "false" })
        .unwrap();
    cfg.check().unwrap();
    let started = dev::prepare(&mut cfg, true).unwrap();
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build_dev(&cfg, &marker, spec, &genesis, STAMP, started.key).unwrap();
    built.node.start().unwrap();
    built
}

fn hash_of(raw: &str) -> String {
    format!("{}", keccak256(hex::decode(raw).unwrap()))
}

#[test]
fn forward_only_leaves_the_pool_empty_and_a_refused_transaction_is_not_forwarded() {
    let key = hex::decode(dev::DEV_ACCOUNT_KEY).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(seen.clone());

    // forward-only
    let dir = scratch("txforward-only");
    let http = free_port();
    let mut built = start(&dir, http, &up, false);
    let tx = transfer(&key, 0);
    let r = ask(http, "eth_sendRawTransaction", json!([tx]));
    assert_eq!(r["result"], UP_HASH, "{r}");
    assert_eq!(*seen.lock().unwrap(), vec![tx.clone()]);
    let local = ask(http, "eth_getTransactionByHash", json!([hash_of(&tx)]));
    assert!(local["result"].is_null(), "kept locally: {local}");
    // the same transaction again is still not known: nothing was kept
    let again = ask(http, "eth_sendRawTransaction", json!([tx]));
    assert_eq!(again["result"], UP_HASH, "{again}");
    // refused by the pool checks, so not forwarded: bytes that do not decode, and a sender
    // with no funds
    let n = seen.lock().unwrap().len();
    let bad = ask(http, "eth_sendRawTransaction", json!(["0x01"]));
    assert!(bad["error"].is_object(), "{bad}");
    let poor = ask(
        http,
        "eth_sendRawTransaction",
        json!([transfer(&[7u8; 32], 0)]),
    );
    assert!(
        poor["error"]["message"]
            .as_str()
            .unwrap()
            .contains("insufficient funds"),
        "{poor}"
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        n,
        "a refused transaction was forwarded"
    );
    let sync = ask(
        http,
        "eth_sendRawTransactionSync",
        json!([transfer(&key, 1)]),
    );
    assert!(
        sync["error"]["message"]
            .as_str()
            .unwrap()
            .contains("forward-only"),
        "{sync}"
    );
    assert_eq!(seen.lock().unwrap().len(), n);
    built.node.stop().unwrap();
    drop(built);
    let _ = std::fs::remove_dir_all(&dir);

    // the default: forwarded and kept
    let dir = scratch("txforward-local");
    let http = free_port();
    let mut built = start(&dir, http, &up, true);
    let tx = transfer(&key, 0);
    let r = ask(http, "eth_sendRawTransaction", json!([tx]));
    assert_eq!(r["result"], UP_HASH, "{r}");
    assert_eq!(seen.lock().unwrap().last(), Some(&tx));
    let local = ask(http, "eth_getTransactionByHash", json!([hash_of(&tx)]));
    assert_eq!(local["result"]["hash"], hash_of(&tx), "{local}");
    built.node.stop().unwrap();
    drop(built);
    let _ = std::fs::remove_dir_all(&dir);
}
