#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--debug.rpc-consensus-url` (#2311) against a local devnode on loopback: an upstream stub serves
//! a recorded block stream over JSON-RPC, and an engine stub checks the JWT on every call and keeps
//! the head that the forkchoice names. The follower takes the engine to the upstream head over
//! 100 blocks, follows a 3-block reorg, and stops at a block the engine calls INVALID.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
};

use alloy_primitives::{hex, keccak256, B256};
use alloy_rlp::Encodable;
use serde_json::{json, Value};
use xone_node::rpc_follow::{Follower, Http, Step};

const SECRET: [u8; 32] = [7; 32];

fn raw_block(parent: B256, n: u64, salt: u8) -> (B256, Vec<u8>) {
    let mut header = Vec::new();
    alloy_rlp::encode_list::<_, dyn Encodable>(
        &[&parent as &dyn Encodable, &n, &salt],
        &mut header,
    );
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: header.len() + 2,
    }
    .encode(&mut out);
    out.extend_from_slice(&header);
    out.extend_from_slice(&[0xc0, 0xc0]);
    (keccak256(&header), out)
}

fn decode(raw: &[u8]) -> (B256, B256, u64) {
    let mut b = raw;
    alloy_rlp::Header::decode(&mut b).unwrap();
    let start = b;
    let h = alloy_rlp::Header::decode(&mut b).unwrap();
    let len = start.len() - b.len() + h.payload_length;
    let hash = keccak256(&start[..len]);
    let parent: B256 = alloy_rlp::Decodable::decode(&mut b).unwrap();
    let n: u64 = alloy_rlp::Decodable::decode(&mut b).unwrap();
    (hash, parent, n)
}

/// A chain from a genesis, with an optional fork of the last blocks.
fn chain(genesis: B256, len: u64, fork_from: Option<u64>) -> Vec<(B256, Vec<u8>)> {
    let mut out = vec![(genesis, vec![])];
    for n in 1..=len {
        let salt = u8::from(fork_from.is_some_and(|f| n >= f));
        out.push(raw_block(out[(n - 1) as usize].0, n, salt));
    }
    out
}

#[derive(Default)]
struct Engine {
    blocks: HashMap<B256, (B256, u64)>,
    head: B256,
    safe: B256,
    finalized: B256,
    invalid: Option<u64>,
    bad_auth: usize,
}

impl Engine {
    fn canonical(&self) -> HashMap<u64, B256> {
        let mut out = HashMap::new();
        let mut h = self.head;
        while let Some((parent, n)) = self.blocks.get(&h) {
            out.insert(*n, h);
            h = *parent;
        }
        out
    }
}

fn block_json(n: u64, h: B256) -> Value {
    json!({"number": format!("{n:#x}"), "hash": h})
}

fn number_param(p: &Value, canonical: &HashMap<u64, B256>) -> Option<u64> {
    match p[0].as_str()? {
        "latest" | "safe" | "finalized" => canonical.keys().max().copied(),
        s => u64::from_str_radix(s.trim_start_matches("0x"), 16).ok(),
    }
}

/// The upstream chain: (hash, block RLP) by number.
type Blocks = Arc<Mutex<Vec<(B256, Vec<u8>)>>>;

type Handler = Arc<dyn Fn(&str, &Value, Option<&str>) -> Value + Send + Sync>;

/// A JSON-RPC server on loopback; answers each connection once.
fn serve(h: Handler) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let (mut len, mut auth) = (0usize, None);
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let l = line.trim_end();
                if l.is_empty() {
                    break;
                }
                let lower = l.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if lower.starts_with("authorization: bearer ") {
                    auth = Some(l["authorization: bearer ".len()..].to_owned());
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let req: Value = serde_json::from_slice(&body).unwrap();
            let res = h(
                req["method"].as_str().unwrap(),
                &req["params"],
                auth.as_deref(),
            );
            let out = json!({"jsonrpc":"2.0","id":req["id"],"result":res}).to_string();
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{out}",
                out.len()
            );
        }
    });
    url
}

fn upstream(chain: Blocks) -> String {
    serve(Arc::new(move |m, p, _| {
        let c = chain.lock().unwrap();
        let canonical: HashMap<u64, B256> =
            c.iter().enumerate().map(|(i, b)| (i as u64, b.0)).collect();
        match m {
            "eth_getBlockByNumber" => {
                let n = number_param(p, &canonical).unwrap();
                // safe trails the head by 2, finalized by 4
                let n = match p[0].as_str().unwrap() {
                    "safe" => n.saturating_sub(2),
                    "finalized" => n.saturating_sub(4),
                    _ => n,
                };
                canonical.get(&n).map_or(Value::Null, |h| block_json(n, *h))
            }
            "debug_getRawBlock" => {
                let n = number_param(p, &canonical).unwrap() as usize;
                json!(format!("0x{}", hex::encode(&c[n].1)))
            }
            other => panic!("upstream got {other}"),
        }
    }))
}

fn engine_server(e: Arc<Mutex<Engine>>) -> String {
    serve(Arc::new(move |m, p, auth| {
        let mut e = e.lock().unwrap();
        let ok = auth.is_some_and(|t| {
            xone_rpc::policy::verify_jwt(&SECRET, t, xone_node::services::core::now())
        });
        if !ok {
            e.bad_auth += 1;
            return Value::Null;
        }
        match m {
            "eth_getBlockByNumber" => {
                let canonical = e.canonical();
                let n = number_param(p, &canonical).unwrap();
                canonical.get(&n).map_or(Value::Null, |h| block_json(n, *h))
            }
            "reth_newPayload" => {
                let raw = hex::decode(p[0].as_str().unwrap()).unwrap();
                let (hash, parent, n) = decode(&raw);
                if e.invalid == Some(n) {
                    return json!({"status": "INVALID", "validationError": "bad state root"});
                }
                if !e.blocks.contains_key(&parent) {
                    return json!({"status": "SYNCING"});
                }
                e.blocks.insert(hash, (parent, n));
                json!({"status": "VALID", "latestValidHash": hash})
            }
            "reth_forkchoiceUpdated" => {
                let s = &p[0];
                let h = |k: &str| s[k].as_str().unwrap().parse::<B256>().unwrap();
                assert!(e.blocks.contains_key(&h("headBlockHash")), "unknown head");
                e.head = h("headBlockHash");
                e.safe = h("safeBlockHash");
                e.finalized = h("finalizedBlockHash");
                json!({"payloadStatus": {"status": "VALID"}})
            }
            other => panic!("engine got {other}"),
        }
    }))
}

#[test]
fn follows_a_local_devnode_through_a_reorg_and_stops_at_an_invalid_block() {
    let genesis = B256::repeat_byte(0x99);
    let up_chain = Arc::new(Mutex::new(chain(genesis, 100, None)));
    let engine = Arc::new(Mutex::new(Engine::default()));
    {
        let mut e = engine.lock().unwrap();
        e.blocks.insert(genesis, (B256::ZERO, 0));
        e.head = genesis;
    }
    let up_url = upstream(up_chain.clone());
    let eng_url = engine_server(engine.clone());
    let mut f = Follower::new(
        Http::new(&up_url, None).unwrap(),
        Http::new(&eng_url, Some(SECRET)).unwrap(),
    );
    f.batch = 32;

    // 100 blocks in four steps
    let mut steps = vec![];
    loop {
        let s = f.step().unwrap();
        steps.push(s.clone());
        if !matches!(s, Step::Followed { more: true, .. }) {
            break;
        }
    }
    assert_eq!(steps.len(), 4, "{steps:?}");
    assert_eq!(f.step().unwrap(), Step::Idle { head: 100 });
    {
        let e = engine.lock().unwrap();
        let c = up_chain.lock().unwrap();
        assert_eq!(e.head, c[100].0);
        assert_eq!(e.safe, c[98].0);
        assert_eq!(e.finalized, c[96].0);
        assert_eq!(e.bad_auth, 0);
    }

    // upstream reorgs its last 3 blocks and grows by 2
    *up_chain.lock().unwrap() = chain(genesis, 102, Some(98));
    assert_eq!(
        f.step().unwrap(),
        Step::Followed {
            from: 98,
            to: 102,
            more: false
        }
    );
    assert_eq!(engine.lock().unwrap().head, up_chain.lock().unwrap()[102].0);

    // the engine refuses block 104: the head stays at 103
    engine.lock().unwrap().invalid = Some(104);
    *up_chain.lock().unwrap() = chain(genesis, 105, Some(98));
    let err = f.step().unwrap_err();
    assert!(
        err.contains("block 104") && err.contains("INVALID"),
        "{err}"
    );
    let e = engine.lock().unwrap();
    assert_eq!(
        e.canonical().keys().max(),
        Some(&102),
        "forkchoice not sent on INVALID"
    );
    assert!(e.blocks.len() > 103, "block 103 was sent");
}

#[test]
fn a_wrong_jwt_is_refused_by_the_engine() {
    let engine = Arc::new(Mutex::new(Engine::default()));
    let url = engine_server(engine.clone());
    let bad = Http::new(&url, Some([1; 32])).unwrap();
    let up = Http::new(
        &upstream(Arc::new(Mutex::new(chain(B256::ZERO, 1, None)))),
        None,
    )
    .unwrap();
    let mut f = Follower::new(up, bad);
    assert!(f.step().is_err());
    assert_eq!(engine.lock().unwrap().bad_auth, 1);
}
