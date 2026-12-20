//! `xone verify stateless` against a local `--dev` node. A clean range verifies `ok`; a
//! node (a proxy in front of it) that serves a witness without its state nodes gives
//! `missing_witness`; a header with a wrong state root fails its seal and breaks the chain link of
//! the next block; a verifier whose rules differ from the chain's gives `root_mismatch`.
mod fixture;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};

use fixture::DevNode;
use serde_json::{json, Value};

const SEED: &[&str] = &[
    "--dev.seed",
    "verify-stateless-fixture",
    "--dev.period",
    "1",
    "--http.api",
    "eth,debug,net,web3",
];
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

fn hexnum(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// A dev chain with a few blocks of traffic: a transfer, a contract creation that stores a slot,
/// a call to a precompile, and a creation that uses TSTORE (it fails before Cancun). Returns the
/// node and its head.
fn chain(name: &str, fork: &str) -> (DevNode, u64) {
    chain_with(name, fork, &[])
}

fn chain_with(name: &str, fork: &str, extra: &[&str]) -> (DevNode, u64) {
    let mut args = SEED.to_vec();
    args.extend(["--dev.hardfork", fork]);
    args.extend(extra);
    let n = DevNode::start(name, &args).unwrap();
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(KEY)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let price = u128::from(hexnum(&n.rpc("eth_gasPrice", "[]"))) * 2;
    let hex = |s: &str| alloy_primitives::Bytes::from(alloy_primitives::hex::decode(s).unwrap());
    let to = |a: u8| Some(alloy_primitives::Address::repeat_byte(a));
    let sender = alloy_primitives::address!("f39fd6e51aad88f6f4ce6ab8827279cfffb92266");
    let txs = [
        (to(0xa1), 21_000, hex("")),
        // PUSH1 1 PUSH1 1 SSTORE STOP
        (None, 100_000, hex("600160015500")),
        (to(0x04), 100_000, hex("0102030405")),
        // PUSH1 1 PUSH1 0 TSTORE STOP
        (None, 100_000, hex("600160005d00")),
        // a contract with code: its runtime is PUSH1 1 PUSH1 0 SSTORE STOP (the init code builds
        // it in memory and returns it) ...
        (None, 100_000, hex("656001600055006000526006601af3")),
        // ... and a call to it, at the address the creation above gets (the sender's nonce 4)
        (Some(sender.create(4)), 100_000, hex("")),
    ];
    for (i, (t, gas, data)) in txs.iter().enumerate() {
        let raw =
            xone_node::build_bench::sign(&key, n.chain_id, i as u64, None, price, *gas, *t, data);
        let h = n.rpc(
            "eth_sendRawTransaction",
            &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
        );
        assert!(h.is_string(), "tx {i}: {h} {}", n.log_tail());
        // one transaction per block
        let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while hexnum(&n.rpc(
            "eth_getTransactionCount",
            r#"["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266","latest"]"#,
        )) <= i as u64
        {
            assert!(
                std::time::Instant::now() < end,
                "not mined\n{}",
                n.log_tail()
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    // the period miner adds empty blocks after the traffic
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let head = loop {
        let head = hexnum(&n.rpc("eth_blockNumber", "[]"));
        if head >= 7 {
            break head;
        }
        assert!(
            std::time::Instant::now() < end,
            "head {head}\n{}",
            n.log_tail()
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    (n, head)
}

/// An HTTP JSON-RPC proxy in front of `upstream` that lets `tamper` rewrite each result.
fn proxy(
    upstream: String,
    tamper: impl Fn(&str, &Value, Value) -> Value + Send + Sync + 'static,
) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let tamper = std::sync::Arc::new(tamper);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (up, tamper) = (upstream.clone(), tamper.clone());
            std::thread::spawn(move || {
                let _ = serve(s, &up, &*tamper);
            });
        }
    });
    url
}

fn serve(
    mut s: TcpStream,
    upstream: &str,
    tamper: &dyn Fn(&str, &Value, Value) -> Value,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let body = loop {
        let n = s.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
            .unwrap_or(0);
        if buf.len() >= i + 4 + len {
            break buf[i + 4..i + 4 + len].to_vec();
        }
    };
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let mut u = TcpStream::connect(upstream)?;
    write!(
        u,
        "POST / HTTP/1.1\r\nHost: {upstream}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    u.write_all(&body)?;
    let mut out = Vec::new();
    u.read_to_end(&mut out)?;
    let i = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(0, |i| i + 4);
    let mut resp: Value = serde_json::from_slice(&out[i..]).unwrap_or(Value::Null);
    let apply = |req: &Value, resp: &mut Value| {
        if let Some(r) = resp.get_mut("result") {
            let m = req["method"].as_str().unwrap_or_default().to_owned();
            let t = tamper(&m, req, r.take());
            *r = t;
        }
    };
    // a batch answers with a list: each answer meets the request with its id
    if let (Value::Array(reqs), Value::Array(items)) = (&req, &mut resp) {
        for item in items {
            if let Some(rq) = reqs.iter().find(|x| x["id"] == item["id"]) {
                apply(rq, item);
            }
        }
    } else {
        apply(&req, &mut resp);
    }
    let text = resp.to_string();
    write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
}

struct Run {
    code: i32,
    lines: Vec<Value>,
    summary: Value,
    err: String,
}

fn verify_with(n: &DevNode, rpc: &str, from: u64, to: u64, chainspec: &std::path::Path) -> Run {
    verify_spec(n, rpc, None, from, to, &[], chainspec)
}

fn verify(
    n: &DevNode,
    rpc: &str,
    witness: Option<&str>,
    from: u64,
    to: u64,
    extra: &[&str],
) -> Run {
    verify_spec(
        n,
        rpc,
        witness,
        from,
        to,
        extra,
        &n.datadir.join("dev/forks.json"),
    )
}

fn verify_spec(
    n: &DevNode,
    rpc: &str,
    witness: Option<&str>,
    from: u64,
    to: u64,
    extra: &[&str],
    chainspec: &std::path::Path,
) -> Run {
    let genesis = n.rpc("eth_getBlockByNumber", r#"["0x0",false]"#)["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    let anchor = if from == 1 {
        genesis
    } else {
        n.rpc(
            "eth_getBlockByNumber",
            &format!(r#"["0x{:x}",false]"#, from - 1),
        )["hash"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_xone"));
    c.args(["verify", "stateless", "--rpc", rpc, "--anchor", &anchor])
        .args([
            "--from",
            &from.to_string(),
            "--to",
            &to.to_string(),
            "--workers",
            "3",
        ])
        .arg("--genesis")
        .arg(n.datadir.join("dev/genesis.json"))
        .arg("--chainspec")
        .arg(chainspec)
        .args(extra);
    if let Some(w) = witness {
        c.args(["--witness-rpc", w]);
    }
    let out = c.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut lines: Vec<Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let summary = lines.pop().unwrap_or(Value::Null);
    Run {
        code: out.status.code().unwrap_or(-1),
        lines,
        summary,
        err: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

fn verdicts(r: &Run) -> Value {
    r.summary["summary"]["verdicts"].clone()
}

#[test]
fn a_clean_range_verifies_ok_and_the_report_has_one_line_per_block() {
    let (n, head) = chain("vs-ok", "cancun");
    let report = n.dir.join("report.jsonl");
    let r = verify(
        &n,
        &n.http,
        None,
        1,
        head,
        &["--report", report.to_str().unwrap()],
    );
    assert_eq!(r.code, 0, "{:?}\n{}", r.lines, r.err);
    assert!(r.lines.is_empty(), "only failures print: {:?}", r.lines);
    assert_eq!(verdicts(&r)["ok"], head, "{}", r.summary);
    let text = std::fs::read_to_string(&report).unwrap();
    let rows: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len() as u64, head);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["block"], i as u64 + 1);
        assert_eq!(row["verdict"], "ok");
        assert_eq!(row["linked"], true);
        assert_eq!(row["seal"], "ok");
    }
    // a range that starts later needs the hash of the block before it
    let r = verify(&n, &n.http, None, 3, head, &[]);
    assert_eq!(r.code, 0, "{:?}\n{}", r.lines, r.err);
    assert_eq!(verdicts(&r)["ok"], head - 2);
    // a wrong anchor is refused before any block runs (the seal check reads the anchor's epoch
    // from the block it names); without the seal check it breaks the chain at the first block only
    let bad = format!("0x{}", "11".repeat(32));
    let wrong_anchor = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
            .args(["verify", "stateless", "--rpc", &n.http, "--anchor", &bad])
            .args(["--from", "1", "--to", "2"])
            .args(extra)
            .arg("--genesis")
            .arg(n.datadir.join("dev/genesis.json"))
            .arg("--chainspec")
            .arg(n.datadir.join("dev/forks.json"))
            .output()
            .unwrap()
    };
    let refused = wrong_anchor(&[]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--anchor is not the hash"));
    let out = wrong_anchor(&["--no-seal-check"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert_eq!(
        text.lines()
            .filter(|l| l.contains(r#""verdict":"chain_break""#))
            .count(),
        1,
        "{text}"
    );
}

/// on `--state.disk` the witness proofs come from the trie rows (the parent's rows are
/// not copied to memory), for the head's parent and for the blocks below it in the state window.
#[test]
fn a_disk_state_node_serves_witnesses_that_verify() {
    let (n, head) = chain_with("vs-disk", "cancun", &["--state.disk"]);
    let r = verify(&n, &n.http, None, 1, head, &[]);
    assert_eq!(r.code, 0, "{:?}\n{}", r.lines, r.err);
    assert_eq!(verdicts(&r)["ok"], head, "{}", r.summary);
}

#[test]
fn a_witness_without_its_state_nodes_is_missing_witness() {
    let (n, head) = chain("vs-missing", "cancun");
    let up = n.http.trim_start_matches("http://").to_owned();
    let w = proxy(up, |m, _, mut r| {
        if m == "debug_executionWitness" {
            r["state"] = json!([]);
        }
        r
    });
    let r = verify(&n, &n.http, Some(&w), 1, head, &[]);
    assert_eq!(r.code, 1, "{:?}\n{}", r.lines, r.err);
    let v = verdicts(&r);
    // a block with no state access needs no node; every other one is missing data
    assert!(v["missing_witness"].as_u64().unwrap() >= 3, "{}", r.summary);
    assert_eq!(v["root_mismatch"], 0);
    assert!(r
        .lines
        .iter()
        .all(|l| l["verdict"] == "missing_witness" || l["verdict"] == "ok"));
}

/// A header with a wrong state root no longer matches its seal: the signer recovered from it is
/// another address, so the block needs state the witness does not hold. The block is not `ok`, and
/// the next block does not name it as its parent.
#[test]
fn a_header_with_a_wrong_state_root_fails_and_breaks_the_chain() {
    let (n, head) = chain("vs-root", "cancun");
    let bad = 3u64;
    let b = n.rpc("eth_getBlockByNumber", &format!(r#"["0x{bad:x}",false]"#));
    let root = b["stateRoot"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_owned();
    let up = n.http.trim_start_matches("http://").to_owned();
    let p = proxy(up, move |m, req, r| {
        let wanted = format!("0x{bad:x}");
        if m == "debug_getRawBlock" && req["params"][0] == wanted {
            let raw = r.as_str().unwrap().replace(&root, &"11".repeat(32));
            return Value::String(raw);
        }
        r
    });
    let r = verify(&n, &p, Some(&n.http), 1, head, &[]);
    assert_eq!(r.code, 1, "{:?}\n{}", r.lines, r.err);
    let by_block = |k: u64| r.lines.iter().find(|l| l["block"] == k).cloned();
    // the header changed, so its seal recovers to a stranger: the forgery is named first
    let forged = by_block(bad).unwrap();
    assert_eq!(forged["verdict"], "seal_invalid", "{:?}", r.lines);
    assert!(forged["seal"].as_str().unwrap().starts_with("invalid"));
    assert!(forged["detail"]
        .as_str()
        .unwrap()
        .contains("execution: missing_witness"));
    assert_eq!(
        by_block(bad + 1).unwrap()["verdict"],
        "chain_break",
        "{:?}",
        r.lines
    );
    // nothing after a refused header has an accepted parent
    assert_eq!(
        verdicts(&r)["seal_unchecked"],
        head - bad - 1,
        "{:?}",
        r.lines
    );
    assert_eq!(verdicts(&r)["ok"], bad - 1);
}

/// A header that links by hash but carries no valid seal is refused, and so is everything after
/// it: a chain nobody signed does not pass for its links.
#[test]
fn an_unsigned_header_that_links_is_refused() {
    let (n, head) = chain("vs-unsigned", "cancun");
    let bad = 2u64;
    let b = n.rpc("eth_getBlockByNumber", &format!(r#"["0x{bad:x}",false]"#));
    let extra = b["extraData"].as_str().unwrap().to_owned();
    let seal = extra[extra.len() - 130..].to_owned();
    let up = n.http.trim_start_matches("http://").to_owned();
    let p = proxy(up, move |m, req, r| {
        let wanted = format!("0x{bad:x}");
        if (m == "debug_getRawBlock" || m == "debug_getRawHeader") && req["params"][0] == wanted {
            let raw = r.as_str().unwrap().replace(&seal, &"00".repeat(65));
            return Value::String(raw);
        }
        r
    });
    let r = verify(&n, &p, Some(&n.http), 1, head, &[]);
    assert_eq!(r.code, 1, "{:?}\n{}", r.lines, r.err);
    let row = r.lines.iter().find(|l| l["block"] == bad).unwrap();
    assert_eq!(row["verdict"], "seal_invalid", "{:?}", r.lines);
    assert!(
        row["detail"].as_str().unwrap().contains("no valid seal"),
        "{row}"
    );
    assert_eq!(verdicts(&r)["ok"], bad - 1);
    // the same range without the check does not see the missing seal in the links alone
    let off = verify(&n, &p, Some(&n.http), 1, head, &["--no-seal-check"]);
    assert_eq!(off.summary["summary"]["verdicts"]["seal_invalid"], 0);
}

/// A verifier whose rules differ from the chain's disagrees with it: the chain (Shanghai) fails a
/// creation that uses TSTORE, a verifier with Cancun from block 1 runs it, so the gas used differs.
#[test]
fn rules_that_differ_from_the_chain_give_root_mismatch() {
    let (n, head) = chain("vs-rules", "shanghai");
    let forks = n.datadir.join("dev/forks.json");
    let mut t: Value = serde_json::from_str(&std::fs::read_to_string(&forks).unwrap()).unwrap();
    for net in t["networks"].as_object_mut().unwrap().values_mut() {
        net["blocks"]["cancunBlock"] = json!("1");
    }
    let cand = n.dir.join("cancun-forks.json");
    std::fs::write(&cand, t.to_string()).unwrap();
    let same = verify(&n, &n.http, None, 1, head, &[]);
    assert_eq!(same.code, 0, "{:?}\n{}", same.lines, same.err);
    let r = verify_with(&n, &n.http, 1, head, &cand);
    assert_eq!(r.code, 1, "{:?}\n{}", r.lines, r.err);
    assert_eq!(r.lines.len(), 1, "{:?}", r.lines);
    assert_eq!(r.lines[0]["verdict"], "root_mismatch", "{:?}", r.lines);
    assert!(
        r.lines[0]["detail"]
            .as_str()
            .unwrap()
            .contains("invalid gas used"),
        "{:?}",
        r.lines
    );
    assert_eq!(verdicts(&r)["ok"], head - 1);
}

#[test]
fn bad_arguments_and_a_wrong_chain_are_refused() {
    let (n, _) = chain("vs-args", "cancun");
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
            .args(["verify", "stateless"])
            .args(args)
            .arg("--genesis")
            .arg(n.datadir.join("dev/genesis.json"))
            .arg("--chainspec")
            .arg(n.datadir.join("dev/forks.json"))
            .output()
            .unwrap()
    };
    let anchor = format!("0x{}", "00".repeat(32));
    let o = run(&["--rpc", &n.http, "--anchor", &anchor, "--from", "0"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--from must be at least 1"));
    let o = run(&["--rpc", &n.http, "--anchor", "nothex", "--from", "1"]);
    assert_eq!(o.status.code(), Some(2));
    let o = run(&[
        "--rpc",
        "ftp://example.invalid",
        "--anchor",
        &anchor,
        "--from",
        "1",
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("only http://"));
    // a CA file that is not there
    let o = run(&[
        "--rpc",
        &n.http,
        "--tls-ca",
        "/nonexistent/ca.pem",
        "--anchor",
        &anchor,
        "--from",
        "1",
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--tls-ca"));
    // the endpoint's chain must be the spec's
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args([
            "verify",
            "stateless",
            "--rpc",
            &n.http,
            "--anchor",
            &anchor,
            "--from",
            "1",
            "--network",
            "apothem",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("chain spec is chain 51"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// `xone verify stateless` with `args` and the chain spec of `n`.
fn run_args(n: &DevNode, args: &[&str]) -> Run {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["verify", "stateless"])
        .args(args)
        .arg("--genesis")
        .arg(n.datadir.join("dev/genesis.json"))
        .arg("--chainspec")
        .arg(n.datadir.join("dev/forks.json"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut lines: Vec<Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let summary = lines.pop().unwrap_or(Value::Null);
    Run {
        code: out.status.code().unwrap_or(-1),
        lines,
        summary,
        err: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

fn progress(dir: &std::path::Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(dir.join("progress.json")).unwrap()).unwrap()
}

fn block_hash(n: &DevNode, b: u64) -> String {
    n.rpc("eth_getBlockByNumber", &format!(r#"["0x{b:x}",false]"#))["hash"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A first run writes the progress file; the next run needs no anchor or start, goes on after it,
/// and a run with nothing left to do is exit 0.
#[test]
fn a_progress_file_resumes_the_run_after_the_last_ok_block() {
    let (n, head) = chain("vs-resume", "cancun");
    let dir = n.dir.join("vs-data");
    let (d, h3) = (dir.to_str().unwrap(), block_hash(&n, 3));
    let genesis = block_hash(&n, 0);
    let first = run_args(
        &n,
        &[
            "--rpc",
            &n.http,
            "--anchor",
            &genesis,
            "--from",
            "1",
            "--to",
            "3",
            "--data-dir",
            d,
        ],
    );
    assert_eq!(first.code, 0, "{:?}\n{}", first.lines, first.err);
    let p = progress(&dir);
    assert_eq!(
        (p["verified_through"].clone(), p["hash"].clone()),
        (json!(3), json!(h3))
    );
    assert_eq!(p["seal_checked"], true);
    assert!(!dir.join("progress.json.tmp").exists());
    let second = run_args(
        &n,
        &["--rpc", &n.http, "--to", &head.to_string(), "--data-dir", d],
    );
    assert_eq!(second.code, 0, "{:?}\n{}", second.lines, second.err);
    let s = &second.summary["summary"];
    assert_eq!(
        (s["from"].clone(), s["resumed_from"].clone()),
        (json!(4), json!(3))
    );
    assert_eq!(s["blocks"], head - 3);
    assert_eq!(verdicts(&second)["ok"], head - 3);
    assert_eq!(progress(&dir)["verified_through"], head);
    // nothing left
    let third = run_args(
        &n,
        &["--rpc", &n.http, "--to", &head.to_string(), "--data-dir", d],
    );
    assert_eq!(third.code, 0, "{:?}\n{}", third.lines, third.err);
    assert_eq!(third.summary["summary"]["blocks"], 0);
    // a start above the file would skip blocks
    let skip = run_args(
        &n,
        &[
            "--rpc",
            &n.http,
            "--from",
            &(head + 5).to_string(),
            "--data-dir",
            d,
        ],
    );
    assert_eq!(skip.code, 2, "{}", skip.err);
}

/// The pointer stops before a failed block, and the next run starts at that block.
#[test]
fn the_progress_pointer_stops_before_a_failed_block() {
    let (n, head) = chain("vs-stop", "cancun");
    let dir = n.dir.join("vs-stop-data");
    let d = dir.to_str().unwrap();
    let bad = 4u64;
    let b = n.rpc("eth_getBlockByNumber", &format!(r#"["0x{bad:x}",false]"#));
    let root = b["stateRoot"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_owned();
    let up = n.http.trim_start_matches("http://").to_owned();
    let p = proxy(up, move |m, req, r| {
        if m == "debug_getRawBlock" && req["params"][0] == format!("0x{bad:x}") {
            return Value::String(r.as_str().unwrap().replace(&root, &"11".repeat(32)));
        }
        r
    });
    let genesis = block_hash(&n, 0);
    let r = run_args(
        &n,
        &[
            "--rpc",
            &p,
            "--witness-rpc",
            &n.http,
            "--anchor",
            &genesis,
            "--from",
            "1",
            "--to",
            &head.to_string(),
            "--data-dir",
            d,
        ],
    );
    assert_eq!(r.code, 1, "{:?}\n{}", r.lines, r.err);
    assert_eq!(progress(&dir)["verified_through"], bad - 1);
    // the honest endpoint: resume at the failed block
    let again = run_args(
        &n,
        &["--rpc", &n.http, "--to", &head.to_string(), "--data-dir", d],
    );
    assert_eq!(again.code, 0, "{:?}\n{}", again.lines, again.err);
    assert_eq!(again.summary["summary"]["from"], bad);
    assert_eq!(progress(&dir)["verified_through"], head);
}

/// A progress file that names a hash the endpoint does not have, or another chain, stops the run.
#[test]
fn a_progress_file_with_a_wrong_hash_or_chain_is_refused() {
    let (n, head) = chain("vs-badprog", "cancun");
    let dir = n.dir.join("vs-bad-data");
    std::fs::create_dir_all(&dir).unwrap();
    let write = |chain_id: u64, hash: &str, sealed: bool| {
        std::fs::write(
            dir.join("progress.json"),
            json!({"version": 1, "chain_id": chain_id, "verified_through": 2, "hash": hash,
                   "seal_checked": sealed})
            .to_string(),
        )
        .unwrap();
    };
    let go = |extra: &[&str]| {
        let mut a = vec![
            "--rpc",
            n.http.as_str(),
            "--data-dir",
            dir.to_str().unwrap(),
        ];
        a.extend(extra);
        run_args(&n, &a)
    };
    write(n.chain_id, &format!("0x{}", "11".repeat(32)), true);
    let r = go(&[]);
    assert_eq!(r.code, 2, "{:?}", r.lines);
    assert!(r.err.contains("--anchor is not the hash"), "{}", r.err);
    write(n.chain_id + 1, &block_hash(&n, 2), true);
    assert_eq!(go(&[]).code, 2);
    // written without seal checks: a run that checks them does not trust it
    write(n.chain_id, &block_hash(&n, 2), false);
    let r = go(&[]);
    assert_eq!(r.code, 2);
    assert!(r.err.contains("seals were not checked"), "{}", r.err);
    let ok = go(&["--no-seal-check", "--to", &head.to_string()]);
    assert_eq!(ok.code, 0, "{:?}\n{}", ok.lines, ok.err);
    assert_eq!(progress(&dir)["seal_checked"], false);
}

#[test]
fn a_block_list_verifies_only_those_blocks_and_says_it_is_unanchored() {
    let (n, head) = chain("vs-list", "cancun");
    let file = n.dir.join("blocks.txt");
    std::fs::write(&file, "5\n2, 3  # two and three\n3\n").unwrap();
    let r = run_args(
        &n,
        &[
            "--rpc",
            &n.http,
            "--block-list",
            file.to_str().unwrap(),
            "--workers",
            "2",
        ],
    );
    assert_eq!(r.code, 0, "{:?}\n{}", r.lines, r.err);
    assert!(head >= 5);
    let s = &r.summary["summary"];
    assert_eq!(
        (s["blocks"].clone(), s["anchored"].clone()),
        (json!(3), json!(false))
    );
    assert_eq!(verdicts(&r)["ok"], 3);
    assert!(r.err.contains("no anchor"), "{}", r.err);
    // every row, with --report, in list order and not linked
    let report = n.dir.join("list.jsonl");
    let r = run_args(
        &n,
        &[
            "--rpc",
            &n.http,
            "--block-list",
            file.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ],
    );
    assert_eq!(r.code, 0);
    let rows: Vec<Value> = std::fs::read_to_string(&report)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let blocks: Vec<u64> = rows.iter().map(|r| r["block"].as_u64().unwrap()).collect();
    assert_eq!(blocks, [2, 3, 5]);
    assert!(rows
        .iter()
        .all(|r| r["linked"].is_null() && r["seal"] == "off"));
    // genesis, a bad token and an anchor next to a list are refused
    std::fs::write(&file, "0\n").unwrap();
    assert_eq!(
        run_args(
            &n,
            &["--rpc", &n.http, "--block-list", file.to_str().unwrap()]
        )
        .code,
        2
    );
    std::fs::write(&file, "two\n").unwrap();
    assert_eq!(
        run_args(
            &n,
            &["--rpc", &n.http, "--block-list", file.to_str().unwrap()]
        )
        .code,
        2
    );
    std::fs::write(&file, "2\n").unwrap();
    assert_ne!(
        run_args(
            &n,
            &[
                "--rpc",
                &n.http,
                "--block-list",
                file.to_str().unwrap(),
                "--from",
                "1"
            ]
        )
        .code,
        0
    );
}

/// `--rps` bounds the calls of all workers together: the run takes at least as long as the calls
/// it made at that rate.
#[test]
fn rps_limits_the_calls_of_all_workers_together() {
    let (n, head) = chain("vs-rps", "cancun");
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seen = calls.clone();
    let up = n.http.trim_start_matches("http://").to_owned();
    let p = proxy(up, move |m, _, r| {
        if m.starts_with("debug_") {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        r
    });
    let genesis = block_hash(&n, 0);
    let to = head.min(6);
    let t = std::time::Instant::now();
    let r = run_args(
        &n,
        &[
            "--rpc",
            &p,
            "--anchor",
            &genesis,
            "--from",
            "1",
            "--to",
            &to.to_string(),
            "--workers",
            "4",
            "--rps",
            "8",
        ],
    );
    let took = t.elapsed().as_secs_f64();
    assert_eq!(r.code, 0, "{:?}\n{}", r.lines, r.err);
    let made = calls.load(std::sync::atomic::Ordering::SeqCst);
    assert!(made >= 2 * to, "{made} calls");
    // the first call is free: (calls - 1) intervals of 1/8 s
    assert!(
        took >= (made - 1) as f64 / 8.0 * 0.9,
        "{made} calls in {took}s"
    );
    assert_eq!(
        run_args(
            &n,
            &["--rpc", &n.http, "--anchor", &genesis, "--from", "1", "--rps", "0"]
        )
        .code,
        2
    );
}

/// `--state proofs` builds the witness from a trace and batched proofs; the verdicts are those of
/// witness mode on the same range, and the report says how much came from each pass.
#[test]
fn proofs_state_gives_the_verdicts_of_witness_state() {
    let (n, head) = chain("vs-proofs", "cancun");
    let w = verify(&n, &n.http, None, 1, head, &[]);
    assert_eq!(w.code, 0, "{:?}\n{}", w.lines, w.err);
    let report = n.dir.join("p.jsonl");
    let p = verify(
        &n,
        &n.http,
        None,
        1,
        head,
        &["--state", "proofs", "--report", report.to_str().unwrap()],
    );
    assert_eq!(p.code, 0, "{:?}\n{}", p.lines, p.err);
    assert_eq!(verdicts(&p), verdicts(&w));
    assert_eq!(verdicts(&p)["ok"], head);
    let rows: Vec<Value> = std::fs::read_to_string(&report)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(rows
        .iter()
        .all(|r| r["verdict"] == "ok" && r["seal"] == "ok"));
    assert!(rows.iter().all(|r| r["proofs"]["trace"] == "ok"));
    // the trace named some accounts; proofs were fetched for them
    let traced: u64 = rows
        .iter()
        .map(|r| r["proofs"]["traced_accounts"].as_u64().unwrap())
        .sum();
    assert!(traced > 0, "{rows:?}");
    // the summary adds up the rows' lazy fetches
    let lazy: u64 = rows
        .iter()
        .flat_map(|r| {
            ["accounts", "slots", "codes", "headers"]
                .map(|k| r["proofs"]["lazy"][k].as_u64().unwrap())
        })
        .sum();
    let s = &p.summary["summary"];
    assert_eq!(s["state"], "proofs");
    assert_eq!(s["proofs"]["lazy_fetches"], lazy);
    assert_eq!(s["proofs"]["blocks_without_trace"], 0);
    // witness mode reports no proofs
    assert_eq!(w.summary["summary"]["state"], "witness");
    assert!(w.summary["summary"]["proofs"].is_null());
}

/// A proof that does not prove what it claims is refused, whatever the endpoint says: a changed
/// balance, and a changed node of the account proof.
#[test]
fn a_tampered_proof_is_rejected() {
    let (n, head) = chain("vs-badproof", "cancun");
    let up = n.http.trim_start_matches("http://").to_owned();
    let bad_block = 3u64;
    // the parent of block 3 is block 2: proofs asked at 0x2 are the ones to change
    let balance = proxy(up.clone(), move |m, req, mut r| {
        if m == "eth_getProof" && req["params"][2] == format!("0x{:x}", bad_block - 1) {
            r["balance"] = json!("0x1");
        }
        r
    });
    let flip = proxy(up, move |m, req, mut r| {
        if m == "eth_getProof" && req["params"][2] == format!("0x{:x}", bad_block - 1) {
            if let Some(node) = r["accountProof"][0].as_str() {
                let flipped = format!(
                    "{}{}",
                    &node[..node.len() - 2],
                    if node.ends_with("00") { "01" } else { "00" }
                );
                r["accountProof"][0] = json!(flipped);
            }
        }
        r
    });
    for (what, rpc) in [("balance", &balance), ("node", &flip)] {
        let r = verify(&n, rpc, Some(rpc), 1, head, &["--state", "proofs"]);
        assert_eq!(r.code, 1, "{what}: {:?}\n{}", r.lines, r.err);
        let row = r
            .lines
            .iter()
            .find(|l| l["block"] == bad_block)
            .unwrap_or_else(|| panic!("{what}: {:?}", r.lines));
        assert_eq!(row["verdict"], "proof_invalid", "{what}: {row}");
        assert!(
            row["detail"].as_str().unwrap().contains("does not prove"),
            "{what}: {row}"
        );
        // the other blocks do not use those proofs
        assert!(verdicts(&r)["proof_invalid"].as_u64().unwrap() >= 1);
        assert_eq!(
            verdicts(&r)["ok"].as_u64().unwrap() + verdicts(&r)["proof_invalid"].as_u64().unwrap(),
            head
        );
    }
}

/// With no usable trace every access is a lazy fetch, counted in the report; the verdicts do not
/// change.
#[test]
fn without_a_trace_the_proofs_are_fetched_lazily_and_counted() {
    let (n, head) = chain("vs-notrace", "cancun");
    let up = n.http.trim_start_matches("http://").to_owned();
    let p = proxy(up, |m, _, r| {
        if m == "debug_traceBlockByNumber" {
            return Value::Null;
        }
        r
    });
    let r = verify(&n, &p, Some(&p), 1, head, &["--state", "proofs"]);
    assert_eq!(r.code, 0, "{:?}\n{}", r.lines, r.err);
    let s = &r.summary["summary"]["proofs"];
    assert_eq!(s["blocks_without_trace"], head);
    assert!(s["lazy_fetches"].as_u64().unwrap() >= head, "{s}");
    assert!(s["lazy"]["accounts"].as_u64().unwrap() > 0, "{s}");
}

/// A running `--follow`, with its standard output in a file; killed when dropped.
struct Follow {
    child: std::process::Child,
    out: std::path::PathBuf,
}

impl Follow {
    fn start(n: &DevNode, rpc: &str, name: &str, args: &[&str]) -> Follow {
        let out = n.dir.join(format!("{name}.out"));
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
            .args([
                "verify",
                "stateless",
                "--follow",
                "--poll",
                "1",
                "--rpc",
                rpc,
            ])
            .args(args)
            .arg("--genesis")
            .arg(n.datadir.join("dev/genesis.json"))
            .arg("--chainspec")
            .arg(n.datadir.join("dev/forks.json"))
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(n.dir.join(format!("{name}.err"))).unwrap())
            .spawn()
            .unwrap();
        Follow { child, out }
    }

    fn lines(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.out)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// Waits until `f` holds, at most 90 s.
    fn wait(&mut self, what: &str, f: impl Fn(&Follow) -> bool) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(90);
        while !f(self) {
            assert!(
                std::time::Instant::now() < end,
                "{what}: {:?}",
                self.lines()
            );
            if let Ok(Some(st)) = self.child.try_wait() {
                assert!(f(self), "{what}: exited {st}: {:?}", self.lines());
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
}

impl Drop for Follow {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn through(dir: &std::path::Path) -> u64 {
    std::fs::read_to_string(dir.join("progress.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v["verified_through"].as_u64())
        .unwrap_or(0)
}

/// `--follow` goes past the head it started at: the dev miner makes new blocks, they are verified
/// and the progress pointer follows them; a restart resumes after the pointer.
#[test]
fn follow_verifies_blocks_made_after_it_started() {
    let (n, head) = chain("vs-follow", "cancun");
    let dir = n.dir.join("vs-follow-data");
    let genesis = block_hash(&n, 0);
    let mut f = Follow::start(
        &n,
        &n.http,
        "follow",
        &[
            "--anchor",
            &genesis,
            "--from",
            "1",
            "--data-dir",
            dir.to_str().unwrap(),
        ],
    );
    f.wait("passes the starting head", |_| through(&dir) >= head + 3);
    // one read: the run is still going and can move the pointer between two reads
    let p = progress(&dir);
    let at = p["verified_through"].as_u64().unwrap();
    assert_eq!(p["hash"], json!(block_hash(&n, at)));
    let lines = f.lines();
    let passes: Vec<&Value> = lines.iter().filter(|l| l.get("follow").is_some()).collect();
    assert!(passes.len() >= 2, "{lines:?}");
    assert!(passes.iter().all(|l| l["follow"]["failed"] == false));
    assert!(
        lines.iter().all(|l| l.get("verdict").is_none()),
        "{lines:?}"
    );
    drop(f);
    // a restart finds the pointer (as the killed run left it): no anchor, no start
    let at = through(&dir);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while hexnum(&n.rpc("eth_blockNumber", "[]")) < at + 2 {
        assert!(std::time::Instant::now() < end, "no new blocks");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let again = run_args(
        &n,
        &[
            "--rpc",
            &n.http,
            "--to",
            &(at + 2).to_string(),
            "--data-dir",
            dir.to_str().unwrap(),
        ],
    );
    assert_eq!(again.code, 0, "{:?}\n{}", again.lines, again.err);
    assert_eq!(again.summary["summary"]["resumed_from"], at);
}

/// `--follow` stops at the first block that is not ok; the pointer stays before it.
#[test]
fn follow_stops_at_the_first_failed_block() {
    let (n, head) = chain("vs-follow-fail", "cancun");
    let dir = n.dir.join("vs-follow-fail-data");
    let bad = 3u64;
    let b = n.rpc("eth_getBlockByNumber", &format!(r#"["0x{bad:x}",false]"#));
    let root = b["stateRoot"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_owned();
    let up = n.http.trim_start_matches("http://").to_owned();
    let p = proxy(up, move |m, req, r| {
        if m == "debug_getRawBlock" && req["params"][0] == format!("0x{bad:x}") {
            return Value::String(r.as_str().unwrap().replace(&root, &"11".repeat(32)));
        }
        r
    });
    let genesis = block_hash(&n, 0);
    let mut f = Follow::start(
        &n,
        &p,
        "follow-fail",
        &[
            "--witness-rpc",
            &n.http,
            "--anchor",
            &genesis,
            "--from",
            "1",
            "--data-dir",
            dir.to_str().unwrap(),
        ],
    );
    f.wait("exits", |f| {
        f.lines().iter().any(|l| l.get("summary").is_some())
    });
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(s) = f.child.try_wait().unwrap() {
            break s;
        }
        assert!(std::time::Instant::now() < end, "still running");
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert_eq!(status.code(), Some(1));
    assert_eq!(through(&dir), bad - 1);
    assert!(head >= bad);
}

/// A reorg below the last block checked: the endpoint serves another block at the head the run
/// stopped at, the run finds the last block both chains share by hash, goes back to it, checks the
/// block again and goes on; the progress pointer follows.
#[test]
fn follow_goes_back_to_the_common_block_after_a_reorg() {
    let (n, _) = chain("vs-follow-reorg", "cancun");
    let dir = n.dir.join("vs-follow-reorg-data");
    let freeze = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(6));
    let budget = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    // block 6 as another chain would have it: the same header with a zeroed seal
    let b6 = n.rpc("eth_getBlockByNumber", r#"["0x6",false]"#);
    let extra = b6["extraData"].as_str().unwrap().to_owned();
    let seal = extra[extra.len() - 130..].to_owned();
    let (fr, bu) = (freeze.clone(), budget.clone());
    let up = n.http.trim_start_matches("http://").to_owned();
    let p = proxy(up, move |m, req, r| {
        use std::sync::atomic::Ordering::SeqCst;
        match m {
            // the endpoint's head is held at `freeze`
            "eth_blockNumber" => {
                json!(format!("0x{:x}", hexnum(&r).min(fr.load(SeqCst))))
            }
            "debug_getRawHeader" if req["params"][0] == "0x6" => {
                let left = bu.load(SeqCst);
                if left > 0 {
                    bu.store(left - 1, SeqCst);
                    return Value::String(r.as_str().unwrap().replace(&seal, &"00".repeat(65)));
                }
                r
            }
            _ => r,
        }
    });
    let genesis = block_hash(&n, 0);
    let report = n.dir.join("reorg.jsonl");
    let mut f = Follow::start(
        &n,
        &p,
        "follow-reorg",
        &[
            "--anchor",
            &genesis,
            "--from",
            "1",
            "--data-dir",
            dir.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ],
    );
    f.wait("reaches the frozen head", |_| through(&dir) == 6);
    // the next two looks at block 6 (the probe, then the search for the common block) see the other chain
    budget.store(2, std::sync::atomic::Ordering::SeqCst);
    f.wait("sees the reorg", |f| {
        f.lines().iter().any(|l| l.get("reorg").is_some())
    });
    let reorg = f
        .lines()
        .into_iter()
        .find(|l| l.get("reorg").is_some())
        .unwrap();
    assert_eq!(reorg["reorg"]["common"], 5, "{reorg}");
    assert_eq!(reorg["reorg"]["hash"], json!(block_hash(&n, 5)));
    // block 6 is checked again on the chain the endpoint serves now, and the head moves on
    freeze.store(u64::MAX, std::sync::atomic::Ordering::SeqCst);
    f.wait("goes on", |_| through(&dir) >= 8);
    let at = through(&dir);
    assert_eq!(progress(&dir)["hash"], json!(block_hash(&n, at)));
    assert!(
        f.lines().iter().all(|l| l.get("verdict").is_none()),
        "{:?}",
        f.lines()
    );
    drop(f);
    // block 6 is in the report twice: before and after the reorg
    let rows: Vec<Value> = std::fs::read_to_string(&report)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        rows.iter().filter(|r| r["block"] == 6).count(),
        2,
        "{rows:?}"
    );
    assert!(rows.iter().any(|r| r.get("reorg").is_some()));
}

/// Rows of a report file.
fn rows(path: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn sum(rows: &[Value], key: &str) -> u64 {
    rows.iter()
        .map(|r| r["proofs"][key].as_u64().unwrap())
        .sum()
}

/// `--data-dir` keeps fetched contract code: a second run asks the endpoint for none of it, and a
/// file that does not hash to its name is dropped and fetched again, never used.
#[test]
fn the_code_cache_serves_a_second_run_and_refuses_a_planted_file() {
    use alloy_primitives::keccak256;
    let (n, head) = chain("vs-codecache", "cancun");
    let d = n.dir.join("cc-data");
    let dd = d.to_str().unwrap();
    let run = |name: &str| {
        // the progress pointer would skip every block: delete it, keep the cache
        let _ = std::fs::remove_file(d.join("progress.json"));
        let report = n.dir.join(name);
        let r = verify(
            &n,
            &n.http,
            None,
            1,
            head,
            &[
                "--state",
                "proofs",
                "--data-dir",
                dd,
                "--report",
                report.to_str().unwrap(),
            ],
        );
        assert_eq!(r.code, 0, "{:?}\n{}", r.lines, r.err);
        assert_eq!(verdicts(&r)["ok"], head);
        rows(&report)
    };
    let first = run("c1.jsonl");
    let codes = |dir: &std::path::Path| -> Vec<std::path::PathBuf> {
        std::fs::read_dir(dir.join("codes"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect()
    };
    let files = codes(&d);
    assert!(!files.is_empty(), "the contract's code was not cached");
    // the blocks after the creation fetch the contract's code from the endpoint at least once
    assert!(
        sum(&first, "codes") + sum(&first, "code_cache_hits") > 0,
        "{first:?}"
    );
    for f in &files {
        let name = f.file_stem().unwrap().to_str().unwrap().to_owned();
        assert_eq!(format!("{:x}", keccak256(std::fs::read(f).unwrap())), name);
    }
    // second run: everything from the cache
    let second = run("c2.jsonl");
    assert_eq!(sum(&second, "codes"), 0, "{second:?}");
    assert!(sum(&second, "code_cache_hits") > 0, "{second:?}");
    // a planted file: wrong content under a real name
    let planted = &files[0];
    std::fs::write(planted, b"not the code").unwrap();
    let third = run("c3.jsonl");
    assert!(
        sum(&third, "codes") > 0,
        "the planted file was used: {third:?}"
    );
    assert_eq!(
        format!("{:x}", keccak256(std::fs::read(planted).unwrap())),
        planted.file_stem().unwrap().to_str().unwrap(),
        "the cache file was not replaced by the real code"
    );
}

/// `--code-cache-mb 0` makes no cache; a cap evicts the files read longest ago.
#[test]
fn the_code_cache_can_be_off_and_is_bounded() {
    let (n, head) = chain("vs-codecache-off", "cancun");
    let d = n.dir.join("cc-off");
    let r = verify(
        &n,
        &n.http,
        None,
        1,
        head,
        &[
            "--state",
            "proofs",
            "--data-dir",
            d.to_str().unwrap(),
            "--code-cache-mb",
            "0",
        ],
    );
    assert_eq!(r.code, 0, "{:?}\n{}", r.lines, r.err);
    assert!(!d.join("codes").exists());
    // a bad value is a usage error
    let bad = verify(
        &n,
        &n.http,
        None,
        1,
        head,
        &["--data-dir", d.to_str().unwrap(), "--code-cache-mb", "lots"],
    );
    assert_eq!(bad.code, 2, "{}", bad.err);
}
