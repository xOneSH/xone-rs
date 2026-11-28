//! #2586: the live `--shadow-replay` on a `--dev` chain. Each new block also runs under a
//! candidate fork table; the counters show what the candidate would change. Also the offline
//! `db shadow-replay` for a repriced MODEXP (gas-only differences, no findings).
mod fixture;

use std::io::{Read as _, Write as _};

use fixture::DevNode;

const SEED: &[&str] = &["--dev.seed", "shadow-live-fixture", "--dev.period", "1"];
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

fn hexnum(v: &serde_json::Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// A resumable datadir of a dev chain at `fork` with its fork table edited by `edit`:
/// returns (datadir, forks.json, candidate.json).
fn seeded(
    name: &str,
    fork: &str,
    edit: impl Fn(&mut serde_json::Value),
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let mut args = SEED.to_vec();
    args.extend(["--dev.hardfork", fork]);
    let n = DevNode::start(name, &args).unwrap();
    let datadir = n.kill_keep();
    let forks = datadir.join("dev/forks.json");
    let mut t: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&forks).unwrap()).unwrap();
    for net in t["networks"].as_object_mut().unwrap().values_mut() {
        edit(&mut net["blocks"]);
    }
    let cand = datadir.join("candidate.json");
    std::fs::write(&cand, t.to_string()).unwrap();
    (datadir, forks, cand)
}

fn send(n: &DevNode, nonce: u64, to: Option<&str>, gas: u64, data: &str) {
    let key =
        secp256k1::SecretKey::from_slice(&alloy_primitives::hex::decode(KEY).unwrap()).unwrap();
    let price = u128::from(hexnum(&n.rpc("eth_gasPrice", "[]"))) * 2;
    let to = to.map(|a| a.parse::<alloy_primitives::Address>().unwrap());
    let data = alloy_primitives::Bytes::from(alloy_primitives::hex::decode(data).unwrap());
    let raw = xone_node::build_bench::sign(&key, n.chain_id, nonce, None, price, gas, to, &data);
    let h = n.rpc(
        "eth_sendRawTransaction",
        &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
    );
    assert!(h.is_string(), "tx {nonce}: {h} {}", n.log_tail());
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn scrape(port: u16) -> String {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    write!(
        s,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn metric(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in the scrape"))
}

/// Waits (20 s at most) until `ok` holds for the scrape.
fn until(port: u16, n: &DevNode, ok: impl Fn(&str) -> bool) -> String {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let t = scrape(port);
        if ok(&t) {
            return t;
        }
        assert!(
            std::time::Instant::now() < end,
            "no match in 20 s:\n{}\n{}",
            t.lines()
                .filter(|l| l.starts_with("xone_shadow"))
                .collect::<Vec<_>>()
                .join("\n"),
            n.log_tail()
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// The resumed dev chain with the live shadow replay on and metrics on `port`.
fn live(
    name: &str,
    datadir: &std::path::Path,
    shadow: &[&str],
    port: u16,
) -> Result<DevNode, String> {
    let port = port.to_string();
    let mut args: Vec<&str> = SEED.to_vec();
    args.extend([
        "--dev.hardfork",
        "shanghai",
        "--metrics",
        "--metrics.addr",
        "127.0.0.1",
    ]);
    args.extend(["--metrics.port", &port]);
    args.extend(shadow);
    DevNode::start_in(name, &args, Some(datadir))
}

fn wait_receipt(n: &DevNode, nonce: u64) {
    let _ = nonce;
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    // the sender's nonce moves past `nonce` once the transaction is mined
    loop {
        let c = n.rpc(
            "eth_getTransactionCount",
            r#"["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266","latest"]"#,
        );
        if hexnum(&c) > nonce {
            return;
        }
        assert!(
            std::time::Instant::now() < end,
            "not mined\n{}",
            n.log_tail()
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// PUSH1 1 PUSH1 0 TSTORE STOP: an invalid opcode before Cancun
const TSTORE: &str = "600160005d00";
/// PUSH1 1 PUSH1 1 SSTORE STOP: the same either way
const SSTORE: &str = "600160015500";

fn traffic(n: &DevNode) {
    send(
        n,
        0,
        Some("0x00000000000000000000000000000000000000a1"),
        21_000,
        "",
    );
    send(n, 1, None, 100_000, TSTORE);
    send(n, 2, None, 100_000, SSTORE);
    wait_receipt(n, 2);
}

#[test]
fn live_shadow_replay_counts_what_the_candidate_changes() {
    let (datadir, _, cand) = seeded("live-a", "shanghai", |b| {
        b["cancunBlock"] = serde_json::json!("1");
    });
    let port = free_port();
    let n = live(
        "live-a2",
        &datadir,
        &["--shadow-replay", cand.to_str().unwrap()],
        port,
    )
    .unwrap();
    assert!(
        n.log_tail()
            .contains("shadow-replay: running each new block"),
        "{}",
        n.log_tail()
    );
    traffic(&n);
    let t = until(port, &n, |t| {
        metric(t, "xone_shadow_findings_total{kind=\"status\"}") >= 1
    });
    // the creation that uses TSTORE fails on the chain and succeeds under the candidate: a status
    // finding, and the new account in the net state change
    assert_eq!(
        metric(&t, "xone_shadow_findings_total{kind=\"status\"}"),
        1,
        "{t}"
    );
    assert_eq!(
        metric(&t, "xone_shadow_findings_total{kind=\"state\"}"),
        1,
        "{t}"
    );
    for k in ["block", "halt", "output", "logs"] {
        assert_eq!(
            metric(&t, &format!("xone_shadow_findings_total{{kind=\"{k}\"}}")),
            0,
            "{k}"
        );
    }
    assert_eq!(metric(&t, "xone_shadow_expected_total"), 0);
    assert_eq!(metric(&t, "xone_shadow_stopped"), 0);
    assert!(metric(&t, "xone_shadow_blocks_total") >= 1);
    let log = std::fs::read_to_string(n.dir.join("node.log")).unwrap();
    assert!(log.contains(r#"shadow-replay: {"block":"#), "{log}");
    assert!(log.contains(r#""kind":"status""#), "{log}");
    assert!(log.contains(r#""rule":"unexplained""#), "{log}");
}

#[test]
fn live_shadow_replay_expectations_explain_the_intended_change() {
    let (datadir, _, cand) = seeded("live-b", "shanghai", |b| {
        b["cancunBlock"] = serde_json::json!("1");
    });
    let rules = datadir.join("expect.toml");
    std::fs::write(
        &rules,
        r#"
[[rule]]
id = "eip-1153-tstore"
kind = "status"
create = true

[[rule]]
id = "new-contract-account"
kind = "state"
"#,
    )
    .unwrap();
    let port = free_port();
    let n = live(
        "live-b2",
        &datadir,
        &[
            "--shadow-replay",
            cand.to_str().unwrap(),
            "--shadow-replay.expect",
            rules.to_str().unwrap(),
        ],
        port,
    )
    .unwrap();
    traffic(&n);
    let t = until(port, &n, |t| metric(t, "xone_shadow_expected_total") >= 2);
    assert_eq!(metric(&t, "xone_shadow_expected_total"), 2, "{t}");
    for k in ["block", "status", "halt", "output", "logs", "state"] {
        assert_eq!(
            metric(&t, &format!("xone_shadow_findings_total{{kind=\"{k}\"}}")),
            0,
            "{k}"
        );
    }
    let log = std::fs::read_to_string(n.dir.join("node.log")).unwrap();
    assert!(!log.contains(r#""rule":"unexplained""#), "{log}");
}

#[test]
fn live_shadow_replay_flags_are_checked_at_start() {
    let (datadir, _, cand) = seeded("live-c", "shanghai", |_| {});
    let rules = datadir.join("expect.toml");
    std::fs::write(&rules, "[[rule]]\nid = \"x\"\n").unwrap();
    let e = live(
        "live-c1",
        &datadir,
        &["--shadow-replay.expect", rules.to_str().unwrap()],
        free_port(),
    )
    .err()
    .expect("expect without --shadow-replay");
    assert!(e.contains("requires --shadow-replay"), "{e}");
    let e = live(
        "live-c2",
        &datadir,
        &["--shadow-replay", "/nonexistent/candidate.json"],
        free_port(),
    )
    .err()
    .expect("a missing candidate");
    assert!(e.contains("/nonexistent/candidate.json"), "{e}");
    // a rule without a matcher is refused (it would explain everything)
    let e = live(
        "live-c3",
        &datadir,
        &[
            "--shadow-replay",
            cand.to_str().unwrap(),
            "--shadow-replay.expect",
            rules.to_str().unwrap(),
        ],
        free_port(),
    )
    .err()
    .expect("a rule without a matcher");
    assert!(e.contains("--shadow-replay.expect"), "{e}");
}

/// Osaka reprices MODEXP (EIP-7883): a call to it costs more gas and does the same otherwise, so
/// the replay counts a gas-only difference and reports no finding.
#[test]
fn shadow_replay_counts_a_repriced_modexp_as_gas_only() {
    let mut args = SEED.to_vec();
    args.extend(["--dev.hardfork", "prague"]);
    let n = DevNode::start("modexp", &args).unwrap();
    // 2 ^ (2^256 - 1) mod 5 with 32-byte operands: dear enough that the execution gas, not the
    // EIP-7623 calldata floor, sets the gas used (about 1,360 gas before Osaka, 4,080 after)
    let word = |v: u8| format!("{v:064x}");
    let input = format!(
        "{}{}{}{:064x}{}{:064x}",
        word(32),
        word(32),
        word(32),
        2,
        "ff".repeat(32),
        5
    );
    send(
        &n,
        0,
        Some("0x0000000000000000000000000000000000000005"),
        100_000,
        &input,
    );
    wait_receipt(&n, 0);
    let head = hexnum(&n.rpc("eth_blockNumber", "[]")).to_string();
    let datadir = n.kill_keep();
    let forks = datadir.join("dev/forks.json");
    let mut t: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&forks).unwrap()).unwrap();
    for net in t["networks"].as_object_mut().unwrap().values_mut() {
        net["blocks"]["osakaBlock"] = serde_json::json!("1");
    }
    let cand = datadir.join("candidate.json");
    std::fs::write(&cand, t.to_string()).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args([
            "db",
            "shadow-replay",
            "--from",
            "1",
            "--to",
            &head,
            "--datadir",
        ])
        .arg(&datadir)
        .arg("--genesis")
        .arg(datadir.join("dev/genesis.json"))
        .arg("--chainspec")
        .arg(&forks)
        .arg("--candidate")
        .arg(&cand)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains(r#""findings":0"#), "{text}");
    assert!(text.contains(r#""gasOnly":1"#), "{text}");
    assert!(text.contains(r#""txs":1"#), "{text}");
}

/// `xone db shadow-replay` over `1..=head` of a stopped datadir: (success, stdout, stderr).
fn offline(
    datadir: &std::path::Path,
    chainspec: &std::path::Path,
    cand: &std::path::Path,
    head: &str,
) -> (bool, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["db", "shadow-replay", "--from", "1", "--to", head])
        .arg("--datadir")
        .arg(datadir)
        .arg("--genesis")
        .arg(datadir.join("dev/genesis.json"))
        .arg("--chainspec")
        .arg(chainspec)
        .arg("--candidate")
        .arg(cand)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// A dev chain at `fork` with one call of `to` with `input`, stopped: (datadir, forks.json,
/// head). `edit` makes the candidate table, written to `candidate.json`.
fn one_call(
    name: &str,
    fork: &str,
    to: &str,
    input: &str,
    edit: impl Fn(&mut serde_json::Value),
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    String,
) {
    let mut args = SEED.to_vec();
    args.extend(["--dev.hardfork", fork]);
    let n = DevNode::start(name, &args).unwrap();
    send(&n, 0, Some(to), 200_000, input);
    wait_receipt(&n, 0);
    let head = hexnum(&n.rpc("eth_blockNumber", "[]")).to_string();
    let datadir = n.kill_keep();
    let forks = datadir.join("dev/forks.json");
    let mut t: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&forks).unwrap()).unwrap();
    for net in t["networks"].as_object_mut().unwrap().values_mut() {
        edit(&mut net["blocks"]);
    }
    let cand = datadir.join("candidate.json");
    std::fs::write(&cand, t.to_string()).unwrap();
    (datadir, forks, cand, head)
}

/// A candidate without a precompile the chain has: Prague's BLS12-381 G1ADD (0x0b) of two points
/// at infinity returns 128 zero bytes on the chain and nothing under a candidate without Prague.
#[test]
fn a_candidate_without_a_precompile_gives_a_finding() {
    let (datadir, forks, cand, head) = one_call(
        "no-precompile",
        "prague",
        "0x000000000000000000000000000000000000000b",
        &"00".repeat(256),
        |b| b["pragueBlock"] = serde_json::Value::Null,
    );
    let (ok, text, err) = offline(&datadir, &forks, &cand, &head);
    assert!(ok, "{text}{err}");
    assert!(
        text.contains(r#""kind":"output""#) || text.contains(r#""kind":"status""#),
        "{text}"
    );
    assert!(
        text.contains(r#""to":"0x000000000000000000000000000000000000000b""#),
        "{text}"
    );
    assert!(!text.contains(r#""findings":0"#), "{text}");
}

/// Blocks where the candidate gives the chain's rules (its fork is not yet different, or is
/// already active) run only the control arm and count as `sameRules`.
#[test]
fn blocks_with_the_chain_rules_are_skipped() {
    let (datadir, forks, cand, head) = one_call(
        "same-rules",
        "prague",
        "0x000000000000000000000000000000000000000b",
        &"00".repeat(256),
        |b| b["osakaBlock"] = serde_json::json!("1000000"),
    );
    let (ok, text, err) = offline(&datadir, &forks, &cand, &head);
    assert!(ok, "{text}{err}");
    assert!(text.contains(r#""findings":0"#), "{text}");
    assert!(text.contains(&format!(r#""sameRules":{head}"#)), "{text}");
    assert!(text.contains(&format!(r#""blocks":{head}"#)), "{text}");
}

/// The control arm must run the chain's own rules: a datadir replayed with rules that are not the
/// ones it was made under (Cancun at block 1 on a Shanghai chain with a TSTORE creation) is
/// refused before any block runs. (The live stop on a control failure is the unit test
/// `a_control_failure_stops_the_live_replay`.)
#[test]
fn a_control_arm_under_other_rules_is_refused() {
    let mut args = SEED.to_vec();
    args.extend(["--dev.hardfork", "shanghai"]);
    let n = DevNode::start("control-stop", &args).unwrap();
    send(&n, 0, None, 100_000, TSTORE);
    wait_receipt(&n, 0);
    let head = hexnum(&n.rpc("eth_blockNumber", "[]")).to_string();
    let datadir = n.kill_keep();
    let mut t: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(datadir.join("dev/forks.json")).unwrap())
            .unwrap();
    for net in t["networks"].as_object_mut().unwrap().values_mut() {
        net["blocks"]["cancunBlock"] = serde_json::json!("1");
    }
    let wrong = datadir.join("wrong.json");
    std::fs::write(&wrong, t.to_string()).unwrap();
    let (ok, text, err) = offline(&datadir, &wrong, &wrong, &head);
    assert!(!ok, "{text}{err}");
    assert!(
        err.contains("consensus rules of this datadir changed"),
        "{text}{err}"
    );
}
