//! a seeded `--dev` chain resumes from its datadir after a `kill -9`, and an incompatible
//! datadir is refused before anything is written.
mod fixture;

mod ports;
use fixture::DevNode;
use ports::free_port;

const SEED: &[&str] = &["--dev.seed", "resume-fixture", "--dev.period", "1"];

fn head(n: &DevNode) -> u64 {
    let v = n.rpc("eth_blockNumber", "[]");
    u64::from_str_radix(v.as_str().unwrap_or("0x0").trim_start_matches("0x"), 16).unwrap_or(0)
}

fn files(dir: &std::path::Path) -> Vec<(String, u64)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                e.metadata().unwrap().len(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn a_seeded_dev_chain_resumes_with_the_same_blocks_and_state() {
    let n = DevNode::start("resume-a", SEED).unwrap();
    let mined = n.rpc("evm_mine", "[3]");
    assert_eq!(
        mined,
        serde_json::json!("0x0"),
        "evm_mine failed\n{}",
        n.log_tail()
    );
    let h = head(&n);
    assert!(h >= 3, "head {h}\n{}", n.log_tail());
    let hash = n.rpc("eth_getBlockByNumber", &format!(r#"["{h:#x}", false]"#))["hash"].clone();
    let balance = n.rpc(
        "eth_getBalance",
        r#"["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266", "latest"]"#,
    );
    let datadir = n.kill_keep();

    let again = DevNode::start_in("resume-b", SEED, Some(&datadir)).unwrap();
    assert!(head(&again) >= h, "resumed below the old head");
    assert_eq!(
        again.rpc("eth_getBlockByNumber", &format!(r#"["{h:#x}", false]"#))["hash"],
        hash,
        "block {h} is the same block after the restart"
    );
    assert_eq!(
        again.rpc(
            "eth_getBalance",
            r#"["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266", "latest"]"#
        ),
        balance,
        "latest balance failed at head {}\n{}",
        head(&again),
        again.log_tail()
    );
    let _ = again.rpc("eth_blockNumber", "[]");
    let kept = again.kill_keep();
    let _ = std::fs::remove_dir_all(kept);
}

#[test]
fn an_incompatible_or_unseeded_datadir_is_refused_before_any_write() {
    let n = DevNode::start("resume-c", SEED).unwrap();
    let datadir = n.kill_keep();
    let before = (files(&datadir), files(&datadir.join("dev")));
    let genesis = std::fs::read(datadir.join("dev/genesis.json")).unwrap();
    // another seed: another validator, another genesis
    let Err(e) = DevNode::start_in(
        "resume-d",
        &["--dev.seed", "other", "--dev.period", "1"],
        Some(&datadir),
    ) else {
        panic!("a datadir of another seed was accepted")
    };
    assert!(e.contains("another dev fixture"), "{e}");
    // no seed: the old refusal
    let Err(e) = DevNode::start_in("resume-e", &["--dev.period", "1"], Some(&datadir)) else {
        panic!("an unseeded dev start resumed a datadir")
    };
    assert!(e.contains("not empty"), "{e}");
    assert_eq!(
        std::fs::read(datadir.join("dev/genesis.json")).unwrap(),
        genesis
    );
    assert_eq!(
        before,
        (files(&datadir), files(&datadir.join("dev"))),
        "the datadir changed"
    );
    let _ = std::fs::remove_dir_all(datadir);
}

/// `db verify-state` recomputes the head state root of a stopped datadir.
#[test]
fn db_verify_state_matches_a_stopped_dev_datadir() {
    let n = DevNode::start("verify-state", SEED).unwrap();
    assert_eq!(
        n.rpc("evm_mine", "[3]"),
        serde_json::json!("0x0"),
        "{}",
        n.log_tail()
    );
    let datadir = n.kill_keep();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["db", "verify-state", "--datadir"])
        .arg(&datadir)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("matches"), "{text}");
    let _ = std::fs::remove_dir_all(datadir);
}

/// `db re-execute` runs a stored dev range again with 1 and 3 tasks and reports a match.
/// A mined transaction reads the balance of address zero, the dev header's coinbase. The producer warms the seal
/// signer, not the coinbase, so a replay that takes the coinbase as author is 2,500 gas short.
#[test]
fn db_re_execute_matches_a_stopped_dev_datadir() {
    let n = DevNode::start("re-execute", SEED).unwrap();
    let hexnum = |v: serde_json::Value| {
        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let chain = hexnum(n.rpc("eth_chainId", "[]"));
    let price = u128::from(hexnum(n.rpc("eth_gasPrice", "[]"))) * 2;
    // the first developer account of the public test mnemonic
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        )
        .unwrap()
        .try_into()
        .unwrap(),
    )
    .unwrap();
    // init code: BALANCE(0x0), POP, STOP
    let init = alloy_primitives::Bytes::from(alloy_primitives::hex::decode("6000315000").unwrap());
    let raw = xone_node::build_bench::sign(&key, chain, 0, None, price, 100_000, None, &init);
    let h = n.rpc(
        "eth_sendRawTransaction",
        &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
    );
    assert!(h.is_string(), "{h} {}", n.log_tail());
    assert_eq!(
        n.rpc("evm_mine", "[5]"),
        serde_json::json!("0x0"),
        "{}",
        n.log_tail()
    );
    let datadir = n.kill_keep();
    for tasks in ["1", "3"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
            .args([
                "db",
                "re-execute",
                "--from",
                "1",
                "--to",
                "5",
                "--chunk",
                "2",
                "--tasks",
                tasks,
                "--datadir",
            ])
            .arg(&datadir)
            .arg("--genesis")
            .arg(datadir.join("dev/genesis.json"))
            .arg("--chainspec")
            .arg(datadir.join("dev/forks.json"))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "tasks {tasks}: {text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.contains(r#""bad":0"#), "{text}");
    }
    let _ = std::fs::remove_dir_all(datadir);
}

/// `bench big-block` merges stored dev blocks that hold signed transfers and creations into
/// payloads; every receipt and each payload's single merged state root match the stored ones.
#[test]
fn bench_big_block_merges_stored_blocks_and_matches_their_roots() {
    let n = DevNode::start("big-block", SEED).unwrap();
    let hexnum = |v: serde_json::Value| {
        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let chain = hexnum(n.rpc("eth_chainId", "[]"));
    let price = u128::from(hexnum(n.rpc("eth_gasPrice", "[]"))) * 2;
    // the first developer account of the public test mnemonic
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        )
        .unwrap()
        .try_into()
        .unwrap(),
    )
    .unwrap();
    // init code: SSTORE slots 1..3, then return no code
    let init = alloy_primitives::Bytes::from(
        alloy_primitives::hex::decode("60016001556002600255600360035500").unwrap(),
    );
    for i in 0..12u64 {
        let (to, gas, data) = if i % 2 == 0 {
            (
                Some(alloy_primitives::Address::repeat_byte(0xa0 + i as u8)),
                21_000,
                alloy_primitives::Bytes::new(),
            )
        } else {
            (None, 200_000, init.clone())
        };
        let raw = xone_node::build_bench::sign(&key, chain, i, None, price, gas, to, &data);
        let h = n.rpc(
            "eth_sendRawTransaction",
            &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
        );
        assert!(h.is_string(), "tx {i}: {h} {}", n.log_tail());
        if i % 2 == 1 {
            n.rpc("evm_mine", "[1]");
        }
    }
    n.rpc("evm_mine", "[1]");
    let datadir = n.kill_keep();
    let run = |merge: &str, count: &str| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
            .arg("--datadir")
            .arg(&datadir)
            .arg("--override.genesis")
            .arg(datadir.join("dev/genesis.json"))
            .arg("--chainspec")
            .arg(datadir.join("dev/forks.json"))
            .args([
                "bench",
                "big-block",
                "--from",
                "1",
                "--merge",
                merge,
                "--count",
                count,
            ])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(
            out.status.success(),
            "merge {merge}: {text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        text
    };
    // each run covers blocks 1..=6, so each sees the same transactions
    let mut seen = Vec::new();
    for (merge, count) in [("1", "6"), ("3", "2"), ("6", "1")] {
        let text = run(merge, count);
        assert!(text.contains("all roots and receipts match"), "{text}");
        let txs: usize = text
            .lines()
            .filter(|l| l.starts_with("payload"))
            .filter_map(|l| {
                l.split(": ")
                    .nth(1)?
                    .split(' ')
                    .next()?
                    .parse::<usize>()
                    .ok()
            })
            .sum();
        assert!(txs >= 6, "{text}");
        seen.push(txs);
    }
    assert!(seen.iter().all(|t| *t == seen[0]), "{seen:?}");
    let _ = std::fs::remove_dir_all(datadir);
}

/// a Shanghai dev chain replayed under a candidate that turns Cancun on: a creation that
/// uses TSTORE fails on the chain and succeeds under the candidate, and that is the one finding.
/// The datadir's own fork table as the candidate finds nothing.
#[test]
fn db_shadow_replay_reports_what_a_candidate_fork_changes() {
    let mut args = SEED.to_vec();
    args.extend(["--dev.hardfork", "shanghai"]);
    let n = DevNode::start("shadow", &args).unwrap();
    let hexnum = |v: serde_json::Value| {
        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let chain = hexnum(n.rpc("eth_chainId", "[]"));
    let price = u128::from(hexnum(n.rpc("eth_gasPrice", "[]"))) * 2;
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        )
        .unwrap()
        .try_into()
        .unwrap(),
    )
    .unwrap();
    let hex = |s: &str| alloy_primitives::Bytes::from(alloy_primitives::hex::decode(s).unwrap());
    let txs = [
        (
            Some(alloy_primitives::Address::repeat_byte(0xa1)),
            21_000,
            hex(""),
        ),
        // PUSH1 1 PUSH1 0 TSTORE STOP: an invalid opcode before Cancun
        (None, 100_000, hex("600160005d00")),
        // PUSH1 1 PUSH1 1 SSTORE STOP: the same either way
        (None, 100_000, hex("600160015500")),
    ];
    for (i, (to, gas, data)) in txs.iter().enumerate() {
        let raw = xone_node::build_bench::sign(&key, chain, i as u64, None, price, *gas, *to, data);
        let h = n.rpc(
            "eth_sendRawTransaction",
            &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
        );
        assert!(h.is_string(), "tx {i}: {h} {}", n.log_tail());
    }
    n.rpc("evm_mine", "[2]");
    let head = hexnum(n.rpc("eth_blockNumber", "[]")).to_string();
    let datadir = n.kill_keep();
    let forks = datadir.join("dev/forks.json");
    let mut t: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&forks).unwrap()).unwrap();
    for net in t["networks"].as_object_mut().unwrap().values_mut() {
        net["blocks"]["cancunBlock"] = serde_json::json!("1");
    }
    let cand = datadir.join("candidate.json");
    std::fs::write(&cand, t.to_string()).unwrap();
    let run = |c: &std::path::Path| {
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
            .arg(c)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        text
    };
    let same = run(&forks);
    assert!(same.contains(r#""findings":0"#), "{same}");
    let text = run(&cand);
    let status: Vec<&str> = text
        .lines()
        .filter(|l| l.contains(r#""kind":"status""#))
        .collect();
    assert_eq!(status.len(), 1, "{text}");
    assert!(status[0].contains(r#""txIndex":1"#), "{text}");
    assert!(text.contains(r#""txs":3"#), "{text}");
    assert!(text.contains(r#""rule":"unexplained""#), "{text}");

    // an expectations file: the creation's status change is the intended Cancun difference
    let expect = |rules: &str, extra: &[&str]| {
        let path = datadir.join("expect.toml");
        std::fs::write(&path, rules).unwrap();
        std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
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
            .arg("--expect")
            .arg(&path)
            .args(extra)
            .output()
            .unwrap()
    };
    let hit = r#"[[rule]]
id = "eip-1153-tstore"
why = "Cancun adds TSTORE"
kind = "status"
create = true

[[rule]]
id = "eip-1153-created-account"
why = "the creation that now succeeds leaves its contract in the state"
kind = "state"
detail = "control None"
"#;
    let out = expect(hit, &["--fail-on-unexplained"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains(r#""rule":"eip-1153-tstore""#), "{text}");
    assert!(
        text.contains(r#""rule":"eip-1153-created-account""#),
        "{text}"
    );
    assert!(
        text.contains(r#""findings":0"#) && text.contains(r#""expected":2"#),
        "{text}"
    );
    // only the first rule: the state change it causes is still unexplained
    let out = expect(
        &hit.split("[[rule]]")
            .take(2)
            .collect::<Vec<_>>()
            .join("[[rule]]"),
        &[],
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(r#""findings":1"#) && text.contains(r#""expected":1"#),
        "{text}"
    );
    // the status rule now names another contract: that finding stays, and the flag fails the run
    let miss = hit.replace(
        "create = true",
        "to = \"0x00000000000000000000000000000000000000a1\"",
    );
    let out = expect(&miss, &[]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(r#""findings":1"#) && text.contains(r#""expected":1"#),
        "{text}"
    );
    let out = expect(&miss, &["--fail-on-unexplained"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // a rule with no matcher is refused before any replay
    let out = expect("[[rule]]\nid = \"all\"\n", &[]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no matcher"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(datadir);
}

/// with `--witness.precompute` the head's witness is made after import and served by
/// `debug_executionWitness`, the same as a witness made on request.
#[test]
fn witness_precompute_serves_the_head_witness() {
    let mut args = SEED.to_vec();
    args.extend([
        "--witness.precompute",
        "4",
        "--http.api",
        "eth,debug,net,web3",
    ]);
    let n = DevNode::start("witness-pre", &args).unwrap();
    n.rpc("evm_mine", "[3]");
    std::thread::sleep(std::time::Duration::from_millis(500));
    let a = n.rpc("debug_executionWitness", r#"["latest"]"#);
    assert!(
        a["headers"].as_array().is_some_and(|h| !h.is_empty()),
        "{a} {}",
        n.log_tail()
    );
    let num = n.rpc("eth_blockNumber", "[]");
    let b = n.rpc(
        "debug_executionWitness",
        &format!(r#"["{}"]"#, num.as_str().unwrap()),
    );
    assert!(b.is_object(), "{b}");
    let log = n.log_tail();
    assert!(log.contains("precomputing the execution witness"), "{log}");
    assert!(!log.contains("not precomputed"), "{log}");
    let datadir = n.kill_keep();
    let _ = std::fs::remove_dir_all(datadir);
}

/// the witness the cache serves is byte for byte the one a node without the flag makes by
/// executing the same block on the same datadir.
#[test]
fn a_precomputed_witness_equals_the_executed_one() {
    let mut with = SEED.to_vec();
    with.extend([
        "--witness.precompute",
        "8",
        "--http.api",
        "eth,debug,net,web3",
    ]);
    let a = DevNode::start("witness-eq-a", &with).unwrap();
    a.rpc("evm_mine", "[3]");
    std::thread::sleep(std::time::Duration::from_millis(800));
    let num = head(&a);
    let at = format!(r#"["{num:#x}"]"#);
    let cached = a.rpc("debug_executionWitness", &at);
    assert!(
        cached["state"].as_array().is_some_and(|s| !s.is_empty()),
        "{cached} {}",
        a.log_tail()
    );
    assert!(
        !a.log_tail().contains("not precomputed"),
        "{}",
        a.log_tail()
    );
    let datadir = a.kill_keep();

    let mut without = SEED.to_vec();
    without.extend(["--http.api", "eth,debug,net,web3"]);
    let b = DevNode::start_in("witness-eq-b", &without, Some(&datadir)).unwrap();
    let executed = b.rpc("debug_executionWitness", &at);
    assert_eq!(cached, executed, "block {num}");
    let kept = b.kill_keep();
    let _ = std::fs::remove_dir_all(kept);
}

/// One value of the node's `/metrics` text.
fn scrape(port: u16, name: &str) -> u64 {
    use std::io::{Read, Write};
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
    out.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in the scrape"))
}

/// The entries of one table in `xone db stats`.
fn table_entries(datadir: &std::path::Path, table: &str) -> u64 {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["db", "stats", "--datadir"])
        .arg(datadir)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.lines()
        .find_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == table).then(|| w.next()?.replace(',', "").parse().ok())?
        })
        .unwrap_or_else(|| panic!("no {table} row:\n{text}"))
}

/// `--witness.keep` stores the witnesses of the last heads in the datadir (and makes them
/// without `--witness.precompute`), keeps no more than its window, and after a kill -9 and a
/// restart `debug_executionWitness` answers for those blocks from the stored rows, byte for byte
/// as before.
#[test]
fn witness_keep_serves_the_stored_witnesses_after_a_restart() {
    let mut args = SEED.to_vec();
    args.extend(["--witness.keep", "3", "--http.api", "eth,debug,net,web3"]);
    let a = DevNode::start("witness-keep-a", &args).unwrap();
    a.rpc("evm_mine", "[4]");
    std::thread::sleep(std::time::Duration::from_millis(2500));
    let top = head(&a);
    assert!(top >= 6, "head {top} {}", a.log_tail());
    let at = |n: u64| format!(r#"["{n:#x}"]"#);
    let before: Vec<_> = [top - 2, top - 1]
        .into_iter()
        .map(|n| (n, a.rpc("debug_executionWitness", &at(n))))
        .collect();
    for (n, w) in &before {
        assert!(
            w["state"].as_array().is_some_and(|s| !s.is_empty()),
            "block {n}: {w} {}",
            a.log_tail()
        );
    }
    let log = a.log_tail();
    assert!(log.contains("the last 3 in the datadir"), "{log}");
    assert!(!log.contains("not kept in the datadir"), "{log}");
    let datadir = a.kill_keep();
    let rows = table_entries(&datadir, "Witnesses");
    assert!((1..=3).contains(&rows), "{rows} rows for a window of 3");

    let port = free_port();
    let p = port.to_string();
    let mut again = SEED.to_vec();
    again.extend([
        "--witness.keep",
        "3",
        "--http.api",
        "eth,debug,net,web3",
        "--metrics",
        "--metrics.addr",
        "127.0.0.1",
        "--metrics.port",
        &p,
    ]);
    let b = DevNode::start_in("witness-keep-b", &again, Some(&datadir)).unwrap();
    let mut from_disk = 0;
    for (n, w) in &before {
        let got = b.rpc("debug_executionWitness", &at(*n));
        assert_eq!(&got, w, "block {n} after the restart");
        from_disk = scrape(port, "xone_witness_store_hits_total");
    }
    assert!(
        from_disk >= 1,
        "no witness came from the datadir {}",
        b.log_tail()
    );
    let kept = b.kill_keep();
    let _ = std::fs::remove_dir_all(kept);
}

/// without `--witness.keep` nothing is stored, `--witness.precompute` stays in memory only.
#[test]
fn witness_precompute_alone_stores_nothing() {
    let mut args = SEED.to_vec();
    args.extend([
        "--witness.precompute",
        "4",
        "--http.api",
        "eth,debug,net,web3",
    ]);
    let a = DevNode::start("witness-nokeep", &args).unwrap();
    a.rpc("evm_mine", "[3]");
    std::thread::sleep(std::time::Duration::from_millis(800));
    let w = a.rpc("debug_executionWitness", r#"["latest"]"#);
    assert!(w.is_object(), "{w}");
    let datadir = a.kill_keep();
    assert_eq!(table_entries(&datadir, "Witnesses"), 0);
    let _ = std::fs::remove_dir_all(datadir);
}

/// The whole `/metrics` text of a running node.
fn scrape_all(port: u16) -> String {
    use std::io::{Read, Write};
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

fn sample(text: &str, name: &str) -> f64 {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in the scrape"))
}

/// A running `--dev --metrics` node exports the block import parity series, and each block it
/// mints moves them: the import count and gas counter grow, the last-block gauges and the head
/// received time follow the newest block.
#[test]
fn block_import_series_are_exported_and_move() {
    let port = free_port();
    let p = port.to_string();
    let mut args = SEED.to_vec();
    args.extend([
        "--metrics",
        "--metrics.addr",
        "127.0.0.1",
        "--metrics.port",
        &p,
    ]);
    let n = DevNode::start("import-series", &args).unwrap();
    n.rpc("evm_mine", "[2]");
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let a = scrape_all(port);
    for fam in [
        "# TYPE xone_block_gas_used gauge",
        "# TYPE xone_block_import_last_seconds gauge",
        "# TYPE xone_block_import_gas_total counter",
        "# TYPE xone_head_block_received_timestamp_seconds gauge",
        "# TYPE xone_block_import_seconds histogram",
    ] {
        assert!(a.contains(fam), "missing {fam}\n{}", n.log_tail());
    }
    let count_a = sample(&a, "xone_block_import_seconds_count");
    let recv_a = sample(&a, "xone_head_block_received_timestamp_seconds");
    assert!(count_a >= 2.0, "{a}");
    assert!(sample(&a, "xone_block_import_last_seconds") > 0.0, "{a}");
    assert!(recv_a > 1.7e9, "{recv_a}");

    // a block with a transaction: gas used moves off zero and the gas counter grows by it
    let hexnum = |v: serde_json::Value| {
        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let chain = hexnum(n.rpc("eth_chainId", "[]"));
    let price = u128::from(hexnum(n.rpc("eth_gasPrice", "[]"))) * 2;
    // the first developer account of the public test mnemonic
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        )
        .unwrap()
        .try_into()
        .unwrap(),
    )
    .unwrap();
    // init code: BALANCE(0x0), POP, STOP; a creation uses at least 53,000 gas
    let init = alloy_primitives::Bytes::from(alloy_primitives::hex::decode("6000315000").unwrap());
    let raw = xone_node::build_bench::sign(&key, chain, 0, None, price, 100_000, None, &init);
    let h = n.rpc(
        "eth_sendRawTransaction",
        &format!(r#"["0x{}"]"#, alloy_primitives::hex::encode(&raw)),
    );
    assert!(h.is_string(), "{h} {}", n.log_tail());
    n.rpc("evm_mine", "[1]");
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let b = scrape_all(port);
    assert!(
        sample(&b, "xone_block_import_seconds_count") > count_a,
        "{b}"
    );
    assert!(sample(&b, "xone_head_block_received_timestamp_seconds") >= recv_a);
    assert!(
        sample(&b, "xone_block_import_gas_total")
            >= sample(&a, "xone_block_import_gas_total") + 53_000.0,
        "{b}"
    );
    let kept = n.kill_keep();
    let _ = std::fs::remove_dir_all(kept);
}
