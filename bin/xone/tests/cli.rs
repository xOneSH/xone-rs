//! Process-level tests of the xone binary.

mod ports;
use ports::free_port;
use std::{
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use xone_chainspec::Network;

fn xone(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xone-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn version_prints_and_never_touches_the_datadir() {
    let dd = scratch("version");
    let dd = dd.to_str().unwrap_or_default();
    for args in [
        vec!["--version"],
        vec!["-version"],
        vec!["-V"],
        vec!["version"],
        vec!["--datadir", dd, "--version"],
        vec!["-datadir", dd, "-version"],
        vec!["--datadir", dd, "--apothem", "version"],
    ] {
        let t = Instant::now();
        let o = xone(&args);
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "{args:?} took {:?}",
            t.elapsed()
        );
        assert!(o.status.success(), "{args:?}");
        assert!(out(&o).starts_with("xone/v"), "{args:?}: {}", out(&o));
        assert!(
            !std::path::Path::new(dd).exists(),
            "{args:?} created the datadir"
        );
    }
}

#[test]
fn unknown_flag_exits_2() {
    for args in [
        vec!["--no-such-flag"],
        vec!["-no.such"],
        vec!["--datadir"],
        vec!["--http=maybe", "dumpconfig"],
    ] {
        assert_eq!(xone(&args).status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn single_and_double_dash_give_the_same_config() {
    let a = xone(&[
        "--datadir",
        "d",
        "--http",
        "--http.port",
        "9001",
        "--maxpeers=7",
        "--nat",
        "extip:1.2.3.4",
        "dumpconfig",
    ]);
    let b = xone(&[
        "-datadir",
        "d",
        "-http",
        "-http.port",
        "9001",
        "-maxpeers=7",
        "-nat",
        "extip:1.2.3.4",
        "dumpconfig",
    ]);
    assert!(
        a.status.success() && out(&a).contains("port = 9001"),
        "{}",
        out(&a)
    );
    assert_eq!(out(&a), out(&b));
    assert!(out(&a).contains("max_peers = 7"));
}

#[test]
fn flags_win_over_the_config_file_and_dump_reloads() {
    let d = scratch("cfg");
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    let file = d.join("c.toml");
    std::fs::write(
        &file,
        "[http]\nport = 9000\nenabled = true\n[p2p]\nmax_peers = 11\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let f = file.to_str().unwrap_or_default();
    let o = xone(&["--config", f, "--http.port", "9100", "dumpconfig"]);
    let text = out(&o);
    assert!(
        text.contains("port = 9100") && text.contains("max_peers = 11"),
        "{text}"
    );
    let again = d.join("again.toml");
    std::fs::write(&again, &text).unwrap_or_else(|e| panic!("{e}"));
    let o2 = xone(&["--config", again.to_str().unwrap_or_default(), "dumpconfig"]);
    assert_eq!(text, out(&o2));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn init_prints_the_chainspec_hash_for_the_four_genesis_files() {
    let d = scratch("init");
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    for n in Network::ALL {
        let g = d.join(format!("{}.json", n.name()));
        std::fs::write(&g, n.genesis_json()).unwrap_or_else(|e| panic!("{e}"));
        let dd = d.join(format!("data-{}", n.name()));
        let o = xone(&[
            "--datadir",
            dd.to_str().unwrap_or_default(),
            "init",
            g.to_str().unwrap_or_default(),
        ]);
        // QNet runs only in a build with the hybrid consensus and handshake (`QNET_BUILD`); any
        // other build refuses it with the reason, and that refusal is what is checked
        if n == Network::Qnet && !cfg!(all(feature = "pq-devnet", feature = "rlpx-pq")) {
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(
                !o.status.success()
                    && err.contains("needs a binary built with the pq-devnet and rlpx-pq features"),
                "qnet in a build without its features: {err}"
            );
            continue;
        }
        assert!(
            o.status.success(),
            "{}: {}",
            n.name(),
            String::from_utf8_lossy(&o.stderr)
        );
        let want = format!(
            "chain id: {}\ngenesis hash: {}\n",
            n.spec().chain_id,
            n.spec().genesis_hash
        );
        assert_eq!(out(&o), want, "{}", n.name());
        // init records no state mode: the chain is the genesis file's, not a public default
        assert!(!dd.join("state-mode").exists(), "{}", n.name());
        // `--override.genesis` start-up path and the genesis-hash subcommand agree
        let h = xone(&["genesis-hash", "--network", n.name()]);
        assert_eq!(out(&h).trim(), n.spec().genesis_hash.to_string());
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn datadir_for_chain_x_refuses_chain_y() {
    let d = scratch("mismatch");
    let g = {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        let g = d.join("apothem.json");
        std::fs::write(&g, Network::Apothem.genesis_json()).unwrap_or_else(|e| panic!("{e}"));
        g
    };
    let dd = d.join("data");
    let dd = dd.to_str().unwrap_or_default();
    assert!(
        xone(&["--datadir", dd, "init", g.to_str().unwrap_or_default()])
            .status
            .success()
    );
    let o = xone(&["--datadir", dd, "--xdcmainnet"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("initialised for chain 51") && err.contains("chain 50"),
        "{err}"
    );
    let o = xone(&["--datadir", dd, "--apothem", "--networkid", "50"]);
    assert_eq!(o.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&d);
}

/// `xone evm t8n` writes geth's files byte for byte (the vectors of conformance/vectors/t8n),
/// exits 3 on an unknown fork, and exits 2 when London input has no required base fee.
#[test]
fn evm_t8n_writes_geth_files() {
    let v = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors/t8n/create");
    let out = scratch("t8n");
    std::fs::create_dir_all(&out).unwrap_or_else(|e| panic!("{e}"));
    let p = |f: &str| v.join(f).to_string_lossy().into_owned();
    let (alloc, env, txs) = (p("alloc.json"), p("env.json"), p("txs.rlp"));
    let o = out.to_string_lossy().into_owned();
    let run = |fork: &str| {
        xone(&[
            "evm",
            "t8n",
            "--input.alloc",
            &alloc,
            "--input.env",
            &env,
            "--input.txs",
            &txs,
            "--state.fork",
            fork,
            "--state.chainid",
            "51",
            "--state.reward",
            "-1",
            "--output.basedir",
            &o,
            "--output.result",
            "r.json",
            "--output.alloc",
            "a.json",
        ])
    };
    let r = run("ConstantinopleFix");
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    for (got, want) in [("r.json", "exp-result.json"), ("a.json", "exp-alloc.json")] {
        assert_eq!(
            std::fs::read(out.join(got)).unwrap_or_default(),
            std::fs::read(v.join(want)).unwrap_or_default(),
            "{got}"
        );
    }
    assert_eq!(run("London").status.code(), Some(2)); // this fixture has no baseFee
    assert_eq!(run("Nope").status.code(), Some(3));
    let _ = std::fs::remove_dir_all(&out);
}

fn kill(pid: u32) {
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
}

#[test]
fn sigterm_stops_the_node_and_ten_in_a_row_are_one_stop() {
    let d = scratch("signal");
    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args([
            "--datadir",
            d.to_str().unwrap_or_default(),
            "--apothem",
            "--port",
            "0",
            "--nodiscover",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let mut lines =
        BufReader::new(child.stdout.take().unwrap_or_else(|| panic!("no stdout"))).lines();
    // a new Apothem datadir is on disk state: its start-up lines come first
    let first = lines
        .by_ref()
        .map_while(Result::ok)
        .find(|l| l.starts_with("started chain 51 genesis 0x"));
    assert!(first.is_some(), "no start line");
    let t = Instant::now();
    for _ in 0..10 {
        kill(child.id());
    }
    let status = child.wait().unwrap_or_else(|e| panic!("{e}"));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert!(status.success(), "{status}");
    let rest: Vec<String> = lines.map_while(Result::ok).collect();
    assert_eq!(
        rest.iter().filter(|l| *l == "stopped").count(),
        1,
        "{rest:?}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// `--log.format json`: every stdout line of a start and a SIGTERM stop is one JSON object.
#[test]
fn json_log_lines_parse() {
    let d = scratch("jsonlog");
    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args([
            "--datadir",
            d.to_str().unwrap_or_default(),
            "--apothem",
            "--port",
            "0",
            "--nodiscover",
            "--verbosity",
            "4",
            "--log.format",
            "json",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let out = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let reader = std::thread::spawn(move || {
        BufReader::new(out)
            .lines()
            .map_while(Result::ok)
            .collect::<Vec<_>>()
    });
    std::thread::sleep(Duration::from_secs(3));
    kill(child.id());
    assert!(child.wait().unwrap_or_else(|e| panic!("{e}")).success());
    let seen = reader.join().unwrap_or_default();
    assert!(
        seen.iter().any(|l| l.contains("started chain 51")),
        "{seen:?}"
    );
    assert!(
        seen.last()
            .is_some_and(|l| l.contains("\"msg\":\"stopped\"")),
        "{seen:?}"
    );
    for l in &seen {
        let v: serde_json::Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}"));
        assert!(
            v["t"].is_u64() && v["lvl"].is_string() && v["msg"].is_string(),
            "{l}"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// `xone --dev`: a chain of its own that seals alone, with no other input; refusals of the conflicting flags.
#[test]
fn dev_seals_blocks_alone() {
    let d = scratch("dev");
    let o = xone(&["--dev", "--networkid", "50"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("--networkid"),
        "{o:?}"
    );
    let o = xone(&["--dev", "--keystore", "/k.json"]);
    assert_eq!(o.status.code(), Some(1));
    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args([
            "--dev",
            "--dev.period",
            "1",
            "--datadir",
            d.to_str().unwrap_or_default(),
            "--port",
            "0",
            "--http.port",
            "0",
            "--authrpc.port",
            "0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let err = child.stderr.take().unwrap_or_else(|| panic!("no stderr"));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    let t = Instant::now();
    let mut sealed = 0;
    let mut log = Vec::new();
    while sealed < 3 && t.elapsed() < Duration::from_secs(120) {
        if let Ok(l) = rx.recv_timeout(Duration::from_secs(1)) {
            sealed +=
                usize::from(l.starts_with("producer: block ") && l.contains("sealed and sent"));
            log.push(l);
        }
    }
    kill(child.id());
    let _ = child.wait();
    let banner = {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(
            &mut child.stdout.take().unwrap_or_else(|| panic!("no stdout")),
            &mut s,
        );
        s
    };
    assert!(
        sealed >= 3,
        "{sealed} blocks sealed in 120 s\n{banner}\n{}",
        log.join("\n")
    );
    assert!(banner.starts_with("dev chain 1337"), "{banner}");
    assert!(banner.contains("started chain 1337"), "{banner}");
    // only the public genesis and fork table are written; the validator key is not
    let files: Vec<_> = std::fs::read_dir(d.join("dev"))
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
        .map(|e| e.file_name().into_string().unwrap_or_default())
        .collect();
    assert_eq!(files.len(), 2, "{files:?}");
    let _ = std::fs::remove_dir_all(&d);
}

/// Blocks 0..=`to` of the committed Apothem vectors, as the blocks of a geth export file.
fn vector_blocks(to: usize) -> Vec<Vec<u8>> {
    use std::io::Read;
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(p).unwrap_or_else(|e| panic!("{e}")))
        .read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("{e}"));
    text.lines()
        .take(to + 1)
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}"));
            let raw: alloy_primitives::Bytes =
                serde_json::from_value(v["raw"].clone()).unwrap_or_else(|e| panic!("{e}"));
            raw.to_vec()
        })
        .collect()
}

#[test]
fn import_and_export_run_the_pipeline_and_write_geth_block_files() {
    let dir = scratch("blockfile");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let blocks = vector_blocks(200);
    let input = dir.join("in.rlp");
    std::fs::write(&input, blocks.concat()).unwrap_or_else(|e| panic!("{e}"));
    let input = input.to_str().unwrap_or_default();

    let o = xone(&["import", input, "--verify-only"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).starts_with("imported 200 blocks"), "{}", out(&o));
    assert!(out(&o).contains("head 200 0x"), "{}", out(&o));

    // `export <file> from to`: blocks 50..=99 of the file, byte for byte
    let part = dir.join("part.rlp");
    let part = part.to_str().unwrap_or_default();
    let o = xone(&["export", part, "50", "99", "--input", input]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        std::fs::read(part).unwrap_or_else(|e| panic!("{e}")),
        blocks[50..100].concat()
    );
    // without a range: the whole chain, genesis included
    let all = dir.join("all.rlp");
    let all = all.to_str().unwrap_or_default();
    assert!(xone(&["export", all, "--input", input]).status.success());
    assert_eq!(
        std::fs::read(all).unwrap_or_else(|e| panic!("{e}")),
        blocks.concat()
    );
    // a range above the head, and a missing file, exit 1 with a message
    let o = xone(&["export", part, "0", "201", "--input", input]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("larger than head block 200"));
    let o = xone(&["import", "/nonexistent/blocks.rlp", "--verify-only"]);
    assert_eq!(o.status.code(), Some(1));
}

/// The Gate D devnet fixture (`crates/xone-node/tests/fixtures/sibling`): its genesis (V2 from block 30)
/// and blocks 0..=64 of one chain, as a geth block file.
fn sibling_chain(dir: &std::path::Path) -> (PathBuf, Vec<Vec<u8>>) {
    use std::io::Read;
    let fx = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/xone-node/tests/fixtures/sibling");
    let gunzip = |name: &str| {
        let mut text = String::new();
        flate2::read::GzDecoder::new(
            std::fs::File::open(fx.join(name)).unwrap_or_else(|e| panic!("{e}")),
        )
        .read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("{e}"));
        text
    };
    let genesis = dir.join("genesis.json");
    std::fs::write(&genesis, gunzip("genesis.json.gz")).unwrap_or_else(|e| panic!("{e}"));
    let blocks = gunzip("blocks.jsonl.gz")
        .lines()
        .take(65)
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}"));
            let raw: alloy_primitives::Bytes =
                serde_json::from_value(v["raw"].clone()).unwrap_or_else(|e| panic!("{e}"));
            raw.to_vec()
        })
        .collect();
    (genesis, blocks)
}

/// The verification forms run the node's import path on a temporary datadir: a file past the
/// V2 switch passes, a bad block fails naming it, and the temporary datadir is gone either way.
#[test]
fn verify_only_and_export_input_use_the_node_import_on_a_temporary_datadir() {
    let dir = scratch("verify-datadir");
    let tmp = dir.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("{e}"));
    let (genesis, blocks) = sibling_chain(&dir);
    let genesis = genesis.to_str().unwrap_or_default();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_xone"))
            .args(["--override.genesis", genesis])
            .args(args)
            .env("TMPDIR", &tmp)
            .output()
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let left = || {
        std::fs::read_dir(&tmp)
            .unwrap_or_else(|e| panic!("{e}"))
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };
    let good = dir.join("good.rlp");
    std::fs::write(&good, blocks.concat()).unwrap_or_else(|e| panic!("{e}"));
    let good = good.to_str().unwrap_or_default();

    // 64 blocks, V2 from block 30: the in-memory V1 executor stopped at the switch
    let o = run(&["import", good, "--verify-only"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).starts_with("imported 64 blocks"), "{}", out(&o));
    assert!(out(&o).contains("head 64 0x"), "{}", out(&o));
    assert_eq!(
        left(),
        Vec::<String>::new(),
        "temporary datadir left after a pass"
    );

    // export --input writes the same bytes back, V2 blocks included
    let all = dir.join("all.rlp");
    let all = all.to_str().unwrap_or_default();
    let o = run(&["export", all, "--input", good]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        std::fs::read(all).unwrap_or_else(|e| panic!("{e}")),
        blocks.concat()
    );
    assert_eq!(
        left(),
        Vec::<String>::new(),
        "temporary datadir left after an export"
    );

    // block 40 with one byte of its state root changed: refused, and the error names block 40
    let mut bad = blocks.clone();
    let len = |b: u8| {
        if b >= 0xf8 {
            1 + usize::from(b - 0xf7)
        } else {
            1
        }
    };
    let b40 = &mut bad[40];
    // block list, header list, then parent hash (33), uncle hash (33), coinbase (21), root prefix (1)
    let at = len(b40[0]) + len(b40[len(b40[0])]) + 33 + 33 + 21 + 1;
    b40[at] ^= 0x01;
    let badf = dir.join("bad.rlp");
    std::fs::write(&badf, bad.concat()).unwrap_or_else(|e| panic!("{e}"));
    let badf = badf.to_str().unwrap_or_default();
    for o in [
        run(&["import", badf, "--verify-only"]),
        run(&["export", all, "--input", badf]),
    ] {
        assert_eq!(o.status.code(), Some(1), "{}", out(&o));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("block 40"), "{err}");
        assert!(!out(&o).contains("imported"), "{}", out(&o));
        assert_eq!(
            left(),
            Vec::<String>::new(),
            "temporary datadir left after a failure"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `xone bench sync` imports the blocks below --from untimed and times --from..--to.
#[test]
fn bench_sync_times_the_range_and_prints_the_splits() {
    let dir = scratch("bench-sync");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let input = dir.join("in.rlp");
    std::fs::write(&input, vector_blocks(200).concat()).unwrap_or_else(|e| panic!("{e}"));
    let data = dir.join("data");
    let o = xone(&[
        "--apothem",
        "--datadir",
        data.to_str().unwrap_or_default(),
        "bench",
        "sync",
        input.to_str().unwrap_or_default(),
        "--from",
        "51",
        "--to",
        "150",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let s = out(&o);
    assert!(s.starts_with("bench sync: blocks 51..150 (100)"), "{s}");
    assert!(
        s.contains("blocks/s") && s.contains("bytes written/block"),
        "{s}"
    );
    assert!(
        s.contains("splits: exec ") && s.contains(", commit "),
        "{s}"
    );
}

#[test]
fn import_fills_the_datadir_and_export_reads_it_back() {
    let dir = scratch("datadir-import");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let blocks = vector_blocks(200);
    let input = dir.join("in.rlp");
    std::fs::write(&input, blocks.concat()).unwrap_or_else(|e| panic!("{e}"));
    let input = input.to_str().unwrap_or_default();
    let data = dir.join("data");
    let data = data.to_str().unwrap_or_default();
    let node = |args: &[&str]| {
        let mut a = vec!["--apothem", "--datadir", data];
        a.extend_from_slice(args);
        xone(&a)
    };
    let o = node(&["import", input]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).starts_with("imported 200 blocks"), "{}", out(&o));
    assert!(out(&o).contains("head 200 0x"), "{}", out(&o));
    // a second run resumes from the persisted head: nothing left to import
    let o = node(&["import", input]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).starts_with("imported 0 blocks"), "{}", out(&o));
    // export reads the datadir, byte for byte, without --input
    let part = dir.join("part.rlp");
    let part = part.to_str().unwrap_or_default();
    let o = node(&["export", part, "50", "99"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        std::fs::read(part).unwrap_or_else(|e| panic!("{e}")),
        blocks[50..100].concat()
    );
    let o = node(&["export", part, "0", "201"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn import_compacts_the_database_unless_told_not_to() {
    let dir = scratch("datadir-import-compact");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let input = dir.join("in.rlp");
    std::fs::write(&input, vector_blocks(60).concat()).unwrap_or_else(|e| panic!("{e}"));
    let input = input.to_str().unwrap_or_default();
    let run = |name: &str, extra: &[&str]| {
        let data = dir.join(name);
        let mut a = vec!["--apothem", "--datadir", data.to_str().unwrap_or_default()];
        a.extend_from_slice(&["import", input]);
        a.extend_from_slice(extra);
        let o = xone(&a);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(out(&o).starts_with("imported 60 blocks"), "{}", out(&o));
        (String::from_utf8_lossy(&o.stderr).into_owned(), data)
    };
    // default: the compaction step runs; a 60-block datadir has under 64 MiB of free pages, so it
    // reports a skip, leaves the database as it was, and the exit code is 0
    let (err, data) = run("on", &[]);
    assert!(err.contains("db: compaction after import"), "{err}");
    assert!(!data.join("xone/chain.mdbx.old").exists());
    assert!(!data.join("xone/chain.mdbx.compact").exists());
    assert!(!data.join("xone/compact-swap").exists());
    // --no-compact: the step does not run
    let (err, _) = run("off", &["--no-compact"]);
    assert!(!err.contains("compaction after import"), "{err}");
    // the datadir opens and exports after the step
    let part = dir.join("part.rlp");
    let o = xone(&[
        "--apothem",
        "--datadir",
        data.to_str().unwrap_or_default(),
        "export",
        part.to_str().unwrap_or_default(),
        "0",
        "59",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // nothing imported (0 blocks): no compaction step at all
    let o = xone(&[
        "--apothem",
        "--datadir",
        data.to_str().unwrap_or_default(),
        "import",
        input,
    ]);
    assert!(out(&o).starts_with("imported 0 blocks"), "{}", out(&o));
    assert!(!String::from_utf8_lossy(&o.stderr).contains("compaction after import"));
}

/// One HTTP/1.1 request to 127.0.0.1:`port`, retried until `want` is in the reply (60 s).
fn http(port: u16, method: &str, path: &str, body: &str, want: &str) -> String {
    use std::io::{Read, Write};
    let t = Instant::now();
    loop {
        if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let mut r = String::new();
            if s.write_all(req.as_bytes()).is_ok()
                && s.read_to_string(&mut r).is_ok()
                && r.contains(want)
            {
                return r;
            }
        }
        assert!(t.elapsed() < Duration::from_secs(60), "{path}: no {want:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// One identity string: `--version`, `web3_clientVersion` and `xone_build_info` of a running
/// node are the same text as the stamp that feeds the p2p name and the ethstats hello; none is `unknown`.
#[test]
fn identity_surfaces_equal_and_nothing_is_unknown() {
    let stamp = out(&xone(&["--version"])).trim().to_owned();
    assert!(!stamp.contains("unknown"), "{stamp}");
    assert!(stamp.starts_with("xone/v"), "{stamp}");

    let (rpc, metrics) = (free_port(), free_port());
    let d = scratch("identity");
    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["--datadir", d.to_str().unwrap_or_default(), "--apothem"])
        .args([
            "--port",
            "0",
            "--nodiscover",
            "--http",
            "--http.addr",
            "127.0.0.1",
        ])
        .args(["--http.port", &rpc.to_string(), "--http.api", "web3"])
        .args(["--metrics", "--metrics.addr", "127.0.0.1"])
        .args(["--metrics.port", &metrics.to_string()])
        .stdout(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}"#;
    let reply = http(rpc, "POST", "/", body, "result");
    let scrape = http(metrics, "GET", "/metrics", "", "xone_build_info");
    kill(child.id());
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    assert!(
        reply.contains(&format!("\"result\":\"{stamp}\"")),
        "{stamp} vs {reply}"
    );
    // The binary_sha256 label appears once the background hash finishes, so accept both forms.
    let bare = format!("xone_build_info{{version=\"{stamp}\"}} 1");
    let hashed = format!("xone_build_info{{version=\"{stamp}\",binary_sha256=\"");
    assert!(
        scrape.contains(&bare) || scrape.contains(&hashed),
        "{scrape}"
    );
}

/// The Engine API listener (authrpc) records into the node's per-method RPC metrics: after
/// `engine_exchangeCapabilities` and one call each of `engine_newPayloadV1` to `V4` over the JWT
/// port, `/metrics` has a `xone_rpc_request_duration_seconds{method}` histogram for each of them
/// (the newPayload calls carry no payload, so they end as errors, which are timed the same way).
#[cfg(unix)]
#[test]
fn engine_calls_on_authrpc_are_in_the_rpc_duration_histogram() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("engine-metrics");
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    let jwt = d.with_extension("jwt.hex");
    let secret = [0x5au8; 32];
    std::fs::write(&jwt, "5a".repeat(32)).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let (auth, metrics) = (free_port(), free_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args([
            "--datadir",
            d.to_str().unwrap_or_default(),
            "--chain",
            "hoodi",
        ])
        .args(["--syncmode", "full", "--port", "0", "--nodiscover"])
        .args(["--netrestrict", "127.0.0.1/32"])
        .args([
            "--authrpc.addr",
            "127.0.0.1",
            "--authrpc.port",
            &auth.to_string(),
        ])
        .args(["--authrpc.jwtsecret", jwt.to_str().unwrap_or_default()])
        .args(["--metrics", "--metrics.addr", "127.0.0.1"])
        .args(["--metrics.port", &metrics.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    // one JWT call on authrpc, retried until the listener answers
    let call = |id: usize, method: &str, params: &str| -> String {
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#);
        let t = Instant::now();
        loop {
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", auth)) {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or_default();
                let token = xone_rpc::policy::sign_jwt(&secret, now);
                let req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let mut r = String::new();
                if s.write_all(req.as_bytes()).is_ok()
                    && s.read_to_string(&mut r).is_ok()
                    && r.contains("\"jsonrpc\"")
                {
                    return r;
                }
            }
            assert!(
                t.elapsed() < Duration::from_secs(120),
                "{method}: authrpc did not answer"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let caps = call(
        1,
        "engine_exchangeCapabilities",
        r#"[["engine_newPayloadV4"]]"#,
    );
    let mut replies = Vec::new();
    for v in 1..=4 {
        replies.push(call(1 + v, &format!("engine_newPayloadV{v}"), "[]"));
    }
    let scrape = http(
        metrics,
        "GET",
        "/metrics",
        "",
        "xone_rpc_request_duration_seconds_count{method=\"engine_newPayloadV4\"}",
    );
    kill(child.id());
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_file(&jwt);
    assert!(caps.contains("\"result\""), "{caps}");
    for (v, r) in (1..=4).zip(&replies) {
        assert!(r.contains("\"error\""), "engine_newPayloadV{v}: {r}");
    }
    assert!(
        scrape.contains(
            "xone_rpc_request_duration_seconds_count{method=\"engine_exchangeCapabilities\"} 1\n"
        ),
        "{scrape}"
    );
    for v in 1..=4 {
        let m = format!("engine_newPayloadV{v}");
        for want in [
            format!("xone_rpc_request_duration_seconds_bucket{{method=\"{m}\",le=\"+Inf\"}} 1\n"),
            format!("xone_rpc_request_duration_seconds_count{{method=\"{m}\"}} 1\n"),
            format!("xone_rpc_requests_total{{method=\"{m}\",outcome=\"error\"}} 1\n"),
        ] {
            assert!(scrape.contains(&want), "missing {want}");
        }
        assert!(
            scrape.contains(&format!(
                "xone_rpc_request_duration_seconds_bucket{{method=\"{m}\",le=\"0.001\"}}"
            )),
            "{m}: no bucket series"
        );
    }
}

/// a snap sync with no snap/1 peer (none reachable here: discovery off, dials limited to
/// loopback) binds the HTTP RPC port at once; `eth_syncing` and `eth_chainId` answer, a state
/// method is a JSON-RPC error (nothing answers from a partial state), and SIGTERM stops it.
#[test]
fn snap_without_a_peer_serves_sync_status_on_the_http_port() {
    let rpc = free_port();
    let d = scratch("snap-stub-rpc");
    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["--datadir", d.to_str().unwrap_or_default(), "--apothem"])
        .args(["--syncmode", "snap", "--port", "0", "--nodiscover"])
        .args(["--netrestrict", "127.0.0.1/32"])
        .args(["--http", "--http.addr", "127.0.0.1"])
        .args(["--http.port", &rpc.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let sync = http(
        rpc,
        "POST",
        "/",
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_syncing","params":[]}"#,
        "startingBlock",
    );
    let chain = http(
        rpc,
        "POST",
        "/",
        r#"{"jsonrpc":"2.0","id":2,"method":"eth_chainId","params":[]}"#,
        "result",
    );
    let state = http(
        rpc,
        "POST",
        "/",
        r#"{"jsonrpc":"2.0","id":3,"method":"eth_getBalance","params":["0x0000000000000000000000000000000000000000","latest"]}"#,
        "error",
    );
    kill(child.id());
    let status = child.wait().unwrap_or_else(|e| panic!("{e}"));
    let _ = std::fs::remove_dir_all(&d);
    assert!(sync.contains(r#""currentBlock":"0x0""#), "{sync}");
    assert!(chain.contains(r#""result":"0x33""#), "{chain}");
    assert!(
        state.contains("-32000") && state.contains("snap sync"),
        "{state}"
    );
    assert!(status.success(), "{status}");
}

/// JWT secret mode check up front: a snap start with an `--rpc.jwtsecret` others can read stops at
/// once, before the sync-status RPC or the download starts, and the error names the flag. (A
/// readable `--authrpc.jwtsecret` loads with a warning: `a_readable_authrpc_secret_starts_with_one_warning`.)
#[cfg(unix)]
#[test]
fn snap_start_refuses_a_wide_jwt_secret_at_once() {
    use std::os::unix::fs::PermissionsExt;
    for (flag, name) in [("--rpc.jwtsecret", "rpc")] {
        let d = scratch(&format!("snap-jwt-{name}"));
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        let jwt = d.with_extension("jwt.hex");
        std::fs::write(&jwt, "44".repeat(32)).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("{e}"));
        let rpc = free_port().to_string();
        let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
            .args(["--datadir", d.to_str().unwrap_or_default(), "--apothem"])
            .args(["--syncmode", "snap", "--port", "0", "--nodiscover"])
            .args(["--netrestrict", "127.0.0.1/32"])
            .args(["--http", "--http.addr", "127.0.0.1", "--http.port", &rpc])
            .args([flag, jwt.to_str().unwrap_or_default()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{e}"));
        let began = Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap_or_else(|e| panic!("{e}")) {
                break s;
            }
            if began.elapsed() > Duration::from_secs(60) {
                kill(child.id());
                let _ = child.wait();
                panic!("{flag}: a 0644 secret did not stop the start within 60 s");
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut e, &mut err);
        }
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_file(&jwt);
        assert!(!status.success(), "{flag}: {err}");
        assert!(
            err.contains(&format!("{flag} ")) && err.contains("644") && err.contains("chmod 600"),
            "{flag}: {err}"
        );
        assert!(
            !err.contains("snap: HTTP RPC") && !err.contains("snap: no sync-status RPC"),
            "{flag}: the stub started before the refusal: {err}"
        );
    }
}

/// A shared `--authrpc.jwtsecret` that the group or others can read (0644, 0666, as packagers make
/// it so the consensus client can read it too) does not stop the start: the Engine API answers a
/// token signed with that secret, and stderr has exactly one warning that names the path and the
/// mode and says to use 0600, never the secret.
#[cfg(unix)]
#[test]
fn a_readable_authrpc_secret_starts_with_one_warning() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    for mode in [0o644u32, 0o666] {
        let d = scratch(&format!("authrpc-jwt-{mode:o}"));
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        let jwt = d.with_extension("jwt.hex");
        let secret = [0x5au8; 32];
        std::fs::write(&jwt, "5a".repeat(32)).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("{e}"));
        let log = d.with_extension("stderr");
        let stderr = std::fs::File::create(&log).unwrap_or_else(|e| panic!("{e}"));
        let auth = free_port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
            .args(["--datadir", d.to_str().unwrap_or_default()])
            .args(["--chain", "hoodi", "--syncmode", "full", "--port", "0"])
            .args(["--nodiscover", "--netrestrict", "127.0.0.1/32"])
            .args(["--authrpc.addr", "127.0.0.1"])
            .args(["--authrpc.port", &auth.to_string()])
            .args(["--authrpc.jwtsecret", jwt.to_str().unwrap_or_default()])
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap_or_else(|e| panic!("{e}"));
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"engine_exchangeCapabilities","params":[["engine_newPayloadV4"]]}"#;
        let t = Instant::now();
        let reply = loop {
            if let Ok(Some(s)) = child.try_wait() {
                let err = std::fs::read_to_string(&log).unwrap_or_default();
                panic!("{mode:o}: the node exited ({s}): {err}");
            }
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", auth)) {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or_default();
                let token = xone_rpc::policy::sign_jwt(&secret, now);
                let req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let mut r = String::new();
                if s.write_all(req.as_bytes()).is_ok()
                    && s.read_to_string(&mut r).is_ok()
                    && r.contains("\"jsonrpc\"")
                {
                    break r;
                }
            }
            if t.elapsed() > Duration::from_secs(120) {
                kill(child.id());
                let _ = child.wait();
                panic!("{mode:o}: authrpc did not answer");
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        kill(child.id());
        let _ = child.wait();
        let err = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_file(&jwt);
        let _ = std::fs::remove_file(&log);
        assert!(reply.contains("\"result\""), "{mode:o}: {reply}");
        let line = format!(
            "WARNING: --authrpc.jwtsecret {} has mode {mode:o}:",
            jwt.display()
        );
        assert_eq!(err.matches(&line).count(), 1, "{mode:o}: {err}");
        assert!(err.contains("use mode 0600"), "{mode:o}: {err}");
        assert!(
            !err.contains(&"5a".repeat(32)),
            "the secret is never printed"
        );
    }
}

const APOTHEM_ANCHOR: &str =
    "83665617=0x2432ce6433608954ef6eaf2feba8f9a2fe90f5a913401eb07d5fa2f1bb499c3f";

#[test]
fn apothem_has_its_required_block_without_a_flag_and_the_operator_replaces_it() {
    let o = out(&xone(&["--apothem", "dumpconfig"]));
    assert!(o.contains(APOTHEM_ANCHOR), "{o}");
    // mainnet starts empty
    let m = out(&xone(&["dumpconfig"]));
    assert!(m.contains("required_blocks = []"), "{m}");
    // an operator entry at the same height replaces it; another height adds
    let h = format!("0x{}", "11".repeat(32));
    let o = out(&xone(&[
        "--apothem",
        "--eth.requiredblocks",
        &format!("83665617={h},7={h}"),
        "dumpconfig",
    ]));
    assert!(
        o.contains(&format!("83665617={h}")) && o.contains(&format!("7={h}")),
        "{o}"
    );
    assert!(!o.contains(APOTHEM_ANCHOR), "{o}");
    // the dump loads back to the same list
    let d = scratch("reqblk");
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    let f = d.join("c.toml");
    std::fs::write(&f, &o).unwrap_or_else(|e| panic!("{e}"));
    let again = out(&xone(&[
        "--config",
        f.to_str().unwrap_or_default(),
        "dumpconfig",
    ]));
    assert_eq!(o, again);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_malformed_required_block_is_refused() {
    for v in ["5", "x=0x00", "5=0x12"] {
        assert_eq!(
            xone(&["--eth.requiredblocks", v, "dumpconfig"])
                .status
                .code(),
            Some(2),
            "{v}"
        );
    }
}

#[test]
fn gzip_block_archives_import_like_plain_files_and_export_as_gzip() {
    use std::io::{Read, Write};
    let dir = scratch("blockfile-gz");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let blocks = vector_blocks(200);
    let gzip = |b: &[u8]| {
        let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        e.write_all(b).unwrap_or_else(|e| panic!("{e}"));
        e.finish().unwrap_or_else(|e| panic!("{e}"))
    };
    let plain = dir.join("in.rlp");
    std::fs::write(&plain, blocks.concat()).unwrap_or_else(|e| panic!("{e}"));
    let packed = gzip(&blocks.concat());
    let gz = dir.join("in.rlp.gz");
    std::fs::write(&gz, &packed).unwrap_or_else(|e| panic!("{e}"));
    let (plain, gz) = (
        plain.to_str().unwrap_or_default(),
        gz.to_str().unwrap_or_default(),
    );

    // the archive imports to the same head as its plain equivalent
    let head = |o: &Output| out(o).split("head ").nth(1).map(str::to_owned);
    let a = xone(&["import", plain, "--verify-only"]);
    let b = xone(&["import", gz, "--verify-only"]);
    assert!(b.status.success(), "{}", String::from_utf8_lossy(&b.stderr));
    assert!(out(&b).starts_with("imported 200 blocks"), "{}", out(&b));
    assert_eq!(
        head(&a).map(|h| h.split_whitespace().next().map(str::to_owned)),
        head(&b).map(|h| h.split_whitespace().next().map(str::to_owned))
    );

    // `export x.rlp.gz`: a gzip archive of the same bytes
    let out_gz = dir.join("part.rlp.gz");
    let out_gz = out_gz.to_str().unwrap_or_default();
    let o = xone(&["export", out_gz, "50", "99", "--input", gz]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let mut back = vec![];
    flate2::read::MultiGzDecoder::new(
        std::fs::File::open(out_gz).unwrap_or_else(|e| panic!("{e}")),
    )
    .read_to_end(&mut back)
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(back, blocks[50..100].concat());

    // into a datadir: the archive is read as the verify-only path reads it
    let data = dir.join("data");
    let data = data.to_str().unwrap_or_default();
    let o = xone(&["--apothem", "--datadir", data, "import", gz]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).starts_with("imported 200 blocks"), "{}", out(&o));

    // truncated and corrupt-CRC archives exit 1 without reporting an import
    let cut = dir.join("cut.rlp.gz");
    std::fs::write(&cut, &packed[..packed.len() / 2]).unwrap_or_else(|e| panic!("{e}"));
    let mut bad = packed.clone();
    let at = bad.len() - 8;
    if let Some(b) = bad.get_mut(at) {
        *b ^= 0xff;
    }
    let crc = dir.join("crc.rlp.gz");
    std::fs::write(&crc, &bad).unwrap_or_else(|e| panic!("{e}"));
    let fresh = dir.join("fresh");
    let fresh = fresh.to_str().unwrap_or_default();
    for f in [cut, crc] {
        let f = f.to_str().unwrap_or_default();
        for o in [
            xone(&["import", f, "--verify-only"]),
            xone(&["--apothem", "--datadir", fresh, "import", f]),
        ] {
            assert_eq!(o.status.code(), Some(1), "{}", out(&o));
            assert!(!out(&o).contains("imported"), "{}", out(&o));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `XONE_<FLAG>` and `GETH_<FLAG>` configure the node; a flag wins over both.
#[test]
fn environment_variables_configure_and_flags_win() {
    let run = |env: &[(&str, &str)], args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_xone"));
        c.args(args);
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap_or_else(|e| panic!("{e}"))
    };
    let o = run(
        &[("XONE_MAXPEERS", "7"), ("XONE_HTTP_API", "eth,net")],
        &["dumpconfig"],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).contains("max_peers = 7"), "{}", out(&o));
    assert!(out(&o).contains("\"eth\""), "{}", out(&o));
    let o = run(
        &[("XONE_MAXPEERS", "7")],
        &["--maxpeers", "9", "dumpconfig"],
    );
    assert!(out(&o).contains("max_peers = 9"), "{}", out(&o));
    // a geth env file keeps working, with a warning naming the xone variable
    let o = run(&[("GETH_MAXPEERS", "5")], &["dumpconfig"]);
    assert!(out(&o).contains("max_peers = 5"), "{}", out(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("prefer XONE_MAXPEERS"));
    // a bad value exits 2 naming the variable
    let o = run(&[("XONE_MAXPEERS", "many")], &["dumpconfig"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("XONE_MAXPEERS"));
}

/// `doctor` reports every check, writes nothing, and fails on a limit a sync cannot run
/// under (a 1 GiB address-space limit against the MDBX map).
#[test]
fn doctor_reports_host_limits_without_writing() {
    let dd = scratch("doctor");
    let d = dd.to_str().unwrap_or_default();
    let o = xone(&["--datadir", d, "doctor"]);
    let text = out(&o);
    for c in [
        "open files",
        "address space",
        "vm.max_map_count",
        "cgroup memory",
        "disk headroom",
    ] {
        assert!(text.contains(c), "{c}: {text}");
    }
    assert!(!dd.exists(), "doctor created the datadir");
    #[cfg(target_os = "linux")]
    {
        let o = Command::new("sh")
            .args([
                "-c",
                &format!(
                    "ulimit -v 1048576 && exec {} --datadir {d} doctor",
                    env!("CARGO_BIN_EXE_xone")
                ),
            ])
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(o.status.code(), Some(1), "{}", out(&o));
        assert!(out(&o).contains("LimitAS=infinity"), "{}", out(&o));
    }
}

/// `checkconfig` refuses a bad --bootnodes, --ethstats or JWT secret file, as a start does.
#[test]
fn checkconfig_refuses_values_a_start_refuses() {
    let dd = scratch("checkconfig-values");
    let d = dd.to_str().unwrap_or_default();
    let missing = dd.with_extension("no-such-jwt");
    let missing = missing.to_str().unwrap_or_default();
    for (flag, value, needle) in [
        ("--bootnodes", "enode://not-an-enode", "--bootnodes"),
        (
            "--bootnodes",
            "enr:-not-a-record",
            "not a valid enr: record",
        ),
        ("--ethstats", "nameonly", "--ethstats"),
        ("--ethstats", "n:s@ws://stats.example:3000", "plaintext"),
        ("--authrpc.jwtsecret", missing, "--authrpc.jwtsecret"),
        ("--rpc.jwtsecret", missing, "--rpc.jwtsecret"),
    ] {
        let o = xone(&["--apothem", "--datadir", d, flag, value, "checkconfig"]);
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success(), "{flag} {value}: {}", out(&o));
        assert!(err.contains(needle), "{flag} {value}: {err}");
        assert!(
            !err.contains("n:s@"),
            "the ethstats secret is echoed: {err}"
        );
    }
    let o = xone(&[
        "--apothem",
        "--datadir",
        d,
        "--ethstats",
        "n:s@wss://stats.example",
        "checkconfig",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // an `enr:` record a start accepts passes too, beside an enode URL
    let enr = "enr:-KG4QCF1Mj32xpKHjinNb6ocCtMZG6IR_tyF5dkio5Hkek7zVbT6MM5eJwhjJFdiksQl51T33IRgryE0XLXiy1QOqsUBgmlkgnY0gmlwhNRj2kKDaXA2kCoAHKALAA0CAAAAAAAAAF6Jc2VjcDI1NmsxoQLKlnQYuhZRBTA8-7cz37kr_KuA1lAJ1eXxWMjp5fLJB4N1ZHCCTreEdWRwNoJOtw";
    let boots = format!("{enr},enode://{}@1.2.3.4:30303", "ab".repeat(64));
    let o = xone(&[
        "--apothem",
        "--datadir",
        d,
        "--bootnodes",
        &boots,
        "checkconfig",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// `checkconfig` shows each `--override.<fork>` time with the bundled one, and no fork line
/// without an override.
#[test]
fn checkconfig_shows_fork_time_overrides() {
    let dd = scratch("checkconfig-override");
    let d = dd.to_str().unwrap_or_default();
    let o = xone(&[
        "--chain",
        "hoodi",
        "--datadir",
        d,
        "--override.amsterdam",
        "1900000000",
        "checkconfig",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let bundled = "fork amsterdam: 1900000000 (--override.amsterdam; bundled 1797361944;";
    assert!(out(&o).contains(bundled), "{}", out(&o));
    let o = xone(&["--chain", "hoodi", "--datadir", d, "checkconfig"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!out(&o).contains("fork "), "{}", out(&o));
    assert!(!dd.exists(), "checkconfig created the datadir");
}

/// A geth-XDC flag that xone refuses exits 2 with its reason; another unknown flag keeps the
/// generic text.
#[test]
fn an_unsupported_geth_xdc_flag_names_its_reason() {
    let o = xone(&["--usb", "checkconfig"]);
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("--usb is a geth-XDC flag that xone does not support: no local USB wallet"),
        "{err}"
    );
    let o = xone(&["--no-such-flag", "checkconfig"]);
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("geth-XDC"), "{err}");
}

/// `checkconfig` runs the start-up configuration checks without creating the datadir,
/// writing a marker or binding a port, and refuses what a start would refuse.
#[test]
fn checkconfig_validates_without_touching_the_datadir() {
    let dd = scratch("checkconfig");
    let d = dd.to_str().unwrap_or_default();
    let o = xone(&["--apothem", "--datadir", d, "checkconfig"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).contains("chain id: 51"), "{}", out(&o));
    assert!(out(&o).contains("no chain marker yet"), "{}", out(&o));
    assert!(!dd.exists(), "checkconfig created the datadir");
    // an invalid setting exits 2, a chain mismatch 1; still nothing is written
    let o = xone(&[
        "--apothem",
        "--datadir",
        d,
        "--gcmode",
        "archive",
        "--syncmode",
        "snap",
        "checkconfig",
    ]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = xone(&[
        "--apothem",
        "--datadir",
        d,
        "--networkid",
        "50",
        "checkconfig",
    ]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!dd.exists());
    // a datadir initialised for apothem matches apothem and refuses mainnet
    let o = xone(&["--apothem", "--datadir", d, "init", &write_genesis(&dd)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = xone(&["--apothem", "--datadir", d, "checkconfig"]);
    assert!(out(&o).contains("matches its chain marker"), "{}", out(&o));
    let o = xone(&["--xdcmainnet", "--datadir", d, "checkconfig"]);
    assert_eq!(o.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&dd);
}

/// The apothem genesis in a file next to (not inside) `dd`.
fn write_genesis(dd: &std::path::Path) -> String {
    let p = dd.with_extension("genesis.json");
    std::fs::write(&p, Network::Apothem.genesis_json()).unwrap_or_else(|e| panic!("{e}"));
    p.to_string_lossy().into_owned()
}

/// `xone license` prints the AGPL-3.0-or-later text and `--notices` the lockfile packages, offline and
/// without a datadir.
#[test]
fn license_and_notices_are_printed_offline() {
    let dd = scratch("license");
    let dd = dd.to_str().unwrap_or_default();
    let o = xone(&["--datadir", dd, "license"]);
    assert!(o.status.success());
    let t = out(&o);
    assert!(t.starts_with("xone/v"), "{t}");
    assert!(t.contains("License: AGPL-3.0-or-later"));
    assert!(t.contains("GNU AFFERO GENERAL PUBLIC LICENSE"));
    let o = xone(&["license", "--notices"]);
    assert!(o.status.success());
    let t = out(&o);
    assert!(t.contains("Third-party packages of the build lockfile"));
    assert!(
        t.lines()
            .any(|l| l.starts_with("revm ") && l.contains("registry+")),
        "{t}"
    );
    assert!(!std::path::Path::new(dd).exists());
}

/// `dumpconfig --schema` prints the versioned JSON Schema without reading a config.
#[test]
fn dumpconfig_schema_prints_the_config_schema() {
    let o = xone(&[
        "--config",
        "/nonexistent/xone.toml",
        "dumpconfig",
        "--schema",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    assert_eq!(
        v["$id"],
        "https://github.com/xOneSH/xone-rs/schema/config/v1.json"
    );
    assert_eq!(v["additionalProperties"], false);
    assert!(v["properties"]["limits"].is_object());
}

/// `account roles` tells the p2p identity from the validator address, names missing files
/// and prints no secret.
#[test]
fn account_roles_separates_identities_and_prints_no_secret() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = scratch("account-roles");
    std::fs::create_dir_all(&d).unwrap();
    let key = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
    std::fs::write(d.join("nodekey"), key).unwrap();
    std::fs::set_permissions(d.join("nodekey"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let pw = d.join("pw");
    std::fs::write(&pw, "s3cret-pass\n").unwrap();
    std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
    let dd = d.to_str().unwrap();
    let o = xone(&[
        "account",
        "new",
        "--datadir",
        dd,
        "--password",
        pw.to_str().unwrap(),
        "--lightkdf",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let line = String::from_utf8_lossy(&o.stdout).to_string();
    let addr = line
        .lines()
        .find_map(|l| l.strip_prefix("Public address of the key:"))
        .unwrap()
        .trim()
        .to_owned();

    let o = xone(&[
        "account",
        "roles",
        "--datadir",
        dd,
        "--etherbase",
        &addr,
        "--password",
        pw.to_str().unwrap(),
    ]);
    let s = out(&o);
    assert!(o.status.success(), "{s}");
    assert!(
        s.contains("p2p node identity:") && s.contains("node id ") && s.contains("not an account"),
        "{s}"
    );
    assert!(
        s.contains(&format!("validator address: {addr} keystore file")),
        "{s}"
    );
    assert!(
        !s.contains(key) && !s.contains("s3cret-pass"),
        "secret printed: {s}"
    );

    let o = xone(&[
        "account",
        "roles",
        "--datadir",
        dd,
        "--etherbase",
        "0x0000000000000000000000000000000000000001",
        "--password",
        d.join("nope").to_str().unwrap(),
    ]);
    let s = out(&o);
    assert_eq!(o.status.code(), Some(1), "{s}");
    assert!(
        s.contains("MISSING: no keystore file") && s.contains("nope MISSING"),
        "{s}"
    );
}

/// `account export` copies only encrypted keystore files with a manifest, never the password,
/// leaves the keystore unchanged, and `verify-export` detects a changed file.
#[test]
fn account_export_is_encrypted_only_and_verifiable() {
    let d = scratch("account-export");
    std::fs::create_dir_all(&d).unwrap();
    let pw = d.join("pw");
    std::fs::write(&pw, "s3cret-pass\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let dd = d.to_str().unwrap();
    let o = xone(&[
        "account",
        "new",
        "--datadir",
        dd,
        "--password",
        pw.to_str().unwrap(),
        "--lightkdf",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let ks = d.join("keystore");
    let before: Vec<_> = std::fs::read_dir(&ks)
        .unwrap()
        .map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .collect();
    let bk = d.join("bk");
    let o = xone(&[
        "account",
        "export",
        "--datadir",
        dd,
        "--out",
        bk.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let after: Vec<_> = std::fs::read_dir(&ks)
        .unwrap()
        .map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .collect();
    assert_eq!(before, after, "keystore changed");
    for e in std::fs::read_dir(&bk).unwrap() {
        let t = std::fs::read_to_string(e.unwrap().path()).unwrap();
        assert!(!t.contains("s3cret-pass"), "password in backup");
    }
    let o = xone(&["account", "verify-export", bk.to_str().unwrap()]);
    assert!(o.status.success(), "{}", out(&o));
    let f = std::fs::read_dir(&bk)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().to_str().unwrap().starts_with("UTC"))
        .unwrap();
    std::fs::write(&f, b"{}").unwrap();
    let o = xone(&["account", "verify-export", bk.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(out(&o).contains("CHANGED"), "{}", out(&o));
}

/// `account delete` is a dry run unless --apply, requires a verified export backup and a
/// stopped node, removes only the selected key file, and leaves the safety record alone.
#[test]
fn account_delete_is_guarded_and_dry_run_by_default() {
    use std::fs::OpenOptions;
    use std::os::unix::fs::PermissionsExt as _;
    let d = scratch("account-delete");
    std::fs::create_dir_all(&d).unwrap();
    let pw = d.join("pw");
    std::fs::write(&pw, "s3cret-pass\n").unwrap();
    std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
    let dd = d.to_str().unwrap();
    let o = xone(&[
        "account",
        "new",
        "--datadir",
        dd,
        "--password",
        pw.to_str().unwrap(),
        "--lightkdf",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let o = xone(&[
        "account",
        "new",
        "--datadir",
        dd,
        "--password",
        pw.to_str().unwrap(),
        "--lightkdf",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let ks = d.join("keystore");
    let mut files: Vec<_> = std::fs::read_dir(&ks)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert_eq!(files.len(), 2);
    let addr = files[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .rsplit("--")
        .next()
        .unwrap()
        .to_owned();
    let safety = d.join("xone").join("safety");
    std::fs::create_dir_all(&safety).unwrap();
    std::fs::write(safety.join("safety.rec"), b"keep-me").unwrap();
    let bk = d.join("bk");
    let o = xone(&[
        "account",
        "export",
        "--datadir",
        dd,
        "--out",
        bk.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", out(&o));
    // dry-run leaves the file
    let o = xone(&[
        "account",
        "delete",
        "--datadir",
        dd,
        "--address",
        &addr,
        "--backup",
        bk.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("dry-run"), "{}", out(&o));
    assert!(files[0].is_file(), "dry-run removed the key");
    // a held datadir lock is refused
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(d.join("LOCK"))
        .unwrap();
    lock.try_lock().unwrap();
    let o = xone(&[
        "account",
        "delete",
        "--datadir",
        dd,
        "--address",
        &addr,
        "--backup",
        bk.to_str().unwrap(),
        "--apply",
    ]);
    assert_eq!(o.status.code(), Some(1), "{}", out(&o));
    let err = String::from_utf8_lossy(&o.stderr).into_owned() + &out(&o);
    assert!(
        err.contains("running node") || err.contains("refuse to delete"),
        "{err}"
    );
    assert!(files[0].is_file(), "locked delete removed the key");
    drop(lock);
    let _ = std::fs::remove_file(d.join("LOCK"));
    // apply removes only the selected file
    let o = xone(&[
        "account",
        "delete",
        "--datadir",
        dd,
        "--address",
        &addr,
        "--backup",
        bk.to_str().unwrap(),
        "--apply",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(!files[0].exists(), "apply left the key");
    assert!(files[1].is_file(), "other key was removed");
    assert_eq!(
        std::fs::read(safety.join("safety.rec")).unwrap(),
        b"keep-me"
    );
}

/// `account verify-backup` unlocks a keystore copy in memory, reports its address, fails on
/// a wrong password or address, and writes nothing.
#[test]
fn account_verify_backup() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = scratch("account-verify-backup");
    std::fs::create_dir_all(&d).unwrap();
    let pw = |name: &str, text: &str| {
        let p = d.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let (good, bad) = (pw("pw", "right-pass\n"), pw("bad", "wrong-pass\n"));
    let dd = d.to_str().unwrap();
    let o = xone(&[
        "account",
        "new",
        "--datadir",
        dd,
        "--password",
        &good,
        "--lightkdf",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let ks = d.join("keystore");
    let file = std::fs::read_dir(&ks)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let addr = file
        .to_str()
        .unwrap()
        .rsplit("--")
        .next()
        .unwrap()
        .to_owned();
    // a backup copy elsewhere, readable by others: still verifiable
    let copy = d.join("usb-copy.json");
    std::fs::copy(&file, &copy).unwrap();
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).unwrap();
    let c = copy.to_str().unwrap();
    let listing = |p: &std::path::Path| {
        let mut v: Vec<_> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        v.sort();
        v
    };
    let before = listing(&d);
    let o = xone(&[
        "account",
        "verify-backup",
        c,
        "--password",
        &good,
        "--address",
        &format!("0x{addr}"),
    ]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).to_lowercase().contains(&addr), "{}", out(&o));
    let o = xone(&["account", "verify-backup", c, "--password", &bad]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("cannot unlock"),
        "{}",
        out(&o)
    );
    let o = xone(&[
        "account",
        "verify-backup",
        c,
        "--password",
        &good,
        "--address",
        &format!("0x{}", "11".repeat(20)),
    ]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("not the expected"),
        "{}",
        out(&o)
    );
    assert_eq!(listing(&d), before, "a file was written");
    assert_eq!(listing(&ks).len(), 1);
}

/// `account import-keystore` copies a V3 file unchanged with mode 0600 after it unlocks;
/// a wrong password, malformed file or duplicate address leaves the keystore unchanged.
#[test]
fn account_import_keystore() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = scratch("account-import-keystore");
    std::fs::create_dir_all(&d).unwrap();
    let pw = |name: &str, text: &str| {
        let p = d.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let (good, bad) = (pw("pw", "right-pass\n"), pw("bad", "wrong-pass\n"));
    let src = d.join("src");
    let o = xone(&[
        "account",
        "new",
        "--datadir",
        src.to_str().unwrap(),
        "--password",
        &good,
        "--lightkdf",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let file = std::fs::read_dir(src.join("keystore"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let f = file.to_str().unwrap();
    let dst = d.join("dst");
    let dd = dst.to_str().unwrap();
    let ks = dst.join("keystore");
    let files = || -> Vec<std::path::PathBuf> {
        std::fs::read_dir(&ks)
            .map(|r| r.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default()
    };
    let o = xone(&[
        "account",
        "import-keystore",
        f,
        "--datadir",
        dd,
        "--password",
        &bad,
    ]);
    assert!(!o.status.success());
    assert!(files().is_empty(), "wrong password imported something");
    let junk = d.join("junk.json");
    std::fs::write(&junk, "{\"version\":3}").unwrap();
    let o = xone(&[
        "account",
        "import-keystore",
        junk.to_str().unwrap(),
        "--datadir",
        dd,
        "--password",
        &good,
    ]);
    assert!(!o.status.success());
    assert!(files().is_empty());
    let o = xone(&[
        "account",
        "import-keystore",
        f,
        "--datadir",
        dd,
        "--password",
        &good,
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let got = files();
    assert_eq!(got.len(), 1);
    assert_eq!(
        std::fs::read(&got[0]).unwrap(),
        std::fs::read(&file).unwrap(),
        "file changed"
    );
    assert_eq!(
        std::fs::metadata(&got[0]).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let o = xone(&[
        "account",
        "import-keystore",
        f,
        "--datadir",
        dd,
        "--password",
        &good,
    ]);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("already in"));
    assert_eq!(files(), got);
    // the imported account unlocks from its new place
    let o = xone(&[
        "account",
        "verify-backup",
        got[0].to_str().unwrap(),
        "--password",
        &good,
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// without --password the password is read from the terminal; a non-terminal input is
/// refused before any key is written.
#[test]
fn account_password_needs_terminal_or_file() {
    let d = scratch("account-no-tty");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .args([
            "account",
            "new",
            "--lightkdf",
            "--datadir",
            d.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("not a terminal"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        !d.join("keystore").exists()
            || std::fs::read_dir(d.join("keystore"))
                .unwrap()
                .next()
                .is_none()
    );
}

/// era1 import and export on a real mainnet fixture (blocks 0..=19 of mainnet-00000, the
/// accumulator recomputed for the shorter file).
#[test]
fn era1_import_verifies_and_export_writes_the_same_file() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/xone-node/tests/fixtures/era1/mainnet-00000-first20.era1");
    let dir = scratch("era1");
    let (src, data, back) = (dir.join("src"), dir.join("data"), dir.join("back"));
    std::fs::create_dir_all(&src).unwrap_or_else(|e| panic!("{e}"));
    let bytes = std::fs::read(&fixture).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(src.join("mainnet-00000-first20.era1"), &bytes)
        .unwrap_or_else(|e| panic!("{e}"));
    let (s, d, b) = (
        src.to_str().unwrap_or_default(),
        data.to_str().unwrap_or_default(),
        back.to_str().unwrap_or_default(),
    );

    let o = xone(&["--chain", "mainnet", "--datadir", d, "import-era", s]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).contains("imported 19 blocks"), "{}", out(&o));
    assert!(out(&o).contains("head 19 "), "{}", out(&o));

    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        d,
        "export-era",
        b,
        "--from",
        "0",
        "--to",
        "19",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let written: Vec<_> = std::fs::read_dir(&back)
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
        .collect();
    assert_eq!(written.len(), 1);
    assert_eq!(
        std::fs::read(written[0].path()).unwrap_or_default(),
        bytes,
        "byte-identical"
    );

    // a file whose accumulator is not the one its name carries is refused, and nothing is imported
    let bad = dir.join("bad");
    std::fs::create_dir_all(&bad).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(bad.join("mainnet-00000-deadbeef.era1"), &bytes)
        .unwrap_or_else(|e| panic!("{e}"));
    let fresh = dir.join("fresh");
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        fresh.to_str().unwrap_or_default(),
        "import-era",
        bad.to_str().unwrap_or_default(),
    ]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("accumulator"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    // `xone bench sync` reads an era1 directory too
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        dir.join("bench").to_str().unwrap_or_default(),
        "bench",
        "sync",
        s,
        "--from",
        "5",
        "--to",
        "19",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        out(&o).starts_with("bench sync: blocks 5..19 (15)"),
        "{}",
        out(&o)
    );

    // with a witness flag the run also makes and keeps the witness of the last blocks, after the
    // timed import, and times `debug_executionWitness` for the head
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        dir.join("bench-witness").to_str().unwrap_or_default(),
        "--state.disk=false",
        "--witness.keep",
        "8",
        "bench",
        "sync",
        s,
        "--from",
        "5",
        "--to",
        "19",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = out(&o);
    assert!(text.starts_with("bench sync: blocks 5..19 (15)"), "{text}");
    assert!(
        text.contains("witness pass") && text.contains("made 19,"),
        "{text}"
    );
    assert!(
        text.contains("memory cache") && text.contains("datadir ") && !text.contains("n/a"),
        "{text}"
    );
    assert!(
        text.contains("cache hits 2 (datadir 1), misses 0"),
        "{text}"
    );

    // a disk-state node that executed the import from genesis has that state on disk, so it
    // can make witnesses of those blocks. (The run used to be expected to fail: earlier
    // disk-state imports did not keep state that `debug_executionWitness` could read.)
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        dir.join("bench-witness-disk").to_str().unwrap_or_default(),
        "--witness.keep",
        "8",
        "bench",
        "sync",
        s,
        "--to",
        "19",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = out(&o);
    assert!(
        text.contains("witness pass") && text.contains("made 19,"),
        "{text}"
    );
    assert!(
        text.contains("memory cache") && text.contains("datadir ") && !text.contains("n/a"),
        "{text}"
    );

    // XDC networks have no era1 files
    let o = xone(&[
        "--apothem",
        "--datadir",
        dir.join("xdc").to_str().unwrap_or_default(),
        "import-era",
        s,
    ]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("Ethereum networks only"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// EraE export/import round-trip on the same mainnet 0..=19 fixture, plus a bad checksum
/// refusal and the Ethereum-only guard.
#[test]
fn erae_export_round_trips_and_a_bad_checksum_is_refused() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/xone-node/tests/fixtures/era1/mainnet-00000-first20.era1");
    let dir = scratch("erae");
    let (src, data, back, fresh) = (
        dir.join("src"),
        dir.join("data"),
        dir.join("back"),
        dir.join("fresh"),
    );
    std::fs::create_dir_all(&src).unwrap_or_else(|e| panic!("{e}"));
    std::fs::copy(&fixture, src.join("mainnet-00000-first20.era1"))
        .unwrap_or_else(|e| panic!("{e}"));
    let (s, d, b, f) = (
        src.to_str().unwrap_or_default(),
        data.to_str().unwrap_or_default(),
        back.to_str().unwrap_or_default(),
        fresh.to_str().unwrap_or_default(),
    );

    let o = xone(&["--chain", "mainnet", "--datadir", d, "import-era", s]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        d,
        "export-erae",
        b,
        "--from",
        "0",
        "--to",
        "19",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let names: Vec<_> = std::fs::read_dir(&back)
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    assert!(
        names.iter().any(|n| n.ends_with("-noproofs.ere")),
        "{names:?}"
    );
    assert!(
        names.iter().any(|n| n == "checksums_sha256.txt"),
        "{names:?}"
    );

    let o = xone(&["--chain", "mainnet", "--datadir", f, "import-erae", b]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).contains("imported 19 blocks"), "{}", out(&o));
    assert!(out(&o).contains("head 19 "), "{}", out(&o));

    let sums = back.join("checksums_sha256.txt");
    let text = std::fs::read_to_string(&sums).unwrap_or_else(|e| panic!("{e}"));
    let bad_text = text.replace(
        text.split_whitespace().next().unwrap_or_default(),
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    std::fs::write(&sums, bad_text).unwrap_or_else(|e| panic!("{e}"));
    let other = dir.join("bad");
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        other.to_str().unwrap_or_default(),
        "import-erae",
        b,
    ]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("checksum"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    let o = xone(&[
        "--apothem",
        "--datadir",
        dir.join("xdc").to_str().unwrap_or_default(),
        "import-erae",
        b,
    ]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("Ethereum networks only"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Without the `ledger` feature, `account ledger-address` is hidden from `account --help` and
/// still refuses with the rebuild hint.
#[test]
#[cfg(not(feature = "ledger"))]
fn ledger_address_is_hidden_and_refused_without_the_ledger_feature() {
    let o = xone(&["account", "--help"]);
    assert!(o.status.success());
    assert!(!out(&o).contains("ledger-"), "{}", out(&o));
    let o = xone(&["account", "ledger-address"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("rebuild with --features ledger"), "{err}");
}

/// `db prune` opens the datadir as the network its chain marker records (an Apothem datadir is
/// no longer refused as chain 50); `--network` names it, and a datadir of another chain is still
/// refused. `--test.headers-below` reaches the restart after header pruning on the
/// 1800-block Apothem fixture: block 0's canonical row is gone and the next open checks the
/// genesis against the marker.
#[test]
fn db_prune_follows_the_marker_and_reopens_after_header_pruning() {
    let dir = scratch("db-prune-net");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let input = dir.join("in.rlp");
    std::fs::write(&input, vector_blocks(1800).concat()).unwrap_or_else(|e| panic!("{e}"));
    let input = input.to_str().unwrap_or_default();
    let data = dir.join("data");
    let data = data.to_str().unwrap_or_default();
    let err = |o: &Output| String::from_utf8_lossy(&o.stderr).into_owned();
    let o = xone(&["--apothem", "--datadir", data, "import", input]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("head 1800 0x"), "{}", out(&o));
    let prune = |extra: &[&str]| {
        let mut a = vec!["db", "prune", "--datadir", data];
        a.extend_from_slice(extra);
        xone(&a)
    };
    // the marker names Apothem: no flag needed
    let o = prune(&["--history.bodies", "1", "--history.receipts", "1"]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).starts_with("pruned bodies/receipts"), "{}", out(&o));
    let o = prune(&["--network", "apothem", "--history.bodies", "1"]);
    assert!(o.status.success(), "{}", err(&o));
    // another chain is refused by the marker check, as at a node start
    let o = prune(&["--network", "mainnet", "--history.bodies", "1"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        err(&o).contains("refusing to use it for chain 50"),
        "{}",
        err(&o)
    );
    // no marker and no flag: nothing is guessed
    let empty = dir.join("empty");
    let o = xone(&[
        "db",
        "prune",
        "--datadir",
        empty.to_str().unwrap_or_default(),
        "--history.bodies",
        "1",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("no chain marker"), "{}", err(&o));
    // the test hook: headers below 999 go, block 0 with them
    let o = prune(&["--test.headers-below", "1801"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("above the head 1800"), "{}", err(&o));
    let o = prune(&["--test.headers-below", "999"]);
    assert!(o.status.success(), "{}", err(&o));
    // the datadir opens again (genesis from the marker), holds the top and not block 0
    let part = dir.join("part.rlp");
    let part = part.to_str().unwrap_or_default();
    let node = |args: &[&str]| {
        let mut a = vec!["--apothem", "--datadir", data];
        a.extend_from_slice(args);
        xone(&a)
    };
    let o = node(&["export", part, "1790", "1800"]);
    assert!(o.status.success(), "{}", err(&o));
    let o = node(&["export", part, "0", "5"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("block 0 is not held"), "{}", err(&o));
    let o = prune(&["--history.bodies", "1"]);
    assert!(o.status.success(), "{}", err(&o));
    // a floor of exactly 1 (only block 0's header goes) reopens too
    let dir1 = scratch("db-prune-floor1");
    std::fs::create_dir_all(&dir1).unwrap_or_else(|e| panic!("{e}"));
    let data1 = dir1.join("data");
    let data1 = data1.to_str().unwrap_or_default();
    let o = xone(&["--apothem", "--datadir", data1, "import", input]);
    assert!(o.status.success(), "{}", err(&o));
    let o = xone(&[
        "db",
        "prune",
        "--datadir",
        data1,
        "--test.headers-below",
        "1",
    ]);
    assert!(o.status.success(), "{}", err(&o));
    let o = xone(&[
        "--apothem",
        "--datadir",
        data1,
        "export",
        part,
        "1790",
        "1800",
    ]);
    assert!(o.status.success(), "{}", err(&o));
    let o = xone(&["--apothem", "--datadir", data1, "export", part, "0", "5"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("block 0 is not held"), "{}", err(&o));
    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir);
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap_or_else(|e| panic!("{e}"));
    for e in std::fs::read_dir(from).unwrap_or_else(|e| panic!("{e}")) {
        let e = e.unwrap_or_else(|e| panic!("{e}"));
        let t = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &t);
        } else if e.file_type().is_ok_and(|f| f.is_file()) {
            std::fs::copy(e.path(), &t).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

/// Record then replay: a node started with `--debug.engine-record` answers a fixed
/// Engine API sequence over the JWT port; after it stops, `xone engine replay` on a COPY of its
/// datadir feeds the recorded calls to a fresh node and finds every response equal (exit 0,
/// "0 differ").
#[cfg(unix)]
#[test]
fn engine_record_then_replay_on_a_copied_datadir_gives_equal_responses() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("engine-roundtrip");
    let live = d.join("live");
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    let jwt = d.join("jwt.hex");
    let secret = [0x5au8; 32];
    std::fs::write(&jwt, "5a".repeat(32)).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let (auth, metrics) = (free_port(), free_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["--datadir", live.to_str().unwrap_or_default()])
        .args(["--chain", "hoodi", "--syncmode", "full"])
        .args(["--port", "0", "--nodiscover", "--debug.engine-record"])
        .args(["--netrestrict", "127.0.0.1/32"])
        .args(["--authrpc.addr", "127.0.0.1"])
        .args(["--authrpc.port", &auth.to_string()])
        .args(["--authrpc.jwtsecret", jwt.to_str().unwrap_or_default()])
        .args(["--metrics", "--metrics.addr", "127.0.0.1"])
        .args(["--metrics.port", &metrics.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let call = |id: usize, method: &str, params: &str| {
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#);
        let t = Instant::now();
        loop {
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", auth)) {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or_default();
                let token = xone_rpc::policy::sign_jwt(&secret, now);
                let req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let mut r = String::new();
                if s.write_all(req.as_bytes()).is_ok()
                    && s.read_to_string(&mut r).is_ok()
                    && r.contains("\"jsonrpc\"")
                {
                    return;
                }
            }
            assert!(
                t.elapsed() < Duration::from_secs(120),
                "{method}: authrpc did not answer"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let h = format!("\"0x{}\"", "11".repeat(32));
    let z = format!("\"0x{}\"", "00".repeat(32));
    call(
        1,
        "engine_exchangeCapabilities",
        r#"[["engine_newPayloadV3"]]"#,
    );
    call(
        2,
        "engine_forkchoiceUpdatedV3",
        &format!(r#"[{{"headBlockHash":{h},"safeBlockHash":{z},"finalizedBlockHash":{z}}},null]"#),
    );
    call(3, "engine_newPayloadV3", "[]");
    kill(child.id());
    let _ = child.wait();
    let rec = live.join("engine-record").join("engine-record.jsonl");
    let text = std::fs::read_to_string(&rec).unwrap_or_else(|e| panic!("{}: {e}", rec.display()));
    assert_eq!(text.lines().count(), 3, "{text}");
    let copy = d.join("copy");
    copy_dir(&live, &copy);
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["--datadir", copy.to_str().unwrap_or_default()])
        .args(["--chain", "hoodi", "--syncmode", "full"])
        .args(["--port", "0", "--netrestrict", "127.0.0.1/32"])
        .args(["--authrpc.addr", "127.0.0.1"])
        .args(["--authrpc.port", &free_port().to_string()])
        .args(["--authrpc.jwtsecret", jwt.to_str().unwrap_or_default()])
        .args(["--http.port", "0", "--metrics.port", "0"])
        .args(["engine", "replay", rec.to_str().unwrap_or_default()])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let (so, se) = (out(&o), String::from_utf8_lossy(&o.stderr).into_owned());
    let _ = std::fs::remove_dir_all(&d);
    assert!(o.status.success(), "{so}\n{se}");
    assert!(so.contains("replayed 3 calls, 0 differ"), "{so}\n{se}");
}

/// Record then replay with a VALID block: a Shanghai devnet genesis, one empty child block
/// sent as `engine_newPayloadV2` then made head by `engine_forkchoiceUpdatedV2`. Both answers are
/// VALID and name the new head; `xone engine replay` on a FRESH datadir (same genesis file, nothing
/// copied) gets the same two answers: same head hash, so the same state root the hash commits to.
#[cfg(unix)]
#[test]
fn engine_replay_on_a_fresh_datadir_reaches_the_recorded_head() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("engine-fresh");
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    let jwt = d.join("jwt.hex");
    let secret = [0x5au8; 32];
    std::fs::write(&jwt, "5a".repeat(32)).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let gen = serde_json::json!({
        "config": {
            "chainId": 7357, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
            "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0,
            "petersburgBlock": 0, "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0,
            "terminalTotalDifficulty": 0, "shanghaiTime": 0
        },
        "alloc": {"0x00000000000000000000000000000000000000aa": {"balance": "0x1"}},
        "gasLimit": "0x1c9c380", "baseFeePerGas": "0x3b9aca00", "difficulty": "0x0",
        "timestamp": "0x0", "nonce": "0x0", "extraData": "0x", "mixHash": format!("{:#x}", alloy_primitives::B256::ZERO), "coinbase": format!("{:#x}", alloy_primitives::Address::ZERO)
    })
    .to_string();
    let gpath = d.join("genesis.json");
    std::fs::write(&gpath, &gen).unwrap_or_else(|e| panic!("{e}"));
    let spec = xone_chainspec::ChainSpec::from_ethereum_genesis_json(&gen)
        .unwrap_or_else(|e| panic!("{e}"));
    let root = xone_chainspec::Genesis::from_json(&gen)
        .unwrap_or_else(|e| panic!("{e}"))
        .state_root();
    let empty =
        alloy_primitives::b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
    // block 1: no transactions, so the state root is the genesis one; the base fee falls by 1/8
    let header = xone_primitives::Header {
        parent_hash: spec.genesis_hash,
        uncle_hash: xone_executor::simulate::EMPTY_UNCLE_HASH,
        state_root: root,
        tx_root: empty,
        receipt_root: empty,
        number: 1,
        gas_limit: 0x1c9c380,
        timestamp: 12,
        layout: xone_primitives::HeaderLayout::Ethereum,
        base_fee: Some(alloy_primitives::U256::from(875_000_000u64)),
        withdrawals_hash: Some(empty),
        ..Default::default()
    };
    let head = header.hash();
    let payload = serde_json::json!({
        "parentHash": format!("{:#x}", spec.genesis_hash),
        "feeRecipient": format!("{:#x}", alloy_primitives::Address::ZERO),
        "stateRoot": format!("{root:#x}"), "receiptsRoot": format!("{empty:#x}"),
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "prevRandao": format!("{:#x}", alloy_primitives::B256::ZERO),
        "blockNumber": "0x1", "gasLimit": "0x1c9c380", "gasUsed": "0x0", "timestamp": "0xc",
        "extraData": "0x", "baseFeePerGas": "0x342770c0", "blockHash": format!("{head:#x}"),
        "transactions": [], "withdrawals": []
    });
    let z = format!("{:#x}", alloy_primitives::B256::ZERO);
    let calls = [
        ("engine_newPayloadV2", serde_json::json!([payload])),
        (
            "engine_forkchoiceUpdatedV2",
            serde_json::json!([{"headBlockHash": format!("{head:#x}"), "safeBlockHash": z, "finalizedBlockHash": z}, null]),
        ),
    ];
    let auth = free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["--datadir", d.join("live").to_str().unwrap_or_default()])
        .args(["--override.genesis", gpath.to_str().unwrap_or_default()])
        .args(["--syncmode", "full", "--port", "0", "--nodiscover"])
        .args(["--debug.engine-record", "--netrestrict", "127.0.0.1/32"])
        .args(["--authrpc.addr", "127.0.0.1"])
        .args(["--authrpc.port", &auth.to_string()])
        .args(["--authrpc.jwtsecret", jwt.to_str().unwrap_or_default()])
        .args(["--http.port", "0", "--metrics.port", "0"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    let mut answers = Vec::new();
    for (i, (m, p)) in calls.iter().enumerate() {
        let body = format!(r#"{{"jsonrpc":"2.0","id":{i},"method":"{m}","params":{p}}}"#);
        let t = Instant::now();
        let reply = loop {
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", auth)) {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or_default();
                let token = xone_rpc::policy::sign_jwt(&secret, now);
                let req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let mut r = String::new();
                if s.write_all(req.as_bytes()).is_ok()
                    && s.read_to_string(&mut r).is_ok()
                    && r.contains("\"jsonrpc\"")
                {
                    break r;
                }
            }
            assert!(t.elapsed() < Duration::from_secs(120), "{m}: no answer");
            std::thread::sleep(Duration::from_millis(200));
        };
        let json = reply.split("\r\n\r\n").nth(1).unwrap_or_default();
        let v: serde_json::Value =
            serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}: {reply}"));
        answers.push(v);
    }
    kill(child.id());
    let _ = child.wait();
    let want = format!("{head:#x}");
    assert_eq!(answers[0]["result"]["status"], "VALID", "{}", answers[0]);
    assert_eq!(answers[0]["result"]["latestValidHash"], want.as_str());
    assert_eq!(
        answers[1]["result"]["payloadStatus"]["status"], "VALID",
        "{}",
        answers[1]
    );
    assert_eq!(
        answers[1]["result"]["payloadStatus"]["latestValidHash"],
        want.as_str()
    );
    let rec = d
        .join("live")
        .join("engine-record")
        .join("engine-record.jsonl");
    let text = std::fs::read_to_string(&rec).unwrap_or_else(|e| panic!("{}: {e}", rec.display()));
    assert_eq!(text.lines().count(), 2, "{text}");
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["--datadir", d.join("fresh").to_str().unwrap_or_default()])
        .args(["--override.genesis", gpath.to_str().unwrap_or_default()])
        .args([
            "--syncmode",
            "full",
            "--port",
            "0",
            "--netrestrict",
            "127.0.0.1/32",
        ])
        .args(["--authrpc.addr", "127.0.0.1"])
        .args(["--authrpc.port", &free_port().to_string()])
        .args(["--authrpc.jwtsecret", jwt.to_str().unwrap_or_default()])
        .args(["--http.port", "0", "--metrics.port", "0"])
        .args(["engine", "replay", rec.to_str().unwrap_or_default()])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let (so, se) = (out(&o), String::from_utf8_lossy(&o.stderr).into_owned());
    let log =
        std::fs::read_to_string(d.join("fresh").join("engine-replay.log")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&d);
    assert!(o.status.success(), "{so}\n{se}\n{log}");
    assert!(
        so.contains("replayed 2 calls, 0 differ"),
        "{so}\n{se}\n{log}"
    );
}

/// A start the configuration check refuses writes nothing in a new datadir: no `state-mode`
/// A mode recorded there would steer the next start although no node ever ran.
#[test]
fn a_refused_start_writes_nothing_in_a_new_datadir() {
    let d = scratch("refused-start");
    let dd = d.join("dd");
    let o = xone(&[
        "--gcmode",
        "archive",
        "--syncmode",
        "snap",
        "--datadir",
        dd.to_str().unwrap_or_default(),
    ]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let mut left = vec![];
    let mut todo = vec![d.clone()];
    while let Some(p) = todo.pop() {
        for e in std::fs::read_dir(&p).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                todo.push(e.path());
            } else {
                left.push(e.path());
            }
        }
    }
    assert!(left.is_empty(), "a refused start left {left:?}");
    let _ = std::fs::remove_dir_all(&d);
}

/// A loopback JSON-RPC node that reports a head far above the first epoch and answers every other
/// method with "method not found" (-32601), as a node without `eth_getProof` does.
fn rpc_without_proof() -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let port = l.local_addr().map(|a| a.port()).unwrap_or(0);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                loop {
                    let Ok(n) = s.read(&mut b) else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&b[..n]);
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let want = head
                        .to_ascii_lowercase()
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                        .unwrap_or(0usize);
                    if body.len() < want {
                        continue;
                    }
                    let reply = if body.contains("eth_blockNumber") {
                        r#"{"jsonrpc":"2.0","id":0,"result":"0x10000000"}"#
                    } else {
                        r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32601,"message":"the method eth_getProof does not exist/is not available"}}"#
                    };
                    buf.clear();
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    );
                    if s.write_all(r.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// a snap start whose only gap source cannot serve `eth_getProof` and with no snap/1 peer is
/// refused as "no usable snap source": exit status 7 and one `xone: no usable snap source:` line.
#[test]
fn snap_with_no_usable_source_exits_7_with_one_line() {
    let rpc = rpc_without_proof();
    let d = scratch("snap-exit7");
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["--datadir", d.to_str().unwrap_or_default(), "--apothem"])
        .args(["--syncmode", "snap", "--port", "0", "--nodiscover"])
        .args(["--netrestrict", "127.0.0.1/32"])
        .args(["--snap.gap-rpc", &format!("http://127.0.0.1:{rpc}")])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = std::fs::remove_dir_all(&d);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(7), "{err}");
    assert_eq!(
        err.matches("xone: no usable snap source:").count(),
        1,
        "{err}"
    );
}

/// `account sign-message` / `verify-message`: EIP-191 vector from `cast wallet sign` (foundry) for
/// the dummy key 0x0123..0123, both address prefixes, a wrong address or message exits 1, a high-S
/// twin is refused, and neither the key nor the password reaches the output.
#[test]
fn account_sign_and_verify_message() {
    use std::os::unix::fs::PermissionsExt as _;
    const KEY: &str = "0123456789012345678901234567890123456789012345678901234567890123";
    const ADDR: &str = "14791697260E4c9A71f18484C9f997B308e59325";
    const SIG: &str = "0x6c0fe454eff874145632da8bdeb4350cd1d68259885c70edd63f1fab21baced34d5381780be9d7fb2b14c557edba10c33fe70d46b0560f17b5cc10fe65c9c2b41c";
    let d = scratch("account-sign-message");
    std::fs::create_dir_all(&d).unwrap();
    let file = |name: &str, text: &str| {
        let p = d.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let (pw, key) = (file("pw", "dummy-pass\n"), file("key", KEY));
    let dd = d.to_str().unwrap();
    let o = xone(&[
        "account",
        "import",
        "--datadir",
        dd,
        "--password",
        &pw,
        "--lightkdf",
        &key,
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let ks = std::fs::read_dir(d.join("keystore"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let ks = ks.to_str().unwrap();
    let o = xone(&[
        "account",
        "sign-message",
        "--keystore",
        ks,
        "--password",
        &pw,
        "--msg",
        "hello xone",
        "--json",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let text = out(&o);
    let j: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(j["signature"], SIG);
    assert_eq!(
        j["address"].as_str().unwrap().to_lowercase(),
        format!("0x{}", ADDR.to_lowercase())
    );
    assert!(!text.contains(KEY) && !text.contains("dummy-pass"));
    let verify = |addr: &str, sig: &str, msg: &str| {
        xone(&["account", "verify-message", addr, sig, "--msg", msg])
    };
    for a in [format!("0x{ADDR}"), format!("xdc{ADDR}")] {
        let o = verify(&a, SIG, "hello xone");
        assert!(
            o.status.success() && out(&o).contains("valid"),
            "{}",
            out(&o)
        );
    }
    assert_eq!(
        verify(&format!("0x{}", "11".repeat(20)), SIG, "hello xone")
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        verify(&format!("0x{ADDR}"), SIG, "other").status.code(),
        Some(1)
    );
    // msgfile gives the same digest as msg
    let mf = file("msg", "hello xone");
    let o = xone(&[
        "account",
        "verify-message",
        &format!("0x{ADDR}"),
        SIG,
        "--msgfile",
        &mf,
    ]);
    assert!(o.status.success(), "{}", out(&o));
    // high-S twin: s' = N - s, v flipped
    let n = alloy_primitives::U256::from_be_slice(
        &alloy_primitives::hex::decode(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        )
        .unwrap(),
    );
    let mut raw = alloy_primitives::hex::decode(SIG).unwrap();
    let s = alloy_primitives::U256::from_be_slice(&raw[32..64]);
    raw[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
    raw[64] = 27 + 28 - raw[64];
    let high = alloy_primitives::hex::encode_prefixed(raw);
    let o = verify(&format!("0x{ADDR}"), &high, "hello xone");
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("high S"),
        "{}",
        out(&o)
    );
}
