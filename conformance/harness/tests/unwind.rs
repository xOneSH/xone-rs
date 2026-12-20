#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! Unwind k blocks then re-execute them on xOne's own state, with special (sign) transactions
//! in the window. Uses the committed Apothem vectors (`conformance/vectors/replay/apothem-0-1800.jsonl.gz`).

use std::{fs, path::Path, path::PathBuf};
use xone_chainspec::{ChainSpec, Network};
use xone_consensus::chain::signed_hash;
use xone_executor::tx;
use xone_harness::{
    cache::{self, decode, Block},
    ledger::{self, is_gate_green, Kind, Row},
    replay::{run, Opts, Report},
};

const TO: u64 = 50;
const UNWIND_TO: u64 = 10;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/replay/apothem-0-1800.jsonl.gz")
}

fn blocks(to: u64) -> Vec<Block> {
    cache::read(&fixture())
        .unwrap()
        .iter()
        .take(usize::try_from(to).unwrap() + 1)
        .map(|l| decode(l).unwrap())
        .collect()
}

fn opts(to: u64, state_dir: PathBuf, resume: bool, every: u64) -> Opts {
    Opts {
        to,
        state_dir: Some(state_dir),
        every,
        resume,
        keep: false,
        progress: 0,
        gap_offset: 0,
        dump_state: None,
        exec_diff: false,
        exec_trace: false,
    }
}

fn sign_txs(spec: &ChainSpec, blocks: &[Block], from: u64, to: u64) -> usize {
    let mut n = 0;
    for b in blocks.iter().filter(|b| b.n >= from && b.n <= to) {
        for (i, raw) in b.body.transactions.iter().enumerate() {
            let t = tx::decode(raw, spec.chain_id)
                .unwrap_or_else(|e| panic!("block {} tx {i}: {e}", b.n));
            if signed_hash(t.to, &t.data).is_some() {
                n += 1;
            }
        }
    }
    n
}

fn tmp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "xone-unwind-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

fn assert_clean(r: &Report, last: u64) {
    assert!(r.divergence.is_none(), "{:?}", r.divergence);
    assert_eq!(r.last_ok, last);
}

/// After a clean own-state run to block 50, drop checkpoints above 10 (an unwind of 40) and
/// re-execute 11..=50, which includes the first sign transaction (block 16). The second run
/// must match the canonical roots again.
#[test]
fn unwind_k_then_reexecute_k_matches_with_sign_txs() {
    let spec = Network::Apothem.spec();
    let blocks = blocks(TO);
    let signs = sign_txs(&spec, &blocks, UNWIND_TO + 1, TO);
    assert_eq!(
        signs, 9,
        "sign transactions in the re-executed window 11..={TO}"
    );

    let dir = tmp_dir("reexec");
    let state = dir.join("state");
    let first = run(
        Network::Apothem,
        &spec,
        &blocks,
        &opts(TO, state.clone(), false, 10),
    )
    .unwrap();
    assert_clean(&first, TO);
    assert_eq!(first.blocks, TO);

    // Unwind: drop checkpoints above UNWIND_TO so resume re-executes the tail.
    let mut kept = 0u32;
    for e in fs::read_dir(&state).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy();
        if !name.starts_with("ckpt-") {
            continue;
        }
        let n: u64 = name
            .trim_start_matches("ckpt-")
            .trim_end_matches(".json.gz")
            .parse()
            .unwrap_or(u64::MAX);
        if n > UNWIND_TO {
            fs::remove_file(&p).unwrap();
        } else {
            kept += 1;
        }
    }
    assert!(
        kept > 0,
        "expected a checkpoint at or below {UNWIND_TO} to resume from"
    );

    let second = run(
        Network::Apothem,
        &spec,
        &blocks,
        &opts(TO, state.clone(), true, 10),
    )
    .unwrap();
    assert_clean(&second, TO);
    assert_eq!(second.resumed_from, Some(UNWIND_TO));
    assert_eq!(second.blocks, TO - UNWIND_TO);

    let ledger = dir.join("ledger.csv");
    let row = Row {
        kind: Kind::Gate,
        network: "apothem".into(),
        from: 0,
        to: TO,
        blocks: first.blocks,
        mismatches: 0,
        last_ok: first.last_ok,
        divergence_block: None,
        fields: String::new(),
    };
    assert!(is_gate_green(row.kind, row.mismatches));
    ledger::append(&ledger, &row).unwrap();
    ledger::append(
        &ledger,
        &Row {
            kind: Kind::Gate,
            network: "apothem".into(),
            from: UNWIND_TO + 1,
            to: TO,
            blocks: second.blocks,
            mismatches: 0,
            last_ok: second.last_ok,
            divergence_block: None,
            fields: String::new(),
        },
    )
    .unwrap();
    let text = fs::read_to_string(&ledger).unwrap();
    assert!(text.contains(&format!("gate,apothem,0,{TO},{TO},0,{TO},,")));
    assert!(text.contains(&format!(
        "gate,apothem,{},{TO},{},0,{TO},,",
        UNWIND_TO + 1,
        TO - UNWIND_TO
    )));

    let _ = fs::remove_dir_all(&dir);
}
