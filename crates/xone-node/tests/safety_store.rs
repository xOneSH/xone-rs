#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Fault tests of the signer safety file (ADR-010 section 4, `tests/signer/PLAN.md` SK03, SK04, SK07, SK11):
//! a kill -9 in the middle of a write loop, a torn and a damaged slot, and the rule that a chain-side
//! operation (unwind, restart, restore of the chain files) never changes the safety directory (REV-S2).

mod common;

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_db::safety::{SafetyStore, StoreError};
use xone_node::services::{
    core::{now, Core},
    safety_file::FileSafety,
};

const SLOT: u64 = 1024;
const CHILD: &str = "XONE_SAFETY_TEST_CHILD";

/// Every file of a directory with its bytes, sorted by name.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

fn record(i: u64) -> Vec<u8> {
    format!("record-{i:08}").into_bytes()
}

/// The writer of the kill test. It runs only in the child process: it persists record after record and
/// prints `ack <i>` after each `persist_intent` returned, until the parent kills it.
#[test]
fn child_writer() {
    let Ok(dir) = std::env::var(CHILD) else {
        return;
    };
    let mut s = FileSafety::open(Path::new(&dir)).unwrap();
    assert_eq!(s.load().unwrap(), None);
    let out = std::io::stdout();
    for i in 1.. {
        s.persist_intent(b"intent", &record(i)).unwrap();
        writeln!(out.lock(), "ack {i}").unwrap();
        out.lock().flush().unwrap();
    }
}

/// SK07 and SK11 with a real process: after kill -9 the loaded record is the last acknowledged one or the
/// next one (written, ack not seen); never an older one. The dead process no longer holds the lock.
#[test]
fn kill_9_in_a_write_loop_loses_no_acknowledged_record() {
    let base = scratch("safety-kill");
    for round in 0..5u64 {
        let dir = base.join(format!("r{round}")).join("safety");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["child_writer", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, &dir)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // while it runs, a second process on the directory is refused (SK11)
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut last = 0u64;
        let mut seen = 0;
        while seen < 20 + round {
            let l = lines.next().unwrap().unwrap();
            if let Some(n) = l.strip_prefix("ack ") {
                last = n.parse().unwrap();
                seen += 1;
                if seen == 1 {
                    assert!(
                        FileSafety::open(&dir).is_err(),
                        "a second holder is refused"
                    );
                }
            }
        }
        child.kill().unwrap(); // SIGKILL
        child.wait().unwrap();
        // the child kept writing until the kill: acks already in the pipe count as acknowledged
        for l in lines.map_while(Result::ok) {
            if let Some(n) = l.strip_prefix("ack ") {
                last = n.parse().unwrap();
            }
        }
        let mut s = FileSafety::open(&dir).unwrap();
        let got = s.load().unwrap().unwrap().record;
        let n: u64 = String::from_utf8(got).unwrap()["record-".len()..]
            .parse()
            .unwrap();
        assert!(
            n == last || n == last + 1,
            "acknowledged {last}, loaded {n}"
        );
    }
}

/// SK03 and SK04: a slot cut at the 512-byte mark fails its checksum and the other slot answers; with both
/// slots damaged the file is `Corrupt`, is never reset, and a unit open refuses it.
#[test]
fn torn_and_damaged_slots_fall_back_or_refuse_and_never_reset() {
    let dir = scratch("safety-torn").join("safety");
    let mut s = FileSafety::open(&dir).unwrap();
    for i in 1..=3 {
        s.persist_intent(b"i", &record(i)).unwrap();
    }
    drop(s);
    let path = dir.join("safety.rec");
    // record 3 is in slot 0 (1 -> 0, 2 -> 1, 3 -> 0): a write that stopped inside the frame
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.write_all_at(&[0u8; 16], 20).unwrap();
    drop(f);
    let mut s = FileSafety::open(&dir).unwrap();
    assert_eq!(s.load().unwrap().unwrap().record, record(2));
    drop(s);
    // damage the other slot as well
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.write_all_at(&[0xAB; 64], SLOT + 3).unwrap();
    drop(f);
    let before = std::fs::read(&path).unwrap();
    let mut s = FileSafety::open(&dir).unwrap();
    assert_eq!(s.load(), Err(StoreError::Corrupt));
    drop(s);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "a corrupt file is never reset"
    );
    // the unit refuses it too
    let key = xone_signer::LocalSigner::generate().unwrap();
    let e = xone_consensus::unit::SafetyUnit::open_or_init(FileSafety::open(&dir).unwrap(), key, 0);
    assert!(e.is_err());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "refused, not re-initialised"
    );
}

/// REV-S2: unwind, restart and a restore of the chain files leave `xone/safety/` byte-identical.
#[test]
fn chain_side_operations_leave_the_safety_directory_byte_identical() {
    let dir = scratch("safety-chain");
    let blocks = vectors(12);
    let chain = dir.join("xone");
    let safety = chain.join("safety");
    let open = || {
        Core::open(
            Network::Apothem.spec(),
            &Network::Apothem.genesis().unwrap(),
            &chain,
            4,
        )
    };

    let core = open().unwrap();
    let mut s = FileSafety::open(&safety).unwrap();
    for i in 1..=4 {
        s.persist_intent(b"i", &record(i)).unwrap();
    }
    drop(s);
    let base = snapshot(&safety);
    for b in &blocks[1..=8] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    assert_eq!(snapshot(&safety), base, "import");
    // a copy of the chain files at block 8, for the restore below
    let backup = scratch("safety-chain-backup");
    copy_chain(&chain, &backup);
    for b in &blocks[9..=12] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    core.chain.set_head(5).unwrap();
    assert_eq!(core.head().0, 5);
    assert_eq!(snapshot(&safety), base, "set_head");
    drop(core);
    let core = open().unwrap();
    assert_eq!(snapshot(&safety), base, "restart");
    drop(core);
    // restore the older chain files over the live ones
    for e in std::fs::read_dir(&chain).unwrap() {
        let p = e.unwrap().path();
        if p != safety {
            if p.is_dir() {
                std::fs::remove_dir_all(&p).unwrap();
            } else {
                std::fs::remove_file(&p).unwrap();
            }
        }
    }
    copy_chain(&backup, &chain);
    let core = open().unwrap();
    assert_eq!(core.head().0, 8, "the restored chain is older");
    assert_eq!(snapshot(&safety), base, "restore");
    // the record is still readable and was never lowered
    drop(core);
    let mut s = FileSafety::open(&safety).unwrap();
    assert_eq!(s.load().unwrap().unwrap().record, record(4));
}

/// Copies everything in `from` except a `safety` directory into `to`.
fn copy_chain(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_name() == "safety" {
            continue;
        }
        let dst: PathBuf = to.join(e.file_name());
        if e.path().is_dir() {
            copy_chain(&e.path(), &dst);
        } else {
            std::fs::copy(e.path(), dst).unwrap();
        }
    }
}

/// SK08: with a producer history on disk, a missing `safety.rec` is refused, not created; a first start
/// (no history) creates it; an existing record opens either way.
#[test]
fn a_missing_record_with_a_producer_history_is_refused() {
    let dir = scratch("sk08").join("safety");
    assert!(matches!(
        FileSafety::open_checked(&dir, true),
        Err(StoreError::Missing)
    ));
    assert!(
        !dir.join("safety.rec").exists(),
        "the refusal created a file"
    );
    let mut s = FileSafety::open_checked(&dir, false).unwrap();
    assert_eq!(s.load().unwrap(), None);
    s.persist_intent(b"i", b"r").unwrap();
    drop(s);
    let mut s = FileSafety::open_checked(&dir, true).unwrap();
    assert_eq!(s.load().unwrap().map(|l| l.record), Some(b"r".to_vec()));
}
