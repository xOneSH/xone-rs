#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--sync.overlap` restart gate: a node process importing with overlap on is killed with
//! SIGKILL mid-run, several times over the same datadir, on memory and on disk state. Each start
//! opens the datadir with no help: the head is at least the last head the dead process reported,
//! the history tip is that head, and the import finishes on the last block with every stored
//! block and receipt equal to a sequential import's.

mod common;

use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::core::{now, Core};

const CHILD: &str = "XONE_OVERLAP_KILL_DIR";
const DISK: &str = "XONE_OVERLAP_KILL_DISK";
const N: usize = 1800;
const RUN: usize = 25;

fn open(dir: &Path, disk: bool) -> Core {
    let net = Network::Apothem;
    // a node that does not sign: group commit, as the follower runs it
    Core::open_full(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        128,
        false,
        true,
        disk,
    )
    .unwrap()
}

/// Imports the rest of the vectors in runs, as the follower does; `ack` sees each head reached.
fn import(core: &Core, overlap: bool, mut ack: impl FnMut(u64)) {
    core.chain.set_overlap(overlap);
    let blocks = vectors(N);
    let from = core.head().0 as usize + 1;
    for run in blocks[from..].chunks(RUN) {
        let n = core
            .import_run(run.iter().map(parts).collect(), now())
            .unwrap();
        assert_eq!(n, run.len());
        ack(core.head().0);
    }
}

/// In the child process: import with overlap on, report each head, never stop cleanly.
#[test]
fn child_importer() {
    let Some(dir) = std::env::var_os(CHILD) else {
        return;
    };
    let core = open(Path::new(&dir), std::env::var_os(DISK).is_some());
    let out = std::io::stdout();
    import(&core, true, |n| {
        writeln!(out.lock(), "head {n}").unwrap();
        out.lock().flush().unwrap();
    });
    writeln!(out.lock(), "done").unwrap();
    out.lock().flush().unwrap();
    std::process::abort();
}

fn kill_rounds(disk: bool) {
    let blocks = vectors(N);
    let dir = scratch(if disk {
        "overlap-kill-disk"
    } else {
        "overlap-kill-mem"
    });
    let mut last = 0u64;
    for target in [150u64, 400, 700, 1000, 1300] {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "child_importer",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, &dir)
        .stdout(Stdio::piped());
        if disk {
            cmd.env(DISK, "1");
        }
        let mut child = cmd.spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        while last < target {
            let l = lines.next().expect("the child died early").unwrap();
            if let Some(n) = l.strip_prefix("head ") {
                last = n.parse().unwrap();
            }
        }
        // the child is inside its next run: a block executes over the commit in flight
        child.kill().unwrap(); // SIGKILL
        child.wait().unwrap();
        for l in lines.map_while(Result::ok) {
            assert_ne!(l, "done", "the child finished before the kill");
            if let Some(n) = l.strip_prefix("head ") {
                last = n.parse().unwrap();
            }
        }
        let core = open(&dir, disk);
        let (n, h) = core.head();
        assert!(n >= last, "reported head {last}, restarted at {n}");
        assert_eq!(h, blocks[n as usize].header.hash(), "head {n}");
        assert_eq!(core.hist.read().tip_number(), n, "history tip");
        last = n;
    }
    // the last start finishes the import over the datadir the kills left
    let core = open(&dir, disk);
    import(&core, true, |_| {});
    assert_eq!(core.head(), (N as u64, blocks[N].header.hash()));
    let (_, r) = core.chain.overlap_stats();
    assert_eq!(r, 0, "no overlapped block ran again");
    let reference = scratch(if disk {
        "overlap-seq-disk"
    } else {
        "overlap-seq-mem"
    });
    let seq = open(&reference, disk);
    import(&seq, false, |_| {});
    for n in 1..=N as u64 {
        let (gh, _, gr) = core
            .chain
            .with_store(|s| s.canonical_block(n))
            .unwrap()
            .unwrap();
        let (wh, _, wr) = seq
            .chain
            .with_store(|s| s.canonical_block(n))
            .unwrap()
            .unwrap();
        assert_eq!((gh, gr), (wh, wr), "block {n}");
    }
    drop((core, seq));
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(reference);
}

#[test]
fn kill9_mid_overlap_on_memory_state_restarts_and_finishes() {
    kill_rounds(false);
}

#[test]
fn kill9_mid_overlap_on_disk_state_restarts_and_finishes() {
    kill_rounds(true);
}
