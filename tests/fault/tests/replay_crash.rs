#![allow(clippy::unwrap_used, clippy::expect_used)]
//! P5, node start-up replay (`Core::open_opts`): a datadir whose
//! newest state checkpoint is behind the head is replayed on start. A seeded generator picks the
//! checkpoints that are left and a crash point inside the replay (`Opts::replay_fault`: the start
//! stops with an error before the k-th replayed block, as a crash does), repeats that for several
//! restarts, then starts clean. After every crashed start and at the end the node must open at the
//! head it stopped at, with every canonical block 1..=head readable: the replay deletes the unwound
//! blocks, so nothing may be lost when it stops half way. Revert check: drop the `put_stateless`
//! stash in `Core::open_opts` and the next start finds a shorter chain.
//!
//! `XONE_P5_REPLAY_SEQS` sets the number of sequences (default 60), `XONE_P5_SEED` the first seed.

use std::{io::Read, path::Path};

use alloy_primitives::B256;
use alloy_rlp::Decodable;
use serde_json::Value;
use xone_chainspec::Network;
use xone_consensus::verify::Body;
use xone_fault::Scratch;
use xone_net::eth::Block as WireBlock;
use xone_node::services::{
    core::{now, Core, CoreError, Opts},
    from_wire,
};

const N: usize = 12;
const EVERY: u64 = 5;

fn env(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(d)
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n.max(1)
    }
}

fn vectors() -> Vec<WireBlock> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text.lines()
        .take(N + 1)
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
            WireBlock::decode(&mut &raw[..]).unwrap()
        })
        .collect()
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &t);
        } else if e.file_name() != "mdbx.lck" {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

fn open(dir: &Path, fault: Option<usize>) -> Result<Core, CoreError> {
    let net = Network::Apothem;
    let o = Opts {
        replay_fault: fault,
        ..Default::default()
    };
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        EVERY,
        o,
    )
}

fn check(core: &Core, want: B256, at: &str) {
    assert_eq!(core.head(), (N as u64, want), "{at}: head");
    for n in 1..=N as u64 {
        let b = core.chain.with_store(|s| s.canonical_block(n)).unwrap();
        assert!(b.is_some(), "{at}: block {n} lost");
    }
}

#[test]
fn a_replay_that_crashes_loses_no_block() {
    let blocks = vectors();
    let want = blocks[N].header.hash();
    let base = Scratch::new("replay-base");
    {
        let core = open(base.path(), None).unwrap();
        for b in &blocks[1..] {
            let body = Body {
                transactions: b.transactions.iter().map(from_wire).collect(),
                uncles: b.uncles.clone(),
                withdrawals: None,
            };
            core.import(b.header.clone(), body, now()).unwrap();
        }
        assert_eq!(core.head(), (N as u64, want));
    } // checkpoints at 5 and 10, head 12, no clean stop
    let (seqs, seed0) = (env("XONE_P5_REPLAY_SEQS", 60), env("XONE_P5_SEED", 1));
    for seed in seed0..seed0 + seqs {
        let mut r = Rng(seed);
        let s = Scratch::new("replay");
        copy_tree(base.path(), s.path());
        let state = s.path().join("xone/state");
        std::fs::remove_file(state.join("ckpt-00000010.bin")).unwrap();
        if r.below(3) == 0 {
            // replay from genesis
            std::fs::remove_file(state.join("ckpt-00000005.bin")).unwrap();
        }
        for round in 0..1 + r.below(3) {
            let k = r.below(8) as usize;
            let at = format!("seed {seed} round {round} crash {k}");
            match open(s.path(), Some(k)) {
                Err(_) => {}
                Ok(core) => check(&core, want, &at), // the crash point is past the replay
            }
            // the checkpoint a clean run would have left is not there: the next start replays again
            let _ = std::fs::remove_file(state.join("ckpt-00000010.bin"));
        }
        let core = open(s.path(), None).unwrap_or_else(|e| panic!("seed {seed}: final start: {e}"));
        check(&core, want, &format!("seed {seed} final"));
    }
}

/// A checkpoint that cannot be written (a directory sits where `ckpt.tmp` goes) from a
/// seeded block on. Every import still returns Ok, the head follows the block just committed, and a
/// restart after the fault is gone replays to the same head with every block readable.
#[test]
fn a_failed_checkpoint_never_fails_an_import_that_committed() {
    let blocks = vectors();
    let (seqs, seed0) = (env("XONE_P5_REPLAY_SEQS", 20), env("XONE_P5_SEED", 1));
    for seed in seed0..seed0 + seqs {
        let mut r = Rng(seed);
        let s = Scratch::new("ckpt-fail");
        let (stop, bad) = (
            1 + r.below(N as u64) as usize,
            1 + r.below(N as u64) as usize,
        );
        let tmp = s.path().join("xone/state/ckpt.tmp");
        {
            let core = open(s.path(), None).unwrap();
            for (i, b) in blocks.iter().enumerate().take(stop + 1).skip(1) {
                if i == bad {
                    // the checkpoint thread of the block before may still hold `ckpt.tmp` as a
                    // file; the directory goes in once it has renamed it away
                    let t0 = std::time::Instant::now();
                    while let Err(e) = std::fs::create_dir_all(&tmp) {
                        assert!(t0.elapsed().as_secs() < 30, "ckpt.tmp stays a file: {e}");
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
                let body = Body {
                    transactions: b.transactions.iter().map(from_wire).collect(),
                    uncles: b.uncles.clone(),
                    withdrawals: None,
                };
                core.import(b.header.clone(), body, now())
                    .unwrap_or_else(|e| {
                        panic!("seed {seed} stop {stop} bad {bad}: block {i}: {e}")
                    });
                assert_eq!(
                    core.head(),
                    (i as u64, b.header.hash()),
                    "seed {seed} block {i}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
        let core = open(s.path(), None).unwrap_or_else(|e| panic!("seed {seed}: restart: {e}"));
        assert_eq!(
            core.head(),
            (stop as u64, blocks[stop].header.hash()),
            "seed {seed}: restart head"
        );
        for n in 1..=stop as u64 {
            let b = core.chain.with_store(|s| s.canonical_block(n)).unwrap();
            assert!(b.is_some(), "seed {seed}: block {n} lost");
        }
    }
}
