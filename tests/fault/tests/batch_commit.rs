#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]
//! Catch-up batches (`MdbxStore::set_batch`): several blocks share one MDBX write
//! transaction. The tables a batched run leaves are those of one transaction per block, every read
//! sees the blocks of the open batch, and a kill at any point inside a batch reopens at the last
//! flushed batch, from which the chain finishes.

mod support;
use std::{collections::BTreeMap, time::Duration};

use support::{crash, *};
use xone_db::{
    fault::{MemDir, Pick},
    mdbx::{Env, T},
};
use xone_fault::{anchored, cfg, copy_dir, Arm, Scratch, Sink};
use xone_sync::{mdbx::BatchLimits, store::KillPoint, testkit::Fault};

const BATCH: u64 = 4;
const MAIN: [&str; 10] = ["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10"];
/// A fork off `s3` that outgrows `s1..s6`: its first block unwinds three blocks of an open batch.
const FORK: [&str; 4] = ["m4", "m5", "m6", "m7"];

/// The rows of one table, in key order.
type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn parts() -> Parts {
    Parts::new(false, 3, MAIN.iter().chain(&FORK), 4)
}

/// A chain with group commit (no steady point inside the test) and, for `batch`, catch-up batches.
fn chain(p: &Parts, scratch: &Scratch, batch: bool) -> MChain {
    let mut c = cfg(p.retention, p.bpf);
    c.group_commit = Some(Duration::from_secs(3600));
    let g = &p.t.blocks["s0"];
    let mut store = anchored(
        scratch,
        MemDir::new(),
        g.block.header.clone(),
        Default::default(),
        c,
    );
    if batch {
        store.set_batch(Some(BatchLimits {
            blocks: BATCH,
            bytes: u64::MAX,
        }));
    }
    p.chain(store)
}

/// Every row of every table of a closed MDBX directory.
fn tables(path: &std::path::Path) -> BTreeMap<&'static str, Rows> {
    let env = Env::open_read_only(path).unwrap();
    let rd = env.read().unwrap();
    T::ALL
        .iter()
        .map(|t| (t.name(), rd.range(*t, &[], None).unwrap()))
        .collect()
}

/// The same blocks, a reorg inside an open batch among them, give the same tables batched as one
/// transaction per block; and while a batch is open every block of it reads back with its state.
#[test]
fn a_batched_catch_up_leaves_the_tables_of_one_commit_per_block() {
    let mut obs = Sink::new("batch-commit-equal", 0);
    obs.require("batch-equals-per-block");
    let p = parts();
    let mut dumps = Vec::new();
    for batch in [false, true] {
        let scratch = Scratch::new("batch-equal");
        let c = chain(&p, &scratch, batch);
        for l in MAIN[..6].iter().chain(&FORK).chain(&MAIN[6..]) {
            c.insert(p.t.block(l), 0).unwrap();
            // the head, its index and its state read back whether or not the batch is flushed
            consistent(&c, &p.t);
        }
        assert_eq!(label_of(&p.t, c.head().1), "s10");
        c.with_store_mut(|s| s.steady()).unwrap();
        let (path, _dir) = c.into_store().into_parts();
        dumps.push(tables(&path));
    }
    for t in T::ALL {
        assert_eq!(dumps[0][t.name()], dumps[1][t.name()], "table {}", t.name());
    }
    obs.observe("batch-equals-per-block", true, "every table equal");
    obs.finish().expect("campaign observations");
}

/// A kill at each commit point and each batch point, at every hit count of a run of ten blocks in
/// batches of four: the kill -9 image (the MDBX directory at death, every segment write kept)
/// reopens at the last flushed batch, the datadir is sound, and the chain finishes to the last
/// block.
#[test]
fn a_kill_inside_a_batch_reopens_at_the_last_flush_and_finishes() {
    let mut obs = Sink::new("batch-commit-kill", 0);
    obs.require("kill-reopens-at-flush");
    let p = parts();
    let points: Vec<KillPoint> = KillPoint::ALL
        .iter()
        .chain(&KillPoint::BATCH)
        .copied()
        .filter(|k| k.name().starts_with('K'))
        .collect();
    let mut cases = 0;
    for kp in points {
        for skip in 0.. {
            let scratch = Scratch::new("batch-kill");
            let c = chain(&p, &scratch, true);
            c.with_store_mut(|s| s.arm(kp, Fault::Kill, skip));
            // the last block a flush wrote to MDBX, and the block whose commit was killed
            let mut flushed = 0u64;
            let mut killed = None;
            for (i, l) in MAIN.iter().enumerate() {
                let n = i as u64 + 1;
                if c.insert(p.t.block(l), 0).is_err() {
                    killed = Some(n);
                    break;
                }
                if n.is_multiple_of(BATCH) {
                    flushed = n;
                }
            }
            let Some(n) = killed else {
                // `kp` has fewer than `skip + 1` hits in the run
                break;
            };
            cases += 1;
            let want = if kp == KillPoint::KB2 { n } else { flushed };
            let (path, dir) = c.into_store().into_parts();
            let killed_img = Scratch::new("batch-kill-img");
            copy_dir(&path, &killed_img.path().join("chain.mdbx"));
            let (_, r) = crash::restart(&p, &killed_img, dir.crash(Pick::Everything));
            let (c, _) = r.unwrap_or_else(|e| panic!("{kp:?} hit {skip}: {e}"));
            assert_eq!(c.head().0, want, "{kp:?} hit {skip}: reopened head");
            let store = crash::assert_sound(c, &p.t);
            let c = crash::chain_of(&p, store);
            for l in &MAIN[want as usize..] {
                c.insert(p.t.block(l), 0)
                    .unwrap_or_else(|e| panic!("{kp:?} hit {skip}: {l} after the restart: {e}"));
            }
            assert_eq!(label_of(&p.t, c.head().1), "s10", "{kp:?} hit {skip}");
            consistent(&c, &p.t);
        }
    }
    assert!(cases > 0);
    obs.observe(
        "kill-reopens-at-flush",
        true,
        format!("{cases} kills inside batches"),
    );
    obs.finish().expect("campaign observations");
}
