#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! #2616: a coverage-minimal set of real-history blocks for the executor and the consensus.
//!
//! `ci/coverage-select.sh` builds this test with `-C instrument-coverage` for `xone-evm`,
//! `xone-executor` and `xone-consensus` only (and `--cfg xone_coverage` for this file), then runs
//! it with `XONE_COVERAGE_OUT=<dir>`. The test imports the committed replay vectors block by
//! block. After each block it reads the profiler's counters (the regions of the three crates that
//! the block ran), keeps them as a bitmap and resets them. Blocks with equal bitmaps collapse to
//! one pattern; a greedy set cover then picks blocks until the union of their regions is the
//! union of all blocks. The picked blocks go to `<dir>/blocks.json`. At the end the counters hold
//! that union, so the profile the process writes at exit is the coverage of the whole range (the
//! script turns it into the llvm-cov report of the regions no block runs).
//!
//! Without `--cfg xone_coverage` the test only imports the vectors and checks the heads.

mod common;

use common::{parts, read_vectors, scratch};
use xone_chainspec::Network;
use xone_node::services::core::{now, Core};

/// The committed replay vectors that start at genesis (the V2 window vectors need the pivot state,
/// which is not in the tree).
const SETS: &[(&str, Network, usize)] = &[
    ("apothem-0-1800.jsonl.gz", Network::Apothem, 1800),
    ("net2040-0-899.jsonl.gz", Network::Net2040, 899),
];

#[cfg(xone_coverage)]
mod counters {
    extern "C" {
        fn __llvm_profile_begin_counters() -> *mut u64;
        fn __llvm_profile_end_counters() -> *mut u64;
        fn __llvm_profile_reset_counters();
    }

    /// Bounds of the process profiler counter section (one u64 per region).
    fn counter_range() -> (*mut u64, usize) {
        // SAFETY: begin/end bound the profiler counter section. take/set use the range
        // only between imported blocks on this thread, then reset it.
        unsafe {
            let b = __llvm_profile_begin_counters();
            let e = __llvm_profile_end_counters();
            (b, e.offset_from(b) as usize)
        }
    }

    fn counters_slice<'a>() -> &'a mut [u64] {
        let (b, n) = counter_range();
        // SAFETY: the range is the profiler section; the caller uses it on this thread only.
        unsafe { std::slice::from_raw_parts_mut(b, n) }
    }

    /// The counters that ran since the last call, as a bitmap; the counters are reset.
    pub fn take() -> Vec<u64> {
        let c = counters_slice();
        let mut bits = vec![0u64; c.len().div_ceil(64)];
        for (i, v) in c.iter().enumerate() {
            if *v != 0 {
                bits[i / 64] |= 1 << (i % 64);
            }
        }
        // SAFETY: as above
        unsafe { __llvm_profile_reset_counters() };
        bits
    }

    /// Sets the counters to `bits` (1 where a bit is set), for the profile written at exit.
    pub fn set(bits: &[u64]) {
        for (i, v) in counters_slice().iter_mut().enumerate() {
            *v = u64::from(bits[i / 64] >> (i % 64) & 1 == 1);
        }
    }
}

#[cfg(not(xone_coverage))]
mod counters {
    pub fn take() -> Vec<u64> {
        Vec::new()
    }
    pub fn set(_: &[u64]) {}
}

fn ones(b: &[u64]) -> u32 {
    b.iter().map(|w| w.count_ones()).sum()
}

/// Greedy set cover: indexes of `sets` whose union is the union of all, the largest gain first
/// (ties: the earliest). Each pick covers at least one region no earlier pick covers.
pub fn cover(sets: &[Vec<u64>]) -> Vec<usize> {
    let words = sets.iter().map(Vec::len).max().unwrap_or(0);
    let mut have = vec![0u64; words];
    let mut picked = Vec::new();
    loop {
        let gain = |s: &Vec<u64>| -> u32 {
            s.iter()
                .zip(&have)
                .map(|(a, h)| (a & !h).count_ones())
                .sum()
        };
        let best = sets
            .iter()
            .enumerate()
            .map(|(i, s)| (gain(s), std::cmp::Reverse(i)))
            .max();
        match best {
            Some((g, std::cmp::Reverse(i))) if g > 0 => {
                for (h, a) in have.iter_mut().zip(&sets[i]) {
                    *h |= a;
                }
                picked.push(i);
            }
            _ => return picked,
        }
    }
}

#[test]
fn the_cover_picks_blocks_until_every_region_is_run() {
    let s = |v: u64| vec![v];
    // {1,2} {2,3} {1,2,3,4} {5} {5}: the big one, then the first {5}
    let sets = [s(0b11), s(0b110), s(0b1111), s(0b10000), s(0b10000)];
    assert_eq!(cover(&sets), [2, 3]);
    assert_eq!(cover(&[s(0), s(0)]), Vec::<usize>::new());
    assert_eq!(ones(&[0b1011, 1]), 4);
}

#[test]
fn coverage_minimal_block_set() {
    let out = std::env::var_os("XONE_COVERAGE_OUT").map(std::path::PathBuf::from);
    // the block bitmaps: (file, block number, bitmap)
    let mut rows: Vec<(&str, u64, Vec<u64>)> = Vec::new();
    let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay");
    for (file, net, last) in SETS {
        let dir = scratch(&format!("coverage-{net:?}"));
        let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
        let blocks = read_vectors(&base.join(file), *last);
        let _ = counters::take();
        for b in &blocks[1..] {
            let (h, body) = parts(b);
            let n = h.number;
            core.import(h, body, now()).unwrap();
            rows.push((file, n, counters::take()));
        }
        assert_eq!(core.head().0, *last as u64, "{file}");
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }
    let Some(out) = out else { return };
    // equal bitmaps are one pattern: the first block that has it stands for it
    let mut seen = std::collections::HashMap::new();
    let mut patterns: Vec<Vec<u64>> = Vec::new();
    let mut first: Vec<usize> = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        if !seen.contains_key(&r.2) {
            seen.insert(r.2.clone(), patterns.len());
            patterns.push(r.2.clone());
            first.push(i);
        }
    }
    let picked = cover(&patterns);
    let words = patterns.iter().map(Vec::len).max().unwrap_or(0);
    let mut union = vec![0u64; words];
    for p in &patterns {
        for (u, a) in union.iter_mut().zip(p) {
            *u |= a;
        }
    }
    let mut chosen: Vec<serde_json::Value> = picked
        .iter()
        .map(|&p| {
            let r = &rows[first[p]];
            serde_json::json!({"file": r.0, "block": r.1, "counters": ones(&r.2)})
        })
        .collect();
    chosen.sort_by_key(|v| (v["file"].as_str().unwrap().to_owned(), v["block"].as_u64()));
    let doc = serde_json::json!({
        "blocks": rows.len(),
        "patterns": patterns.len(),
        "countersRun": ones(&union),
        "selected": chosen,
    });
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("blocks.json"),
        serde_json::to_string_pretty(&doc).unwrap() + "\n",
    )
    .unwrap();
    counters::set(&union);
}
