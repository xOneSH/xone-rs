#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! Zero-diff check of `--exec.parallel` on the committed replay vectors (the parallel-execution issue): the same blocks as
//! `replay.rs` and `net2040.rs`, replayed with the parallel scheduler on. One process, one flag,
//! hence its own test binary. Divergence is checked against the archive's own header fields.

use std::path::Path;
use xone_chainspec::Network;
use xone_harness::{
    cache::{self, decode},
    replay::{run, Opts},
};

fn replay_vector(net: Network, file: &str, to: u64) {
    xone_executor::set_parallel_execution(true);
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/replay")
        .join(file);
    let blocks: Vec<_> = cache::read(&p)
        .unwrap()
        .iter()
        .map(|l| decode(l).unwrap())
        .collect();
    let opts = Opts {
        to,
        state_dir: None,
        every: 0,
        resume: false,
        keep: false,
        progress: 0,
        gap_offset: 0,
        dump_state: None,
        exec_diff: false,
        exec_trace: false,
    };
    let before = xone_executor::speculative_parallel_blocks();
    let r = run(net, &net.spec(), &blocks, &opts).unwrap();
    assert!(r.divergence.is_none(), "{:?}", r.divergence);
    assert_eq!((r.last_ok, r.blocks), (to, to));
    eprintln!(
        "{file}: {} blocks, 0 divergences, {} took the speculative path",
        r.blocks,
        xone_executor::speculative_parallel_blocks() - before
    );
}

#[test]
fn apothem_0_to_1800_matches_with_parallel_on() {
    replay_vector(Network::Apothem, "apothem-0-1800.jsonl.gz", 1800);
}

#[test]
fn net2040_0_to_899_matches_with_parallel_on() {
    replay_vector(Network::Net2040, "net2040-0-899.jsonl.gz", 899);
}
