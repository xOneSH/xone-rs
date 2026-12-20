#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! `--exec.diff` on the committed replay vectors: every transaction of Apothem 0..=1,800 and
//! net2040 0..=899 runs on revm and on evm2 through `xone_evm::api::run_tx`, on the state before it
//! as the block executor holds it, and the two engines must agree on each, the `callTracer` tree of
//! each included.

use std::path::Path;
use xone_chainspec::Network;
use xone_harness::{
    cache::{self, decode},
    replay::{run, Opts},
};

fn diff(net: Network, file: &str, to: u64) -> xone_harness::shadow::Shadow {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/replay")
        .join(file);
    let blocks: Vec<_> = cache::read(&p)
        .unwrap()
        .iter()
        .take(usize::try_from(to).unwrap() + 1)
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
        exec_diff: true,
        exec_trace: true,
    };
    let r = run(net, &net.spec(), &blocks, &opts).unwrap();
    assert!(r.divergence.is_none(), "{:?}", r.divergence);
    assert_eq!(r.last_ok, to);
    eprintln!("{file}: {}", r.shadow.summary());
    r.shadow
}

#[test]
fn apothem_0_to_1800_agrees_on_both_engines() {
    let s = diff(Network::Apothem, "apothem-0-1800.jsonl.gz", 1800);
    assert!(s.divergences.is_empty(), "{}", s.summary());
    assert!(s.agree > 0, "{}", s.summary());
    assert_eq!(s.traced, s.agree, "{}", s.summary());
}

#[test]
fn net2040_0_to_899_agrees_on_both_engines() {
    let s = diff(Network::Net2040, "net2040-0-899.jsonl.gz", 899);
    assert!(s.divergences.is_empty(), "{}", s.summary());
}
