//! XDC mainnet and Apothem transactions whose state was read over RPC from a public archive node at
//! the parent block (`xone-sweep rpc-fetch`, `conformance/vectors/evm/rpc-prestate/`): revm and evm2
//! must agree on every one. A transaction that is not first in its block runs on the
//! parent state, so it may differ from the archive receipt; both engines still get the same input.
#![cfg(feature = "evm2-backend")]

use std::path::PathBuf;
use xone_sweep::{engines, Case};

fn cases(net: &str) -> Vec<Case> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/evm/rpc-prestate")
        .join(net);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
        .iter()
        .map(|p| serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap())
        .collect()
}

fn no_divergence(net: &str) {
    let c = cases(net);
    assert!(!c.is_empty(), "no {net} cases");
    let r = engines::report(&c);
    assert!(r.diverge.is_empty(), "{net}: {:#?}", r.diverge);
    assert!(r.unsupported.is_empty(), "{net}: {:#?}", r.unsupported);
    assert_eq!(r.agree + r.both_rejected + r.no_engine, r.cases, "{net}");
}

#[test]
fn xdc_mainnet_rpc_prestate_agrees() {
    no_divergence("mainnet");
}

#[test]
fn apothem_rpc_prestate_agrees() {
    no_divergence("apothem");
}
