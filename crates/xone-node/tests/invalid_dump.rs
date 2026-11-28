#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! #588: a block the store refuses leaves one evidence entry (`block.rlp`, `error.txt`) under
//! `<datadir>/xone/invalid/`, and the import error is the same as before.

mod common;

use common::{parts, scratch, vectors};
use std::sync::atomic::Ordering;
use xone_chainspec::Network;
use xone_node::services::core::{now, Core};

#[test]
fn a_refused_block_leaves_evidence_and_the_same_error() {
    let net = Network::Apothem;
    let dir = scratch("invalid-dump");
    let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
    let blocks = vectors(2);
    let (h, body) = parts(&blocks[1]);
    let mut bad = h.clone();
    bad.gas_used += 1; // a different header: the checks refuse it
    let err = core.import(bad.clone(), body, now()).unwrap_err();
    assert!(err.to_string().contains("block 1"), "{err}");
    let root = dir.join("xone").join("invalid");
    let entries: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().collect();
    assert_eq!(entries.len(), 1);
    let e = entries[0].path();
    assert!(e.file_name().unwrap().to_string_lossy().starts_with("1-"));
    assert!(!std::fs::read(e.join("block.rlp")).unwrap().is_empty());
    assert!(!std::fs::read_to_string(e.join("error.txt"))
        .unwrap()
        .trim()
        .is_empty());
    assert_eq!(core.invalid_dropped.0.load(Ordering::Relaxed), 0);
    // the good block still imports afterwards
    let (h, body) = parts(&blocks[1]);
    core.import(h, body, now()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
