#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! a block the store refuses leaves one evidence entry (`block.rlp`, `error.txt`) under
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

/// A block dated ahead of the clock is refused for that alone: it leaves no evidence entry (the bounded
/// directory is for blocks that are wrong), and the same block imports once the clock reaches its time.
#[test]
fn a_block_ahead_of_the_clock_leaves_no_evidence_and_imports_when_the_clock_arrives() {
    let net = Network::Apothem;
    let dir = scratch("invalid-dump-future");
    let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
    let blocks = vectors(2);
    let (h, body) = parts(&blocks[1]);
    let time = h.timestamp;
    let err = core.import(h.clone(), body.clone(), time - 1).unwrap_err();
    assert!(err.to_string().contains("block 1"), "{err}");
    let root = dir.join("xone").join("invalid");
    let kept = std::fs::read_dir(&root).map_or(0, |d| d.flatten().count());
    assert_eq!(kept, 0, "a block ahead of the clock was dumped");
    assert_eq!(core.invalid_dropped.0.load(Ordering::Relaxed), 0);
    assert_eq!(core.head().0, 0);
    core.import(h, body, time).unwrap();
    assert_eq!(core.head().0, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A block more than 30 s ahead of the clock is treated as invalid evidence: it is written to
/// the dump directory, and it does not become the head. It is not a candidate for a later retry
/// at this clock.
#[test]
fn a_block_more_than_the_future_window_ahead_is_dumped_and_does_not_import() {
    let net = Network::Apothem;
    let dir = scratch("invalid-dump-far-future");
    let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
    let blocks = vectors(2);
    let (h, body) = parts(&blocks[1]);
    let now = h.timestamp - 31;
    let err = core.import(h.clone(), body.clone(), now).unwrap_err();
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
    assert_eq!(core.head().0, 0);
    assert!(core.import(h, body, now).is_err());
    assert_eq!(core.head().0, 0);
    let _ = std::fs::remove_dir_all(&dir);
}
