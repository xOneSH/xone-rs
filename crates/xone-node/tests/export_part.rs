#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! A snapshot export that fails leaves no `<out>.part` behind (the streamed export from disk-backed state may have written
//! chunks before it found what is missing).

mod common;

use common::scratch;
use xone_chainspec::Network;
use xone_node::snapshot::export_datadir;

#[test]
fn a_failed_export_removes_its_part_file() {
    let dir = scratch("export-part");
    std::fs::create_dir_all(&dir).unwrap();
    let net = Network::Apothem;
    let out = dir.join("snap.xsnap");
    // a datadir that holds no chain: the export fails
    let data = dir.join("empty-datadir");
    std::fs::create_dir_all(&data).unwrap();
    let r = export_datadir(
        &net.spec(),
        &net.genesis().unwrap(),
        &data,
        &out,
        None,
        1_800_000_000,
        86_400,
    );
    assert!(r.is_err(), "{r:?}");
    assert!(!out.exists(), "no snapshot");
    assert!(
        !dir.join("snap.xsnap.part").exists(),
        "no part file after a failure"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
