#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! `prune_parts`: an archive keeps its changesets, and the last stage is bounded by
//! the prune budget, the floors moving only when it is done.

use alloy_primitives::Bytes;
use flate2::read::GzDecoder;
use std::{io::Read, path::Path, time::Duration};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::{mdbx::T, segments::OsDir};
use xone_primitives::Header;
use xone_sync::{
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{Config, MdbxStore},
    store::{Block, Store},
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;
type Accept = fn(&dyn ChainRead, &Header, &Header, u64) -> Result<(), HeaderError>;

fn accept(_: &dyn ChainRead, _: &Header, _: &Header, _: u64) -> Result<(), HeaderError> {
    Ok(())
}

fn blocks(n: usize) -> Vec<Block> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text.lines()
        .skip(1)
        .take(n)
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let raw: Bytes = serde_json::from_value(v["raw"].clone()).unwrap();
            let (h, b) = decode_block(raw.as_ref()).unwrap();
            Block::new(h, b)
        })
        .collect()
}

/// 12 Apothem blocks on a fresh store; `archive` sets `--gcmode archive` first.
fn chain(tag: &str, archive: bool) -> MdbxStore<OsDir> {
    let dir = std::env::temp_dir().join(format!("xone-prune-parts-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        retention: 128,
        per_file: 1_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        geometry: Default::default(),
    };
    let mut s = MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(&dir).unwrap(), cfg).unwrap();
    if archive {
        s.set_archive(true).unwrap();
    }
    let (g, flat, _) = genesis(NET).unwrap();
    s.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        s,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    );
    for x in &blocks(12) {
        c.insert_open(x.clone(), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    c.into_store()
}

/// A changeset row (and a diff row) of block `n`, written as the commit path would.
fn put_history(s: &MdbxStore<OsDir>, n: u64) -> Vec<u8> {
    let mut k = n.to_be_bytes().to_vec();
    k.extend_from_slice(&[7u8; 32]);
    let env = s.env();
    let tx = env.write().unwrap();
    tx.put(T::AccountChangeSets, &k, &[0]).unwrap();
    tx.put(T::BlockDiffs, &n.to_be_bytes(), &[0]).unwrap();
    tx.commit().unwrap();
    k
}

#[test]
fn an_archive_keeps_its_changesets_under_a_record_window() {
    let mut s = chain("archive", true);
    let k = put_history(&s, 3);
    s.prune_parts(1, 10, 10).unwrap();
    assert_eq!(s.manifest().unwrap().entries[1].first_block, 10);
    assert!(s.raw_get(T::AccountChangeSets, &k).unwrap().is_some());
}

#[test]
fn the_last_prune_stage_is_bounded_and_the_floors_move_at_its_end() {
    let mut s = chain("bounded", false);
    let keys: Vec<_> = (1..10).map(|n| put_history(&s, n)).collect();
    s.set_prune_budget(Some((4, Duration::from_secs(60))));
    let mut calls = 0;
    while s.manifest().unwrap().entries[1].first_block < 10 {
        let before: usize = keys
            .iter()
            .filter(|k| s.raw_get(T::AccountChangeSets, k).unwrap().is_some())
            .count();
        s.prune_parts(1, 10, 10).unwrap();
        let after: usize = keys
            .iter()
            .filter(|k| s.raw_get(T::AccountChangeSets, k).unwrap().is_some())
            .count();
        assert!(
            before - after <= 4,
            "one call deleted {} changeset rows",
            before - after
        );
        calls += 1;
        assert!(calls < 100);
    }
    assert!(calls > 1, "the budget split the prune");
    assert!(keys
        .iter()
        .all(|k| s.raw_get(T::AccountChangeSets, k).unwrap().is_none()));
}

/// A bounded prune moves the floors a step at a time, so the canonical and index rows that go
/// with the floor move stay within the budget: never a whole range in one transaction.
#[test]
fn a_bounded_prune_moves_the_floors_a_step_at_a_time() {
    let mut s = chain("stepped", false);
    // 5 rows a call: one block a step
    s.set_prune_budget(Some((5, Duration::from_secs(60))));
    let mut calls = 0;
    loop {
        let floors: Vec<u64> = s
            .manifest()
            .unwrap()
            .entries
            .iter()
            .map(|e| e.first_block)
            .collect();
        if floors.iter().all(|f| *f >= 10) {
            break;
        }
        s.prune_parts(10, 10, 10).unwrap();
        let m = s.manifest().unwrap();
        for (e, f) in m.entries.iter().zip(&floors) {
            assert!(
                e.first_block <= f + 1,
                "one call moved a floor from {f} to {}",
                e.first_block
            );
        }
        // the canonical rows go with the header floor, not ahead of it
        let h = m.entries[0].first_block;
        assert!(s
            .raw_get(T::CanonicalHeaders, &h.to_be_bytes())
            .unwrap()
            .is_some());
        calls += 1;
        assert!(calls < 100);
    }
    assert!(s
        .raw_get(T::CanonicalHeaders, &9u64.to_be_bytes())
        .unwrap()
        .is_none());
}
