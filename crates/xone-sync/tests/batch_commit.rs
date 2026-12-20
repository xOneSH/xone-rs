#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! A catch-up run with blocks batched into one MDBX write transaction
//! (`MdbxStore::set_batch`) leaves the head and every table that one transaction per block leaves,
//! on the real executor and the Apothem 0 to 1,800 replay blocks; on the memory state with the
//! overlapped pipeline too, and on the disk state.

use flate2::read::GzDecoder;
use std::{collections::BTreeMap, io::Read, path::Path};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::{
    mdbx::{Env, T},
    segments::OsDir,
};
use xone_primitives::Header;
use xone_sync::{
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{BatchLimits, Config, MdbxStore},
    store::Block,
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;

/// The rows of one table, in key order.
type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn accept(_: &dyn ChainRead, _: &Header, _: &Header, _: u64) -> Result<(), HeaderError> {
    Ok(())
}

type Accept = fn(&dyn ChainRead, &Header, &Header, u64) -> Result<(), HeaderError>;

fn blocks() -> Vec<Block> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text.lines()
        .skip(1)
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let raw: alloy_primitives::Bytes = serde_json::from_value(v["raw"].clone()).unwrap();
            let (h, b) = decode_block(raw.as_ref()).unwrap();
            Block::new(h, b)
        })
        .collect()
}

fn run(tag: &str, disk_state: bool, batch: Option<u64>, overlap: bool) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xone-batch-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(&dir).unwrap(),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: Some(std::time::Duration::from_secs(3600)),
            disk_state,
            cache_mb: if disk_state { 64 } else { 0 },
            trie_cache_mb: 0,
            geometry: Default::default(),
        },
    )
    .unwrap();
    store.set_batch(batch.map(|blocks| BatchLimits {
        blocks,
        bytes: u64::MAX,
    }));
    let (g, flat, _) = genesis(NET).unwrap();
    store.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        store,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    );
    c.set_overlap(overlap);
    let bs = blocks();
    let mut it = bs.clone().into_iter();
    c.insert_open(it.next().unwrap(), u64::MAX).unwrap();
    for b in it {
        if overlap {
            let p = c.prepare_open(b, u64::MAX).unwrap();
            c.flush_pipeline().unwrap();
            c.commit_prepared(p).unwrap();
        } else {
            c.flush_pipeline().unwrap();
            c.insert_open(b, u64::MAX).unwrap();
        }
    }
    c.flush_pipeline().unwrap();
    if overlap {
        assert!(c.overlap_stats().0 > 0, "{tag}: no block overlapped");
    }
    assert_eq!(c.head().1, bs.last().unwrap().hash(), "{tag}");
    let mut store = c.into_store();
    store.steady().unwrap();
    drop(store);
    dir
}

fn tables(dir: &Path) -> BTreeMap<&'static str, Rows> {
    let env = Env::open_read_only(&dir.join("chain.mdbx")).unwrap();
    let rd = env.read().unwrap();
    T::ALL
        .iter()
        .map(|t| (t.name(), rd.range(*t, &[], None).unwrap()))
        .collect()
}

fn same_tables(disk: bool, overlap: bool) {
    let tag = if disk { "disk" } else { "mem" };
    let one = run(&format!("{tag}-one"), disk, None, false);
    let batched = run(&format!("{tag}-batched"), disk, Some(64), overlap);
    let (a, b) = (tables(&one), tables(&batched));
    for t in T::ALL {
        assert_eq!(a[t.name()], b[t.name()], "table {}", t.name());
    }
    let _ = std::fs::remove_dir_all(one);
    let _ = std::fs::remove_dir_all(batched);
}

#[test]
fn a_batched_overlapped_run_leaves_the_tables_of_one_commit_per_block() {
    same_tables(false, true);
}

#[test]
fn a_batched_run_on_the_disk_state_leaves_the_tables_of_one_commit_per_block() {
    same_tables(true, false);
}
