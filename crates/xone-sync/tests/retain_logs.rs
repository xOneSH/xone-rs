#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! `--history.retain-logs` with windows: a prune keeps the receipts that name a kept address
//! inside its window, and `eth_getLogs` below the receipt floor is allowed only for those.

use alloy_primitives::{Address, Bytes, Log, LogData};
use flate2::read::GzDecoder;
use std::{io::Read, path::Path};
use xone_chainspec::Network;
use xone_consensus::verify::{HeaderError, Receipt};
use xone_db::{mdbx::T, segments::OsDir};
use xone_primitives::Header;
use xone_sync::{
    bootstrap::retention::Window,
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

fn open(dir: &Path) -> MdbxStore<OsDir> {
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
    MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(dir).unwrap(), cfg).unwrap()
}

fn fresh(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xone-retain-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One receipt whose only log names `a`.
fn receipt(a: Address, gas: u64) -> Bytes {
    let log = Log {
        address: a,
        data: LogData::new_unchecked(vec![], Bytes::new()),
    };
    Receipt {
        tx_type: 0,
        post_state_or_status: Bytes::from_static(&[1]),
        cumulative_gas_used: gas,
        logs: vec![log],
        frame: None,
    }
    .encode_consensus()
    .into()
}

/// 12 blocks; every block's receipt 0 names A, receipt 1 names B on even blocks only.
fn chain_with_logs(dir: &Path, a: Address, b: Address) -> MdbxStore<OsDir> {
    let bs = blocks(12);
    let src = fresh(&format!(
        "src-{}",
        dir.file_name().unwrap().to_string_lossy()
    ));
    let mut s = open(&src);
    let (g, flat, _) = genesis(NET).unwrap();
    s.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        s,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    );
    for x in &bs {
        c.insert_open(x.clone(), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    let src = c.into_store();
    let mut t = open(dir);
    let (g, flat, _) = genesis(NET).unwrap();
    t.init_anchor(g, flat).unwrap();
    for x in &bs {
        let mut rec = src.record(x.hash()).unwrap();
        let n = x.header.number;
        rec.receipts = vec![receipt(a, 21_000)];
        if n % 2 == 0 {
            rec.receipts.push(receipt(b, 42_000));
        }
        t.commit_block(&rec, None).unwrap();
    }
    t
}

fn row(s: &MdbxStore<OsDir>, n: u64, i: u32) -> bool {
    let mut k = n.to_be_bytes().to_vec();
    k.extend_from_slice(&i.to_be_bytes());
    s.raw_get(T::SelectiveReceipts, &k).unwrap().is_some()
}

#[test]
fn prune_keeps_windowed_addresses_and_getlogs_gate_follows() {
    let (a, b, c) = (
        Address::repeat_byte(0xaa),
        Address::repeat_byte(0xbb),
        Address::repeat_byte(0xcc),
    );
    let mut s = chain_with_logs(&fresh("db"), a, b);
    // A for the whole range, B only from block 8, C never kept
    s.set_retain_logs(vec![(a, Window::Full), (b, Window::Before(8))]);
    s.prune_parts(1, 1, 9).unwrap();
    for n in 1..=8 {
        assert!(row(&s, n, 0), "A is kept at {n}");
        assert_eq!(row(&s, n, 1), n == 8, "B only from 8, at {n}");
    }
    let k = s.receipt_keep();
    assert_eq!(k.full_from, 9);
    // inside the window and the kept range
    k.allow_logs(1, 12, &[a], 0).unwrap();
    k.allow_logs(8, 12, &[b], 0).unwrap();
    k.allow_logs(8, 12, &[a, b], 0).unwrap();
    // below B's window, a never-kept address, and an unfiltered query are all refused
    assert!(k.allow_logs(7, 12, &[b], 0).is_err());
    assert!(k.allow_logs(1, 12, &[c], 0).is_err());
    assert!(k.allow_logs(1, 12, &[], 0).is_err());
    // inside the full window nothing is refused
    k.allow_logs(9, 12, &[c], 0).unwrap();
}

#[test]
fn without_a_list_nothing_is_kept() {
    let (a, b) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb));
    let mut s = chain_with_logs(&fresh("none"), a, b);
    s.prune_parts(1, 1, 9).unwrap();
    assert!(!row(&s, 4, 0));
    // the RPC sets the floor from the manifest, as here
    let mut k = s.receipt_keep();
    k.full_from = 9;
    assert!(k.allow_logs(1, 12, &[a], 0).is_err());
}

/// a row the risen window floor of its address no longer keeps is deleted, and a
/// row of an address kept for the whole range stays.
#[test]
fn a_risen_window_floor_deletes_the_rows_it_passed() {
    let (a, b) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb));
    let mut s = chain_with_logs(&fresh("rise"), a, b);
    s.set_retain_logs(vec![(a, Window::Full), (b, Window::Before(8))]);
    s.prune_parts(1, 1, 9).unwrap();
    assert!(row(&s, 8, 1), "B is kept at 8 while its floor is 8");
    s.set_retain_logs(vec![(a, Window::Full), (b, Window::Before(10))]);
    s.prune_parts(1, 1, 12).unwrap();
    assert!(!row(&s, 8, 1), "B's floor passed 8");
    assert!(row(&s, 10, 1), "B is kept at 10, its new floor");
    for n in 1..=11 {
        assert!(row(&s, n, 0), "A is kept at {n}");
    }
}
