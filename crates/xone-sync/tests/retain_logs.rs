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
    store::{Block, Record, Store},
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
        trie_cache_mb: 0,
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
    let (mut t, recs) = records_with_logs(dir, a, b);
    for rec in &recs {
        t.commit_block(rec, None).unwrap();
    }
    t
}

/// The store at `dir` with only its anchor, and the records [`chain_with_logs`] commits.
fn records_with_logs(dir: &Path, a: Address, b: Address) -> (MdbxStore<OsDir>, Vec<Record>) {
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
    let recs = bs
        .iter()
        .map(|x| {
            let mut rec = src.record(x.hash()).unwrap();
            rec.receipts = vec![receipt(a, 21_000)];
            if x.header.number % 2 == 0 {
                rec.receipts.push(receipt(b, 42_000));
            }
            rec
        })
        .collect();
    (t, recs)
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

/// As a property: whatever way a window floor rises between prunes, the selective rows of
/// an address are the even blocks from its latest floor, below the receipt floor (a model of the
/// rule), and the rows of an address kept in full stay.
#[test]
fn rising_window_floors_leave_the_rows_of_the_latest_floor() {
    let (a, b) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb));
    for seed in 1..=24u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut s = chain_with_logs(&fresh(&format!("rise-prop-{seed}")), a, b);
        let (mut floor, mut to) = (2 + below(4), 2 + below(3));
        while to <= 12 {
            s.set_retain_logs(vec![(a, Window::Full), (b, Window::Before(floor))]);
            s.prune_parts(1, 1, to).unwrap();
            for n in 1..to {
                assert!(row(&s, n, 0), "seed {seed}: A at {n}");
                assert_eq!(
                    row(&s, n, 1),
                    n % 2 == 0 && n >= floor,
                    "seed {seed}: B at {n}, floor {floor}, receipt floor {to}"
                );
            }
            floor = (floor + below(4)).min(11);
            to += 1 + below(3);
        }
    }
}

/// The 12-block chain of [`chain_with_logs`] at `dir` with block 12 left out, its log index cleared
/// by `xone db clear LogIndex`, restarted: the store and the record of block 12.
fn cleared_and_restarted(dir: &Path, a: Address, b: Address) -> (MdbxStore<OsDir>, Record) {
    let (mut s, mut recs) = records_with_logs(dir, a, b);
    let last = recs.pop().unwrap();
    for rec in &recs {
        s.commit_block(rec, None).unwrap();
    }
    let env = s.env();
    drop(s);
    let w = env.write().unwrap();
    xone_sync::mdbx::clear_log_index(&w).unwrap();
    w.commit().unwrap();
    drop(env);
    (restarted(dir), last)
}

/// The store at `dir` after a restart: the chain resumes the head state.
fn restarted(dir: &Path) -> MdbxStore<OsDir> {
    let c = Chain::open(
        NET.spec(),
        open(dir),
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    )
    .unwrap()
    .0;
    c.into_store()
}

/// `xone db clear LogIndex`: the next fresh head rebuilds the cleared index with the
/// coverage of a datadir that never lost it, also when a new block is committed after a restart
/// and before the rebuild.
#[test]
fn a_cleared_log_index_is_rebuilt_whole() {
    let (a, b) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb));
    let want = chain_with_logs(&fresh("idx-want"), a, b);
    let (mut s, last) = cleared_and_restarted(&fresh("idx-clear"), a, b);
    assert_eq!(s.log_index_hint(1, 12, &[a], &[]), None);
    s.commit_block(&last, None).unwrap();
    while s.build_deferred_index(4).unwrap() > 0 {}
    for x in [a, b] {
        let got = s.log_index_hint(1, 12, &[x], &[]).unwrap();
        let want = want.log_index_hint(1, 12, &[x], &[]).unwrap();
        // the rebuild starts at the anchor, which the block-by-block index leaves out
        assert_eq!(got.0, want.0);
        assert!(
            got.1 .0 <= want.1 .0 && got.1 .1 == want.1 .1,
            "{got:?} {want:?}"
        );
    }
}

/// A log-index rebuild leaves the transaction index alone: a block committed after the clear is
/// found by transaction hash before the rebuild runs. Until the rebuild reaches the head, the
/// coverage claims only the blocks it has indexed, so a log query scans the receipts of the rest.
#[test]
fn a_log_index_rebuild_keeps_new_transactions_and_claims_only_built_blocks() {
    let (a, b) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb));
    let (mut s, mut last) = cleared_and_restarted(&fresh("idx-tx"), a, b);
    let t = Bytes::from_static(b"a transaction of block 12");
    last.block.body.transactions.push(t.clone());
    s.commit_block(&last, None).unwrap();
    let h = alloy_primitives::keccak256(&t);
    assert_eq!(s.reader().tx(h).unwrap(), Some((12, 0)));
    assert_eq!(s.log_index_hint(1, 12, &[a], &[]), None);
    assert_eq!(s.build_deferred_index(4).unwrap(), 4);
    let (blocks, cov) = s.log_index_hint(1, 12, &[a], &[]).unwrap();
    assert_eq!(cov, (0, 3));
    assert_eq!(blocks, vec![1, 2, 3]);
    while s.build_deferred_index(4).unwrap() > 0 {}
    assert_eq!(s.log_index_hint(1, 12, &[a], &[]).unwrap().1, (0, 12));
    assert_eq!(s.reader().tx(h).unwrap(), Some((12, 0)));
}

/// A finished log index rebuild drops its `logindex_rebuild` row: after a restart, a new block's
/// logs are indexed when it is committed, with no build call.
#[test]
fn a_finished_log_index_rebuild_survives_a_restart() {
    let (a, b) = (Address::repeat_byte(0xaa), Address::repeat_byte(0xbb));
    let dir = fresh("idx-restart");
    let (mut s, last) = cleared_and_restarted(&dir, a, b);
    while s.build_deferred_index(4).unwrap() > 0 {}
    assert_eq!(s.log_index_hint(1, 11, &[a], &[]).unwrap().1, (0, 11));
    drop(s);
    let mut s = restarted(&dir);
    s.commit_block(&last, None).unwrap();
    let (blocks, cov) = s.log_index_hint(12, 12, &[a], &[]).unwrap();
    assert_eq!((blocks, cov), (vec![12], (0, 12)));
    assert_eq!(s.raw_get(T::Meta, b"logindex_rebuild").unwrap(), None);
}
