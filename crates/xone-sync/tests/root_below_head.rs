#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! On a real MDBX store, the root of a diff on a block below the head (`root_with_at`, the
//! changesets above the block merged and applied once) equals the root the block was committed
//! with, and the root of the diff on a replay whose head is that block; with deletes, wipes and
//! recreations, cold changesets (below the 128-block window), and a candidate root over a
//! recreation that is dropped before another block commits. A cold run long enough to be
//! read on several threads, over the in-memory and the persisted head trie, which the root's
//! scratch copy leaves as it was.

use alloy_primitives::{Address, B256, U256};
use xone_db::segments::OsDir;
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, MemFlat, StateDiff, StateProvider, StateRead, HOT_BLOCKS};
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::{Block, Record, Store},
};

const ADDRS: u64 = 10;
const SLOTS: u64 = 4;

fn addr(i: u64) -> Address {
    Address::with_last_byte(i as u8 + 1)
}

fn slot(i: u64) -> B256 {
    B256::with_last_byte(i as u8 + 1)
}

fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Per address nothing, a delete, a write with slots, or a recreation (wipe), at random.
fn diff(n: u64, seed: u64) -> StateDiff {
    let mut d = StateDiff::default();
    for i in 0..ADDRS {
        let r = mix(n * 131 + i + seed * 1_000_003);
        let a = addr(i);
        match r % 7 {
            0 => {
                d.accounts.insert(a, None);
            }
            1..=3 => {
                if r % 7 == 3 {
                    d.wiped.insert(a);
                }
                d.accounts.insert(
                    a,
                    Some(Account {
                        nonce: n,
                        balance: WideBalance::from(U256::from(r >> 40)),
                        ..Account::default()
                    }),
                );
                for s in 0..SLOTS {
                    if (r >> (8 + s)) & 1 == 1 {
                        d.storage
                            .insert((a, slot(s)), U256::from((r >> 20) % 3 + n % 2));
                    }
                }
            }
            _ => {}
        }
    }
    d
}

fn header(n: u64, parent: B256) -> Header {
    Header {
        number: n,
        parent_hash: parent,
        ..Header::default()
    }
}

fn store(tag: &str) -> (MdbxStore<OsDir>, B256) {
    store_with(tag, false)
}

fn store_with(tag: &str, disk_state: bool) -> (MdbxStore<OsDir>, B256) {
    let dir = std::env::temp_dir().join(format!("xone-root-below-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        retention: 4096,
        per_file: 1_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    let mut s = MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(&dir).unwrap(), cfg).unwrap();
    let mut g = header(0, B256::ZERO);
    // disk state checks the anchor's root against its (empty) state tables
    g.state_root = xone_state::trie::flat_root(&MemFlat::default());
    let h = g.hash();
    s.init_anchor(g, MemFlat::default()).unwrap();
    (s, h)
}

fn commit(s: &mut MdbxStore<OsDir>, hashes: &mut Vec<B256>, d: StateDiff) {
    let n = hashes.len() as u64;
    let h = header(n, *hashes.last().unwrap());
    hashes.push(h.hash());
    s.commit_block(
        &Record {
            block: Block::new(h, Default::default()),
            receipts: vec![],
            diff: d,
            aux: Default::default(),
        },
        None,
    )
    .unwrap();
}

/// The root of `probe` after `diffs[..n]`, from an in-memory replay whose head is block `n`.
fn replay(diffs: &[StateDiff], hashes: &[B256], n: usize, probe: &StateDiff) -> B256 {
    let mut p = StateProvider::new(MemFlat::default(), 0, hashes[0], 4096);
    for (i, d) in diffs[..n].iter().enumerate() {
        p.commit_block(hashes[i + 1], hashes[i], d).unwrap();
    }
    p.at(hashes[n]).unwrap().root_with(probe).unwrap()
}

#[test]
fn roots_below_the_head_equal_the_committed_roots_and_a_replay() {
    let (mut s, g) = store("equal");
    let mut hashes = vec![g];
    let mut diffs = Vec::new();
    let mut roots = vec![s.state_root()];
    for n in 1..=HOT_BLOCKS + 30 {
        let d = diff(n, 0);
        diffs.push(d.clone());
        commit(&mut s, &mut hashes, d);
        roots.push(s.state_root());
        assert_eq!(roots[n as usize], s.flat_root(), "block {n}");
    }
    let head = hashes.len() - 1;
    for n in 0..head {
        let v = s.state_at(hashes[n]).unwrap();
        assert_eq!(
            v.root_with(&StateDiff::default()).unwrap(),
            roots[n],
            "block {n}"
        );
    }
    // a diff with deletes, wipes and writes on cold, edge and hot blocks
    for n in [
        0,
        5,
        29,
        30,
        31,
        60,
        head - HOT_BLOCKS as usize,
        head - 2,
        head - 1,
    ] {
        for seed in 1..4 {
            let probe = diff(n as u64 + 7, seed);
            let got = s.state_at(hashes[n]).unwrap().root_with(&probe).unwrap();
            assert_eq!(
                got,
                replay(&diffs, &hashes, n, &probe),
                "block {n} seed {seed}"
            );
        }
    }
    assert_eq!(s.state_root(), s.flat_root(), "the head trie is unchanged");
}

#[test]
fn a_dropped_recreation_root_leaves_the_head_trie_right() {
    let (mut s, g) = store("dropped");
    let mut hashes = vec![g];
    for n in 1..=40 {
        commit(&mut s, &mut hashes, diff(n, 0));
    }
    // a candidate block over the head recreates every account with slot writes; not committed
    let mut recreate = StateDiff::default();
    for i in 0..ADDRS {
        recreate.wiped.insert(addr(i));
        recreate.accounts.insert(
            addr(i),
            Some(Account {
                nonce: 99,
                ..Account::default()
            }),
        );
        recreate.storage.insert((addr(i), slot(0)), U256::from(5));
    }
    let head = *hashes.last().unwrap();
    s.state_at(head).unwrap().root_with(&recreate).unwrap();
    // another block commits and writes another slot of every account that is alive
    let mut next = StateDiff::default();
    for i in 0..ADDRS {
        let a = addr(i);
        if let Some(acc) = s.state_at(head).unwrap().account(a) {
            next.accounts.insert(a, Some(acc));
            next.storage.insert((a, slot(1)), U256::from(77));
        }
    }
    commit(&mut s, &mut hashes, next);
    assert_eq!(s.state_root(), s.flat_root());
}

/// Blocks far enough below the head that their cold changesets are read in several runs
/// (one read transaction and thread each) root as they were committed and as a replay, over the
/// in-memory and the persisted (disk state) head trie, and the head trie is the same after: the
/// next block commits with the root of its flat state.
#[test]
fn a_long_cold_run_roots_as_committed_on_both_head_tries() {
    for disk_state in [false, true] {
        let (mut s, g) = store_with(&format!("long-{disk_state}"), disk_state);
        let mut hashes = vec![g];
        let mut diffs = Vec::new();
        let mut roots = vec![s.state_root()];
        let blocks = HOT_BLOCKS + 900;
        for n in 1..=blocks {
            let d = diff(n, 0);
            diffs.push(d.clone());
            commit(&mut s, &mut hashes, d);
            roots.push(s.state_root());
        }
        let head = hashes.len() - 1;
        // lowest first, so each read merges anew (the cache only serves reads below it)
        for n in [
            0,
            1,
            255,
            256,
            257,
            511,
            640,
            head - HOT_BLOCKS as usize - 1,
        ] {
            let v = s.state_at(hashes[n]).unwrap();
            let got = v.root_with(&StateDiff::default()).unwrap();
            assert_eq!(got, roots[n], "disk {disk_state} block {n}");
        }
        for n in [3, 400] {
            let probe = diff(n as u64 + 11, 5);
            let got = s.state_at(hashes[n]).unwrap().root_with(&probe).unwrap();
            assert_eq!(
                got,
                replay(&diffs, &hashes, n, &probe),
                "disk {disk_state} block {n}"
            );
        }
        let d = diff(blocks + 1, 0);
        commit(&mut s, &mut hashes, d);
        assert_eq!(s.state_root(), s.flat_root(), "disk {disk_state}");
    }
}
