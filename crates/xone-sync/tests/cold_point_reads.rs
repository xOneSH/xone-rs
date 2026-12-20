#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! A read below the in-memory window reads the cold changeset rows of a real MDBX store
//! key by key. Every answer equals a provider that keeps every changeset in memory (the oracle),
//! with deletes, wipes and recreations, after an unwind below the window, and an owned view taken
//! before an unwind below its cold blocks reports a failed read instead of another chain's rows.

use alloy_primitives::{Address, B256, U256};
use xone_db::segments::OsDir;
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, MemFlat, StateDiff, StateProvider, StateRead, HOT_BLOCKS};
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::{Block, Record, Store, Unwound},
};

const ADDRS: u64 = 12;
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

/// Block `n` of chain `fork`: per address nothing, a delete, a new record with slot writes, or a
/// delete and create again in the block (a wipe), chosen at random.
fn diff(n: u64, fork: u64) -> StateDiff {
    let mut d = StateDiff::default();
    for i in 0..ADDRS {
        let r = mix(n * 131 + i + fork * 1_000_003);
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

fn header(n: u64, parent: B256, fork: u64) -> Header {
    Header {
        number: n,
        parent_hash: parent,
        extra_data: fork.to_be_bytes().to_vec().into(),
        ..Header::default()
    }
}

struct Pair {
    store: MdbxStore<OsDir>,
    oracle: StateProvider<MemFlat>,
    hashes: Vec<B256>,
    _dir: std::path::PathBuf,
}

impl Pair {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("xone-cold-point-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config {
            retention: 4096,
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
        let mut store =
            MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(&dir).unwrap(), cfg).unwrap();
        let g = header(0, B256::ZERO, 0);
        let oracle =
            StateProvider::new(MemFlat::default(), 0, g.hash(), 4096).with_hot_blocks(4096);
        let hashes = vec![g.hash()];
        store.init_anchor(g, MemFlat::default()).unwrap();
        Self {
            store,
            oracle,
            hashes,
            _dir: dir,
        }
    }

    fn commit(&mut self, fork: u64) {
        let n = self.hashes.len() as u64;
        let parent = *self.hashes.last().unwrap();
        let h = header(n, parent, fork);
        let d = diff(n, fork);
        self.oracle.commit_block(h.hash(), parent, &d).unwrap();
        self.hashes.push(h.hash());
        self.store
            .commit_block(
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

    fn unwind_to(&mut self, n: u64) {
        self.oracle.unwind_to(n).unwrap();
        self.store.unwind_to(n, Unwound::Drop).unwrap();
        self.hashes.truncate(n as usize + 1);
    }

    /// Every block from 0 to the head answers every key as the oracle does, through
    /// `state_at` and through an owned view.
    fn same(&self) {
        for (n, h) in self.hashes.iter().enumerate() {
            let want = self.oracle.at(*h).unwrap();
            let got = self.store.state_at(*h).unwrap();
            let owned = self.store.owned_state_long(*h).unwrap().unwrap();
            for i in 0..ADDRS + 1 {
                let a = addr(i);
                assert_eq!(got.account(a), want.account(a), "block {n} account {i}");
                assert_eq!(owned.account(a), want.account(a), "block {n} owned {i}");
                for s in 0..SLOTS + 1 {
                    let k = slot(s);
                    assert_eq!(got.storage(a, k), want.storage(a, k), "block {n} {i}/{s}");
                    assert_eq!(owned.storage(a, k), want.storage(a, k), "block {n} owned");
                }
            }
            assert!(!owned.read_failed(), "block {n}");
        }
    }
}

#[test]
fn cold_point_reads_equal_all_changesets_in_memory() {
    let mut p = Pair::new("equal");
    let blocks = HOT_BLOCKS + 60;
    for _ in 0..blocks {
        p.commit(0);
    }
    p.same();
    // an unwind below the in-memory window, then another chain on top
    p.unwind_to(20);
    for _ in 0..HOT_BLOCKS + 10 {
        p.commit(1);
    }
    p.same();
}

#[test]
fn an_owned_view_over_unwound_cold_rows_reports_a_failed_read() {
    let mut p = Pair::new("unwound");
    for _ in 0..HOT_BLOCKS + 40 {
        p.commit(0);
    }
    // block 10 has cold blocks 11..=40 above it
    let h = p.hashes[10];
    let want: Vec<_> = (0..ADDRS)
        .map(|i| p.oracle.at(h).unwrap().account(addr(i)))
        .collect();
    let view = p.store.owned_state_long(h).unwrap().unwrap();
    assert_eq!(
        (0..ADDRS)
            .map(|i| view.account(addr(i)))
            .collect::<Vec<_>>(),
        want
    );
    assert!(!view.read_failed());
    drop(view);
    let view = p.store.owned_state_long(h).unwrap().unwrap();
    // the chain above block 30 is replaced: block 40 has another hash now
    p.unwind_to(30);
    for _ in 0..20 {
        p.commit(2);
    }
    let _ = view.account(addr(0));
    let _ = view.storage(addr(1), slot(0));
    assert!(view.read_failed(), "rows of another chain were read");
}
