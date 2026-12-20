#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! A page of accounts or of one account's slots, read from a key with a stop, is the same rows as
//! the whole-state read of the same block in key order, for the head and for a block below it,
//! and it makes no state copy.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use flate2::read::GzDecoder;
use std::{io::Read, path::Path};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::segments::OsDir;
use xone_primitives::{Header, WideBalance};
use xone_state::Account;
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
    let dir = std::env::temp_dir().join(format!("xone-state-page-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn acc(n: u64) -> Account {
    Account {
        nonce: n,
        balance: WideBalance::from(U256::from(n * 100)),
        ..Account::default()
    }
}

/// 12 blocks on a store that keeps a state window. Account A changes at every block, with slot 1
/// set to the block number; slot 2 is set at block 5 and cleared at block 9; account B appears at
/// block 7 and is deleted at block 10.
fn chain(dir: &Path, a: Address, b: Address) -> (MdbxStore<OsDir>, Vec<Block>) {
    let bs = blocks(12);
    let src = fresh("src");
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
        rec.diff.accounts.insert(a, Some(acc(n)));
        rec.diff
            .storage
            .insert((a, B256::repeat_byte(1)), U256::from(n));
        if n == 5 {
            rec.diff
                .storage
                .insert((a, B256::repeat_byte(2)), U256::from(55u64));
        }
        if n == 9 {
            rec.diff
                .storage
                .insert((a, B256::repeat_byte(2)), U256::ZERO);
        }
        if (7..10).contains(&n) {
            rec.diff.accounts.insert(b, Some(acc(n)));
        }
        if n == 10 {
            rec.diff.accounts.insert(b, None);
        }
        t.commit_block(&rec, None).unwrap();
    }
    (t, bs)
}

#[test]
fn a_page_of_rows_is_the_whole_state_read_in_order_from_a_key_and_copies_nothing() {
    let (a, b) = (Address::repeat_byte(0xa1), Address::repeat_byte(0xb2));
    let (s, bs) = chain(&fresh("page"), a, b);
    let ha = keccak256(a);
    for x in &bs {
        let hash = x.hash();
        let mut all = s.state_rows(hash).unwrap();
        all.accounts.sort_unstable_by_key(|(h, _)| *h);
        let copies = s.state_copies();

        // every account from the start, and from the middle with a stop after two
        let mut got = Vec::new();
        s.walk_accounts_from(hash, B256::ZERO, &mut |h, a| {
            got.push((h, a));
            true
        })
        .unwrap();
        assert_eq!(
            got, all.accounts,
            "all accounts at block {}",
            x.header.number
        );
        let mid = all.accounts.len() / 2;
        let mut part = Vec::new();
        s.walk_accounts_from(hash, all.accounts[mid].0, &mut |h, a| {
            part.push((h, a));
            part.len() < 2
        })
        .unwrap();
        let end = (mid + 2).min(all.accounts.len());
        assert_eq!(part, all.accounts[mid..end].to_vec());

        // the slots of A
        let mut want: Vec<_> = all
            .storage
            .iter()
            .filter(|(h, _, _)| *h == ha)
            .map(|(_, k, v)| (*k, *v))
            .collect();
        want.sort_unstable_by_key(|(k, _)| *k);
        let mut slots = Vec::new();
        s.walk_slots_from(hash, ha, B256::ZERO, &mut |k, v| {
            slots.push((k, v));
            true
        })
        .unwrap();
        assert_eq!(slots, want, "slots of A at block {}", x.header.number);

        // pages of one account give the same accounts and slots as the single walks
        let (mut accs, mut sl) = (Vec::new(), Vec::new());
        let mut start = B256::ZERO;
        loop {
            let next = s
                .walk_state_page(hash, start, 1, &mut |r| {
                    match r {
                        xone_state::StateRow::Account(h, a) => accs.push((h, a)),
                        xone_state::StateRow::Slot(k, v) => sl.push((k, v)),
                    }
                    true
                })
                .unwrap();
            match next {
                Some(k) => start = k,
                None => break,
            }
        }
        assert_eq!(
            accs, all.accounts,
            "paged accounts at block {}",
            x.header.number
        );
        assert_eq!(
            sl.len(),
            all.storage.len(),
            "paged slots at block {}",
            x.header.number
        );

        assert_eq!(
            s.state_copies(),
            copies,
            "a page walk copies no state at block {}",
            x.header.number
        );
    }
}
