#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! the block access list of a block is stored with the block in `BlockAccessLists`, comes back after
//! a restart, goes with an unwind, and a datadir written before the table (schema 2) opens with all its rows.

use alloy_primitives::{Bytes, B256};
use flate2::read::GzDecoder;
use proptest::prelude::*;
use std::{io::Read, path::Path};
use xone_chainspec::Network;
use xone_consensus::v2::commit::Link;
use xone_consensus::verify::HeaderError;
use xone_db::{
    mdbx::{Env, T},
    segments::OsDir,
};
use xone_primitives::Header;
use xone_sync::{
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{Config, MdbxStore},
    store::{Block, Store, Unwound},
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

fn cfg() -> Config {
    Config {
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
    }
}

fn open(dir: &Path) -> MdbxStore<OsDir> {
    MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(dir).unwrap(), cfg()).unwrap()
}

fn fresh(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xone-bal-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn schema(s: &MdbxStore<OsDir>) -> u64 {
    let b = s.raw_get(T::Meta, b"schema").unwrap().unwrap();
    u64::from_le_bytes(b.try_into().unwrap())
}

/// A datadir at the head `k - 1` of the first `k` blocks, plus the stored record of block `k`.
fn upto(dir: &Path, bs: &[Block], k: usize) -> MdbxStore<OsDir> {
    let mut store = open(dir);
    let (g, flat, _) = genesis(NET).unwrap();
    store.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        store,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    );
    for b in &bs[..k] {
        c.insert_open(b.clone(), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    c.into_store()
}

fn raw(n: u64) -> Bytes {
    Bytes::from(vec![0xc0 + (n % 16) as u8; 64 + n as usize])
}

#[test]
fn a_stored_access_list_survives_a_restart_and_an_unwind_removes_it() {
    let bs = blocks(12);
    // the record of block 12, from a datadir that holds all 12
    let d0 = fresh("rec");
    let all = upto(&d0, &bs, 12);
    let rec = all.record(bs[11].hash()).unwrap();
    drop(all);
    let dir = fresh("persist");
    let mut s = upto(&dir, &bs, 11);
    let h = bs[11].hash();
    assert_eq!(s.bal(12, h).unwrap(), None);
    // a list queued for another block is not written with this one
    s.queue_bal(12, B256::repeat_byte(7), raw(99));
    s.commit_block(&rec, None).unwrap();
    assert_eq!(
        s.bal(12, h).unwrap(),
        None,
        "a list of another hash stays out"
    );
    assert_eq!(s.bal(12, B256::repeat_byte(7)).unwrap(), None);
    // the right block: unwind block 12 first, then commit it again with its list
    s.unwind_to(11, Unwound::Drop).unwrap();
    s.queue_bal(12, h, raw(12));
    s.commit_block(&rec, None).unwrap();
    assert_eq!(s.bal(12, h).unwrap(), Some(raw(12)));
    s.unwind_to(11, Unwound::Drop).unwrap();
    assert_eq!(
        s.bal(12, h).unwrap(),
        None,
        "an unwind drops the list with its block"
    );
    s.queue_bal(12, h, raw(12));
    s.commit_block(&rec, None).unwrap();
    drop(s);
    let s = open(&dir);
    assert_eq!(s.head().0, 12);
    assert_eq!(s.bal(12, h).unwrap(), Some(raw(12)), "after a restart");
    // a datadir made by this version: TrieNodes DUP_SORT, variable-length paths and packed branches
    assert_eq!(schema(&s), 6);
    let _ = std::fs::remove_dir_all(d0);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_datadir_of_schema_2_opens_with_its_rows_and_gets_the_table() {
    let bs = blocks(12);
    let dir = fresh("old");
    // what an older build left: schema 2 and no BlockAccessLists table in the file
    let names: Vec<&str> = T::ALL
        .iter()
        .filter(|t| **t != T::BlockAccessLists)
        .map(|t| t.name())
        .collect();
    {
        // and its TrieNodes in the unique-key layout
        let env = Env::open_unique_trie_nodes(&dir.join("chain.mdbx"), &names).unwrap();
        let tx = env.write().unwrap();
        tx.put(T::Meta, b"schema", &2u64.to_le_bytes()).unwrap();
        tx.commit().unwrap();
    }
    let s = upto(&dir, &bs, 11);
    let head = s.head();
    assert_eq!(schema(&s), 6, "the open wrote the new marker");
    drop(s);
    // back to a schema 2 marker over rows that exist: the open keeps them and moves the marker
    {
        let env = Env::open(&dir.join("chain.mdbx"), &T::ALL.map(T::name)).unwrap();
        let tx = env.write().unwrap();
        tx.put(T::Meta, b"schema", &2u64.to_le_bytes()).unwrap();
        tx.commit().unwrap();
    }
    let mut s = open(&dir);
    assert_eq!(s.head(), head, "every block is still there");
    assert_eq!(schema(&s), 6);
    assert!(s.record(bs[10].hash()).is_some());
    s.queue_bal(11, bs[10].hash(), raw(11));
    drop(s);
    let s = open(&dir);
    assert_eq!(s.head(), head);
    assert_eq!(
        s.bal(11, bs[10].hash()).unwrap(),
        None,
        "queued, never committed: not stored"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn non_archive_snap_view_rejects_non_head_and_serves_head() {
    let bs = blocks(4);
    let dir = fresh("snapview");
    let s = upto(&dir, &bs, 4);
    let (_, head_hash) = s.head();
    let old_hash = bs[1].hash();
    assert_ne!(old_hash, head_hash);
    assert!(
        xone_sync::mdbx::snapserve::view(&s, old_hash).is_err(),
        "a store on memory state rejects a block below the head: its history walks spill the changesets"
    );
    let snap = xone_sync::mdbx::snapserve::view(&s, head_hash)
        .expect("non-archive store must still serve snap at head");
    let _ = snap
        .handle(&xone_snap::codec::Message::GetAccountRange(
            xone_snap::codec::GetAccountRange {
                id: 1,
                root: s.canonical_header(s.head().0).unwrap().unwrap().state_root,
                origin: B256::ZERO,
                limit: B256::repeat_byte(0xff),
                bytes: 64 * 1024,
            },
        ))
        .expect("head snap GetAccountRange must succeed");
    drop(s);
    let _ = std::fs::remove_dir_all(dir);
}

/// a node on disk state serves a block below its head from a window over its head trie rows,
/// and every answer is the one a node whose head is that block gives.
#[test]
fn a_disk_node_serves_a_block_below_its_head_as_that_block_would() {
    use xone_snap::codec::{GetAccountRange, GetStorageRanges, GetTrieNodes, Message};
    let open_disk = |dir: &Path| {
        let c = Config {
            disk_state: true,
            ..cfg()
        };
        MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(dir).unwrap(), c).unwrap()
    };
    let add = |store: MdbxStore<OsDir>, bs: &[Block]| {
        let c = Chain::new(
            NET.spec(),
            store,
            XdcExecutor::new(NET).unwrap(),
            accept as Accept,
        );
        for b in bs {
            c.insert_open(b.clone(), u64::MAX).unwrap();
            c.flush_pipeline().unwrap();
        }
        c.into_store()
    };
    // the window crosses the checkpoint at 900, which pays rewards
    let (n, head) = (880, 940);
    let bs = blocks(head);
    let (da, db) = (fresh("window-head"), fresh("window-at"));
    let mut a = open_disk(&da);
    let (g, flat, _) = genesis(NET).unwrap();
    a.init_anchor(g.clone(), flat.clone()).unwrap();
    let a = add(a, &bs);
    let mut b = open_disk(&db);
    b.init_anchor(g, flat).unwrap();
    let b = add(b, &bs[..n]);
    assert_eq!((a.head().0, b.head().0), (head as u64, n as u64));
    let root = b.canonical_header(n as u64).unwrap().unwrap().state_root;
    assert_ne!(
        root,
        a.canonical_header(head as u64).unwrap().unwrap().state_root
    );
    let wh = |s: &MdbxStore<OsDir>| xone_sync::mdbx::snapserve::view(s, s.head().1).unwrap();
    let hash = bs[n - 1].hash();
    let wa = xone_sync::mdbx::snapserve::view(&a, hash).expect("a block in the window is served");
    let wb = xone_sync::mdbx::snapserve::view(&b, hash).unwrap();
    let same = |m: Message| {
        let (x, y) = (wa.handle(&m).unwrap(), wb.handle(&m).unwrap());
        assert_eq!(x, y, "{m:?}");
        x
    };
    // every account, in small ranges with edge proofs
    let (mut origin, mut accounts) = (B256::ZERO, Vec::new());
    loop {
        let Message::AccountRange(r) = same(Message::GetAccountRange(GetAccountRange {
            id: 1,
            root,
            origin,
            limit: B256::repeat_byte(0xff),
            bytes: 4096,
        })) else {
            panic!("not an account range")
        };
        let keys: Vec<B256> = r.accounts.iter().map(|x| x.hash).collect();
        let vals: Vec<Bytes> = r
            .accounts
            .iter()
            .map(|x| {
                xone_state::Account::from_slim_rlp(&x.body)
                    .unwrap()
                    .rlp()
                    .into()
            })
            .collect();
        let more = xone_snap::proof::verify_range(root, origin, &keys, &vals, &r.proof).unwrap();
        accounts.extend(keys.iter().copied());
        match keys.last() {
            Some(l) if more => {
                origin = B256::from(
                    alloy_primitives::U256::from_be_bytes(l.0) + alloy_primitives::U256::from(1),
                )
            }
            _ => break,
        }
    }
    assert!(accounts.len() > 10, "{} accounts", accounts.len());
    // the storage of every account, whole and in pieces
    for chunk in accounts.chunks(8) {
        same(Message::GetStorageRanges(GetStorageRanges {
            id: 2,
            root,
            accounts: chunk.to_vec(),
            origin: Bytes::new(),
            limit: Bytes::new(),
            bytes: 512 * 1024,
        }));
    }
    // the accounts with slots in one request: one set each, no proof (none was cut); a stop at
    // the next account's slots once ended every answer after its first account
    let stored: Vec<B256> = accounts
        .iter()
        .copied()
        .filter(|a| {
            matches!(
                wb.handle(&Message::GetStorageRanges(GetStorageRanges {
                    id: 7,
                    root,
                    accounts: vec![*a],
                    origin: Bytes::new(),
                    limit: Bytes::new(),
                    bytes: 512 * 1024,
                })),
                Ok(Message::StorageRanges(r)) if !r.slots.is_empty()
            )
        })
        .collect();
    assert!(stored.len() >= 2, "{} accounts with slots", stored.len());
    let Message::StorageRanges(r) = same(Message::GetStorageRanges(GetStorageRanges {
        id: 8,
        root,
        accounts: stored.clone(),
        origin: Bytes::new(),
        limit: Bytes::new(),
        bytes: 512 * 1024,
    })) else {
        panic!("not storage ranges")
    };
    assert_eq!(r.slots.len(), stored.len());
    assert!(r.proof.is_empty());
    for acc in &accounts {
        same(Message::GetStorageRanges(GetStorageRanges {
            id: 3,
            root,
            accounts: vec![*acc],
            origin: Bytes::from(B256::repeat_byte(0x40).to_vec()),
            limit: Bytes::new(),
            bytes: 200,
        }));
    }
    // trie nodes: the root, the first levels, and the storage root of every account
    let c = |p: &[u8]| xone_snap::mpt::compact(&alloy_trie::Nibbles::from_nibbles(p));
    let mut paths = vec![vec![c(&[])]];
    for i in 0..16u8 {
        paths.push(vec![c(&[i])]);
        paths.push(vec![c(&[i, 0])]);
    }
    same(Message::GetTrieNodes(GetTrieNodes {
        id: 4,
        root,
        paths,
        bytes: 512 * 1024,
    }));
    for chunk in accounts.chunks(16) {
        same(Message::GetTrieNodes(GetTrieNodes {
            id: 5,
            root,
            paths: chunk
                .iter()
                .map(|h| vec![Bytes::from(h.to_vec()), c(&[])])
                .collect(),
            bytes: 512 * 1024,
        }));
    }
    // the blocks after 880 change only slots of the block-signer contract 0x89, so its
    // account row keeps an older storage root; the served account and the proof give the trie's
    let signer = alloy_primitives::Address::with_last_byte(0x89);
    let ha = alloy_primitives::keccak256(signer);
    for (s, w, at) in [(&a, &wa, n as u64), (&a, &wh(&a), head as u64)] {
        let st = s.canonical_header(at).unwrap().unwrap().state_root;
        let proof = s.disk_proof_at(at, st, signer, &[]).unwrap().unwrap();
        let leaf = proof.account.unwrap();
        assert_eq!(leaf.storage_root, proof.storage_root);
        let Message::AccountRange(r) = w
            .handle(&Message::GetAccountRange(GetAccountRange {
                id: 6,
                root: st,
                origin: ha,
                limit: ha,
                bytes: 4096,
            }))
            .unwrap()
        else {
            panic!("not an account range")
        };
        let served = xone_state::Account::from_slim_rlp(&r.accounts[0].body).unwrap();
        assert_eq!(r.accounts[0].hash, ha);
        assert_eq!(served.storage_root, leaf.storage_root, "block {at}");
    }
    drop((a, b));
    let _ = std::fs::remove_dir_all(da);
    let _ = std::fs::remove_dir_all(db);
}

#[test]
fn a_reorg_unwind_below_the_committed_block_is_refused_and_a_drop_is_not() {
    let bs = blocks(12);
    let d0 = fresh("floor-rec");
    let all = upto(&d0, &bs, 12);
    let rec = all.record(bs[11].hash()).unwrap();
    drop(all);
    let dir = fresh("floor");
    let mut s = upto(&dir, &bs, 11);
    let link = Link {
        number: 12,
        round: 1,
        hash: bs[11].hash(),
        parent: bs[10].hash(),
    };
    s.commit_block(&rec, Some(link)).unwrap();
    let head = s.head();
    assert_eq!(head.0, 12);
    assert!(s.unwind_to(11, Unwound::Keep).is_err());
    assert_eq!(s.head(), head, "a refused unwind leaves the head");
    // the startup rewind (Drop) is not floored
    s.unwind_to(11, Unwound::Drop).unwrap();
    assert_eq!(s.head().0, 11);
    let _ = std::fs::remove_dir_all(d0);
    let _ = std::fs::remove_dir_all(dir);
}

/// For a generated head, committed block, unwind target and unwind kind, a reorg
/// unwind (`Keep`) below the committed block is refused and leaves the head; every other unwind
/// (at or above the committed block, or the startup rewind `Drop`) moves the head to the target.
#[test]
fn a_generated_unwind_is_refused_exactly_below_the_committed_block() {
    use proptest::test_runner::{Config, TestRunner};
    let bs = blocks(10);
    let d0 = fresh("floor-prop-rec");
    let all = upto(&d0, &bs, 10);
    let recs: Vec<_> = bs.iter().map(|b| all.record(b.hash()).unwrap()).collect();
    drop(all);
    let mut runner = TestRunner::new(Config::with_cases(12));
    runner
        .run(
            &(3usize..=10)
                .prop_flat_map(|head| (Just(head), 2..=head, 1..head as u64, any::<bool>())),
            |(head, committed, to, keep)| {
                let dir = fresh("floor-prop");
                let mut s = upto(&dir, &bs, head - 1);
                let link = Link {
                    number: committed as u64,
                    round: 1,
                    hash: bs[committed - 1].hash(),
                    parent: bs[committed - 2].hash(),
                };
                s.commit_block(&recs[head - 1], Some(link)).unwrap();
                let before = s.head();
                prop_assert_eq!(before.0, head as u64);
                let kind = if keep { Unwound::Keep } else { Unwound::Drop };
                let r = s.unwind_to(to, kind);
                let refused = keep && to < committed as u64;
                prop_assert_eq!(r.is_err(), refused, "unwind {} {:?}: {:?}", to, kind, r);
                let want = if refused { before.0 } else { to };
                prop_assert_eq!(s.head().0, want);
                drop(s);
                let _ = std::fs::remove_dir_all(dir);
                Ok(())
            },
        )
        .unwrap();
    let _ = std::fs::remove_dir_all(d0);
}

/// EIP-7928: a list stays after the state window (`retention` = 128) moves past its block.
#[test]
fn an_access_list_outlives_the_state_window() {
    let bs = blocks(200);
    let d0 = fresh("deep-rec");
    let all = upto(&d0, &bs, 200);
    let recs: Vec<_> = bs.iter().map(|b| all.record(b.hash()).unwrap()).collect();
    drop(all);
    let dir = fresh("deep");
    let mut s = upto(&dir, &bs, 0);
    for (i, rec) in recs.iter().enumerate() {
        let n = i as u64 + 1;
        if n == 12 {
            s.queue_bal(n, bs[i].hash(), raw(n));
        }
        s.commit_block(rec, None).unwrap();
    }
    assert_eq!(s.head().0, 200);
    assert_eq!(s.bal(12, bs[11].hash()).unwrap(), Some(raw(12)));
    let _ = std::fs::remove_dir_all(d0);
    let _ = std::fs::remove_dir_all(dir);
}

/// pruned side blocks stay out after a restart, and the saved tags come back.
#[test]
fn pruned_side_blocks_and_saved_tags_survive_a_restart() {
    let bs = blocks(12);
    let d0 = fresh("side-rec");
    let all = upto(&d0, &bs, 12);
    let rec = all.record(bs[11].hash()).unwrap();
    drop(all);
    let dir = fresh("side");
    let mut s = upto(&dir, &bs, 11);
    s.put_side(&rec).unwrap();
    s.put_stateless(&bs[10]).unwrap();
    assert_eq!(s.side_count(), 2);
    assert_eq!(s.prune_side(10).unwrap(), 0);
    let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
    s.put_engine_tags(Some(a), Some(b)).unwrap();
    drop(s);
    let mut s = open(&dir);
    s.repair(&[]).unwrap(); // loads the side rows, as a start does
    assert_eq!(s.side_count(), 2, "both are reloaded");
    assert_eq!(s.engine_tags(), (Some(a), Some(b)));
    assert_eq!(s.prune_side(11).unwrap(), 1, "the number 11 stateless one");
    assert_eq!(s.prune_side(12).unwrap(), 1);
    drop(s);
    let mut s = open(&dir);
    s.repair(&[]).unwrap();
    assert_eq!(s.side_count(), 0);
    assert_eq!(s.engine_tags(), (Some(a), Some(b)));
    let _ = std::fs::remove_dir_all(d0);
    let _ = std::fs::remove_dir_all(dir);
}

/// a stored witness comes back after a restart, a newer one at the same height or a lower
/// head drops the rows above it, the window drops the oldest, and an unwind leaves the rows (they are
/// keyed by block hash).
#[test]
fn a_kept_witness_survives_a_restart_is_windowed_and_unwinds() {
    let dir = fresh("witness");
    let bs = blocks(6);
    let mut s = upto(&dir, &bs, 6);
    let hash = |n: u64| B256::repeat_byte(u8::try_from(n).unwrap());
    let json = |n: u64| format!("{{\"state\":[],\"n\":{n}}}").into_bytes();
    for n in 1..=5u64 {
        s.put_witness(n, hash(n), &json(n), 3).unwrap();
    }
    // the window: heads 3, 4, 5
    assert_eq!(s.witness(2, hash(2)).unwrap(), None);
    for n in 3..=5u64 {
        assert_eq!(s.witness(n, hash(n)).unwrap(), Some(json(n)), "block {n}");
    }
    // another hash at a height is not the witness of the block
    assert_eq!(s.witness(5, hash(4)).unwrap(), None);
    // a reorg to a lower head drops the rows above it
    s.put_witness(4, hash(40), &json(40), 3).unwrap();
    assert_eq!(s.witness(5, hash(5)).unwrap(), None);
    assert_eq!(s.witness(4, hash(4)).unwrap(), None);
    assert_eq!(s.witness(4, hash(40)).unwrap(), Some(json(40)));
    assert_eq!(s.witness(3, hash(3)).unwrap(), Some(json(3)));
    // a window of 0 is a window of 1
    s.put_witness(6, hash(6), &json(6), 0).unwrap();
    assert_eq!(s.witness(4, hash(40)).unwrap(), None);
    assert_eq!(s.witness(6, hash(6)).unwrap(), Some(json(6)));
    s.put_witness(7, hash(7), &json(7), 5).unwrap();
    // an unwind (the restart replay of a memory-state node does one) keeps the rows: a witness is
    // keyed by its block hash, so the replayed block finds its own again
    let (h5, h6) = (bs[4].hash(), bs[5].hash());
    s.put_witness(5, h5, &json(5), 8).unwrap();
    s.put_witness(6, h6, &json(6), 8).unwrap();
    s.unwind_to(5, Unwound::Drop).unwrap();
    assert_eq!(s.witness(6, h6).unwrap(), Some(json(6)));
    assert_eq!(s.witness(5, h5).unwrap(), Some(json(5)));
    drop(s);
    // a restart keeps the rows; the next write at a lower or equal height drops those above it
    let mut s = open(&dir);
    assert_eq!(s.witness(6, h6).unwrap(), Some(json(6)));
    s.put_witness(5, bs[4].hash(), &json(5), 8).unwrap();
    assert_eq!(s.witness(6, h6).unwrap(), None);
    assert_eq!(s.witness(5, h5).unwrap(), Some(json(5)));
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}
