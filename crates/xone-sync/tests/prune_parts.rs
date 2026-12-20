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
    chain_n(tag, archive, 12)
}

fn chain_n(tag: &str, archive: bool, n: usize) -> MdbxStore<OsDir> {
    let dir = std::env::temp_dir().join(format!("xone-prune-parts-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        retention: n.max(128) as u64,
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
    for x in &blocks(n) {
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
    let history: Vec<_> = (1..=12u64)
        .map(|height| (height, put_history(&s, height)))
        .collect();
    for (body_floor, receipt_floor) in [(4, 7), (10, 7), (10, 12)] {
        s.prune_parts(1, body_floor, receipt_floor).unwrap();
        let entries = &s.manifest().unwrap().entries;
        assert_eq!(
            (entries[1].first_block, entries[2].first_block),
            (body_floor, receipt_floor)
        );
        for (height, key) in &history {
            assert_eq!(
                s.raw_get(T::AccountChangeSets, key).unwrap().as_deref(),
                Some(&[0][..]),
                "archive changeset at height {height}"
            );
            assert_eq!(
                s.raw_get(T::BlockDiffs, &height.to_be_bytes())
                    .unwrap()
                    .as_deref(),
                (*height >= body_floor.min(receipt_floor)).then_some(&[0][..]),
                "archive diff at height {height}"
            );
        }
    }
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

/// A block older than the in-memory window and under the prune floor has no changeset row: its
/// state is an error, not the head state, while a cold block above the floor still reads.
#[test]
fn a_cold_block_under_the_prune_floor_has_no_state() {
    let mut s = chain_n("cold-floor", false, 200);
    let bs = blocks(200);
    // blocks[i] is block i + 1; the state after block 58 needs the rows of blocks 59 and up
    let (old, kept) = (bs[57].hash(), bs[99].hash());
    s.prune_parts(1, 60, 60).unwrap();
    assert!(s.state_at(old).is_err());
    assert!(s.state_at(kept).is_ok());
}

/// A bounded prune interleaved with cold reads: each read is the state before the prune or an
/// explicit error, never a view over a half-deleted changeset.
#[test]
fn cold_reads_during_a_bounded_prune_are_correct_or_pruned() {
    use alloy_primitives::Address;
    let mut s = chain_n("cold-interleave", false, 200);
    let bs = blocks(200);
    let mut addrs: Vec<Address> = bs.iter().map(|b| b.header.coinbase).collect();
    addrs.push(Address::repeat_byte(0x5e));
    let snap = |s: &MdbxStore<OsDir>, i: usize| {
        s.state_at(bs[i].hash())
            .ok()
            .map(|v| addrs.iter().map(|a| v.account(*a)).collect::<Vec<_>>())
    };
    // many rows a block, so that a budgeted call stops inside a block's changeset
    let env = s.env();
    let tx = env.write().unwrap();
    // the prior nonce of `sentinel` in block n is n, so a state at B reads B + 1 unless the row of
    // block B + 1 is gone
    let sentinel = Address::repeat_byte(0x5e);
    let hs = alloy_primitives::keccak256(sentinel);
    for n in 1..=72u64 {
        let acc = xone_state::Account {
            nonce: n,
            ..Default::default()
        };
        let mut k = n.to_be_bytes().to_vec();
        k.extend_from_slice(hs.as_slice());
        let mut v = vec![1u8];
        alloy_rlp::Encodable::encode(&acc, &mut v);
        tx.put(T::AccountChangeSets, &k, &v).unwrap();
        for j in 0xf1..=0xf9u8 {
            let mut k = n.to_be_bytes().to_vec();
            k.extend_from_slice(&[j; 32]);
            tx.put(T::AccountChangeSets, &k, &[0]).unwrap();
        }
    }
    tx.commit().unwrap();
    let cold: Vec<usize> = (0..70).collect();
    let want: Vec<_> = cold.iter().map(|i| snap(&s, *i).unwrap()).collect();
    for budget in [5usize, 11] {
        s.set_prune_budget(Some((budget, Duration::from_secs(60))));
        for _ in 0..60 {
            s.prune_parts(1, 70, 70).unwrap();
            for (j, i) in cold.iter().enumerate() {
                if let Some(got) = snap(&s, *i) {
                    assert_eq!(got, want[j], "block {} read a partial changeset", i + 1);
                }
            }
        }
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(8))]

    /// As a property: whatever body and receipt floors a run of prunes asks for, an archive
    /// keeps every changeset row (its history index points at them), while any other node keeps
    /// the rows from the lower of the two floors the manifest ended on and no row below it.
    #[test]
    fn prop_an_archive_keeps_every_changeset_whatever_the_floors(
        archive in proptest::bool::ANY,
        floors in proptest::collection::vec((2u64..=12, 2u64..=12), 1..5),
    ) {
        let mut s = chain(&format!("prop-archive-{archive}-{}", floors.len()), archive);
        let history: Vec<_> = (1..=12u64).map(|n| (n, put_history(&s, n))).collect();
        for (body_floor, receipt_floor) in floors {
            s.prune_parts(1, body_floor, receipt_floor).unwrap();
            let m = s.manifest().unwrap();
            let low = m.entries[1].first_block.min(m.entries[2].first_block);
            for (n, k) in &history {
                let kept = s.raw_get(T::AccountChangeSets, k).unwrap().is_some();
                proptest::prop_assert_eq!(kept, archive || *n >= low, "height {} low {}", n, low);
            }
        }
    }

    /// Property: for any row budget and any target floor, one bounded call moves each
    /// floor at most `max(rows / 5, 1)` blocks, never past the target, and the rows of the new
    /// header floor are still there.
    #[test]
    fn prop_a_bounded_prune_call_moves_a_floor_at_most_one_step(rows in 1usize..=24, target in 3u64..=12) {
        let step = (rows as u64 / 5).max(1);
        let mut s = chain(&format!("prop-step-{rows}-{target}"), false);
        s.set_prune_budget(Some((rows, Duration::from_secs(60))));
        for _ in 0..40 {
            let before: Vec<u64> =
                s.manifest().unwrap().entries.iter().map(|e| e.first_block).collect();
            s.prune_parts(target, target, target).unwrap();
            let m = s.manifest().unwrap();
            for (e, f) in m.entries.iter().zip(&before) {
                proptest::prop_assert!(e.first_block <= f + step, "moved {f} to {}", e.first_block);
                proptest::prop_assert!(e.first_block <= (*f).max(target));
            }
            let h = m.entries[0].first_block;
            proptest::prop_assert!(s.raw_get(T::CanonicalHeaders, &h.to_be_bytes()).unwrap().is_some());
            if m.entries.iter().all(|e| e.first_block >= target) {
                break;
            }
        }
    }
}
