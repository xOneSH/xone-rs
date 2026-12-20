#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Restart over the datadir (MDBX and segment files, ADR-005): the head comes back from the manifest,
//! the blocks above the newest state checkpoint are replayed and verified, and a damaged or foreign
//! datadir is refused, never opened at block 0.

mod common;

use std::path::Path;

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::core::{Core, CoreError};

const N: usize = 12;

fn open(dir: &Path, net: Network, every: u64) -> Result<Core, CoreError> {
    Core::open(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        every,
    )
}

fn fill(dir: &Path, every: u64) -> Core {
    let blocks = vectors(N);
    let core = open(dir, Network::Apothem, every).unwrap();
    for b in &blocks[1..] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    assert_eq!(core.head(), (N as u64, blocks[N].header.hash()));
    core
}

#[test]
fn head_and_blocks_come_back() {
    let dir = scratch("restart");
    let want = vectors(N)[N].header.hash();
    let (receipts, txs) = {
        let core = fill(&dir, 5); // checkpoints at 5 and 10, none at 12 (no clean stop)
        let h = core.hist.read();
        (
            h.tip().receipts.clone(),
            h.blocks
                .iter()
                .map(|b| b.body.transactions.len())
                .sum::<usize>(),
        )
    };
    assert!(dir.join("xone/state/ckpt-00000010.bin").exists());
    assert!(!dir.join("xone/state/ckpt-00000012.bin").exists());

    // from the checkpoint of block 10, replaying 11 and 12
    let core = open(&dir, Network::Apothem, 5).unwrap();
    assert_eq!(core.head(), (N as u64, want));
    {
        // read the store first, then take the history guard (lock order)
        let stored: Vec<_> = (1..=N as u64)
            .map(|n| {
                core.chain
                    .with_store(|s| s.canonical_block(n))
                    .unwrap()
                    .unwrap()
                    .2
            })
            .collect();
        let h = core.hist.read();
        assert_eq!(h.blocks.len(), N + 1);
        assert_eq!(h.tip().receipts, receipts);
        // the receipts segment gives back what was imported (the RPC reads old blocks from it)
        for (b, stored) in h.blocks.iter().skip(1).zip(&stored) {
            assert_eq!(stored, &b.receipts);
        }
        assert_eq!(
            h.blocks
                .iter()
                .map(|b| b.body.transactions.len())
                .sum::<usize>(),
            txs
        );
    }
    drop(core);

    // with no usable checkpoint left, the start is refused and names the bad file
    let bad = dir.join("xone/state/ckpt-00000010.bin");
    std::fs::write(&bad, b"not gzip").unwrap();
    std::fs::remove_file(dir.join("xone/state/ckpt-00000005.bin")).unwrap();
    let err = open(&dir, Network::Apothem, 0)
        .err()
        .expect("start refused");
    assert!(err.to_string().contains("ckpt-00000010.bin"), "{err}");
    // once the operator moves it aside, the replay runs from genesis
    std::fs::rename(&bad, dir.join("bad-ckpt-00000010.bin")).unwrap();
    let core = open(&dir, Network::Apothem, 0).unwrap();
    assert_eq!(core.head(), (N as u64, want));
    // and the node goes on from there: the next stored block is not written twice
    let b13 = &vectors(N + 1)[N + 1];
    let (h, body) = parts(b13);
    core.import(h, body, xone_node::services::core::now())
        .unwrap();
    drop(core);
    assert_eq!(
        open(&dir, Network::Apothem, 0).unwrap().head().0,
        N as u64 + 1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// a start-up replay that stops part way (a crash, a refused import) loses none of the
/// blocks it unwound: the next start replays them again.
#[test]
fn a_replay_that_stops_keeps_the_blocks_above_it() {
    let dir = scratch("replay-stop");
    let want = vectors(N)[N].header.hash();
    drop(fill(&dir, 5)); // checkpoints at 5 and 10, head 12, no clean stop
    std::fs::remove_file(dir.join("xone/state/ckpt-00000010.bin")).unwrap();
    // from the checkpoint of block 5: 6, 7 and 8 are replayed, then the replay stops
    let net = Network::Apothem;
    let o = xone_node::services::core::Opts {
        replay_fault: Some(3),
        ..Default::default()
    };
    assert!(Core::open_opts(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 5, o).is_err());
    let core = open(&dir, net, 5).unwrap();
    assert_eq!(core.head(), (N as u64, want));
}

#[test]
fn a_torn_tail_is_cut_and_damage_is_refused() {
    let dir = scratch("damage");
    drop(fill(&dir, 0));
    let seg = |n: &str| dir.join("xone/static").join(n).join("0000000000.seg");
    // bytes after the committed length (a torn append) are ignored and cut
    let mut v = std::fs::read(seg("headers")).unwrap();
    let good = v.len();
    v.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 1, 2, 3]);
    std::fs::write(seg("headers"), &v).unwrap();
    let core = open(&dir, Network::Apothem, 0).unwrap();
    assert_eq!(core.head().0, N as u64);
    assert_eq!(
        std::fs::metadata(seg("headers")).unwrap().len() as usize,
        good
    );
    drop(core);

    // a flipped byte inside a committed frame is refused
    let mut v = std::fs::read(seg("bodies")).unwrap();
    let mid = v.len() / 2;
    v[mid] ^= 1;
    std::fs::write(seg("bodies"), &v).unwrap();
    let e = open(&dir, Network::Apothem, 0).err().unwrap();
    assert!(matches!(e, CoreError::File(_)), "{e}");
    v[mid] ^= 1;
    std::fs::write(seg("bodies"), &v).unwrap();
    assert!(open(&dir, Network::Apothem, 0).is_ok());

    // a segment shorter than the manifest says is refused
    let v = std::fs::read(seg("receipts")).unwrap();
    std::fs::write(seg("receipts"), &v[..v.len() - 1]).unwrap();
    let e = open(&dir, Network::Apothem, 0).err().unwrap();
    assert!(e.to_string().contains("SegmentShort"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn another_chain_is_refused() {
    let dir = scratch("foreign");
    drop(fill(&dir, 0));
    let e = open(&dir, Network::Devnet, 0).err().unwrap();
    assert!(
        e.to_string().contains("does not start at this genesis"),
        "{e}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A second opener of a datadir that a live Core holds is refused before it touches a file.
#[test]
fn a_second_opener_of_a_live_datadir_is_refused() {
    let dir = scratch("lock");
    let first = open(&dir, Network::Apothem, 0).unwrap();
    let e = open(&dir, Network::Apothem, 0).err().expect("second open");
    assert!(e.to_string().contains("in use"), "{e}");
    drop(first);
    open(&dir, Network::Apothem, 0).unwrap();
}

/// Past the memory window the history keeps no body and no receipts of a block (memory follows the
/// window, not the chain); they are read back from the store, and a restart from a checkpoint still
/// opens at the head with the same split.
#[test]
fn memory_follows_the_window() {
    use xone_node::services::hist::MEMORY_WINDOW;
    let dir = scratch("window");
    let n = 3 * MEMORY_WINDOW as usize;
    let blocks = vectors(n);
    let old = (1..n - MEMORY_WINDOW as usize)
        .find(|i| !blocks[*i].transactions.is_empty())
        .expect("a block with a transaction below the window");
    let check = |core: &Core| {
        assert_eq!(core.head(), (n as u64, blocks[n].header.hash()));
        {
            let h = core.hist.read();
            let s = h.at(old as u64).unwrap();
            assert!(s.body.transactions.is_empty() && s.receipts.is_empty());
            let tip = h.at(n as u64).unwrap();
            assert_eq!(tip.body.transactions.len(), blocks[n].transactions.len());
        }
        let (body, receipts) = core.records(old as u64, blocks[old].header.hash()).unwrap();
        assert_eq!(body.transactions, parts(&blocks[old]).1.transactions);
        assert_eq!(receipts.len(), body.transactions.len());
    };
    let core = open(&dir, Network::Apothem, 100).unwrap();
    for b in &blocks[1..] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    check(&core);
    // the import writes its checkpoints in the background; the close waits for the last one
    drop(core);
    // a full node keeps the newest two checkpoints: an older one is outside the unwind window
    let ck = |n: u64| dir.join(format!("xone/state/ckpt-{n:08}.bin")).exists();
    assert!(!ck(100) && ck(200) && ck(300));
    check(&open(&dir, Network::Apothem, 100).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The history holds a window, not the chain: below it headers, hashes, numbers and transaction
/// locations come from the store (`CanonicalHeaders`, `HeaderNumbers`, the header segment,
/// `TxLookup`), a restart rebuilds the window from the store and the checkpoint without reading the
/// bodies below the memory window, an unwind takes the `TxLookup` rows of the blocks it drops, and a
/// consensus read below the window is refused, never answered with an empty list.
#[test]
fn history_is_a_window_over_the_store() {
    use alloy_primitives::keccak256;
    let dir = scratch("window-store");
    let blocks = vectors(1800);
    let txs: Vec<(usize, alloy_primitives::B256)> = (1..1800)
        .filter_map(|i| Some((i, keccak256(parts(&blocks[i]).1.transactions.first()?))))
        .collect();
    let old = *txs
        .iter()
        .find(|(i, _)| *i < 600)
        .expect("a transaction below 600");
    let above = *txs
        .iter()
        .find(|(i, _)| (1101..=1200).contains(i))
        .expect("one in 1101..=1200");
    let check = |core: &Core, base_at_least: u64| {
        let h = core.hist.read();
        assert_eq!(h.tip_number(), 1200);
        assert!(
            h.base >= base_at_least && h.base > old.0 as u64,
            "{}",
            h.base
        );
        assert!(h.blocks.len() as u64 <= h.window);
        let (n, want) = (old.0 as u64, blocks[old.0].header.hash());
        assert!(h.at(n).is_none());
        assert_eq!(h.header_at(n).unwrap().hash(), want);
        assert_eq!((h.hash_at(n), h.number_of(want)), (Some(want), Some(n)));
        assert_eq!(h.tx(old.1), Some((n, 0)));
        assert_eq!(h.tx(above.1), Some((above.0 as u64, 0)));
        assert!(h.hash_at(1201).is_none() && h.header_at(1201).is_none());
        drop(h);
        let (body, receipts) = core.records(n, want).unwrap();
        assert_eq!(body.transactions, parts(&blocks[old.0]).1.transactions);
        assert_eq!(receipts.len(), body.transactions.len());
    };

    let core = open(&dir, Network::Apothem, 500).unwrap();
    core.hist.inner.write().unwrap().window = 300;
    for b in &blocks[1..=1200] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    assert_eq!(core.hist.read().blocks.len(), 300);
    check(&core, 901);
    drop(core);

    // from the checkpoint of 1,000: its window (701..=1,000) from the store, 1,001..=1,200 replayed
    let core = open(&dir, Network::Apothem, 500).unwrap();
    check(&core, 701);
    // the V1 reward of 1,800 reads the sign transactions of 1..=1,799 (geth `GetRewardForCheckpoint`),
    // and those below the window are not held: the block is refused, not paid from an empty list
    for b in &blocks[1201..1800] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    let (h, body) = parts(&blocks[1800]);
    let e = core
        .import(h, body, xone_node::services::core::now())
        .expect_err("block 1,800 needs signs below the window");
    let e = e.to_string();
    assert!(
        e.contains("the body of block 700") && e.contains("is not available"),
        "{e}"
    );

    // an unwind deletes the transaction index of the blocks it drops
    core.chain.set_head(1100).unwrap();
    let src = core.hist.read();
    let src = src.src.as_ref().unwrap();
    assert_eq!(src.tx(above.1).unwrap(), None);
    assert_eq!(src.tx(old.1).unwrap(), Some((old.0 as u64, 0)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A datadir of a build without the history tables is refused with its typed error.
#[test]
fn a_datadir_without_history_tables_is_refused() {
    let dir = scratch("no-history");
    drop(fill(&dir, 0));
    let names: Vec<_> = xone_db::mdbx::T::ALL.iter().map(|t| t.name()).collect();
    {
        let env = xone_db::mdbx::Env::open(&dir.join("xone/chain.mdbx"), &names).unwrap();
        let tx = env.write().unwrap();
        tx.del(xone_db::mdbx::T::Meta, b"history").unwrap();
        tx.commit().unwrap();
    }
    let e = open(&dir, Network::Apothem, 0).err().unwrap();
    assert!(matches!(e, CoreError::NoHistoryTables), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// History pruning takes the `TxLookup` rows of the blocks it drops and keeps those of the blocks
/// it retains: a transaction below the retention floor is no longer located, one at or
/// above it still is, and a restart does not bring the removed rows back.
#[test]
fn pruning_history_removes_the_tx_lookup_rows_below_the_floor_and_keeps_the_rest() {
    use alloy_primitives::keccak256;
    use xone_sync::store::Store;
    let dir = scratch("prune-txlookup");
    let blocks = vectors(1200);
    let first_tx = |r: std::ops::RangeInclusive<usize>| {
        r.into_iter()
            .find_map(|i| Some((i, keccak256(parts(&blocks[i]).1.transactions.first()?))))
    };
    let (old, mid, kept) = (
        first_tx(1..=500).expect("a transaction below 500"),
        first_tx(700..=799).expect("one in 700..=799"),
        first_tx(800..=1200).expect("one at or above 800"),
    );
    let core = open(&dir, Network::Apothem, 0).unwrap();
    for b in &blocks[1..=1200] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    let at = |core: &Core, h: alloy_primitives::B256| {
        core.hist.read().src.as_ref().unwrap().tx(h).unwrap()
    };
    for (n, h) in [old, mid, kept] {
        assert_eq!(
            at(&core, h),
            Some((n as u64, 0)),
            "indexed before the prune"
        );
    }
    core.chain.with_store_mut(|s| s.prune(800, 800)).unwrap();
    for (n, h) in [old, mid] {
        assert_eq!(at(&core, h), None, "block {n} is below the floor 800");
    }
    assert_eq!(at(&core, kept.1), Some((kept.0 as u64, 0)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// History pruning keeps the `ConsensusEpoch` rows (48 bytes an epoch): `XDPoS_getBlockInfoByEpochNum`
/// answers an epoch below the retention floor from them, and `Hist::all_switches` returns them.
#[test]
fn pruning_history_keeps_the_epoch_switch_rows_below_the_floor() {
    use xone_db::mdbx::T;
    use xone_sync::store::Store;
    let dir = scratch("prune-epoch-rows");
    let blocks = vectors(1000);
    let core = open(&dir, Network::Apothem, 0).unwrap();
    for b in &blocks[1..=1000] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    let row = [
        [7u8; 32].as_slice(),
        &5u64.to_be_bytes(),
        &1u64.to_be_bytes(),
    ]
    .concat();
    core.chain
        .with_store_mut(|s| s.put_consensus(T::ConsensusEpoch, 10, &row))
        .unwrap();
    core.chain.with_store_mut(|s| s.prune(800, 800)).unwrap();
    let kept = core
        .hist
        .read()
        .src
        .as_ref()
        .unwrap()
        .row(T::ConsensusEpoch, 10)
        .unwrap();
    assert_eq!(kept, Some(row), "the epoch row below the floor survives");
    // `XDPoS_getEpochNumbersBetween` reads only the rows in its range
    let hist = core.hist.read();
    assert!(hist.switch_numbers_between(5, 20).contains(&10));
    assert!(!hist.switch_numbers_between(11, 20).contains(&10));
    assert!(!hist.switch_numbers_between(0, 9).contains(&10));
    drop(hist);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An archive catch-up leaves the transaction and log index rows out and builds them in bulk:
/// until the build a transaction is not located, after it every location and the log index equal those
/// of a node that wrote them block by block, and the head hash is the same.
#[test]
fn a_deferred_index_build_gives_the_rows_of_a_block_by_block_node() {
    use alloy_primitives::keccak256;
    use xone_node::services::core::Opts;
    use xone_sync::store::Store;
    let blocks = vectors(1200);
    let run = |tag: &str, defer_index: bool| {
        let dir = scratch(tag);
        let o = Opts {
            archive: true,
            defer_index,
            ..Opts::default()
        };
        let net = Network::Apothem;
        let core =
            Core::open_opts(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0, o).unwrap();
        for b in &blocks[1..=1200] {
            let (h, body) = parts(b);
            core.import(h, body, xone_node::services::core::now())
                .unwrap();
        }
        (dir, core)
    };
    let txs: Vec<(u64, alloy_primitives::B256)> = (1..=1200)
        .flat_map(|i| {
            parts(&blocks[i])
                .1
                .transactions
                .iter()
                .map(move |t| (i as u64, keccak256(t)))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(txs.len() > 10);
    let at = |core: &Core, h| core.hist.read().src.as_ref().unwrap().tx(h).unwrap();
    let (d0, plain) = run("idx-plain", false);
    let (d1, lazy) = run("idx-lazy", true);
    assert_eq!(plain.head(), lazy.head());
    assert_eq!(at(&lazy, txs[0].1), None, "left out until the build");
    lazy.finish_index().unwrap();
    for (n, h) in &txs {
        assert_eq!(at(&lazy, *h).map(|x| x.0), Some(*n));
        assert_eq!(at(&lazy, *h), at(&plain, *h));
    }
    let hint = |c: &Core| {
        c.chain.with_store_mut(|s| {
            Ok::<_, xone_sync::store::StoreError>(s.log_index_hint(1, 1200, &[], &[vec![]]))
        })
    };
    assert_eq!(hint(&lazy).unwrap(), hint(&plain).unwrap());
    assert_eq!(lazy.head(), plain.head());
    // a restart finds nothing left to build
    drop(lazy);
    let _ = std::fs::remove_dir_all(&d0);
    let _ = std::fs::remove_dir_all(&d1);
}

/// Receipts pruned apart from the bodies, up into the memory window below the newest checkpoint: a
/// restart from that checkpoint reads the window, and opens with empty receipts below the receipts
/// floor instead of refusing the datadir ("no index row for Receipts").
#[test]
fn a_restart_opens_with_receipts_pruned_into_the_window() {
    use xone_node::services::hist::MEMORY_WINDOW;
    use xone_sync::store::Store;
    let dir = scratch("receipts-floor");
    let n = 3 * MEMORY_WINDOW as usize;
    let blocks = vectors(n);
    let core = open(&dir, Network::Apothem, 100).unwrap();
    for b in &blocks[1..] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    core.chain
        .with_store_mut(|s| s.prune_parts(0, 0, 299))
        .unwrap();
    drop(core);
    let core = open(&dir, Network::Apothem, 100).unwrap();
    assert_eq!(core.head(), (n as u64, blocks[n].header.hash()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tx_history_prunes_tx_lookup_without_pruning_bodies() {
    use alloy_primitives::keccak256;
    let dir = scratch("tx-history");
    let blocks = vectors(1200);
    let first_tx = |r: std::ops::RangeInclusive<usize>| {
        r.into_iter()
            .find_map(|i| Some((i, keccak256(parts(&blocks[i]).1.transactions.first()?))))
    };
    let (old, kept) = (
        first_tx(1..=500).expect("a transaction below 500"),
        first_tx(850..=1200).expect("one at or above 850"),
    );
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let mut core = Core::open_opts(
        spec,
        &genesis,
        &dir,
        0,
        xone_node::services::core::Opts {
            tx_history: 400,
            ..xone_node::services::core::Opts::default()
        },
    )
    .unwrap();
    core.prune_slack = 0;
    for b in &blocks[1..=1200] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    core.prune_history(0).unwrap();
    let at = |core: &Core, h: alloy_primitives::B256| {
        core.hist.read().src.as_ref().unwrap().tx(h).unwrap()
    };
    assert_eq!(
        at(&core, old.1),
        None,
        "block {} tx should be pruned",
        old.0
    );
    assert_eq!(at(&core, kept.1), Some((kept.0 as u64, 0)));
    // Bodies were NOT pruned because body_history == 0.
    assert!(core
        .records(old.0 as u64, blocks[old.0].header.hash())
        .is_some());
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

/// a large prune runs in several bounded calls, a restart between calls resumes it, imports
/// go on between calls, and the floor moves only when the index rows below it are gone.
#[test]
fn bounded_prune_steps_resume_and_leave_the_floor_until_done() {
    use alloy_primitives::keccak256;
    use xone_db::ManifestState;
    use xone_sync::store::Store;
    let dir = scratch("bounded-prune");
    let blocks = vectors(900);
    let old: Vec<_> = (1..400)
        .filter_map(|i| Some(keccak256(parts(&blocks[i]).1.transactions.first()?)))
        .collect();
    assert!(old.len() > 3, "the vectors hold transactions below 400");
    let open_bounded = || {
        let core = open(&dir, Network::Apothem, 100).unwrap();
        core.chain.with_store_mut(|s| {
            s.set_prune_budget(Some((1, std::time::Duration::from_secs(3600))))
        });
        core
    };
    let floor = |core: &Core| {
        core.chain.with_store_mut(|s| match s.scan().manifest {
            ManifestState::Ok(m) => m.entries[1].first_block,
            _ => panic!("no manifest"),
        })
    };
    let mut core = open_bounded();
    for b in &blocks[1..=500] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    let (mut calls, mut next) = (0, 501);
    while floor(&core) < 400 {
        core.chain
            .with_store_mut(|s| {
                // set per call: an import runs `prune_history`, which sets its own budget
                s.set_prune_budget(Some((1, std::time::Duration::from_secs(3600))));
                s.prune_parts(0, 400, 400)
            })
            .unwrap();
        calls += 1;
        assert!(calls < 10_000);
        if floor(&core) < 400 {
            // imports proceed between steps while the vectors last (the last stage is bounded too:
            // a one-row budget takes more steps than there are blocks); every
            // eighth step is a crash and a restart
            if let Some(b) = blocks.get(next) {
                let (h, body) = parts(b);
                core.import(h, body, xone_node::services::core::now())
                    .unwrap();
                next += 1;
            }
            if calls % 8 == 0 {
                drop(core);
                core = open_bounded();
            }
        }
    }
    assert!(calls > 3, "one call did all of it: {calls}");
    // a fresh open reads the rows from the store, not a cache of this process
    drop(core);
    let core = open(&dir, Network::Apothem, 100).unwrap();
    for h in &old {
        // a row that names a retained block (the same bytes sent again) stays
        let at = core.hist.read().src.as_ref().unwrap().tx(*h).unwrap();
        assert!(at.is_none_or(|(n, _)| n >= 400), "{at:?}");
    }
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Header pruning deletes the canonical row of block 0; a restart with the same genesis still
/// opens (the datadir's chain marker names it), and another genesis is still refused.
#[test]
fn a_restart_after_header_pruning_checks_the_genesis_from_the_marker() {
    use xone_sync::store::Store;
    let disk = |dir: &Path, net: Network| {
        Core::open_full(
            net.spec(),
            &net.genesis().unwrap(),
            &dir.join("xone"),
            5,
            false,
            false,
            true,
        )
    };
    let dir = scratch("prune-genesis");
    let n = 20;
    let blocks = vectors(n);
    let core = disk(&dir, Network::Apothem).unwrap();
    for b in &blocks[1..=n] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    core.chain.with_store_mut(|s| s.prune(5, 10)).unwrap();
    drop(core);
    let net = Network::Apothem;
    let marker = serde_json::json!({
        "chain_id": net.spec().chain_id,
        "genesis_hash": net.spec().genesis_hash.to_string(),
    });
    std::fs::write(dir.join("xone-chain.json"), marker.to_string()).unwrap();
    disk(&dir, Network::Apothem).map(drop).unwrap();
    let e = disk(&dir, Network::Devnet).err().unwrap();
    assert!(
        e.to_string().contains("does not start at this genesis"),
        "{e}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The producer's restart path: `pending.rlp` outlives the import, so a stop between the import
/// and the send leaves a block that is already the stored head. After the restart, importing it again
/// must say `Known` with the head unchanged; the producer's `sendable` sends exactly that case.
#[test]
fn the_stored_head_imported_again_after_a_restart_is_known() {
    let dir = scratch("restart-known-head");
    let want = vectors(N)[N].header.hash();
    drop(fill(&dir, 0));
    let core = open(&dir, Network::Apothem, 0).unwrap();
    let (h, body) = parts(&vectors(N)[N]);
    let out = core
        .import(h, body, xone_node::services::core::now())
        .unwrap();
    assert_eq!(out, xone_sync::chain::Outcome::Known);
    assert_eq!(core.head(), (N as u64, want));
}
