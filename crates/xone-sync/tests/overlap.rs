#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! an import run that executes and roots each block over the head plus the block whose commit is
//! in flight (`Chain::set_overlap`) ends on the same blocks, roots and head as the sequential import, on
//! an MDBX store with memory state and the real executor (Apothem 0 to 1,800, the replay vectors), and
//! none of the overlapped blocks runs again on the sequential path.

use flate2::read::GzDecoder;
use std::{io::Read, path::Path};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::segments::OsDir;
use xone_primitives::Header;
use xone_sync::{
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{Config, MdbxStore},
    store::{Block, Store},
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;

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

fn chain(
    tag: &str,
    disk_state: bool,
) -> (
    Chain<MdbxStore<OsDir>, XdcExecutor, Accept>,
    std::path::PathBuf,
) {
    let dir = std::env::temp_dir().join(format!("xone-overlap-{tag}-{}", std::process::id()));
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
            group_commit: Some(std::time::Duration::from_secs(1)),
            disk_state,
            cache_mb: if disk_state { 64 } else { 0 },
            // the disk runs keep hot storage tries across flushes; the other suites run
            // without
            trie_cache_mb: if disk_state { 16 } else { 0 },
            geometry: Default::default(),
        },
    )
    .unwrap();
    let (g, flat, _) = genesis(NET).unwrap();
    store.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        store,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    );
    (c, dir)
}

#[test]
fn an_overlapped_run_ends_on_the_sequential_head_with_no_fallback() {
    overlapped_run(false);
}

/// The same on the disk state: the next block reads the committed tables behind the caches plus the
/// diff of the block in flight, and the trie rows are collected before the rows are built.
#[test]
fn an_overlapped_run_on_the_disk_state_ends_on_the_sequential_head() {
    overlapped_run(true);
}

fn overlapped_run(disk: bool) {
    let bs = blocks();
    let (seq, d1) = chain(if disk { "dseq" } else { "seq" }, disk);
    for b in bs.clone() {
        seq.insert_open(b, u64::MAX).unwrap();
        seq.flush_pipeline().unwrap();
    }
    let (ov, d2) = chain(if disk { "dov" } else { "ov" }, disk);
    ov.set_overlap(true);
    let mut it = bs.clone().into_iter();
    ov.insert_open(it.next().unwrap(), u64::MAX).unwrap();
    for b in it {
        let p = ov.prepare_open(b, u64::MAX).unwrap();
        ov.flush_pipeline().unwrap();
        ov.commit_prepared(p).unwrap();
    }
    ov.flush_pipeline().unwrap();
    let (n, r) = ov.overlap_stats();
    assert_eq!(r, 0, "no overlapped block runs again");
    // a commit that published before the next block read the head leaves that block on the sequential
    // path, so how many overlap depends on thread timing (850 of 1800 on a loaded host): some must
    assert!(n > 0, "none of {} blocks overlapped", bs.len());
    assert_eq!(seq.head(), ov.head());
    assert_eq!(seq.head().1, bs.last().unwrap().hash());
    let (a, b) = (seq.into_store(), ov.into_store());
    for blk in &bs {
        let (x, y) = (a.record(blk.hash()), b.record(blk.hash()));
        let (x, y) = (x.unwrap(), y.unwrap());
        assert_eq!(x.diff, y.diff, "block {}", blk.number());
        assert_eq!(x.receipts, y.receipts, "block {}", blk.number());
    }
    drop((a, b));
    if disk {
        // the tables an overlapped run left give the head the sequential run has, trie rows included
        // (the open checks them against the head's state root)
        let store = MdbxStore::open(
            &d2.join("chain.mdbx"),
            OsDir::open(&d2).unwrap(),
            Config {
                retention: 128,
                per_file: 1_000,
                max_chunk_bytes: 0,
                preimages: Default::default(),
                readahead: Default::default(),
                group_commit: Some(std::time::Duration::from_secs(1)),
                disk_state: true,
                cache_mb: 64,
                trie_cache_mb: 0,
                geometry: Default::default(),
            },
        )
        .unwrap();
        assert_eq!(store.head().1, bs.last().unwrap().hash());
    }
    let _ = std::fs::remove_dir_all(d1);
    let _ = std::fs::remove_dir_all(d2);
}

/// on the disk state the view of the head plus the diff of a block whose commit is in flight reads
/// what the block's own post-state reads, and roots to the block's state root, while the tables still hold
/// the head.
#[test]
fn a_disk_view_over_an_in_flight_diff_reads_and_roots_the_child() {
    use xone_state::{StateDiff, StateRead};
    let bs = blocks();
    let (a, d1) = chain("dview-a", true);
    let (b, d2) = chain("dview-b", true);
    for blk in &bs {
        a.insert_open(blk.clone(), u64::MAX).unwrap();
        a.flush_pipeline().unwrap();
    }
    let a = a.into_store();
    // the last block that changes state, and the chain `b` up to its parent
    let k = (2..=bs.len())
        .rev()
        .find(|i| {
            a.record(bs[i - 1].hash())
                .is_some_and(|r| !r.diff.accounts.is_empty())
        })
        .expect("a block that changes state");
    for blk in &bs[..k - 1] {
        b.insert_open(blk.clone(), u64::MAX).unwrap();
        b.flush_pipeline().unwrap();
    }
    let (child, parent) = (&bs[k - 1], &bs[k - 2]);
    let b = b.into_store();
    let diff = a.record(child.hash()).unwrap().diff;
    assert!(!diff.accounts.is_empty(), "the block changes state");
    assert_eq!(b.head().1, parent.hash());
    let view = b.state_with(parent.hash(), &diff).expect("a disk view");
    let own = a.state_at(child.hash()).unwrap();
    for addr in diff.accounts.keys() {
        assert_eq!(view.account(*addr), own.account(*addr), "{addr}");
    }
    for (addr, slot) in diff.storage.keys() {
        assert_eq!(view.storage(*addr, *slot), own.storage(*addr, *slot));
    }
    let side = xone_state::SideRoots(&*view);
    assert_eq!(
        side.root_with_side(&StateDiff::default()).unwrap(),
        child.header.state_root
    );
    // the tables are not touched: the head is still the parent's
    assert_eq!(b.head().1, parent.hash());
    drop((view, own));
    drop((a, b));
    let _ = std::fs::remove_dir_all(d1);
    let _ = std::fs::remove_dir_all(d2);
}

/// an RPC view of disk state ([`MdbxStore::owned_state_long`]) taken at a block still answers that
/// block's state after a later block that changes it commits to the tables.
#[test]
fn a_long_disk_view_reads_its_block_after_later_blocks_commit() {
    use xone_state::StateRead;
    let bs = blocks();
    let (a, d1) = chain("lview-a", true);
    for blk in &bs {
        a.insert_open(blk.clone(), u64::MAX).unwrap();
        a.flush_pipeline().unwrap();
    }
    let a = a.into_store();
    let k = (2..=bs.len())
        .rev()
        .find(|i| {
            a.record(bs[i - 1].hash())
                .is_some_and(|r| !r.diff.accounts.is_empty())
        })
        .expect("a block that changes state");
    let (child, parent) = (&bs[k - 1], &bs[k - 2]);
    let diff = a.record(child.hash()).unwrap().diff;
    let (b, d2) = chain("lview-b", true);
    for blk in &bs[..k - 1] {
        b.insert_open(blk.clone(), u64::MAX).unwrap();
        b.flush_pipeline().unwrap();
    }
    let view = b
        .with_store(|s| s.owned_state_long(parent.hash()))
        .expect("a disk view")
        .unwrap();
    b.insert_open(child.clone(), u64::MAX).unwrap();
    b.flush_pipeline().unwrap();
    assert_eq!(b.head().1, child.hash(), "the child committed");
    let (was, now) = (
        a.state_at(parent.hash()).unwrap(),
        a.state_at(child.hash()).unwrap(),
    );
    let mut changed = 0;
    for addr in diff.accounts.keys() {
        assert_eq!(view.account(*addr), was.account(*addr), "{addr}");
        changed += usize::from(was.account(*addr) != now.account(*addr));
    }
    assert!(changed > 0, "the child changes an account");
    assert!(!view.read_failed());
    drop((view, was, now));
    drop((b, a));
    let _ = std::fs::remove_dir_all(d1);
    let _ = std::fs::remove_dir_all(d2);
}

/// a forkchoice reports `safe`/`finalized` only once on disk. Payloads answer VALID from memory,
/// their forkchoice commits them under a deferred group commit; the durable guard syncs before the
/// report, also when the block's commit is still in flight.
#[test]
fn a_forkchoice_reports_safe_and_finalized_only_once_on_disk() {
    let bs = blocks();
    let (c, dir) = chain("fcu", false);
    for b in &bs[..20] {
        c.insert_without_set_head(b.clone(), u64::MAX).unwrap();
        assert!(
            c.is_held(b.hash()),
            "block {} answered from memory",
            b.number()
        );
        assert!(c.with_store(|s| s.record(b.hash())).is_none());
        c.adopt_hash(b.hash()).unwrap();
        assert!(!c.is_held(b.hash()));
    }
    assert_eq!(c.head().1, bs[19].hash());
    let v = c
        .first_volatile()
        .expect("the group commit deferred the commits");
    assert!(v <= 20);
    // finalized below the first volatile block: already on disk, no sync
    assert_eq!(c.ensure_durable_through(Some(v - 1)), Ok(false));
    assert_eq!(c.first_volatile(), Some(v));
    // finalized = head: synced before the report
    assert_eq!(c.ensure_durable_through(Some(20)), Ok(true));
    assert_eq!(c.first_volatile(), None);
    // FCU before the flush: the commit of block 21 is still in flight when the forkchoice asks
    c.insert_open(bs[20].clone(), u64::MAX).unwrap();
    assert_eq!(c.ensure_durable_through(Some(21)), Ok(true));
    assert_eq!(c.first_volatile(), None);
    assert_eq!(c.head().1, bs[20].hash());
    drop(c);
    // reopened, the head is the last block the guard made durable
    let store = MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(&dir).unwrap(),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: Some(std::time::Duration::from_secs(60)),
            disk_state: false,
            cache_mb: 0,
            trie_cache_mb: 0,
            geometry: Default::default(),
        },
    )
    .unwrap();
    assert_eq!(store.head().1, bs[20].hash());
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// on the disk state a block that changes a contract's slots leaves its `HashedAccounts`
/// row (and the flat cache) with the storage root of the account trie leaf, not the root before
/// the block.
#[test]
fn the_disk_state_account_row_holds_the_trie_storage_root() {
    let bs = blocks();
    let (c, dir) = chain("roots", true);
    for b in bs.clone() {
        c.insert_open(b, u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    let store = c.into_store();
    let mut touched = std::collections::BTreeSet::new();
    for blk in &bs {
        if let Some(r) = store.record(blk.hash()) {
            touched.extend(r.diff.storage.keys().map(|(a, _)| *a));
        }
    }
    assert!(!touched.is_empty(), "the range changes some storage");
    let head = bs.last().unwrap();
    let view = store.state_at(head.hash()).unwrap();
    let mut want = Vec::new();
    for a in &touched {
        let Some(acc) = view.account(*a) else {
            continue;
        };
        let proof = store
            .disk_proof(head.header.state_root, *a, &[])
            .unwrap()
            .unwrap();
        assert_eq!(acc.storage_root, proof.storage_root, "account {a}");
        want.push((alloy_primitives::keccak256(a), proof.storage_root));
    }
    drop(view);
    drop(store);
    // the rows themselves, as `xone db dump` reads them
    let env = xone_db::mdbx::Env::open_read_only(&dir.join("chain.mdbx")).unwrap();
    let rd = env.read().unwrap();
    for (ha, root) in want {
        let row = rd
            .get(xone_db::mdbx::T::HashedAccounts, ha.as_slice())
            .unwrap()
            .unwrap();
        let acc = xone_sync::mdbx::codec::dec_account(&row).unwrap();
        assert_eq!(acc.storage_root, root, "row of {ha}");
    }
    drop(rd);
    drop(env);
    let _ = std::fs::remove_dir_all(dir);
}

/// an unwind puts back the account rows of a block's slot changes, so the rows below the
/// head again hold the storage roots of that block's account trie.
#[test]
fn an_unwind_restores_the_trie_storage_root_of_the_account_row() {
    use xone_sync::store::Unwound;
    let bs = blocks();
    let (c, dir) = chain("roots-unwind", true);
    for b in bs.clone() {
        c.insert_open(b, u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    let mut store = c.into_store();
    // the last block that changes storage, and the block below it
    let (i, touched) = bs
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, b)| {
            let r = store.record(b.hash())?;
            let t: std::collections::BTreeSet<_> = r.diff.storage.keys().map(|(a, _)| *a).collect();
            (!t.is_empty() && i > 0).then_some((i, t))
        })
        .expect("the range changes some storage");
    let below = &bs[i - 1];
    store.unwind_to(below.number(), Unwound::Drop).unwrap();
    let view = store.state_at(below.hash()).unwrap();
    let mut checked = 0;
    for a in &touched {
        let Some(acc) = view.account(*a) else {
            continue;
        };
        let proof = store
            .disk_proof(below.header.state_root, *a, &[])
            .unwrap()
            .expect("the rows are the unwound head's");
        assert_eq!(acc.storage_root, proof.storage_root, "account {a}");
        checked += 1;
    }
    assert!(checked > 0, "no account of the block existed below it");
    drop(view);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// `disk_proofs_at` on the disk state gives the collapse nodes the memory state gives
/// (`StateView::collapse_nodes`) for the same keys removed, at the head and below it.
#[test]
fn disk_collapse_nodes_equal_the_memory_ones() {
    use xone_state::{trie::Gone, FlatRead};
    let bs = blocks();
    let (d, dd) = chain("collapse-d", true);
    let (m, dm) = chain("collapse-m", false);
    for b in bs.clone() {
        d.insert_open(b.clone(), u64::MAX).unwrap();
        d.flush_pipeline().unwrap();
        m.insert_open(b, u64::MAX).unwrap();
        m.flush_pipeline().unwrap();
    }
    let (d, m) = (d.into_store(), m.into_store());
    // every account and slot the last blocks changed, as if the block removed them
    let mut gone = Gone::default();
    let mut slots = std::collections::BTreeMap::<_, Vec<_>>::new();
    for blk in &bs[bs.len() - 20..] {
        let r = d.record(blk.hash()).unwrap();
        gone.accounts.extend(r.diff.accounts.keys().take(3));
        for (a, s) in r.diff.storage.keys() {
            slots.entry(*a).or_default().push(*s);
        }
    }
    gone.slots = slots.into_iter().collect();
    assert!(!gone.slots.is_empty() && !gone.accounts.is_empty());
    for blk in [&bs[bs.len() - 1], &bs[bs.len() - 40]] {
        let (n, root) = (blk.number(), blk.header.state_root);
        let (_, mut got) = d.disk_proofs_at(n, root, &[], &gone).unwrap().unwrap();
        let f = m.mem_flat_at(n, blk.hash()).unwrap();
        let view = xone_state::trie::StateView::new(
            f.hashed_accounts(),
            f.hashed_accounts()
                .flat_map(|(ha, _)| f.hashed_slots(ha).map(move |(hs, v)| (ha, hs, v))),
        );
        let mut want = view.collapse_nodes(&gone);
        for v in [&mut got, &mut want] {
            v.sort();
            v.dedup();
        }
        assert!(!want.is_empty());
        assert_eq!(got, want, "block {n}");
    }
    drop((d, m));
    let _ = std::fs::remove_dir_all(dd);
    let _ = std::fs::remove_dir_all(dm);
}

/// the `TrieNodes` rows a disk-state import writes block by block (the incremental `collect` and
/// `write_flush` path) are the rows `rebuild_parallel` gives from the same hashed state: what
/// `xone db repair-trie` compares, so a healthy disk-state datadir reports no difference.
#[test]
fn disk_state_import_rows_equal_the_rebuilt_rows() {
    use xone_db::mdbx::{Env, T};
    let bs = blocks();
    let (c, d) = chain("rows", true);
    for blk in &bs {
        c.insert_open(blk.clone(), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    let want = bs.last().unwrap().header.state_root;
    drop(c.into_store());
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&d.join("chain.mdbx"), &names).unwrap();
    let rd = env.read().unwrap();
    let stored = rd.range(T::TrieNodes, &[], None).unwrap();
    assert!(!stored.is_empty(), "the disk-state import wrote trie rows");
    let tmp = std::sync::Arc::new(Env::open(&d.join("rebuilt"), &names).unwrap());
    let w = tmp.write().unwrap();
    for t in [T::HashedAccounts, T::HashedStorages] {
        for (k, v) in rd.range(t, &[], None).unwrap() {
            w.put(t, &k, &v).unwrap();
        }
    }
    w.commit().unwrap();
    drop(rd);
    let root = xone_sync::mdbx::trierows::rebuild_parallel(&tmp, 2).unwrap();
    assert_eq!(root, want);
    let rebuilt = tmp.read().unwrap().range(T::TrieNodes, &[], None).unwrap();
    assert_eq!(stored.len(), rebuilt.len());
    assert!(
        stored == rebuilt,
        "the stored rows differ from the rebuilt rows"
    );
    drop((env, tmp));
    let _ = std::fs::remove_dir_all(d);
}

/// A proof of a block below the retained window is a typed "outside the retained state
/// window" error (an RPC client tries its next source), not a damaged datadir.
#[test]
fn a_proof_below_the_retained_window_is_outside_the_window() {
    let bs = blocks();
    let (d, dd) = chain("window-d", true);
    for b in bs.clone() {
        d.insert_open(b, u64::MAX).unwrap();
        d.flush_pipeline().unwrap();
    }
    let d = d.into_store();
    let old = &bs[bs.len() - 600];
    let e = d
        .disk_proofs_at(
            old.number(),
            old.header.state_root,
            &[],
            &Default::default(),
        )
        .unwrap_err();
    assert!(
        matches!(e, xone_sync::store::StoreError::OutsideWindow { number, .. } if number == old.number()),
        "{e}"
    );
    assert!(
        e.to_string().contains("outside the retained state window"),
        "{e}"
    );
    // inside the window the proof is served
    let near = &bs[bs.len() - 40];
    assert!(d
        .disk_proofs_at(
            near.number(),
            near.header.state_root,
            &[],
            &Default::default()
        )
        .unwrap()
        .is_some());
    drop(d);
    let _ = std::fs::remove_dir_all(dd);
}
