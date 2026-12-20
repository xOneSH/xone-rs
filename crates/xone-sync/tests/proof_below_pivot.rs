#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! A snap-synced store holds no state history below its pivot: a proof of a block below the pivot
//! is "outside the retained state window" (the error an RPC client takes as "not available" and
//! asks its next source), not a damaged datadir. A proof at or above the pivot is served, and an
//! undo whose changesets are really broken is still reported as damage.

use alloy_primitives::{Address, U256};
use std::path::{Path, PathBuf};
use xone_consensus::verify::Body;
use xone_db::{
    mdbx::{Env, T},
    segments::OsDir,
};
use xone_primitives::Header;
use xone_state::{trie::state_root, Account, StateDiff};
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::{Block, Install, Record, StateRows, Store, StoreError},
};

/// The pivot of the install.
const P: u64 = 20;
/// Blocks committed on top of the pivot.
const ABOVE: u64 = 3;

fn cfg(disk_state: bool) -> Config {
    Config {
        retention: 128,
        per_file: 1_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    }
}

fn open(dir: &Path, disk_state: bool) -> MdbxStore<OsDir> {
    let mut s = MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(dir).unwrap(),
        cfg(disk_state),
    )
    .unwrap();
    xone_sync::chain::resume::resume(&mut s).unwrap();
    s
}

fn fresh(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xone-pivot-proof-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The two accounts at block `n`: the first one's balance is `n`, so every block has its own root.
fn accounts(n: u64) -> Vec<(Address, Account)> {
    [(0x11, U256::from(n)), (0x22, U256::from(7))]
        .into_iter()
        .map(|(b, bal)| {
            (
                Address::repeat_byte(b),
                Account {
                    balance: bal.into(),
                    ..Default::default()
                },
            )
        })
        .collect()
}

fn header(n: u64, parent: &Header) -> Header {
    Header {
        number: n,
        parent_hash: parent.hash(),
        state_root: state_root(accounts(n)),
        gas_limit: 8_000_000,
        ..Default::default()
    }
}

fn record(h: &Header, diff: StateDiff) -> Record {
    Record {
        block: Block::new(h.clone(), Body::default()),
        receipts: vec![],
        diff,
        aux: Default::default(),
    }
}

/// A store snap-installed at pivot `P` (headers from 10, bodies from 14), with `ABOVE` blocks
/// executed on top. Returns the headers by number.
fn snap_synced(dir: &Path, disk_state: bool) -> (MdbxStore<OsDir>, Vec<Header>) {
    let mut hs = vec![Header {
        number: 10,
        state_root: state_root(accounts(10)),
        gas_limit: 8_000_000,
        ..Default::default()
    }];
    for n in 11..=P {
        let h = header(n, hs.last().unwrap());
        hs.push(h);
    }
    let (state, _) = StateRows::from_plain(accounts(P), []);
    let mut s = open(dir, disk_state);
    s.install_snapshot(Install {
        anchor: Default::default(),
        records: hs[4..]
            .iter()
            .map(|h| record(h, Default::default()))
            .collect(),
        headers: hs.clone(),
        state,
        preimages: vec![],
        retention: 64,
        rows_in_tables: false,
    })
    .unwrap();
    for n in P + 1..=P + ABOVE {
        let h = header(n, hs.last().unwrap());
        let mut diff = StateDiff::default();
        let (a, acc) = accounts(n).swap_remove(0);
        diff.accounts.insert(a, Some(acc));
        s.commit_block(&record(&h, diff), None).unwrap();
        hs.push(h);
    }
    assert_eq!(s.head().0, P + ABOVE);
    (s, hs)
}

fn at(hs: &[Header], n: u64) -> &Header {
    hs.iter().find(|h| h.number == n).unwrap()
}

fn disk_proof(s: &MdbxStore<OsDir>, h: &Header) -> Result<bool, StoreError> {
    let target = [(Address::repeat_byte(0x11), vec![])];
    s.disk_proofs_at(h.number, h.state_root, &target, &Default::default())
        .map(|o| o.is_some())
}

fn below_pivot_is_outside_the_window(s: &MdbxStore<OsDir>, hs: &[Header]) {
    let e = disk_proof(s, at(hs, P - 1)).unwrap_err();
    assert!(
        matches!(e, StoreError::OutsideWindow { number, .. } if number == P - 1),
        "block {} below the pivot {P}: {e}",
        P - 1
    );
    assert!(
        e.to_string().contains("outside the retained state window"),
        "{e}"
    );
    assert!(!e.to_string().contains("damaged datadir"), "{e}");
    for n in [P, P + 1, P + ABOVE] {
        assert!(disk_proof(s, at(hs, n)).unwrap(), "block {n} is proved");
    }
}

/// `eth_getProof` on `--state.disk` (`disk_proofs_at`): below the pivot is out of range, at and
/// above it the proof is served, before and after a restart.
#[test]
fn a_disk_proof_below_the_snap_pivot_is_outside_the_window_not_damage() {
    let dir = fresh("disk");
    let (s, hs) = snap_synced(&dir, true);
    below_pivot_is_outside_the_window(&s, &hs);
    drop(s);
    let s = open(&dir, true);
    assert_eq!(s.head().0, P + ABOVE);
    below_pivot_is_outside_the_window(&s, &hs);
    drop(s);
    let _ = std::fs::remove_dir_all(dir);
}

/// A changeset that is really missing inside the window is still damage: the undo of the blocks
/// above `P + 1` without the changeset of `P + 2` does not give the root of `P + 1`.
#[test]
fn a_broken_undo_above_the_snap_pivot_is_still_damage() {
    let dir = fresh("broken");
    let (s, hs) = snap_synced(&dir, true);
    drop(s);
    {
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&dir.join("chain.mdbx"), &names).unwrap();
        let w = env.write().unwrap();
        w.del_range(
            T::AccountChangeSets,
            &(P + 2).to_be_bytes(),
            Some(&(P + 3).to_be_bytes()),
        )
        .unwrap();
        w.commit().unwrap();
    }
    let s = open(&dir, true);
    let e = disk_proof(&s, at(&hs, P + 1)).unwrap_err();
    assert!(
        matches!(&e, StoreError::Damaged(w) if w.contains("does not give the state root")),
        "{e}"
    );
    // the window floor is unchanged: below the pivot is still out of range, not damage
    assert!(matches!(
        disk_proof(&s, at(&hs, P - 1)).unwrap_err(),
        StoreError::OutsideWindow { .. }
    ));
    drop(s);
    let _ = std::fs::remove_dir_all(dir);
}

/// The memory state (`mem_proofs_at`) holds no block below the pivot: `None`, which the RPC answers
/// as "no state for block hash", never damage; at and above the pivot it proves.
#[test]
fn a_memory_proof_below_the_snap_pivot_is_not_held() {
    let dir = fresh("mem");
    let (s, hs) = snap_synced(&dir, false);
    let target = [(Address::repeat_byte(0x11), vec![])];
    let cancel = Default::default();
    let below = at(&hs, P - 1);
    assert!(s
        .mem_proofs_at(below.hash(), below.state_root, &target, &cancel)
        .unwrap()
        .is_none());
    for n in [P, P + 1, P + ABOVE] {
        let h = at(&hs, n);
        assert!(
            s.mem_proofs_at(h.hash(), h.state_root, &target, &cancel)
                .unwrap()
                .is_some(),
            "block {n} is proved"
        );
    }
    drop(s);
    let _ = std::fs::remove_dir_all(dir);
}
