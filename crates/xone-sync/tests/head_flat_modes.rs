#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! A store answers `head_flat` with the memory state exactly when `disk_state` is off, and
//! with an error, never a panic, when it is on. The model runs random sequences of open (in
//! either mode), snapshot install (accepted or refused) and close/reopen over one datadir, and
//! checks the agreement after every step.

use alloy_trie::EMPTY_ROOT_HASH;
use proptest::prelude::*;
use xone_consensus::verify::Body;
use xone_db::segments::OsDir;
use xone_primitives::Header;
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::{Block, Install, Record, StateRows, Store, StoreError},
};

fn cfg(disk_state: bool) -> Config {
    Config {
        retention: 128,
        per_file: 4,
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

fn install() -> Install {
    let mut parent = Default::default();
    let hs: Vec<Header> = (10..=21)
        .map(|n| {
            let h = Header {
                number: n,
                parent_hash: parent,
                state_root: EMPTY_ROOT_HASH,
                gas_limit: 8_000_000,
                ..Default::default()
            };
            parent = h.hash();
            h
        })
        .collect();
    Install {
        anchor: Default::default(),
        records: hs[4..]
            .iter()
            .map(|h| Record {
                block: Block::new(h.clone(), Body::default()),
                receipts: vec![],
                diff: Default::default(),
                aux: Default::default(),
            })
            .collect(),
        headers: hs,
        state: StateRows {
            accounts: vec![],
            storage: vec![],
        },
        preimages: vec![],
        retention: 64,
        rows_in_tables: false,
    }
}

#[derive(Clone, Debug)]
enum Op {
    /// Close the store and open the datadir again with `disk_state` set to this.
    Reopen(bool),
    /// Install the snapshot (the store refuses it unless it is empty).
    Install,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![any::<bool>().prop_map(Op::Reopen), Just(Op::Install)]
}

/// The invariant, once the store is reconciled: the mode is the one asked for. In memory mode `head_flat` is always `Ok`. In
/// disk mode it is an error as soon as the store has a head; an empty disk store has not built
/// its disk flat state yet and answers with the empty memory one (no panic, no state to read).
fn agree(s: &MdbxStore<OsDir>, disk: bool) {
    assert_eq!(
        s.disk_state(),
        disk,
        "the store keeps the mode it was opened with"
    );
    let has_head = s.manifest().is_some();
    match (disk, has_head) {
        (false, _) => assert!(s.head_flat().is_ok(), "memory state is always readable"),
        (true, true) => assert!(
            s.head_flat().is_err(),
            "a disk head has no memory flat state"
        ),
        (true, false) => {
            let _ = s.head_flat(); // either answer, but never a panic
        }
    }
}

/// The install is taken exactly when the store has no head; a store with a head refuses it.
fn install_once(s: &mut MdbxStore<OsDir>) {
    let had_head = s.manifest().is_some();
    let r = s.install_snapshot(install());
    match (had_head, &r) {
        (false, Ok(())) | (true, Err(StoreError::NotEmpty)) => {}
        _ => panic!("install with a head {had_head}: {r:?}"),
    }
}

/// Each branch of `agree` that can catch the head/flat mode panic is reached, in both directions of a
/// mode switch: a memory head reopened on disk, and a disk head reopened in memory and back.
#[test]
fn head_flat_agrees_after_an_install_and_a_mode_switch() {
    for first in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "xone-headflat-fixed-{first}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let open = |disk: bool| {
            let mut s = MdbxStore::open(
                &dir.join("chain.mdbx"),
                OsDir::open(&dir).unwrap(),
                cfg(disk),
            )
            .unwrap();
            xone_sync::chain::resume::resume(&mut s).unwrap();
            s
        };
        let mut s = open(first);
        install_once(&mut s);
        assert!(s.manifest().is_some(), "the install gives the store a head");
        agree(&s, first);
        for d in [!first, first, true] {
            drop(s);
            s = open(d);
            agree(&s, d);
        }
        assert!(s.head_flat().is_err(), "a disk store with a head");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn head_flat_agrees_with_disk_state_over_open_install_reopen(
        first in any::<bool>(),
        ops in proptest::collection::vec(op(), 0..6),
        case in any::<u64>(),
    ) {
        let dir = std::env::temp_dir()
            .join(format!("xone-headflat-{}-{case:x}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // `open` leaves a placeholder state: the restart reconciliation loads the real one
        let open = |disk: bool| {
            let mut s =
                MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(&dir).unwrap(), cfg(disk))?;
            xone_sync::chain::resume::resume(&mut s).map_err(|e| std::io::Error::other(e.to_string()))?;
            Ok::<_, Box<dyn std::error::Error>>(s)
        };
        let mut disk = first;
        let mut s = open(disk).unwrap();
        agree(&s, disk);
        for o in ops {
            match o {
                Op::Reopen(d) => {
                    drop(s);
                    // a reopen in either mode is accepted (none was refused in 400 cases); an
                    // error fails the case with its cause
                    s = open(d).unwrap_or_else(|e| panic!("reopen {disk} -> {d} refused: {e}"));
                    disk = d;
                }
                Op::Install => install_once(&mut s),
            }
            agree(&s, disk);
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
