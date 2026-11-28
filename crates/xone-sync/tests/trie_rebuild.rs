#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! GAP-1209: the trie rows built on several threads are the rows of the serial rebuild, byte for
//! byte, and the root is the state root.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use alloy_primitives::{Bytes, B256};
use xone_db::mdbx::{Env, T};
use xone_snap::{
    client::{sync, Backend, Config},
    server::{Limits, Server, Snapshot},
    testkit::{flat_state, Loopback},
};
use xone_state::{trie::flat_root, MemFlat};
use xone_sync::mdbx::{
    diskflat::DiskFlat,
    snapstate::SnapState,
    trierows::{rebuild_cancellable, rebuild_parallel, set_chunk_slots, TRIEROOT_KEY},
};

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xone-trierebuild-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn env(d: &std::path::Path) -> Arc<Env> {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Arc::new(Env::open(d, &names).unwrap())
}

fn server(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>) -> Server {
    Server::new(Snapshot::from_flat(flat, codes.clone()), Limits::default())
}

fn rows(env: &Env) -> Vec<(Vec<u8>, Vec<u8>)> {
    env.read().unwrap().range(T::TrieNodes, &[], None).unwrap()
}

fn downloaded(tag: &str, accounts: usize) -> (Arc<Env>, B256, PathBuf) {
    let (flat, codes) = flat_state(accounts);
    let want = flat_root(&flat);
    let d = dir(tag);
    let env = env(&d);
    let mut st = SnapState::open(env.clone(), want).unwrap();
    let cfg = Config {
        request_bytes: 64 * 1024,
        ..Config::default()
    };
    sync(&mut st, &mut Loopback::new(server(&flat, &codes)), &cfg).unwrap();
    assert_eq!(st.progress().verified, Some(want));
    (env, want, d)
}

#[test]
fn parallel_rows_equal_the_serial_rows_and_the_root_is_the_state_root() {
    let (env, want, d) = downloaded("same", 4_000);
    let flat = DiskFlat::with_caps(env.clone(), 1_000, 1_000);
    let serial = rebuild_cancellable(&env, &flat, want, None).unwrap();
    assert_eq!(serial, want);
    let serial_rows = rows(&env);
    assert!(serial_rows.len() > 4_000, "{} rows", serial_rows.len());

    for workers in [1, 3, 8] {
        if workers == 8 {
            use alloy_rlp::Decodable;
            // GAP-1220: stored storage roots that are not those of the slots: the account trie is
            // built again from the computed ones, to the same rows
            let tx = env.write().unwrap();
            for (k, v) in tx.range_limit(T::HashedAccounts, &[], None, 50).unwrap() {
                let mut a = xone_state::Account::decode(&mut v.as_slice()).unwrap();
                a.storage_root = B256::repeat_byte(0x77);
                tx.put(T::HashedAccounts, &k, &a.rlp()).unwrap();
            }
            tx.commit().unwrap();
        }
        let got = rebuild_parallel(&env, workers).unwrap();
        assert_eq!(got, want, "{workers} workers");
        assert_eq!(rows(&env), serial_rows, "{workers} workers: the same rows");
        // no marker: the caller writes it after it checked the root
        assert!(env
            .read()
            .unwrap()
            .get(T::Meta, TRIEROOT_KEY)
            .unwrap()
            .is_none());
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// An account with more slots than a chunk is written and pruned as it goes, on a worker.
#[test]
fn a_large_account_is_built_in_chunks_to_the_same_rows() {
    let (env, want, d) = downloaded("chunks", 1_500);
    set_chunk_slots(400); // account 0 has 3,000 slots
    let flat = DiskFlat::with_caps(env.clone(), 1_000, 1_000);
    assert_eq!(rebuild_cancellable(&env, &flat, want, None).unwrap(), want);
    let serial_rows = rows(&env);
    assert_eq!(rebuild_parallel(&env, 4).unwrap(), want);
    let parallel_rows = rows(&env);
    set_chunk_slots(0);
    assert_eq!(parallel_rows, serial_rows);
    let _ = std::fs::remove_dir_all(&d);
}

/// A state whose slots were changed after the rows were built does not give the root.
#[test]
fn a_wrong_state_gives_another_root() {
    let (env, want, d) = downloaded("wrong", 1_000);
    {
        let tx = env.write().unwrap();
        let (k, v) = tx
            .range_limit(T::HashedStorages, &[], None, 1)
            .unwrap()
            .pop()
            .unwrap();
        let mut v = v;
        let last = v.len() - 1;
        v[last] ^= 1;
        tx.put(T::HashedStorages, &k, &v).unwrap();
        tx.commit().unwrap();
    }
    assert_ne!(rebuild_parallel(&env, 3).unwrap(), want);
    let _ = std::fs::remove_dir_all(&d);
}

/// `cargo test --release -p xone-sync --test trie_rebuild -- --ignored --nocapture`: serial and
/// parallel rebuild over a synthetic state of 300,000 accounts, one in ten with storage.
#[test]
#[ignore = "benchmark"]
fn bench_serial_against_parallel() {
    use alloy_primitives::{keccak256, U256};
    use xone_state::Account;
    let acc: usize = 300_000;
    let d = dir("bench");
    let env = env(&d);
    let t = std::time::Instant::now();
    let mut slots_total = 0usize;
    {
        let mut hs: Vec<B256> = (0..acc).map(|i| keccak256(format!("a{i}"))).collect();
        hs.sort();
        let tx = env.write().unwrap();
        for (i, ha) in hs.iter().enumerate() {
            let mut a = Account {
                nonce: 1,
                ..Account::default()
            };
            let n = if i % 10 == 0 {
                if i % 5000 == 0 {
                    20_000
                } else {
                    60
                }
            } else {
                0
            };
            let mut slots: Vec<B256> = (0..n).map(|s| keccak256(format!("s{i}-{s}"))).collect();
            slots.sort();
            for (j, s) in slots.iter().enumerate() {
                let key = [ha.as_slice(), s.as_slice()].concat();
                tx.put(
                    T::HashedStorages,
                    &key,
                    &U256::from(j + 1).to_be_bytes::<32>(),
                )
                .unwrap();
            }
            slots_total += n;
            if n > 0 {
                // a non-empty marker; the rebuild recomputes the real root
                a.storage_root = keccak256(b"x");
            }
            tx.put(T::HashedAccounts, ha.as_slice(), &a.rlp()).unwrap();
        }
        tx.commit().unwrap();
    }
    println!(
        "setup {} s: {acc} accounts, {slots_total} slots",
        t.elapsed().as_secs()
    );
    let flat = DiskFlat::with_caps(env.clone(), 1_000, 1_000);
    let t = std::time::Instant::now();
    let serial = rebuild_cancellable(&env, &flat, B256::repeat_byte(1), None).unwrap();
    let ts = t.elapsed();
    let n_serial = rows(&env).len();
    for w in [4usize, 8, 11] {
        let t = std::time::Instant::now();
        let par = rebuild_parallel(&env, w).unwrap();
        println!(
            "parallel x{w}: {:?} (serial {ts:?}), {n_serial} rows",
            t.elapsed()
        );
        assert_eq!(par, serial);
    }
    let _ = std::fs::remove_dir_all(&d);
}
