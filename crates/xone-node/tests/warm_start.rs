#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--state.warm-start`: a steady close on the disk state writes the hot keys of the
//! disk-state caches with the head; the next open fills the caches from them before the import
//! runs. A damaged or stale file is ignored and the node still follows the chain; without the flag
//! no file is written. Values always come from the tables, so the state root never moves.

mod common;

use std::{path::Path, sync::atomic::Ordering};

use alloy_primitives::{keccak256, Bytes};
use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::{
    observe::metrics::{WARM_START_CODES, WARM_START_IGNORED, WARM_START_KEYS, WARM_START_TRIES},
    services::core::{now, Core, Opts},
    warm_keys,
};

/// The warm-start gauges are process-wide, so the tests in this file take turns.
fn turn() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

const N: usize = 12;

fn open(dir: &Path, warm_start: bool) -> Core {
    open_trie(dir, warm_start, 0)
}

fn open_trie(dir: &Path, warm_start: bool, trie_cache_mb: u32) -> Core {
    let net = Network::Apothem;
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        dir,
        5,
        Opts {
            disk_state: true,
            warm_start,
            trie_cache_mb,
            ..Opts::default()
        },
    )
    .unwrap()
}

#[test]
fn hot_keys_survive_a_clean_restart_and_a_bad_file_is_ignored() {
    let _turn = turn();
    let root = scratch("warmstart");
    let dir = root.join("xone");
    let file = dir.join(warm_keys::FILE_NAME);
    let blocks = vectors(N + 3);
    let code = Bytes::from_static(&[0x60, 0x00, 0x56, 0x5b, 0x00]);
    let code_hash = keccak256(&code);
    {
        let core = open(&dir, true);
        for b in &blocks[1..=N] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
        // a code hash the cache holds, with the bytes in the store, so the next open can analyse it
        core.hist.read().code_cache.analyse(code_hash, code.clone());
        core.chain
            .with_store_mut(|s| s.put_codes([(code_hash, code)]))
            .unwrap();
    }
    // the close wrote the keys at the head, and nothing but keys
    let k = warm_keys::HotKeys::decode(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        (k.head_number, k.head_hash),
        (N as u64, blocks[N].header.hash())
    );
    assert!(!k.accounts.is_empty(), "the import read accounts");
    assert!(
        k.codes.contains(&code_hash),
        "the code cache hash was not written"
    );
    // the trie cache is off in this open, so no storage trie is kept across the close
    assert!(k.tries.is_empty());

    // reopen: the caches are filled from the file before the import, and the chain goes on
    let ignored = WARM_START_IGNORED.load(Ordering::Relaxed);
    {
        let core = open(&dir, true);
        let filled = WARM_START_KEYS.load(Ordering::Relaxed);
        let codes = WARM_START_CODES.load(Ordering::Relaxed);
        assert!(filled > 0, "no key was read into the caches");
        assert!(filled as usize <= k.len());
        assert!(codes >= 1);
        // The keys gauge is account and slot keys. Folding codes back into it would exceed that.
        assert_eq!(filled, (k.accounts.len() + k.slots.len()) as u64);
        assert!(core.hist.read().code_cache.get(&code_hash).is_some());
        assert_eq!(
            core.chain.with_store(|s| s.state_root()),
            blocks[N].header.state_root
        );
        let (h, body) = parts(&blocks[N + 1]);
        core.import(h, body, now()).unwrap();
        assert_eq!(core.head().0, N as u64 + 1);
    }
    assert_eq!(WARM_START_IGNORED.load(Ordering::Relaxed), ignored);

    // a damaged file: ignored, counted, and the node still imports
    let mut b = std::fs::read(&file).unwrap();
    let at = b.len() / 2;
    b[at] ^= 0xff;
    std::fs::write(&file, &b).unwrap();
    {
        let core = open(&dir, true);
        assert_eq!(WARM_START_IGNORED.load(Ordering::Relaxed), ignored + 1);
        let (h, body) = parts(&blocks[N + 2]);
        core.import(h, body, now()).unwrap();
        assert_eq!(
            core.chain.with_store(|s| s.state_root()),
            blocks[N + 2].header.state_root
        );
    }
    // the steady close replaced it with a good file at the new head
    let k = warm_keys::HotKeys::decode(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(k.head_number, N as u64 + 2);

    // a file of another head (an older copy) is ignored as stale
    let mut old = k.clone();
    old.head_hash = blocks[N].header.hash();
    warm_keys::write(&dir, &old).unwrap();
    {
        let _core = open(&dir, true);
        assert_eq!(WARM_START_IGNORED.load(Ordering::Relaxed), ignored + 2);
    }

    // without the flag no file is written
    std::fs::remove_file(&file).unwrap();
    drop(open(&dir, false));
    assert!(!file.exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// A restart with the trie cache on reloads a kept storage trie and leaves the state root.
#[test]
fn kept_tries_survive_a_clean_restart() {
    let _turn = turn();
    let root = scratch("warmstart-trie");
    let dir = root.join("xone");
    let file = dir.join(warm_keys::FILE_NAME);
    let blocks = vectors(40);
    let head = 40;
    {
        let core = open_trie(&dir, true, 8);
        for b in &blocks[1..=head] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
        let kept = core.chain.with_store(|s| s.trie_cache_stats());
        assert!(
            kept.tries >= 1,
            "the import kept no storage trie ({kept:?})"
        );
        assert_eq!(
            core.chain.with_store(|s| s.state_root()),
            blocks[head].header.state_root
        );
    }
    let k = warm_keys::HotKeys::decode(&std::fs::read(&file).unwrap()).unwrap();
    assert!(!k.tries.is_empty(), "the close wrote no kept trie");
    {
        let core = open_trie(&dir, true, 8);
        assert!(WARM_START_TRIES.load(Ordering::Relaxed) >= 1);
        assert_eq!(
            core.chain.with_store(|s| s.state_root()),
            blocks[head].header.state_root
        );
        assert!(core.chain.with_store(|s| s.trie_cache_stats()).tries >= 1);
    }
    let _ = std::fs::remove_dir_all(&root);
}
