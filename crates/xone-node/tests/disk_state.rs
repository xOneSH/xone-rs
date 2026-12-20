#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--state.disk` (part 1): a node on the disk flat state imports the committed Apothem
//! vector blocks, restarts from a checkpoint that carries no state rows, and reopens the durable
//! head without EVM replay of the blocks above it. A datadir of the memory state opens on the disk state too.

mod common;

use std::{path::Path, sync::Arc};

use alloy_primitives::{keccak256, Address, B256};
use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::{
    core::{now, Core, CoreError, Opts},
    rpc::RpcState,
};
use xone_rpc::api::StateApi;

const N: usize = 12;

fn open(dir: &Path, every: u64, disk: bool) -> Result<Core, CoreError> {
    let net = Network::Apothem;
    Core::open_full(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        every,
        false,
        false,
        disk,
    )
}

#[test]
fn disk_state_follows_and_restarts() {
    let dir = scratch("diskstate");
    let blocks = vectors(N + 1);
    let want = blocks[N].header.hash();
    {
        let core = open(&dir, 5, true).unwrap();
        for b in &blocks[1..=N] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
        assert_eq!(core.head(), (N as u64, want));
        assert_eq!(
            core.chain.with_store(|s| s.state_root()),
            blocks[N].header.state_root
        );
        // some reads went through the tables
        assert!(core.chain.with_store(|s| s.disk_stats()).is_some());
    }
    // the checkpoint of block 10 holds no state rows
    let ck = xone_node::services::store::load_ckpt(&dir.join("xone"), 10, |_| true).unwrap();
    assert_eq!(ck.number, 10);
    assert!(ck.haccounts.is_empty() && ck.hstorage.is_empty() && ck.accounts.is_empty());

    // restart on the disk state: the head is intact, so 11 and 12 are not re-executed
    let core = open(&dir, 5, true).unwrap();
    assert_eq!(core.head(), (N as u64, want));
    assert_eq!(core.evm_replayed, 0);
    let (h, body) = parts(&blocks[N + 1]);
    core.import(h, body, now()).unwrap();
    assert_eq!(core.head().0, N as u64 + 1);
    drop(core);

    // the same datadir without the flag is refused with the reason (its checkpoints have no rows)
    let e = open(&dir, 5, false).err().unwrap();
    assert!(e.to_string().contains("--state.disk"), "{e}");
    // and on disk again
    let core = open(&dir, 5, true).unwrap();
    assert_eq!(core.head().0, N as u64 + 1);
    assert_eq!(
        core.chain.with_store(|s| s.state_root()),
        blocks[N + 1].header.state_root
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `eth_getProof` on `--state.disk` serves every block of the state window, not only the
/// head. The proof of a block below the head hashes to that block's state root and proves what the
/// state read at that block holds. The net2040 blocks change balances and the 0x88 storage.
#[test]
fn disk_state_proves_every_block_of_the_window() {
    const HEAD: usize = 60;
    let dir = scratch("diskproof");
    let blocks = common::vectors_of("net2040-0-899.jsonl.gz", HEAD);
    let net = Network::Net2040;
    let core = Arc::new(
        Core::open_opts(
            net.spec(),
            &net.genesis().unwrap(),
            &dir.join("xone"),
            50,
            Opts {
                disk_state: true,
                ..Opts::default()
            },
        )
        .unwrap(),
    );
    let rpc = RpcState::new(core.clone());
    for b in &blocks[1..=HEAD] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    // a few funded accounts and the block signers, whose balances move
    let mut addrs: Vec<Address> = net
        .genesis()
        .unwrap()
        .alloc
        .keys()
        .copied()
        .take(5)
        .collect();
    let mut signers: Vec<Address> = blocks.iter().map(|b| b.header.coinbase).collect();
    signers.sort();
    signers.dedup();
    addrs.extend(signers.into_iter().take(5));
    let slot = B256::with_last_byte(1);
    let mut roots = std::collections::BTreeSet::new();
    for n in [HEAD, HEAD - 1, HEAD - 25, 20, 10, 1, 0] {
        let b = &blocks[n];
        roots.insert(b.header.state_root);
        for a in addrs.iter().chain([&Address::with_last_byte(0x88)]) {
            let p = rpc
                .get_proof(b.header.hash(), *a, &[slot], &Default::default())
                .unwrap();
            assert_eq!(
                keccak256(&p.account_proof[0]),
                b.header.state_root,
                "the account proof root of {a} at {n}"
            );
            let (mut acc, mut val) = (None, None);
            rpc.state(b.header.hash(), &mut |s| {
                acc = s.account(*a);
                val = Some(s.storage(*a, slot));
            })
            .unwrap();
            // the flat rows do not keep the storage root; the proof's leaf does
            let key = |x: &Option<xone_state::Account>| {
                x.as_ref()
                    .map(|x| (x.nonce, x.balance.clone(), x.code_hash))
            };
            assert_eq!(key(&p.account), key(&acc), "the proved account {a} at {n}");
            assert_eq!(Some(p.storage[0].1), val, "the proved slot of {a} at {n}");
        }
    }
    assert!(
        roots.len() > 3,
        "the blocks share a state root: the undo did no work"
    );
    // a block that is not canonical or not known has no state
    assert!(rpc
        .get_proof(
            B256::repeat_byte(7),
            Address::ZERO,
            &[],
            &Default::default()
        )
        .is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_memory_datadir_opens_on_the_disk_state() {
    let dir = scratch("diskstate-from-mem");
    let blocks = vectors(N);
    {
        let core = open(&dir, 5, false).unwrap();
        for b in &blocks[1..=N] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
    }
    // the checkpoints carry rows; the disk state ignores them and reopens the durable head
    let core = open(&dir, 5, true).unwrap();
    assert_eq!(core.head(), (N as u64, blocks[N].header.hash()));
    assert_eq!(core.evm_replayed, 0);
    assert_eq!(
        core.chain.with_store(|s| s.state_root()),
        blocks[N].header.state_root
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// the parallel parent prewarm changes no state root. The same blocks on the disk state,
/// once on the serial path and once with every cold key warmed on threads, give the header's
/// root after every block.
#[test]
fn the_parallel_prewarm_gives_the_serial_state_roots() {
    let blocks = vectors(N + 1);
    let mut roots = vec![];
    for (tag, prewarm, min) in [("serial", false, 64), ("prewarm", true, 0)] {
        xone_executor::set_prewarm(prewarm);
        xone_sync::mdbx::diskflat::set_warm_min(min);
        let dir = scratch(&format!("diskstate-{tag}"));
        let core = open(&dir, 5, true).unwrap();
        let mut got = vec![];
        for b in &blocks[1..=N] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
            let root = core.chain.with_store(|s| s.state_root());
            assert_eq!(root, b.header.state_root, "{tag} block {}", b.header.number);
            got.push(root);
        }
        roots.push(got);
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }
    xone_executor::set_prewarm(true);
    xone_sync::mdbx::diskflat::set_warm_min(64);
    assert_eq!(roots[0], roots[1]);
}

/// the blocks above the checkpoint that a disk-state reopen rebuilds from the store keep
/// their sign transactions. A V1 reward counts them; a tail without them paid the whole epoch less
/// the signatures of those blocks (mainnet block 50,797,800).
#[test]
fn a_reopened_tail_keeps_its_sign_transactions() {
    use xone_consensus::chain::BlockReader;
    const TOP: usize = 40;
    let dir = scratch("diskstate-signs");
    let blocks = vectors(TOP + 1);
    let signs = |core: &Core| {
        let h = core.hist.read();
        (1..=TOP as u64)
            .map(|n| {
                let hash = h.header_at(n).unwrap().hash();
                h.sign_txs(hash, n).unwrap()
            })
            .collect::<Vec<_>>()
    };
    let before = {
        let core = open(&dir, 30, true).unwrap();
        for b in &blocks[1..=TOP] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
        signs(&core)
    };
    // the vectors carry sign transactions above the checkpoint of block 30
    assert!(before[31 - 1..].iter().any(|s| !s.is_empty()));
    let core = open(&dir, 30, true).unwrap();
    assert_eq!(core.evm_replayed, 0, "the reopen must take the head path");
    assert_eq!(signs(&core), before);
    drop(core);
    // a checkpoint that lost the sign transactions (written by a build that dropped them) is not
    // the source of the window's: the stored bodies are
    let xone = dir.join("xone");
    let mut ck = xone_node::services::store::load_ckpt(&xone, 30, |_| true).unwrap();
    assert_eq!(ck.number, 30);
    ck.signs.clear();
    xone_node::services::store::save_ckpt(&xone, &ck).unwrap();
    let core = open(&dir, 30, true).unwrap();
    assert_eq!(signs(&core), before);
}
