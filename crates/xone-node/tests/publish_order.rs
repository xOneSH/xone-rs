#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! CertiK XDC-26 (`core/blockchain.go:3562`): geth published the log events of a reorg before the canonical
//! indexes had been rewritten, so a subscriber that read the chain on receiving an event saw the old one.
//!
//! The seam is the in-process live hook (`Core::add_hook`, called from `Core::publish`, the one place every
//! subscription hub, the exporter and the hooks are fed from). The hook below reads the chain through the
//! `Core` at the moment of each event, as an RPC call made by a subscriber would, and keeps what it saw.

mod common;

use alloy_primitives::{keccak256, B256};
use common::{parts, scratch, vectors};
use std::sync::{Arc, Mutex, OnceLock};
use xone_chainspec::Network;
use xone_node::{
    hooks::{ChainEvent, LiveHooks},
    services::core::{now, Core},
};

/// What the chain showed at the moment of one event.
#[derive(Debug, PartialEq)]
struct Seen {
    number: u64,
    removed: bool,
    head: (u64, B256),
    tip: u64,
    canonical: Option<B256>,
    tx: Vec<Option<(u64, u32)>>,
    readable: bool,
}

struct Probe {
    core: OnceLock<Arc<Core>>,
    seen: Mutex<Vec<Seen>>,
}

impl LiveHooks for Probe {
    fn on_block(&self, ev: ChainEvent<'_>) {
        let core = self
            .core
            .get()
            .expect("the core is set before the first import");
        let head = core.head();
        let hist = core.hist.read();
        let seen = Seen {
            number: ev.number,
            removed: ev.removed,
            head,
            tip: hist.tip_number(),
            canonical: hist.hash_at(ev.number),
            tx: ev
                .transactions
                .iter()
                .map(|t| hist.tx(keccak256(t)))
                .collect(),
            readable: hist.header_by_hash(ev.hash).is_some() || ev.removed,
        };
        drop(hist);
        self.seen.lock().unwrap().push(seen);
    }
}

#[test]
fn audit_xdc26_an_event_is_published_after_the_chain_shows_what_it_announces() {
    let net = Network::Apothem;
    let dir = scratch("publish-order");
    let core =
        Arc::new(Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap());
    let probe = Arc::new(Probe {
        core: OnceLock::new(),
        seen: Mutex::new(vec![]),
    });
    probe.core.set(core.clone()).ok().expect("set once");
    core.add_hook(probe.clone());

    let blocks = vectors(17);
    let import = |range: std::ops::RangeInclusive<usize>| {
        for b in &blocks[range] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
    };
    import(1..=16);
    let with_tx = (1..=16)
        .filter(|i| !parts(&blocks[*i]).1.transactions.is_empty())
        .count();
    assert!(with_tx >= 1, "the vectors carry a sign transaction at 15");

    // the canonical blocks: at the event the head, the history, the hash index and the transaction index
    // all show the block
    {
        let seen = probe.seen.lock().unwrap();
        assert_eq!(seen.len(), 16);
        for (i, s) in seen.iter().enumerate() {
            let n = u64::try_from(i + 1).unwrap();
            let b = &blocks[i + 1];
            let (_, body) = parts(b);
            assert_eq!((s.number, s.removed), (n, false));
            assert_eq!(s.head, (n, b.header.hash()), "head at event {n}");
            assert_eq!(s.tip, n, "history tip at event {n}");
            assert_eq!(
                s.canonical,
                Some(b.header.hash()),
                "hash index at event {n}"
            );
            assert!(s.readable, "header by hash at event {n}");
            let want: Vec<_> = (0..body.transactions.len())
                .map(|k| Some((n, u32::try_from(k).unwrap())))
                .collect();
            assert_eq!(s.tx, want, "transaction index at event {n}");
        }
    }
    probe.seen.lock().unwrap().clear();

    // a reorg: the blocks above 10 come off. At the removal event of each, the chain is already at 10:
    // no head, hash or transaction row of the removed branch is left
    let dropped = core.unwind_to(10).unwrap();
    assert_eq!(dropped.len(), 6);
    {
        let seen = probe.seen.lock().unwrap();
        assert_eq!(seen.len(), 6);
        for s in seen.iter() {
            assert!(s.removed);
            assert_eq!(s.head.0, 10, "head at the removal of {}", s.number);
            assert_eq!(s.tip, 10, "history tip at the removal of {}", s.number);
            assert_eq!(
                s.canonical, None,
                "hash index at the removal of {}",
                s.number
            );
            assert!(
                s.tx.iter().all(Option::is_none),
                "transaction rows at the removal of {}: {:?}",
                s.number,
                s.tx
            );
        }
        let numbers: Vec<_> = seen.iter().map(|s| s.number).collect();
        assert_eq!(numbers, [11, 12, 13, 14, 15, 16]);
    }
    probe.seen.lock().unwrap().clear();

    // the branch back: its events show the new canonical chain again
    import(11..=16);
    let seen = probe.seen.lock().unwrap();
    assert_eq!(seen.len(), 6);
    for s in seen.iter() {
        let b = &blocks[usize::try_from(s.number).unwrap()];
        assert_eq!(s.head, (s.number, b.header.hash()));
        assert_eq!(s.canonical, Some(b.header.hash()));
    }
}

/// a block is committed and published before its checkpoint, prune and freeze
/// steps; a failure there is logged and retried, not returned, or a producer would never send
/// its own stored block.
#[test]
fn a_failed_checkpoint_after_the_commit_does_not_fail_the_import() {
    let net = Network::Apothem;
    let dir = scratch("ckpt-after-commit");
    let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
    core.set_trie_flush_interval(2).unwrap();
    // a directory where the checkpoint writer creates its temporary file: every save fails
    std::fs::create_dir_all(core.dir.join("state").join("ckpt.tmp")).unwrap();
    let blocks = vectors(7);
    for b in &blocks[1..=6] {
        let (h, body) = parts(b);
        let n = h.number;
        core.import(h, body, now())
            .unwrap_or_else(|e| panic!("block {n}: {e}"));
    }
    assert_eq!(core.head(), (6, blocks[6].header.hash()));
}
