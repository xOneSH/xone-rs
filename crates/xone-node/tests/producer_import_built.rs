#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The producer commits its own sealed block with the outcome it built (`Core::import_built`), not a second
//! execution. Both paths must store the same head, receipts and state; an outcome that is not the
//! one of the block falls back to the execution.

mod common;

use alloy_primitives::{Address, U256};
use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome};
use xone_node::services::core::{now, Core, Dyn};
use xone_primitives::Header;
use xone_state::Account;
use xone_sync::chain::ChainRead;

/// What the producer's `execute_body` builds for `h` on the tip of `core`.
fn build(core: &Core, h: &Header, body: &Body) -> BlockOutcome {
    let spec = Network::Apothem.spec();
    let author = xone_evm::fees::block_author(&spec, h).unwrap();
    let parent = core.hist.read().tip().header.clone();
    let mut out = None;
    core.chain
        .reader()
        .with_state(parent.hash(), &mut |s| {
            let hist = core.hist.read();
            out = Some(execute_unsealed(
                &spec,
                &Dyn(s),
                h,
                author,
                body,
                &parent,
                &*hist,
            ));
        })
        .unwrap();
    out.unwrap().unwrap()
}

fn open(name: &str) -> (Core, std::path::PathBuf) {
    let net = Network::Apothem;
    let dir = scratch(name);
    let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
    (core, dir)
}

fn account(core: &Core, a: Address) -> Option<Account> {
    let head = core.head().1;
    let mut r = None;
    core.chain
        .reader()
        .with_state(head, &mut |s| r = s.account(a))
        .unwrap();
    r
}

/// Blocks 1..=46: transfers and the sign transactions of blocks 15, 30 and 45 (special txs).
#[test]
fn a_built_block_stores_what_its_execution_stores() {
    let blocks = vectors(46);
    let (built, d1) = open("import-built");
    let (exec, d2) = open("import-exec");
    let mut touched = vec![];
    for b in &blocks[1..] {
        let (h, body) = parts(b);
        let out = build(&built, &h, &body);
        let author = xone_evm::fees::block_author(&Network::Apothem.spec(), &h).unwrap();
        touched.extend(out.diff.accounts.keys().copied());
        built
            .import_built(h.clone(), body.clone(), author, out, now())
            .unwrap();
        exec.import(h.clone(), body, now()).unwrap();
        assert_eq!(built.head(), exec.head(), "block {}", h.number);
        assert_eq!(
            built.receipts(h.number, h.hash()),
            exec.receipts(h.number, h.hash()),
            "receipts of block {}",
            h.number
        );
    }
    assert_eq!(built.head().0, 46);
    for a in touched {
        assert_eq!(account(&built, a), account(&exec, a), "account {a}");
    }
    drop((built, exec));
    let _ = std::fs::remove_dir_all(d1);
    let _ = std::fs::remove_dir_all(d2);
}

/// The bound outcome is committed as built (no second execution); one built for another author or with a
/// root the header does not carry is executed instead.
#[test]
fn only_a_bound_outcome_skips_the_execution() {
    let blocks = vectors(3);
    let (core, dir) = open("import-built-bound");
    let marker = Address::repeat_byte(0xab);
    let spec = Network::Apothem.spec();
    let tamper = |out: &mut BlockOutcome| {
        out.diff.accounts.insert(
            marker,
            Some(Account {
                balance: U256::from(7).into(),
                ..Default::default()
            }),
        );
    };
    // block 1: a wrong author, block 2: a wrong state root; both executed, so the marker is not stored
    for (i, b) in blocks[1..=2].iter().enumerate() {
        let (h, body) = parts(b);
        let mut out = build(&core, &h, &body);
        tamper(&mut out);
        let mut author = xone_evm::fees::block_author(&spec, &h).unwrap();
        if i == 0 {
            author = Address::ZERO;
        } else {
            out.state_root = Default::default();
        }
        core.import_built(h, body, author, out, now()).unwrap();
        assert_eq!(account(&core, marker), None, "block {}", i + 1);
    }
    // block 3: bound, so the outcome itself is committed
    let (h, body) = parts(&blocks[3]);
    let mut out = build(&core, &h, &body);
    tamper(&mut out);
    let author = xone_evm::fees::block_author(&spec, &h).unwrap();
    core.import_built(h, body, author, out, now()).unwrap();
    assert_eq!(core.head().0, 3);
    assert!(account(&core, marker).is_some(), "not executed again");
    drop(core);
    let _ = std::fs::remove_dir_all(dir);
}
