#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--store-reward`: the Apothem checkpoint of block 1800 (the first one that pays) leaves its
//! reward record in the `Rewards` table; with the flag off nothing is written. One test, so the
//! process-wide flag is not raced.

mod common;

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_db::mdbx::T;
use xone_node::services::core::Core;

/// The flag is process-wide: the tests take turns.
static FLAG: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn import_1800(tag: &str) -> (Core, alloy_primitives::B256) {
    let blocks = vectors(1800);
    let dir = scratch(tag);
    let net = Network::Apothem;
    let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap();
    for b in &blocks[1..] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    (core, blocks[1800].header.hash())
}

#[test]
fn a_paying_block_stores_its_record_only_with_the_flag() {
    let _g = FLAG
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    xone_executor::set_store_reward(false);
    let (off, _) = import_1800("store-reward-off");
    for n in [900, 1800] {
        assert_eq!(off.chain.with_store(|s| s.consensus(T::Rewards, n)), None);
    }
    drop(off);

    xone_executor::set_store_reward(true);
    let (on, hash) = import_1800("store-reward-on");
    xone_executor::set_store_reward(false);
    let row = on
        .chain
        .with_store(|s| s.consensus(T::Rewards, 1800))
        .expect("the paying block has a record");
    assert_eq!(&row[..32], hash.as_slice(), "the row names its block");
    let rec: serde_json::Value = serde_json::from_slice(&row[32..]).unwrap();
    let (signers, rewards) = (rec["signers"].as_object(), rec["rewards"].as_object());
    assert!(signers.is_some_and(|m| !m.is_empty()), "{rec}");
    assert!(rewards.is_some_and(|m| !m.is_empty()), "{rec}");
    // block 900 is below the first payout and no other block pays
    assert_eq!(on.chain.with_store(|s| s.consensus(T::Rewards, 900)), None);
}

fn import_archive(tag: &str) -> Core {
    let dir = scratch(tag);
    let net = Network::Apothem;
    let o = xone_node::services::core::Opts {
        archive: true,
        ..Default::default()
    };
    let core =
        Core::open_opts(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0, o).unwrap();
    for b in &vectors(1800)[1..] {
        let (h, body) = parts(b);
        core.import(h, body, xone_node::services::core::now())
            .unwrap();
    }
    core
}

/// The backfill of an archive imported with the flag off writes the row an import with the flag on
/// writes, byte for byte; a second run keeps it; a node that is not an archive is refused.
#[test]
fn the_backfill_writes_the_row_of_a_flagged_import() {
    let _g = FLAG
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    use xone_node::reward_backfill::run;
    xone_executor::set_store_reward(true);
    let (on, _) = import_1800("backfill-on");
    xone_executor::set_store_reward(false);
    let want = on
        .chain
        .with_store(|s| s.consensus(T::Rewards, 1800))
        .unwrap();

    let off = import_archive("backfill-off");
    let row = |c: &Core| c.chain.with_store(|s| s.consensus(T::Rewards, 1800));
    assert_eq!(row(&off), None);
    let r = run(&off, 1, 1800, false).unwrap();
    assert_eq!((r.written, r.skipped), (1, 0));
    assert_eq!(row(&off), Some(want.clone()));
    let r = run(&off, 1, 1800, false).unwrap();
    assert_eq!((r.written, r.skipped), (0, 1));
    off.chain
        .with_store_mut(|s| s.put_consensus(T::Rewards, 1800, b"x"))
        .unwrap();
    assert_eq!(run(&off, 1, 1800, false).unwrap().written, 0);
    assert_eq!(row(&off), Some(b"x".to_vec()));
    run(&off, 1, 1800, true).unwrap();
    assert_eq!(row(&off), Some(want));

    let (full, _) = import_1800("backfill-full");
    let e = run(&full, 1, 1800, false).unwrap_err();
    assert!(e.contains("archive"), "{e}");
}
