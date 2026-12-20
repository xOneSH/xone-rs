#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! `--exec.parallel` on `--exec.backend evm2`. The speculative path runs each transaction
//! on evm2 (the fee recipient's credit held back and paid in block order), with the serial loop's
//! per-transaction fallback to revm, and gives the block the serial revm loop gives. The engine
//! and the parallel switch are process-wide, so this file holds one test.

use alloy_primitives::{Address, U256};
use xone_consensus::verify::Body;
use xone_evm::api::Engine;
use xone_executor::{
    evm2_counts, execute_unsealed, set_exec_backend, set_parallel_execution,
    speculative_parallel_blocks, BlockOutcome,
};
use xone_primitives::{Header, WideBalance};

mod evm2_signed;
mod support;
use evm2_signed::{address_of, holder, key, transfer};
use support::World;

/// Block 12,500,000 of Ethereum mainnet rules (Berlin, before London): every fee goes to the author.
fn run(spec: &xone_chainspec::ChainSpec, w: &World, body: &Body, author: Address) -> BlockOutcome {
    let parent = Header {
        number: 12_499_999,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number: 12_500_000,
        gas_limit: 30_000_000,
        timestamp: 1,
        coinbase: author,
        ..Header::default()
    };
    execute_unsealed(spec, w, &header, author, body, &parent, w).unwrap()
}

fn same(a: &BlockOutcome, b: &BlockOutcome) {
    assert_eq!(a.state_root, b.state_root);
    assert_eq!(a.receipt_root, b.receipt_root);
    assert_eq!(a.gas_used, b.gas_used);
    assert_eq!(a.diff, b.diff);
    assert_eq!(a.receipt_encodings, b.receipt_encodings);
}

#[test]
fn the_parallel_path_speculates_on_evm2_and_the_block_equals_serial_revm() {
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let id = spec.chain_id;
    let mut w = World::default();
    // eight senders, eight recipients: no transaction reads another's writes, and every one pays
    // its fee to the author, which a speculation that credited it would conflict on
    let mut txs = vec![];
    for i in 1..=8u8 {
        let k = key(i);
        w.accounts.insert(
            address_of(&k),
            holder(WideBalance::from(U256::from(10u128.pow(18)))),
        );
        txs.push(transfer(
            &k,
            0,
            Address::repeat_byte(0x40 + i),
            U256::from(u64::from(i) * 1000),
            id,
        ));
    }
    let body = Body {
        transactions: txs,
        uncles: vec![],
        withdrawals: None,
    };
    let author = Address::repeat_byte(0x55);

    set_parallel_execution(false);
    set_exec_backend(Engine::Revm).unwrap();
    let serial_revm = run(&spec, &w, &body, author);
    assert!(serial_revm.receipts.iter().all(|r| r.success));

    let before = (evm2_counts(), speculative_parallel_blocks());
    set_exec_backend(Engine::Evm2).unwrap();
    set_parallel_execution(true);
    let parallel_evm2 = run(&spec, &w, &body, author);
    set_parallel_execution(false);
    let after = (evm2_counts(), speculative_parallel_blocks());
    let serial_evm2 = run(&spec, &w, &body, author);
    set_exec_backend(Engine::Revm).unwrap();

    same(&serial_revm, &parallel_evm2);
    same(&serial_revm, &serial_evm2);
    // the author got every fee, paid in block order
    assert_eq!(
        parallel_evm2.diff.accounts[&author]
            .as_ref()
            .unwrap()
            .balance,
        WideBalance::from(U256::from(8 * 21_000u64))
    );
    assert_eq!(
        after.1 - before.1,
        1,
        "the block ran on the speculative path, within the retry budget"
    );
    assert_eq!(
        after.0.evm2 - before.0.evm2,
        8,
        "each transaction was speculated once, on evm2: {}",
        after.0
    );
    assert_eq!(after.0.revm, before.0.revm, "{}", after.0);
    assert_eq!(after.0.diverged, before.0.diverged, "{}", after.0);
}
