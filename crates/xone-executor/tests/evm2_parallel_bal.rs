#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! The BAL-scheduled Amsterdam path of `--exec.parallel` on `--exec.backend evm2`. Each
//! transaction runs on evm2 on the state the verified list gives it, and the block equals the
//! serial revm loop's (diff, receipts, gas, list hash). The engine and the parallel switch are
//! process-wide, so this file holds one test.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_consensus::verify::Body;
use xone_evm::api::Engine;
use xone_executor::{
    bal_parallel_blocks, evm2_counts, execute_simulated, offer_hint, set_exec_backend,
    set_parallel_execution, tx::Tx, BlockOutcome, SimFlags,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

/// `PUSH1 0 SLOAD PUSH1 1 ADD PUSH1 0 SSTORE`, then [`HASH`]: a shared counter in slot 0 (each
/// call reads the one before it) before the hash chain.
const COUNTER_THEN_HASH: &[u8] = &[
    0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, // the counter
    0x33, 0x60, 0x00, 0x52, 0x61, 0x08, 0x00, 0x5b, 0x60, 0x20, 0x60, 0x00, 0x20, 0x60, 0x00, 0x52,
    0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x10, 0x57, 0x00,
];
/// `CALLER PUSH1 0 MSTORE PUSH2 2048 (JUMPDEST PUSH1 0x20 PUSH1 0 KECCAK256 PUSH1 0 MSTORE
/// PUSH1 1 SWAP1 SUB DUP1 PUSH1 7 JUMPI) STOP`: a hash chain of 2,048 rounds seeded by the
/// caller, so the block is heavy enough for the list path (100,000 gas a transaction on average).
const HASH: &[u8] = &[
    0x33, 0x60, 0x00, 0x52, 0x61, 0x08, 0x00, 0x5b, 0x60, 0x20, 0x60, 0x00, 0x20, 0x60, 0x00, 0x52,
    0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x07, 0x57, 0x00,
];

fn who(i: usize) -> Address {
    Address::from_word(B256::from(U256::from(0x1000 + i)))
}

fn install(w: &mut World, at: Address, code: &'static [u8]) {
    let code = Bytes::from_static(code);
    let h = keccak256(&code);
    w.codes.insert(h, code);
    w.accounts.insert(
        at,
        Account {
            nonce: 1,
            code_hash: h,
            ..Account::default()
        },
    );
}

fn run(
    spec: &xone_chainspec::ChainSpec,
    w: &World,
    header: &Header,
    parent: &Header,
    body: &Body,
    senders: &[Address],
    parallel: bool,
) -> BlockOutcome {
    set_parallel_execution(parallel);
    let out = execute_simulated(
        spec,
        w,
        header,
        header.coinbase,
        body,
        senders,
        parent,
        w,
        SimFlags::default(),
    );
    set_parallel_execution(false);
    out.expect("block runs")
}

fn same(a: &BlockOutcome, b: &BlockOutcome) {
    assert_eq!(a.diff, b.diff);
    assert_eq!(a.receipt_encodings, b.receipt_encodings);
    assert_eq!(a.gas_used, b.gas_used);
    assert_eq!(a.gas_dims, b.gas_dims);
    assert_eq!(a.bal_hash, b.bal_hash);
}

#[test]
fn the_list_path_runs_on_evm2_and_the_block_equals_serial_revm() {
    let mut spec = xone_chainspec::EthereumNetwork::Sepolia
        .spec()
        .expect("sepolia spec");
    spec.amsterdam = xone_chainspec::ForkBlock::At(0);
    let (counter, hash) = (Address::repeat_byte(0xc7), Address::repeat_byte(0xc8));
    let mut w = World {
        parallel_view: true,
        ..World::default()
    };
    install(&mut w, counter, COUNTER_THEN_HASH);
    install(&mut w, hash, HASH);
    w.slots.insert((counter, B256::ZERO), U256::from(5u64));
    let n = 8;
    let txs: Vec<Tx> = (0..n)
        .map(|i| {
            w.accounts.insert(
                who(i),
                Account {
                    balance: WideBalance::from(U256::from(10u128.pow(21))),
                    ..Account::default()
                },
            );
            Tx {
                ty: 2,
                chain_id: Some(spec.chain_id),
                nonce: 0,
                gas_price: U256::from(2_000_000_000u64),
                priority_fee: Some(U256::from(1)),
                gas: 300_000,
                // the even ones share the counter (each reads the one before it), the odd ones
                // hash on their own
                to: Some(if i % 2 == 0 { counter } else { hash }),
                value: U256::ZERO,
                data: Bytes::new(),
                access_list: vec![],
                from: who(i),
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            }
        })
        .collect();
    let parent = Header {
        number: 6_000_000,
        timestamp: 1_677_557_088 + 86_400 - 12,
        gas_limit: 30_000_000,
        gas_used: 15_000_000,
        base_fee: Some(U256::from(1_000_000_000u64)),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let mut header = Header {
        number: parent.number + 1,
        parent_hash: parent.hash(),
        timestamp: parent.timestamp + 12,
        gas_limit: 30_000_000,
        base_fee: parent.base_fee,
        coinbase: Address::repeat_byte(0xcb),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let body = Body {
        transactions: txs.iter().map(Tx::unsigned_raw).collect(),
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    let senders: Vec<Address> = txs.iter().map(|t| t.from).collect();

    set_exec_backend(Engine::Revm).unwrap();
    let serial = run(&spec, &w, &header, &parent, &body, &senders, false);
    assert_eq!(serial.receipts.len(), n);
    assert!(serial.receipts.iter().all(|r| r.success));
    assert!(serial.gas_used / n as u64 >= 100_000, "{}", serial.gas_used);
    let raw = serial.bal.clone().expect("an Amsterdam list");
    header.block_access_list_hash = serial.bal_hash;
    header.gas_used = serial.gas_used;

    set_exec_backend(Engine::Evm2).unwrap();
    let before = (evm2_counts(), bal_parallel_blocks());
    assert!(offer_hint(&header, &raw));
    let par = run(&spec, &w, &header, &parent, &body, &senders, true);
    let after = (evm2_counts(), bal_parallel_blocks());
    set_exec_backend(Engine::Revm).unwrap();

    same(&serial, &par);
    assert_eq!(after.1 - before.1, 1, "the list path ran");
    assert_eq!(
        after.0.evm2 - before.0.evm2,
        n as u64,
        "every transaction ran on evm2: {}",
        after.0
    );
    assert_eq!(after.0.revm, before.0.revm, "{}", after.0);
    assert_eq!(after.0.diverged, before.0.diverged, "{}", after.0);
    // the counter ends at 5 + 4 (each even call read the one before it)
    assert_eq!(par.diff.storage[&(counter, B256::ZERO)], U256::from(9u64));
}
