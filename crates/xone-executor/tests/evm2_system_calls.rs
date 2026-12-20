#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! With `--exec.backend evm2` the Ethereum system calls (EIP-4788 beacon root, EIP-2935
//! parent hash, EIP-7002 withdrawal and EIP-7251 consolidation queues) run on evm2, and the block
//! equals revm's: diff, receipts, gas, EIP-7685 requests. A request contract with no code refuses
//! the block on both. The engine is process-wide, so this file holds one test.

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use xone_consensus::verify::Body;
use xone_evm::api::Engine;
use xone_executor::{
    evm2_counts, execute_simulated, set_exec_backend, tx::Tx, BlockOutcome, ExecError, SimFlags,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const BEACON_ROOTS: Address = address!("000F3df6D732807Ef1319fB7B8bB8522d0Beac02");
const HISTORY: Address = address!("0000F90827F1C53a10cb7A02335B175320002935");
const WITHDRAWALS: Address = address!("00000961Ef480Eb55e80D19ad83579A64c007002");
const CONSOLIDATIONS: Address = address!("0000BBdDc7CE488642fb579F8B00f3a590007251");

/// The Hoodi system contracts as its genesis deploys them, with the request queues' excess
/// slot at 0 (as after their first block), so a request sent in the block is queued.
fn world() -> World {
    let genesis = xone_chainspec::EthereumNetwork::Hoodi.genesis().unwrap();
    let mut w = World::default();
    for a in [BEACON_ROOTS, HISTORY, WITHDRAWALS, CONSOLIDATIONS] {
        let g = &genesis.alloc[&a];
        let h = keccak256(&g.code);
        w.codes.insert(h, g.code.clone());
        w.accounts.insert(
            a,
            Account {
                nonce: g.nonce,
                balance: g.balance.clone(),
                code_hash: h,
                ..Account::default()
            },
        );
        for (k, v) in &g.storage {
            w.slots.insert((a, *k), U256::from_be_bytes(v.0));
        }
    }
    w.slots.insert((WITHDRAWALS, B256::ZERO), U256::ZERO);
    w.slots.insert((CONSOLIDATIONS, B256::ZERO), U256::ZERO);
    w
}

fn request(chain_id: u64, nonce: u64, to: Address, data: Vec<u8>) -> Tx {
    Tx {
        ty: 2,
        chain_id: Some(chain_id),
        nonce,
        gas_price: U256::from(2_000_000_000u64),
        priority_fee: Some(U256::from(1)),
        gas: 500_000,
        to: Some(to),
        // the fee at excess 0 is 1 wei; the contracts keep any excess
        value: U256::from(1),
        data: Bytes::from(data),
        access_list: vec![],
        from: SENDER,
        blob_fee_cap: None,
        blob_hashes: vec![],
        authorizations: vec![],
        authorities: vec![],
        frame: None,
    }
}

const SENDER: Address = Address::repeat_byte(0x5e);

fn run(
    spec: &xone_chainspec::ChainSpec,
    w: &World,
    timestamp: u64,
    engine: Engine,
) -> (Result<BlockOutcome, ExecError>, u64) {
    let parent = Header {
        number: 1_000_000,
        timestamp: timestamp - 12,
        gas_limit: 36_000_000,
        gas_used: 18_000_000,
        base_fee: Some(U256::from(1_000_000_000u64)),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_root: Some(B256::repeat_byte(0xbe)),
        ..Header::default()
    };
    let header = Header {
        number: parent.number + 1,
        parent_hash: parent.hash(),
        timestamp,
        gas_limit: 36_000_000,
        base_fee: parent.base_fee,
        coinbase: Address::repeat_byte(0xcb),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_root: Some(B256::repeat_byte(0xb1)),
        ..Header::default()
    };
    let txs = [
        // EIP-7002: 48-byte validator pubkey, 8-byte amount
        request(
            spec.chain_id,
            0,
            WITHDRAWALS,
            [[0xaa; 48].as_slice(), &[0; 8]].concat(),
        ),
        // EIP-7251: source and target pubkeys
        request(spec.chain_id, 1, CONSOLIDATIONS, [0xbb; 96].to_vec()),
    ];
    let body = Body {
        transactions: txs.iter().map(Tx::unsigned_raw).collect(),
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    let senders = [SENDER; 2];
    set_exec_backend(engine).unwrap();
    let before = evm2_counts().system_calls;
    let out = execute_simulated(
        spec,
        w,
        &header,
        header.coinbase,
        &body,
        &senders,
        &parent,
        w,
        SimFlags::default(),
    );
    let ran = evm2_counts().system_calls - before;
    set_exec_backend(Engine::Revm).unwrap();
    (out, ran)
}

#[test]
fn system_calls_run_on_evm2_and_the_block_equals_revm() {
    let spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    let mut w = world();
    w.accounts.insert(
        SENDER,
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(21))),
            ..Account::default()
        },
    );
    // Cancun (beacon root only), Prague and Osaka (beacon root, parent hash, both queues)
    for (timestamp, calls) in [
        (1_742_000_000u64, 1u64),
        (1_750_000_000, 4),
        (1_770_000_000, 4),
    ] {
        let (revm, on_evm2) = run(&spec, &w, timestamp, Engine::Revm);
        let revm = revm.unwrap();
        assert_eq!(on_evm2, 0, "revm backend: no system call on evm2");
        let (evm2, on_evm2) = run(&spec, &w, timestamp, Engine::Evm2);
        let evm2 = evm2.unwrap();
        assert_eq!(on_evm2, calls, "{timestamp}: every system call ran on evm2");

        assert!(revm.receipts.iter().all(|r| r.success), "{timestamp}");
        assert_eq!(evm2.diff, revm.diff, "{timestamp}");
        assert_eq!(
            evm2.receipt_encodings, revm.receipt_encodings,
            "{timestamp}"
        );
        assert_eq!(evm2.gas_used, revm.gas_used, "{timestamp}");
        assert_eq!(evm2.requests, revm.requests, "{timestamp}");
        assert_eq!(evm2.bal_hash, revm.bal_hash, "{timestamp}");
        // the beacon root is stored at `timestamp % 8191` + 8191
        let slot = B256::from(U256::from(timestamp % 8191 + 8191));
        assert_eq!(
            evm2.diff.storage.get(&(BEACON_ROOTS, slot)),
            Some(&U256::from_be_bytes([0xb1; 32])),
            "{timestamp}"
        );
        if calls == 4 {
            // the queues were drained into the requests: withdrawal (1) and consolidation (2)
            let requests = evm2.requests.as_ref().expect("Prague requests");
            assert!(requests
                .iter()
                .any(|r| r.first() == Some(&1) && r.len() > 1));
            assert!(requests
                .iter()
                .any(|r| r.first() == Some(&2) && r.len() > 1));
        }
    }

    // EELS `process_checked_system_transaction`: no code at a request contract refuses the block
    let mut empty = w;
    empty.accounts.remove(&CONSOLIDATIONS);
    for engine in [Engine::Revm, Engine::Evm2] {
        let err = run(&spec, &empty, 1_750_000_000, engine)
            .0
            .unwrap_err()
            .to_string();
        assert!(err.contains("has no code"), "{engine}: {err}");
    }
}
