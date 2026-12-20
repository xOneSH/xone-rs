#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! The wide-balance guard (option D) inside the block executor on evm2. One block mixes
//! plain transfers with a wide sender, a wide recipient and a recipient at 2^256-1 that the block
//! makes wide. Under `--exec.backend evm2` the plain transfers run on evm2 and every transaction
//! the guard refuses runs on revm from the same state; the block's roots, gas, receipts and diff
//! equal the revm backend's, with no divergence. The engine choice is process-wide, so this file
//! holds one test.

use alloy_primitives::{Address, U256};
use xone_consensus::verify::Body;
use xone_evm::api::Engine;
use xone_executor::{evm2_counts, execute_unsealed, set_exec_backend, BlockOutcome};
use xone_primitives::{Header, WideBalance};

mod evm2_signed;
mod support;
use evm2_signed::{address_of, holder, key, transfer};
use support::World;

fn run(spec: &xone_chainspec::ChainSpec, w: &World, body: &Body, author: Address) -> BlockOutcome {
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 1,
        ..Header::default()
    };
    execute_unsealed(spec, w, &header, author, body, &parent, w).unwrap()
}

#[test]
fn wide_balance_transactions_fall_back_to_revm_and_the_block_equals_revm() {
    let spec = xone_chainspec::devnet();
    let (s, wk) = (key(1), key(2));
    let (sender, wide) = (address_of(&s), address_of(&wk));
    let (r1, r2, edge) = (
        Address::repeat_byte(0x31),
        Address::repeat_byte(0x32),
        Address::repeat_byte(0x33),
    );
    let mut w = World::default();
    w.accounts.insert(
        sender,
        holder(WideBalance::from(U256::from(10u128.pow(18)))),
    );
    // 2^256 - 1 + 10^18: above what a 256-bit engine can hold, and still wide after its sends
    let big = WideBalance::from(U256::MAX)
        .checked_add(U256::from(10u128.pow(18)))
        .unwrap();
    assert!(big.is_wide());
    w.accounts.insert(wide, holder(big.clone()));
    // 2^256 - 1: narrow, but any credit makes it wide (the headroom check)
    w.accounts
        .insert(edge, holder(WideBalance::from(U256::MAX)));
    let one = U256::from(1);
    let id = spec.chain_id;
    let body = Body {
        transactions: vec![
            transfer(&s, 0, r1, one, id),                // evm2
            transfer(&wk, 0, r2, U256::from(7), id),     // wide sender -> revm
            transfer(&s, 1, wide, U256::from(3), id),    // wide recipient -> revm
            transfer(&s, 2, edge, one, id),              // headroom -> revm; edge becomes wide
            transfer(&s, 3, edge, one, id),              // edge is wide now -> revm
            transfer(&s, 4, r1, U256::from(2), id),      // evm2
            transfer(&wk, 1, sender, U256::from(9), id), // wide sender -> revm
        ],
        uncles: vec![],
        withdrawals: None,
    };
    let author = Address::repeat_byte(0x55);

    set_exec_backend(Engine::Revm).unwrap();
    let on_revm = run(&spec, &w, &body, author);

    let before = evm2_counts();
    set_exec_backend(Engine::Evm2).unwrap();
    let on_evm2 = run(&spec, &w, &body, author);
    set_exec_backend(Engine::Revm).unwrap();
    let after = evm2_counts();

    assert!(
        on_revm.receipts.iter().all(|r| r.success),
        "every transfer succeeds: {:?}",
        on_revm.receipts
    );
    assert_eq!(on_evm2.state_root, on_revm.state_root);
    assert_eq!(on_evm2.receipt_root, on_revm.receipt_root);
    assert_eq!(on_evm2.gas_used, on_revm.gas_used);
    assert_eq!(on_evm2.diff, on_revm.diff);
    assert_eq!(on_evm2.receipt_encodings, on_revm.receipt_encodings);
    // exact true balances: `wide` paid two sends and their gas and got 3; `edge` got 1 + 1
    let balance = |a: Address| on_evm2.diff.accounts[&a].as_ref().unwrap().balance.clone();
    let wide_end = big
        .checked_sub(U256::from(2 * 21_000 + 7 + 9))
        .unwrap()
        .checked_add(U256::from(3))
        .unwrap();
    assert!(wide_end.is_wide());
    assert_eq!(balance(wide), wide_end);
    let edge_end = WideBalance::from(U256::MAX)
        .checked_add(U256::from(2))
        .unwrap();
    assert!(edge_end.is_wide());
    assert_eq!(balance(edge), edge_end);

    let delta = |why: &str| {
        after.revm.get(why).copied().unwrap_or(0) - before.revm.get(why).copied().unwrap_or(0)
    };
    assert_eq!(
        after.evm2 - before.evm2,
        2,
        "the two plain transfers ran on evm2"
    );
    assert_eq!(delta("wide-balance guard: a wide account"), 4, "{after}");
    assert_eq!(delta("wide-balance guard: headroom"), 1, "{after}");
    assert_eq!(delta("wide-balance guard: conservation"), 0, "{after}");
    assert_eq!(after.diverged.len(), before.diverged.len(), "{after}");
}
