#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! #484: a pure precompile answered from the result cache charges the same gas and returns the
//! same output as a cold run, and a call whose gas does not fit still fails.

use alloy_primitives::{Address, Bytes, U256};
use revm::{
    context::TxEnv,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    precompile::u64_to_address,
    primitives::TxKind,
    state::AccountInfo,
};
use xone_chainspec::Network;
use xone_evm::{
    handler::{build_evm, XdcHandler},
    precompiles::result_cache,
    spec::{XdcBlock, BASEFEE_OPCODE_WITHOUT_HEADER_FEE},
};

fn call(to: Address, input: &[u8], gas: u64) -> (bool, u64, Bytes) {
    let sender = Address::repeat_byte(0x48);
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        sender,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let spec = Network::Mainnet.spec();
    let block = XdcBlock {
        number: 80_000_000,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: Some(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        ..Default::default()
    };
    let mut evm = build_evm(db, &spec, &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: sender,
        kind: TxKind::Call(to),
        data: Bytes::copy_from_slice(input),
        gas_limit: gas,
        gas_price: u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        chain_id: None,
        ..Default::default()
    };
    let r = XdcHandler::default().run(&mut evm).unwrap();
    (
        r.is_success(),
        r.tx_gas_used(),
        r.output().cloned().unwrap_or_else(Bytes::new),
    )
}

#[test]
fn cached_precompile_results_match_the_cold_path() {
    let input = b"precompile cache #484 sha256 input, unique to this test".repeat(3);
    let sha = u64_to_address(2);
    let (h0, _) = result_cache::stats();
    let cold = call(sha, &input, 100_000);
    assert!(cold.0);
    let warm = call(sha, &input, 100_000);
    assert_eq!(cold, warm);
    let (h1, _) = result_cache::stats();
    assert!(h1 > h0, "second run hit the cache");
    // just below what the cold run used: out of gas with and without the cached entry
    let tight = call(sha, &input, cold.1 - 1);
    assert!(!tight.0);
    assert_eq!(tight, call(sha, &input, cold.1 - 1));
    assert!(result_cache::is_pure(&sha));
    assert!(!result_cache::is_pure(&u64_to_address(4)));
    assert!(!result_cache::is_pure(&u64_to_address(0x29)));
}
