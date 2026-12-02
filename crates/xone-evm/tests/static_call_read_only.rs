#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Canonical XDPoSChain runs a STATICCALL frame read-only only from `TIPXDCXCancellationFee`
//! (`core/vm/evm.go` `StaticCall`): before it, the callee may write state.

use alloy_primitives::{Address, Bytes, U256};
use revm::{
    context::TxEnv,
    context_interface::JournalTr,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    handler::{build_evm, XdcHandler},
    spec::{XdcBlock, BASEFEE_OPCODE_WITHOUT_HEADER_FEE},
};

/// (STATICCALL result, callee slot 0) of a caller that STATICCALLs a callee running
/// `SSTORE(0, 1)` and stores the call result in its own slot 0.
fn run(spec: &ChainSpec, number: u64) -> (U256, U256) {
    let sender = Address::repeat_byte(0x11);
    let caller = Address::repeat_byte(0x22);
    let callee = Address::repeat_byte(0x33);
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        sender,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
    code.extend_from_slice(callee.as_slice());
    code.extend_from_slice(&[0x5a, 0xfa, 0x60, 0, 0x55, 0]);
    for (a, c) in [(caller, code), (callee, vec![0x60, 1, 0x60, 0, 0x55, 0])] {
        let c = Bytecode::new_raw(Bytes::from(c));
        db.insert_account_info(
            a,
            AccountInfo {
                code_hash: c.hash_slow(),
                code: Some(c),
                ..Default::default()
            },
        );
    }
    let block = XdcBlock {
        number,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: Some(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        ..Default::default()
    };
    let mut evm = build_evm(db, spec, &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: sender,
        kind: TxKind::Call(caller),
        gas_limit: 2_000_000, // 1/64 left after a failed static frame pays a pre-Istanbul SSTORE
        gas_price: u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        chain_id: None,
        ..Default::default()
    };
    let res = XdcHandler::default().run(&mut evm).unwrap();
    assert!(res.is_success(), "block {number}");
    let state = evm.ctx.journaled_state.finalize();
    let slot = |a: &Address| {
        state
            .get(a)
            .and_then(|acc| acc.storage.get(&U256::ZERO))
            .map_or(U256::ZERO, |s| s.present_value)
    };
    (slot(&caller), slot(&callee))
}

#[test]
fn static_call_is_read_only_only_from_the_cancellation_fee_fork() {
    // mainnet `TIPXDCXCancellationFee` is 38,383,838 (canonical run: result 1 and slot 1 before)
    let spec = Network::Mainnet.spec();
    assert_eq!(run(&spec, 38_383_837), (U256::from(1), U256::from(1)));
    assert_eq!(run(&spec, 38_383_838), (U256::ZERO, U256::ZERO));
}

#[test]
fn static_call_stays_read_only_without_a_cancellation_fee_row() {
    // official XDC-Subnet genesis leaves the row nil; XDC-Subnet has the fork at block 0
    let mut spec = Network::Mainnet.spec();
    spec.effective.tip_xdcx_cancellation_fee = ForkBlock::Never;
    assert_eq!(run(&spec, 1_000_000), (U256::ZERO, U256::ZERO));
}
