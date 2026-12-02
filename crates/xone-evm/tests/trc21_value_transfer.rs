#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report
//! A TRC21 token-fee transaction (`XdcChain::token_fee` set) whose value the sender cannot pay is
//! refused, as geth `execute` clause 6 (`CanTransfer`, `ErrInsufficientFundsForTransfer`) does. It
//! must not run as a failed call (`Halt(OutOfFunds)`) inside a valid block.

use alloy_primitives::{Address, Bytes, U256};
use revm::{
    bytecode::Bytecode,
    context::{
        result::{EVMError, InvalidTransaction},
        TxEnv,
    },
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::AccountInfo,
};
use xone_chainspec::Network;
use xone_evm::{
    basefee,
    handler::{XdcHandler, XdcTxError},
    spec::XdcBlock,
};

const NUMBER: u64 = 80_370_001;

/// Runs a value-1 token-fee call from a sender holding `balance`; returns the error or whether the
/// call succeeded.
fn run(balance: U256) -> Result<bool, String> {
    let spec = Network::Mainnet.spec();
    let sender = Address::repeat_byte(0xf1);
    let token = Address::repeat_byte(0x7e);
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        sender,
        AccountInfo {
            balance,
            ..Default::default()
        },
    );
    db.insert_account_info(
        token,
        AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0x00]))),
    );
    let block = XdcBlock {
        number: NUMBER,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: basefee::base_fee_for_block(&spec, NUMBER),
        beneficiary: Address::repeat_byte(0xc0),
        ..Default::default()
    };
    let rules = xone_evm::spec::rules(&spec, NUMBER).unwrap();
    let mut evm = xone_evm::handler::build_evm_with_rules(db, &spec, rules, &block, None);
    evm.ctx.chain.token_fee = Some(U256::from(10).pow(U256::from(18)));
    evm.ctx.tx = TxEnv {
        caller: sender,
        kind: TxKind::Call(token),
        value: U256::from(1),
        data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        gas_limit: 100_000,
        gas_price: 250_000_000_000,
        chain_id: None,
        ..Default::default()
    };
    match XdcHandler::default().run(&mut evm) {
        Ok(r) => Ok(r.is_success()),
        Err(EVMError::Transaction(XdcTxError::Invalid(
            InvalidTransaction::LackOfFundForMaxFee { .. },
        ))) => Err("LackOfFundForMaxFee".into()),
        Err(e) => Err(format!("{e}")),
    }
}

#[test]
fn trc21_token_fee_tx_with_unpayable_value_is_refused() {
    assert_eq!(run(U256::ZERO), Err("LackOfFundForMaxFee".into()));
}

#[test]
fn trc21_token_fee_tx_with_payable_value_succeeds() {
    assert_eq!(run(U256::from(1)), Ok(true));
}
