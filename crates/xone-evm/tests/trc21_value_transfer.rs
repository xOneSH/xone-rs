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
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    basefee,
    handler::{XdcHandler, XdcTxError},
    spec::XdcBlock,
};

const NUMBER: u64 = 80_370_001;

/// Runs a value-1 token-fee call from a sender holding `balance`; returns the error or whether the
/// call succeeded.
fn run(balance: U256) -> Result<bool, String> {
    run_with(
        &Network::Mainnet.spec(),
        NUMBER,
        balance,
        U256::from(1),
        250_000_000_000,
        100_000,
        U256::from(10).pow(U256::from(18)),
    )
    .map_err(|e| e.map_or_else(|other| other, |_| "LackOfFundForMaxFee".into()))
}

/// A token-fee call (token code `STOP`) with the given sender balance, value, gas price, gas limit
/// and token capacity, in block `number` of `spec`. `Err(Ok(fee))` is a `LackOfFundForMaxFee`
/// refusal naming `fee`.
fn run_with(
    spec: &ChainSpec,
    number: u64,
    balance: U256,
    value: U256,
    gas_price: u128,
    gas_limit: u64,
    capacity: U256,
) -> Result<bool, Result<U256, String>> {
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
        number,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: basefee::base_fee_for_block(spec, number),
        beneficiary: Address::repeat_byte(0xc0),
        ..Default::default()
    };
    let rules = xone_evm::spec::rules(spec, number).unwrap();
    let mut evm = xone_evm::handler::build_evm_with_rules(db, spec, rules, &block, None);
    evm.ctx.chain.token_fee = Some(capacity);
    evm.ctx.tx = TxEnv {
        caller: sender,
        kind: TxKind::Call(token),
        value,
        data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        gas_limit,
        gas_price,
        chain_id: None,
        ..Default::default()
    };
    match XdcHandler::default().run(&mut evm) {
        Ok(r) => Ok(r.is_success()),
        Err(EVMError::Transaction(XdcTxError::Invalid(
            InvalidTransaction::LackOfFundForMaxFee { fee, .. },
        ))) => Err(Ok(*fee)),
        Err(e) => Err(Err(format!("{e}"))),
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

use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES").ok().and_then(|c| c.parse().ok()).unwrap_or(256)
    ))]

    /// Model of geth's token-fee path (`buyGas`, `preCheck`, `execute` clause 6): the token
    /// capacity must cover `gasLimit * gasPrice`, else the tx is refused naming that need; then the
    /// sender's balance must cover a non-zero value, else it is refused naming the value; otherwise
    /// the call runs and succeeds, whatever the gas price is against the base fee (the token price
    /// replaces the fee cap, and geth never compares it with the base fee). Generalises two
    /// fixes (value not checked; token price compared with the base fee). Blocks: mainnet
    /// before EIP-1559 and an Apothem block with a 12.5 gwei base fee (the gas50x and gas2500x
    /// tiers off, as the executor's token-call tests do).
    #[test]
    fn a_token_fee_call_is_refused_exactly_when_capacity_or_balance_falls_short(
        priced in any::<bool>(),
        balance in prop_oneof![
            Just(U256::ZERO),
            (0u64..2_000).prop_map(U256::from),
            any::<[u8; 32]>().prop_map(U256::from_be_bytes),
        ],
        value in prop_oneof![
            Just(U256::ZERO),
            (0u64..2_000).prop_map(U256::from),
        ],
        gas_price in prop_oneof![
            0u128..20_000_000_000,
            0u128..1_000_000_000_000,
        ],
        gas_limit in 30_000u64..1_000_000,
        slack in -2i64..3,
    ) {
        let need = U256::from(gas_limit) * U256::from(gas_price);
        let capacity = if slack >= 0 {
            need + U256::from(slack.unsigned_abs())
        } else {
            need.saturating_sub(U256::from(slack.unsigned_abs()))
        };
        let expected = if capacity < need {
            Err(Ok(need))
        } else if !value.is_zero() && balance < value {
            Err(Ok(value))
        } else {
            Ok(true)
        };
        let (spec, number) = if priced {
            let mut spec = Network::Apothem.spec();
            spec.gas2500x = ForkBlock::Never;
            spec.gas50x = ForkBlock::Never;
            spec.effective.gas50x = ForkBlock::Never;
            (spec, 85_000_000)
        } else {
            (Network::Mainnet.spec(), NUMBER)
        };
        if priced {
            prop_assert!(basefee::base_fee_for_block(&spec, number).is_some(), "Apothem block is priced");
        }
        prop_assert_eq!(
            run_with(&spec, number, balance, value, gas_price, gas_limit, capacity),
            expected
        );
    }
}
