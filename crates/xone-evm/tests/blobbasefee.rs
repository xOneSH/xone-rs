#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! BLOBBASEFEE (0x4a) on XDC rules pushes a constant 0, as canonical XDPoSChain does (no blob fee
//! market). Ethereum rules keep the EIP-7516 value from the block's excess blob gas.
//! Vector: `conformance/vectors/evm/blobbasefee.json`.

use alloy_primitives::{hex, Address, Bytes, U256};
use revm::{
    context::TxEnv,
    context_interface::JournalTr,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use serde::Deserialize;
use std::str::FromStr;
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    handler::{build_evm, XdcHandler},
    spec::XdcBlock,
};

#[derive(Deserialize)]
struct File {
    code: String,
    #[serde(rename = "gasLimit")]
    gas_limit: u64,
    cases: Vec<Case>,
}
#[derive(Deserialize)]
struct Case {
    network: String,
    number: u64,
    success: bool,
    slot0: U256,
    #[serde(rename = "gasUsed")]
    gas_used: u64,
}

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);

/// Runs `code` once at `block` and returns (success, slot 0, gas used).
fn run(spec: &ChainSpec, block: &XdcBlock, code: &[u8], gas_limit: u64) -> (bool, U256, u64) {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        SENDER,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let code = Bytecode::new_raw(Bytes::copy_from_slice(code));
    db.insert_account_info(
        CONTRACT,
        AccountInfo {
            code_hash: code.hash_slow(),
            code: Some(code),
            ..Default::default()
        },
    );
    let price = block.base_fee.unwrap_or(0);
    let mut evm = build_evm(db, spec, block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: SENDER,
        kind: TxKind::Call(CONTRACT),
        gas_limit,
        gas_price: u128::from(price),
        chain_id: None,
        ..Default::default()
    };
    let res = XdcHandler::default().run(&mut evm).unwrap();
    let state = evm.ctx.journaled_state.finalize();
    let slot = state
        .get(&CONTRACT)
        .and_then(|a| a.storage.get(&U256::ZERO))
        .map_or(U256::ZERO, |s| s.present_value);
    (res.is_success(), slot, res.tx_gas_used())
}

#[test]
fn blobbasefee_is_zero_on_xdc_rules() {
    let path = format!(
        "{}/../../conformance/vectors/evm/blobbasefee.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let f: File = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let code = hex::decode(&f.code).unwrap();
    assert_eq!(f.cases.len(), 6);
    for c in f.cases {
        let spec = Network::from_str(&c.network).unwrap().spec();
        let block = XdcBlock {
            number: c.number,
            gas_limit: 30_000_000,
            difficulty: U256::from(1),
            base_fee: Some(12_500_000_000),
            ..Default::default()
        };
        let got = run(&spec, &block, &code, f.gas_limit);
        assert_eq!(
            got,
            (c.success, c.slot0, c.gas_used),
            "{} block {}",
            c.network,
            c.number
        );
    }
}

/// The EIP-7516 floor stays on Ethereum rules: excess 0 gives a blob base fee of 1.
#[test]
fn blobbasefee_keeps_the_eip7516_value_on_ethereum_rules() {
    let mut s = xone_chainspec::mainnet().with_ethereum_rules();
    s.cancun = ForkBlock::At(0);
    s.prague = ForkBlock::Never;
    s.osaka = ForkBlock::Never;
    s.amsterdam = ForkBlock::Never;
    let block = XdcBlock {
        number: 1,
        gas_limit: 30_000_000,
        excess_blob_gas: Some(0),
        base_fee: Some(7),
        prevrandao: Some(alloy_primitives::B256::ZERO),
        ..Default::default()
    };
    let (ok, slot, _) = run(&s, &block, &hex::decode("4a60005500").unwrap(), 200_000);
    assert!(ok);
    assert_eq!(slot, U256::from(1));
}
