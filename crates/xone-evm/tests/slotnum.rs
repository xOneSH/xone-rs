#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! SLOTNUM (0x4b, EIP-7843) on XDC rules returns the block number, as geth-XDC does (its ADR-0006:
//! `NewEVMBlockContext` sets `SlotNum` from `header.Number`, no header field). Ethereum rules keep
//! the header's slot number. XDC mainnet and Apothem have no Amsterdam row, so the opcode stays
//! undefined there.

use alloy_primitives::{hex, Address, Bytes, U256};
use revm::{
    context::TxEnv,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    handler::{build_evm, XdcHandler},
    spec::XdcBlock,
};

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);
/// SLOTNUM PUSH0 MSTORE PUSH1 32 PUSH0 RETURN (no SSTORE, so no Amsterdam state gas)
const CODE: &str = "4b5f5260205ff3";

/// Runs `CODE` at `block` and returns (success, returned word).
fn run(spec: &ChainSpec, block: &XdcBlock) -> (bool, U256) {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        SENDER,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let code = Bytecode::new_raw(Bytes::from(hex::decode(CODE).unwrap()));
    db.insert_account_info(
        CONTRACT,
        AccountInfo {
            code_hash: code.hash_slow(),
            code: Some(code),
            ..Default::default()
        },
    );
    let mut evm = build_evm(db, spec, block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: SENDER,
        kind: TxKind::Call(CONTRACT),
        gas_limit: 100_000,
        gas_price: u128::from(block.base_fee.unwrap_or(0)),
        chain_id: None,
        ..Default::default()
    };
    let res = XdcHandler::default().run(&mut evm).unwrap();
    let word = res.output().map_or(U256::ZERO, |o| U256::from_be_slice(o));
    (res.is_success(), word)
}

fn block(number: u64, slot_num: u64) -> XdcBlock {
    XdcBlock {
        number,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: Some(12_500_000_000),
        prevrandao: Some(alloy_primitives::B256::ZERO),
        excess_blob_gas: Some(0),
        slot_num,
        ..Default::default()
    }
}

#[test]
fn slotnum_is_the_block_number_on_xdc_amsterdam() {
    for net in [Network::Mainnet, Network::Apothem] {
        let mut s = net.spec();
        assert_eq!(s.amsterdam, ForkBlock::Unscheduled, "{net:?} live row");
        // live row: no Amsterdam, SLOTNUM is undefined at any height
        assert!(!run(&s, &block(100_000_000, 7)).0, "{net:?}");
        // an XDC chain that schedules Amsterdam: the header's slot number is ignored
        let n = 100_000_000;
        s.amsterdam = ForkBlock::At(n);
        assert_eq!(run(&s, &block(n, 0)), (true, U256::from(n)), "{net:?}");
        assert_eq!(
            run(&s, &block(n + 5, 3)),
            (true, U256::from(n + 5)),
            "{net:?}"
        );
    }
}

#[test]
fn slotnum_keeps_the_header_value_on_ethereum_rules() {
    let mut s = xone_chainspec::mainnet().with_ethereum_rules();
    s.amsterdam = ForkBlock::At(0);
    assert_eq!(run(&s, &block(10, 42)), (true, U256::from(42)));
}
