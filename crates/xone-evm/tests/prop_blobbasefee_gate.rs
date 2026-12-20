#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! P1c: BLOBBASEFEE (0x4a) on XDC rules, for any table of the XDC block rows Cancun, Prague, Osaka
//! and Amsterdam. The geth-XDC pin (`core/vm/evm.go`, the XDC instruction-set switch) gives each of the
//! four rows its own instruction set, all with EIP-7516, so the opcode is live iff any of them is on, and it
//! pushes 0 (canonical XDPoSChain `opBlobBaseFee`: no blob fee market). Below them it is an invalid opcode
//! that spends all gas. The rows are not ordered by the pin (`CheckConfigForkOrder`), so any order is drawn.

use alloy_primitives::{Address, Bytes, U256};
use proptest::prelude::*;
use revm::{
    context::TxEnv,
    context_interface::JournalTr,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_evm::{
    handler::{build_evm, XdcHandler},
    spec::XdcBlock,
};

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);
/// BLOBBASEFEE, PUSH1 1, ADD, PUSH1 0, SSTORE, STOP: slot 0 holds the pushed value plus one.
const CODE: [u8; 8] = [0x4a, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00];
const GAS: u64 = 200_000;

fn run(spec: &ChainSpec, number: u64) -> (bool, U256, u64) {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        SENDER,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let code = Bytecode::new_raw(Bytes::copy_from_slice(&CODE));
    db.insert_account_info(
        CONTRACT,
        AccountInfo {
            code_hash: code.hash_slow(),
            code: Some(code),
            ..Default::default()
        },
    );
    let block = XdcBlock {
        number,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: Some(12_500_000_000),
        prevrandao: Some(alloy_primitives::B256::ZERO),
        ..Default::default()
    };
    let mut evm = build_evm(db, spec, &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: SENDER,
        kind: TxKind::Call(CONTRACT),
        gas_limit: GAS,
        gas_price: 12_500_000_000,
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

fn row() -> impl Strategy<Value = Option<u64>> {
    prop_oneof![1 => Just(None), 2 => (0u64..48).prop_map(Some)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1_000))]

    #[test]
    fn blobbasefee_is_live_from_any_cancun_row_and_pushes_zero(
        cancun in row(),
        prague in row(),
        osaka in row(),
        amsterdam in row(),
        n in 0u64..56,
    ) {
        let at = |f: Option<u64>| f.map_or(ForkBlock::Never, ForkBlock::At);
        let mut spec = xone_chainspec::mainnet();
        spec.cancun = at(cancun);
        spec.prague = at(prague);
        spec.osaka = at(osaka);
        // the pin refuses Amsterdam before Osaka
        spec.amsterdam = at(amsterdam.filter(|a| osaka.is_none_or(|o| *a >= o)));
        let live = [cancun, prague, osaka, amsterdam.filter(|a| osaka.is_none_or(|o| *a >= o))]
            .iter()
            .any(|f| f.is_some_and(|f| n >= f));
        let (ok, slot, gas) = run(&spec, n);
        prop_assert_eq!(ok, live, "n {} in {:?}", n, (cancun, prague, osaka, amsterdam));
        if live {
            prop_assert_eq!(slot, U256::from(1), "BLOBBASEFEE pushes 0 on XDC");
        } else {
            prop_assert_eq!(gas, GAS, "an invalid opcode spends all gas");
        }
    }
}
