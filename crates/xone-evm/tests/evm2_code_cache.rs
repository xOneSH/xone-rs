#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Evm2 reuses a contract's analysed bytecode across transactions. The second transaction
//! that calls a contract takes evm2's bytecode from the cache (`xone_evm::evm2_code`) instead of
//! padding and analysing the code again, and gives revm's result. The counters are process-wide,
//! so this file holds one test.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_evm::{
    api::{run_tx_on, AccountView, Engine, State, TxInput},
    evm2_code,
    spec::XdcBlock,
};

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
}

impl State for &mut Mem {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).cloned())
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
    }
    fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
        Ok(U256::ZERO)
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

#[test]
fn the_second_call_takes_the_analysed_bytecode_from_the_cache() {
    let (sender, contract) = (Address::with_last_byte(0xa1), Address::with_last_byte(0xc1));
    // PUSH1 6, JUMP, INVALID, INVALID, INVALID, JUMPDEST, PUSH1 0x2a, PUSH1 0, SSTORE, STOP: the
    // JUMP needs the jumpdest analysis; the bytes are this test's own
    let code = Bytes::from_static(&[
        0x60, 0x06, 0x56, 0xfe, 0xfe, 0xfe, 0x5b, 0x60, 0x2a, 0x60, 0x00, 0x55, 0x00,
    ]);
    let code_hash = keccak256(&code);
    let mut pre = Mem::default();
    pre.code.insert(code_hash, code);
    pre.accounts.insert(
        contract,
        AccountView {
            code_hash,
            ..Default::default()
        },
    );
    pre.accounts.insert(
        sender,
        AccountView {
            balance: U256::from(10u64).pow(U256::from(21)),
            code_hash: KECCAK256_EMPTY,
            ..Default::default()
        },
    );
    let spec = Network::Apothem.spec();
    let n = 61_290_000;
    let rules = xone_evm::spec::rules(&spec, n).unwrap();
    let block = XdcBlock {
        number: n,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        beneficiary: Address::with_last_byte(0xcb),
        ..Default::default()
    };
    let call = |nonce: u64| TxInput {
        caller: sender,
        to: Some(contract),
        nonce,
        gas_limit: 100_000,
        gas_price: 250_000_000,
        ..Default::default()
    };
    let run = |e: Engine, pre: &mut Mem, nonce: u64| {
        run_tx_on(e, pre, &spec, rules.clone(), &block, None, [], &call(nonce)).unwrap()
    };

    let s0 = evm2_code::stats();
    let first = run(Engine::Evm2, &mut pre.clone(), 0);
    let s1 = evm2_code::stats();
    let second = run(Engine::Evm2, &mut pre.clone(), 0);
    let s2 = evm2_code::stats();
    let on_revm = run(Engine::Revm, &mut pre.clone(), 0);

    assert!(first.0.success, "{:?}", first.0);
    assert_eq!(first.1, on_revm.1, "the slot write and the fee, as revm");
    assert_eq!(second.1, on_revm.1);
    assert_eq!(first.0.gas_used, on_revm.0.gas_used);
    assert_eq!(second.0.gas_used, on_revm.0.gas_used);
    assert_eq!(s1.misses - s0.misses, 1, "the first call prepared the code");
    assert_eq!(s2.misses - s1.misses, 0, "the second did not");
    assert!(s2.hits > s1.hits, "the second call took it from the cache");
}
