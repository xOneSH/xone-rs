#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)] // integration test: a panic is the failure report
//! A SELFDESTRUCT inside a writable STATICCALL (XDC before `TIPXDCXCancellationFee`). The callee
//! is not touched there (the STATICCALL moves no value), and revm only commits touched accounts,
//! so the destroyed callee stayed in the state with its balance while the beneficiary was already
//! credited: the balance existed twice. Found by `prop_revm_evm2` (evm2 deleted the callee).
//!
//! Expected values: canonical XDPoSChain (`core/vm/evm.go` StaticCall, readOnly and the touch only
//! from `TIPXDCXCancellationFee`) run on the same prestate: below the fork the callee is gone and
//! the beneficiary has its 7 wei, gas used 13,362; from the fork the STATICCALL is read-only, the
//! SELFDESTRUCT fails with all of its 0xffff gas, nothing moves, gas used 87,255.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_evm::{
    api::{run_tx_on, AccountView, Engine, State, TxInput},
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
        Ok(self.code.get(&h).cloned().unwrap_or_default())
    }
    fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
        Ok(U256::ZERO)
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

const SENDER: Address = Address::with_last_byte(0xa1);
const A: Address = Address::with_last_byte(0xc1);
const B: Address = Address::with_last_byte(0xc2);

fn prestate() -> Mem {
    let mut m = Mem::default();
    let mut put = |a: Address, code: Vec<u8>, balance: u64, nonce: u64| {
        let code = Bytes::from(code);
        let code_hash = if code.is_empty() {
            KECCAK256_EMPTY
        } else {
            keccak256(&code)
        };
        m.code.insert(code_hash, code);
        m.accounts.insert(
            a,
            AccountView {
                balance: U256::from(balance),
                nonce,
                code_hash,
                code: None,
            },
        );
    };
    // PUSH1 0 x4 (out size, out offset, in size, in offset), PUSH20 B, PUSH2 0xffff, STATICCALL, POP, STOP
    let mut a = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
    a.extend_from_slice(B.as_slice());
    a.extend_from_slice(&[0x61, 0xff, 0xff, 0xfa, 0x50, 0x00]);
    put(A, a, 0, 1);
    // PUSH1 0xc1 SELFDESTRUCT: the beneficiary is A
    put(B, vec![0x60, 0xc1, 0xff], 7, 1);
    put(SENDER, vec![], 1_000_000_000_000_000_000, 0);
    m
}

/// (B deleted, A's balance, gas used) on `engine`.
fn run(engine: Engine, network: Network, n: u64) -> (bool, U256, u64) {
    let spec = network.spec();
    let rules = xone_evm::spec::rules(&spec, n).unwrap();
    let block = XdcBlock {
        number: n,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        beneficiary: Address::with_last_byte(0xcb),
        ..Default::default()
    };
    let tx = TxInput {
        caller: SENDER,
        to: Some(A),
        gas_limit: 100_000,
        gas_price: 1,
        chain_id: Some(spec.chain_id),
        ..Default::default()
    };
    let (r, diff) =
        run_tx_on(engine, &mut prestate(), &spec, rules, &block, None, [], &tx).unwrap();
    assert!(r.success, "{r:?}");
    let b_deleted = diff.get(&B).is_some_and(|d| d.deleted);
    let a_balance = diff.get(&A).map_or(U256::ZERO, |d| d.balance);
    (b_deleted, a_balance, r.gas_used)
}

fn engines() -> Vec<Engine> {
    [Engine::Revm, Engine::Evm2]
        .into_iter()
        .filter(|e| e.built())
        .collect()
}

#[test]
fn a_selfdestruct_in_a_writable_staticcall_deletes_the_callee_as_xdposchain() {
    for e in engines() {
        for (network, n) in [
            (Network::Apothem, 4),
            (Network::Apothem, 23_779_190),
            (Network::Mainnet, 10),
            (Network::Mainnet, 38_383_837),
        ] {
            assert_eq!(
                run(e, network, n),
                (true, U256::from(7), 13_362),
                "{} {network:?} {n}",
                e.name()
            );
        }
    }
}

#[test]
fn from_the_cancellation_fee_fork_the_staticcall_is_read_only_and_nothing_moves() {
    for e in engines() {
        for (network, n) in [
            (Network::Apothem, 23_779_191),
            (Network::Mainnet, 38_383_838),
        ] {
            assert_eq!(
                run(e, network, n),
                (false, U256::ZERO, 87_255),
                "{} {network:?} {n}",
                e.name()
            );
        }
    }
}
