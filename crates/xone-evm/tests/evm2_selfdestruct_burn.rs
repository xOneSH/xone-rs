#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)] // integration test: a panic is the failure report
//! SELFDESTRUCT burns and the evm2 wide-balance guard. A contract that names itself as
//! beneficiary while it is destroyed burns its balance, and value that reaches a destroyed
//! contract goes with the account at the end of the transaction. The guard's conservation check
//! now counts both, so the transaction keeps its evm2 result instead of running again on revm.
//! Every row runs on both engines, which must agree.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use std::{collections::BTreeMap, convert::Infallible};
use xone_evm::{
    api::{
        run_tx_routed, run_tx_routed_traced, AccountView, Engine, ExecError, ExecResult, State,
        StateDiff, Tracer, TxInput,
    },
    spec::XdcBlock,
    wide_guard::WideTrigger,
};

const SENDER: Address = Address::repeat_byte(0x51);
const A: Address = Address::repeat_byte(0xa1);
const B: Address = Address::repeat_byte(0xb1);
const C: Address = Address::repeat_byte(0xc1);
const D: Address = Address::repeat_byte(0xd1);
const ETHER: u128 = 1_000_000_000_000_000_000;
/// Shanghai on Ethereum mainnet: SELFDESTRUCT destroys any contract.
const SHANGHAI: u64 = 17_100_000;
/// Cancun: EIP-6780 destroys only a contract created in the same transaction.
const CANCUN: u64 = 19_500_000;

/// `ADDRESS SELFDESTRUCT`: the contract is its own beneficiary.
const SELF_BURN: &[u8] = &[0x30, 0xff];

#[derive(Default)]
struct World(BTreeMap<Address, (U256, Bytes)>);

impl World {
    fn with(mut self, a: Address, balance: u128, code: Vec<u8>) -> Self {
        self.0.insert(a, (U256::from(balance), code.into()));
        self
    }
}

impl State for &World {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.0.get(&a).map(|(balance, code)| AccountView {
            balance: *balance,
            nonce: u64::from(!code.is_empty()),
            code_hash: keccak256(code),
            code: Some(code.clone()),
        }))
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self
            .0
            .values()
            .find(|(_, c)| keccak256(c) == h)
            .map(|(_, c)| c.clone())
            .unwrap_or_default())
    }
    fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
        Ok(U256::ZERO)
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

/// `CALL(gas, to, value, 0, 0, 0, 0)` with the success flag popped.
fn call(to: Address, value: u8) -> Vec<u8> {
    let mut c = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, value, 0x73];
    c.extend_from_slice(to.as_slice());
    c.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    c
}

fn world() -> World {
    World::default().with(SENDER, 10 * ETHER, vec![])
}

/// Runs `tx` at `number` on both engines; returns evm2's guard decision and whether a
/// destroyed account left the state.
fn run(
    w: &World,
    number: u64,
    to: Option<Address>,
    value: u128,
    data: Vec<u8>,
) -> (Option<WideTrigger>, bool) {
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let block = XdcBlock {
        number,
        timestamp: if number >= CANCUN {
            1_710_338_200
        } else {
            1_681_338_500
        },
        gas_limit: 30_000_000,
        difficulty: U256::ZERO,
        prevrandao: Some(B256::ZERO),
        excess_blob_gas: (number >= CANCUN).then_some(0),
        base_fee: Some(7),
        beneficiary: Address::repeat_byte(0xfe),
        ..Default::default()
    };
    let tx = TxInput {
        ty: 0,
        caller: SENDER,
        to,
        value: U256::from(value),
        data: data.into(),
        nonce: 0,
        gas_limit: 1_000_000,
        gas_price: 10,
        ..Default::default()
    };
    let go = |e| {
        let rules = xone_evm::spec::rules_at(&spec, number, block.timestamp, U256::ZERO).unwrap();
        run_tx_routed(e, w, &spec, rules, &block, None, vec![], &tx)
    };
    let (on_revm, on_evm2) = (go(Engine::Revm), go(Engine::Evm2));
    assert_eq!(
        seen(&on_revm.result),
        seen(&on_evm2.result),
        "the engines agree"
    );
    let (r, diff) = on_evm2.result.expect("the transaction runs");
    assert!(r.success, "the transaction succeeds");
    (on_evm2.fallback, diff.values().any(|d| d.deleted))
}

/// What a block sees of a run: the outcome and the diff, a removed account only as removed.
fn seen(r: &Result<(ExecResult, StateDiff), ExecError<Infallible>>) -> String {
    match r {
        Ok((r, diff)) => {
            let diff: Vec<String> = diff
                .iter()
                .map(|(a, d)| {
                    if d.deleted {
                        format!("{a} removed")
                    } else {
                        format!("{a} {d:?}")
                    }
                })
                .collect();
            format!("{r:?} {diff:?}")
        }
        Err(e) => format!("{e:?}"),
    }
}

#[test]
fn a_self_beneficiary_burn_before_cancun_stays_on_evm2() {
    let w = world().with(C, ETHER, SELF_BURN.to_vec());
    assert_eq!(run(&w, SHANGHAI, Some(C), 0, vec![]), (None, true));
}

#[test]
fn a_self_beneficiary_on_cancun_burns_nothing_and_stays_on_evm2() {
    let w = world().with(C, ETHER, SELF_BURN.to_vec());
    assert_eq!(run(&w, CANCUN, Some(C), 0, vec![]), (None, false));
}

#[test]
fn a_contract_created_and_burned_in_one_cancun_transaction_stays_on_evm2() {
    assert_eq!(
        run(&world(), CANCUN, None, ETHER, SELF_BURN.to_vec()),
        (None, true)
    );
}

#[test]
fn a_burn_in_a_reverted_frame_counts_nothing_and_stays_on_evm2() {
    // A calls B, which calls C (a burn) and then reverts: C and its ether are back
    let mut b = call(C, 0);
    b.extend_from_slice(&[0x60, 0, 0x60, 0, 0xfd]);
    let w = world()
        .with(A, 0, call(B, 0))
        .with(B, 0, b.clone())
        .with(C, ETHER, SELF_BURN.to_vec());
    assert_eq!(run(&w, SHANGHAI, Some(A), 0, vec![]), (None, false));
    // then A calls C itself: one burn of C's ether, not two
    let mut a = call(B, 0);
    a.extend(call(C, 0));
    let w = world()
        .with(A, 0, a)
        .with(B, 0, b)
        .with(C, ETHER, SELF_BURN.to_vec());
    assert_eq!(run(&w, SHANGHAI, Some(A), 0, vec![]), (None, true));
}

#[test]
fn value_sent_to_a_destroyed_account_burns_with_it_and_stays_on_evm2() {
    // A calls C (a burn), then D, which self-destructs to C: C is removed at the end with D's
    // ether
    let mut a = call(C, 0);
    a.extend(call(D, 0));
    let mut d = vec![0x73];
    d.extend_from_slice(C.as_slice());
    d.push(0xff);
    let w = world()
        .with(A, 0, a)
        .with(C, ETHER, SELF_BURN.to_vec())
        .with(D, 3, d);
    assert_eq!(run(&w, SHANGHAI, Some(A), 0, vec![]), (None, true));
}

#[test]
fn a_traced_burn_keeps_its_evm2_result() {
    // the traced run counts the burns as it goes; before, it left the guard the untraced run
    // passed and the traced call failed
    #[derive(Default)]
    struct Sd(usize);
    impl Tracer for Sd {
        fn selfdestruct(&mut self, _: Address, _: Address, _: U256) {
            self.0 += 1;
        }
    }
    let w = world().with(C, ETHER, SELF_BURN.to_vec());
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let block = XdcBlock {
        number: SHANGHAI,
        timestamp: 1_681_338_500,
        gas_limit: 30_000_000,
        difficulty: U256::ZERO,
        prevrandao: Some(B256::ZERO),
        base_fee: Some(7),
        beneficiary: Address::repeat_byte(0xfe),
        ..Default::default()
    };
    let tx = TxInput {
        ty: 0,
        caller: SENDER,
        to: Some(C),
        gas_limit: 1_000_000,
        gas_price: 10,
        ..Default::default()
    };
    let rules = xone_evm::spec::rules_at(&spec, SHANGHAI, block.timestamp, U256::ZERO).unwrap();
    let mut sd = Sd::default();
    let r = run_tx_routed_traced(
        Engine::Evm2,
        &w,
        &spec,
        rules,
        &block,
        None,
        vec![],
        &tx,
        &mut sd,
    );
    assert_eq!(r.fallback, None);
    let (r, _) = r.result.expect("the traced run is kept");
    assert!(r.success);
    assert_eq!(sd.0, 1, "the tracer saw the self-destruct");
}
