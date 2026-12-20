#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! EIP-7709 on the devnet row `eip7709Time`: `BLOCKHASH` reads the EIP-2935 history contract at
//! SLOAD prices on both engines, and leaves the history contract's account cold.
//!
//! The contract times each step with `GAS` and stores the gas into its own slots, so the gas of
//! the BLOCKHASH and of a following `BALANCE` of the history address is in the state diff that
//! both engines must agree on: a warmed account would show as 107 instead of 2,607.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::ChainSpec;
use xone_evm::{
    api::{run_tx_on, AccountView, Engine, ExecResult, State, StateDiff, TxInput},
    eip7709::HISTORY_STORAGE_ADDRESS,
    spec::XdcBlock,
};

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    storage: HashMap<(Address, U256), U256>,
}

impl Mem {
    fn put(mut self, a: Address, balance: u64, code: &[u8]) -> Self {
        let code = Bytes::copy_from_slice(code);
        let code_hash = if code.is_empty() {
            KECCAK256_EMPTY
        } else {
            keccak256(&code)
        };
        self.code.insert(code_hash, code);
        self.accounts.insert(
            a,
            AccountView {
                balance: U256::from(balance),
                code_hash,
                ..Default::default()
            },
        );
        self
    }
}

impl State for &mut Mem {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).cloned())
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        Ok(self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, n: u64) -> Result<B256, Infallible> {
        // the pre-7709 BLOCKHASH answer, distinct from the history contract's slot
        Ok(B256::from(U256::from(n + 0x1000)))
    }
}

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);
const NUMBER: u64 = 300;
/// In the window: 299 is the parent, 44 the oldest (NUMBER - 256).
const IN: u64 = 44;
/// Outside it: 257 blocks back.
const OUT: u64 = 43;
/// The history contract's value for IN.
const HASH: u64 = 0xabcd;

const GAS: u8 = 0x5a;
const POP: u8 = 0x50;
const SWAP1: u8 = 0x90;
const SUB: u8 = 0x03;
const SSTORE: u8 = 0x55;
const BLOCKHASH: u8 = 0x40;
const BALANCE: u8 = 0x31;

/// `body` timed: slot `out` = the gas of `body` plus the closing GAS (2).
fn timed(c: &mut Vec<u8>, body: &[u8], out: u8) {
    c.push(GAS);
    c.extend_from_slice(body);
    c.extend_from_slice(&[GAS, SWAP1, SUB, 0x60, out, SSTORE]);
}

fn blockhash(arg: u64) -> Vec<u8> {
    let [a, b] = u16::try_from(arg).unwrap().to_be_bytes();
    vec![0x61, a, b, BLOCKHASH, POP]
}

/// Slots 1 to 4: BLOCKHASH(IN), again, BLOCKHASH(OUT), BALANCE(history); 5: BLOCKHASH(IN),
/// 6: BLOCKHASH(OUT).
fn code() -> Vec<u8> {
    let mut c = Vec::new();
    timed(&mut c, &blockhash(IN), 1);
    timed(&mut c, &blockhash(IN), 2);
    timed(&mut c, &blockhash(OUT), 3);
    let mut bal = vec![0x73];
    bal.extend_from_slice(HISTORY_STORAGE_ADDRESS.as_slice());
    bal.extend_from_slice(&[BALANCE, POP]);
    timed(&mut c, &bal, 4);
    for (arg, out) in [(IN, 5u8), (OUT, 6)] {
        let mut b = blockhash(arg);
        b.pop();
        c.extend_from_slice(&b);
        c.extend_from_slice(&[0x60, out, SSTORE]);
    }
    c.push(0x00);
    c
}

fn pre() -> Mem {
    let mut m = Mem::default()
        .put(SENDER, 1_000_000_000_000_000_000, &[])
        .put(CONTRACT, 0, &code())
        .put(HISTORY_STORAGE_ADDRESS, 0, &[0x00]);
    m.storage
        .insert((HISTORY_STORAGE_ADDRESS, U256::from(IN)), U256::from(HASH));
    m
}

fn spec(row: bool, forks: &str) -> ChainSpec {
    let r = if row { r#","eip7709Time":0"# } else { "" };
    ChainSpec::from_genesis_json(&format!(
        r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0{forks}{r}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        z = "0".repeat(64),
        a = "0".repeat(40),
    ))
    .unwrap()
}

/// Prague, Amsterdam, Bogota, with the timed cold BALANCE of each: 2,600 + 7, and Amsterdam's
/// cold account access of 3,000 + 7.
const FORKS: [(&str, u64); 3] = [
    ("", 2_607),
    (r#","osakaTime":0,"amsterdamTime":0"#, 3_007),
    (r#","osakaTime":0,"amsterdamTime":0,"bogotaTime":0"#, 3_007),
];

/// Both engines on `tx`; they must agree on the result and the state diff.
fn both(spec: &ChainSpec, tx: &TxInput) -> (ExecResult, StateDiff) {
    let rules = xone_evm::spec::rules_at(spec, NUMBER, NUMBER, U256::ZERO).unwrap();
    let block = XdcBlock {
        number: NUMBER,
        timestamp: NUMBER,
        gas_limit: 30_000_000,
        base_fee: Some(7),
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };
    let run = |e| run_tx_on(e, &mut pre(), spec, rules.clone(), &block, None, [], tx).unwrap();
    let (a, da) = run(Engine::Revm);
    let (b, db) = run(Engine::Evm2);
    let key = |r: &ExecResult| (r.gas_used, r.execution_gas, r.state_gas, r.success);
    assert_eq!(key(&a), key(&b), "result");
    assert_eq!(da, db, "state diff");
    assert!(a.success);
    (a, da)
}

fn tx(spec: &ChainSpec, access_list: Vec<(Address, Vec<B256>)>) -> TxInput {
    TxInput {
        ty: 2,
        caller: SENDER,
        to: Some(CONTRACT),
        gas_limit: 1_000_000,
        gas_price: 7,
        priority_fee: Some(0),
        chain_id: Some(spec.chain_id),
        access_list,
        ..Default::default()
    }
}

fn slots(d: &StateDiff) -> Vec<u64> {
    (1..=6)
        .map(|k| {
            let v = d
                .get(&CONTRACT)
                .and_then(|x| x.slots.get(&U256::from(k)).copied())
                .unwrap_or(U256::ZERO);
            u64::try_from(v).unwrap()
        })
        .collect()
}

/// PUSH2 + BLOCKHASH 20 + POP + GAS: 27 before the SLOAD gas; PUSH20 + POP + GAS: 7 before the
/// account access.
#[test]
fn blockhash_is_a_cold_sload_of_the_history_contract_and_the_account_stays_cold() {
    for (forks, cold) in FORKS {
        let s = spec(true, forks);
        let (_, d) = both(&s, &tx(&s, vec![]));
        // a cold slot (100 + 2,000), then warm; outside the window 0 and no SLOAD; the account
        // is still cold for BALANCE
        assert_eq!(slots(&d), [2_127, 127, 27, cold, HASH, 0], "{forks}");
    }
}

/// An access list warming the account and the slot: the BLOCKHASH pays the warm SLOAD only and
/// BALANCE the warm access.
#[test]
fn an_access_list_warms_the_history_slot_and_account() {
    let key = B256::from(U256::from(IN));
    for (forks, _) in FORKS {
        let s = spec(true, forks);
        let (_, d) = both(&s, &tx(&s, vec![(HISTORY_STORAGE_ADDRESS, vec![key])]));
        assert_eq!(slots(&d), [127, 127, 27, 107, HASH, 0], "{forks}");
        // the account alone: the slot is still cold
        let (_, d) = both(&s, &tx(&s, vec![(HISTORY_STORAGE_ADDRESS, vec![])]));
        assert_eq!(slots(&d), [2_127, 127, 27, 107, HASH, 0], "{forks}");
    }
}

/// Without the row BLOCKHASH is the 20-gas block hash lookup and never touches the contract.
#[test]
fn without_the_row_blockhash_is_the_block_hash() {
    for (forks, cold) in FORKS {
        let s = spec(false, forks);
        let (_, d) = both(&s, &tx(&s, vec![]));
        assert_eq!(slots(&d), [27, 27, 27, cold, IN + 0x1000, 0], "{forks}");
    }
}

/// Out of gas in the cold surcharge halts on both engines (the same gas used, no state).
#[test]
fn the_cold_surcharge_can_run_out_of_gas() {
    let s = spec(true, "");
    // what the transaction needs up to the BLOCKHASH, and a gas ladder around the 2,100
    let (full, _) = both(&s, &tx(&s, vec![]));
    let mut halted = 0;
    for gas in (21_000..full.gas_used).step_by(97) {
        let mut t = tx(&s, vec![]);
        t.gas_limit = gas;
        let rules = xone_evm::spec::rules_at(&s, NUMBER, NUMBER, U256::ZERO).unwrap();
        let block = XdcBlock {
            number: NUMBER,
            timestamp: NUMBER,
            gas_limit: 30_000_000,
            base_fee: Some(7),
            prevrandao: Some(B256::ZERO),
            ..Default::default()
        };
        let run = |e| run_tx_on(e, &mut pre(), &s, rules.clone(), &block, None, [], &t);
        match (run(Engine::Revm), run(Engine::Evm2)) {
            (Ok((a, da)), Ok((b, db))) => {
                assert_eq!((a.gas_used, a.success), (b.gas_used, b.success), "{gas}");
                assert_eq!(da, db, "{gas}");
                if !a.success {
                    halted += 1;
                }
            }
            (Err(_), Err(_)) => {}
            (a, b) => panic!("{gas}: revm {a:?} evm2 {b:?}"),
        }
    }
    assert!(halted > 0);
}
