#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // integration test: a panic is the failure report
//! End to end: a contract calls each precompile of the XDC rows through `api::run_tx_on` on
//! both engines (XDC rules, the geth-XDC oracle's fork rows of every built-in network) and stores
//! the call's success, its return data hash and size. evm2 either returns exactly revm's result
//! and state diff, or `ExecError::Unsupported` naming an issue (an XDC rule still being ported);
//! a refusal is counted, never passed.

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
};
use xone_chainspec::{ChainSpec, Network};
use xone_evm::{
    api::{run_tx_on, AccountView, Engine, ExecError, ExecResult, State, StateDiff, TxInput},
    precompiles::{self, Outcome},
    spec::{XdcBlock, XdcRules, BASEFEE_OPCODE_WITHOUT_HEADER_FEE},
};

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    storage: HashMap<(Address, U256), U256>,
}

impl Mem {
    fn fund(mut self, a: Address) -> Self {
        let balance = U256::from(10u64).pow(U256::from(21));
        self.accounts.insert(
            a,
            AccountView {
                balance,
                code_hash: KECCAK256_EMPTY,
                ..Default::default()
            },
        );
        self
    }
    fn code(mut self, a: Address, code: &[u8]) -> Self {
        let code = Bytes::copy_from_slice(code);
        let code_hash = keccak256(&code);
        self.code.insert(code_hash, code);
        self.accounts.insert(
            a,
            AccountView {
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
        // an unset slot reads zero
        Ok(self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

/// What the two engines did with one transaction.
#[derive(Debug)]
enum Both {
    /// Same result and diff on both engines.
    Agree(ExecResult, StateDiff),
    /// evm2 refused it; the message names the issue.
    Unsupported(String),
}

fn both(spec: &ChainSpec, rules: &XdcRules, block: &XdcBlock, pre: &Mem, tx: &TxInput) -> Both {
    let run = |e| {
        run_tx_on(
            e,
            &mut pre.clone(),
            spec,
            rules.clone(),
            block,
            None,
            [],
            tx,
        )
    };
    let (a, da) = run(Engine::Revm).unwrap();
    match run(Engine::Evm2) {
        Err(ExecError::Unsupported(m)) => {
            assert!(m.contains('#'), "an Unsupported names its issue: {m}");
            Both::Unsupported(m)
        }
        Err(e) => panic!("evm2 failed where revm ran: {e:?}"),
        Ok((b, db)) => {
            let key = |r: &ExecResult| {
                (
                    r.gas_used,
                    r.execution_gas,
                    r.state_gas,
                    r.success,
                    r.created,
                    r.logs.clone(),
                )
            };
            assert_eq!(key(&a), key(&b), "result");
            assert_eq!(da, db, "state diff");
            Both::Agree(a, da)
        }
    }
}

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);

/// CALL `target` with `gas` and the calldata as input; slot 0 = success, slot 1 = keccak of the
/// return data, slot 2 = its size.
fn caller_code(target: Address, gas: u32) -> Vec<u8> {
    let mut c = vec![0x36, 0x60, 0, 0x60, 0, 0x37]; // CALLDATACOPY(0, 0, CALLDATASIZE)
    c.extend([0x60, 0, 0x60, 0, 0x36, 0x60, 0, 0x60, 0, 0x73]);
    c.extend(target.0);
    c.push(0x62);
    c.extend(&gas.to_be_bytes()[1..]);
    c.push(0xf1); // CALL
    c.extend([0x60, 0, 0x55]); // SSTORE(0, success)
    c.extend([0x3d, 0x60, 2, 0x55]); // SSTORE(2, RETURNDATASIZE)
    c.extend([0x3d, 0x60, 0, 0x60, 0, 0x3e]); // RETURNDATACOPY(0, 0, RETURNDATASIZE)
    c.extend([0x3d, 0x60, 0, 0x20, 0x60, 1, 0x55]); // SSTORE(1, KECCAK256(0, RETURNDATASIZE))
    c.push(0x00);
    c
}

#[derive(Deserialize)]
struct File {
    networks: BTreeMap<String, Net>,
    probes: BTreeMap<String, String>,
}
#[derive(Deserialize)]
struct Net {
    rows: Vec<PcRow>,
}
#[derive(Deserialize)]
struct PcRow {
    number: u64,
}

#[test]
fn every_xdc_precompile_row_agrees_through_run_tx() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/evm/precompiles.json"
    );
    let f: File = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut agree, mut refused, mut ok_calls) = (0, BTreeMap::<String, usize>::new(), 0);
    let mut rows_run = 0;
    for net in Network::ALL {
        let spec = net.spec();
        for r in &f.networks[net.name()].rows {
            let n = r.number;
            let mut rules = xone_evm::spec::rules(&spec, n).unwrap();
            // the fee to the coinbase owner is not on evm2 yet; every other rule is the
            // network's own
            rules.fee_to_owner = false;
            if rules.spec_id < xone_evm::spec::SpecId::BYZANTIUM {
                continue; // RETURNDATASIZE
            }
            rows_run += 1;
            let row = precompiles::row(&spec, &rules, n);
            let b = block(n, Some(BASEFEE_OPCODE_WITHOUT_HEADER_FEE));
            for a in row.executing() {
                // the oracle has a gas probe for 0x01-0x0a and the XDCx set; the BLS set and
                // P256VERIFY get the empty and 64-byte inputs only
                let probe = match f.probes.get(&format!("{a:#x}")) {
                    Some(h) => hex::decode(h).unwrap(),
                    None => vec![],
                };
                for input in [probe, vec![], vec![0x5a; 64]] {
                    let mut gases = vec![1_000_000u32];
                    if let Some(Outcome::Success(g, _)) = row.call(&a, &input, 1_000_000) {
                        let g = u32::try_from(g).unwrap();
                        gases.extend([g, g.saturating_sub(1)]);
                    }
                    for gas in gases {
                        let pre = Mem::default()
                            .fund(SENDER)
                            .code(CONTRACT, &caller_code(a, gas));
                        let tx = TxInput {
                            caller: SENDER,
                            to: Some(CONTRACT),
                            gas_limit: 5_000_000,
                            gas_price: u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
                            data: Bytes::from(input.clone()),
                            ..Default::default()
                        };
                        match both(&spec, &rules, &b, &pre, &tx) {
                            Both::Agree(res, diff) => {
                                assert!(res.success, "{} {n} {a}", net.name());
                                let called =
                                    diff.get(&CONTRACT).and_then(|d| d.slots.get(&U256::ZERO));
                                ok_calls += usize::from(called == Some(&U256::from(1)));
                                agree += 1;
                            }
                            Both::Unsupported(m) => *refused.entry(m).or_default() += 1,
                        }
                    }
                }
            }
        }
    }
    eprintln!(
        "{rows_run} rows, {agree} transactions agree ({ok_calls} with a successful precompile call), refused by evm2: {refused:#?}"
    );
    assert!(agree > 1_000 && ok_calls > 500, "{agree} {ok_calls}");
}

/// The XDCx precompiles, the XDC 0x0a stub and XDC Berlin MODEXP each change the result against
/// evm2's stock set for the same fork, so agreement above is the XDC rows, not stock prices.
#[test]
fn the_xdc_rows_are_not_evm2_stock() {
    use evm2::evm::precompile::PrecompileProvider;
    let spec = Network::Mainnet.spec();
    let rules = xone_evm::spec::rules(&spec, 1_000).unwrap();
    let row = precompiles::row(&spec, &rules, 1_000);
    assert!(row.xdcx);
    let stock = evm2::Precompiles::<evm2::BaseEvmTypes>::base(evm2::SpecId::BYZANTIUM);
    for a in [0x1e, 0x28, 0x29, 0x2a].map(Address::with_last_byte) {
        assert!(row.executing().contains(&a) && !stock.contains(&a), "{a}");
    }
}

fn block(number: u64, base_fee: Option<u64>) -> XdcBlock {
    XdcBlock {
        number,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee,
        ..Default::default()
    }
}
