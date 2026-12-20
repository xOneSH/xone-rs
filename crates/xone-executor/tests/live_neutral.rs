#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! A live (JS) tracer on the neutral hooks gives the same `step`, `fault`, `enter` and `exit`
//! calls, with the same fields and the same `db` reads, on revm and on evm2, and spends no gas:
//! calls, a DELEGATECALL, a REVERT, an invalid jump, a stack underflow and a CREATE.

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::Value;
use std::{cell::RefCell, collections::HashMap, convert::Infallible, rc::Rc};
use xone_chainspec::Network;
use xone_evm::api::{run_tx_on, run_tx_routed_traced, AccountView, Engine, State, TxInput};
use xone_evm::spec::XdcBlock;
use xone_executor::live::{
    EnterFrame, ExitFrame, LiveDb, LiveHooks, LiveTracer, LiveTxOutcome, StepLog,
};

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    slots: HashMap<(Address, U256), U256>,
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
        Ok(self.slots.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

/// Every hook call, with every field and what `db` says of the step's accounts.
struct Record {
    to: Address,
    out: Vec<String>,
}

impl LiveHooks for Record {
    fn step(&mut self, l: &StepLog, db: &mut dyn LiveDb) -> Result<(), String> {
        let reads = (
            db.balance(l.address),
            db.state(l.address, B256::with_last_byte(2)),
            db.state(l.address, B256::with_last_byte(1)),
            db.exists(l.caller),
            db.nonce(self.to),
            db.code(l.address).len(),
        );
        self.out.push(format!("step {l:?} {reads:?}"));
        Ok(())
    }
    fn fault(&mut self, l: &StepLog, _: &mut dyn LiveDb) -> Result<(), String> {
        self.out
            .push(format!("fault {} {} {:?}", l.pc, l.op_name(), l.error));
        Ok(())
    }
    fn enter(&mut self, f: &EnterFrame) -> Result<(), String> {
        self.out.push(format!("enter {f:?}"));
        Ok(())
    }
    fn exit(&mut self, f: &ExitFrame) -> Result<(), String> {
        self.out.push(format!("exit {f:?}"));
        Ok(())
    }
    fn has_enter(&self) -> bool {
        true
    }
    fn finish(&mut self, _: &LiveTxOutcome, db: &mut dyn LiveDb) -> Result<Value, String> {
        Ok(Value::from(
            db.state(self.to, B256::with_last_byte(2)).to_string(),
        ))
    }
}

fn p20(a: Address) -> Vec<u8> {
    [&[0x73][..], a.as_slice()].concat()
}

/// A call op to `a` with 65,535 gas: `words` zero words, the address, the gas, the op, POP.
fn call(op: u8, a: Address, words: usize) -> Vec<u8> {
    let mut c = [0x60, 0].repeat(words);
    c.extend(p20(a));
    c.extend([0x61, 0xff, 0xff, op, 0x50]);
    c
}

#[test]
fn a_live_tracer_gives_the_same_calls_and_reads_on_both_engines_and_spends_no_gas() {
    let spec = Network::Apothem.spec().with_ethereum_rules();
    let n = 90_000_000;
    let block = XdcBlock {
        number: n,
        gas_limit: 30_000_000,
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };
    let at = |b: u8| Address::repeat_byte(b);
    let (to, b, c, d, e) = (at(2), at(0xb0), at(0xc0), at(0xd0), at(0xe0));
    let tx = TxInput {
        caller: at(1),
        to: Some(to),
        gas_limit: 1_000_000,
        gas_price: 0,
        ..Default::default()
    };
    // A: SSTORE 2 := 9; CALL B; CALL C; CALL D; CREATE (init code RETURNs nothing); STOP
    let mut a_code = vec![0x60, 9, 0x60, 2, 0x55];
    a_code.extend(call(0xf1, b, 5));
    a_code.extend(call(0xf1, c, 5));
    a_code.extend(call(0xf1, d, 5));
    a_code.extend([0x64, 0x60, 0x00, 0x60, 0x00, 0xf3, 0x60, 0, 0x52]);
    a_code.extend([0x60, 5, 0x60, 27, 0x60, 0, 0xf0, 0x50, 0x00]);
    // B: SLOAD 1; DELEGATECALL E (which REVERTs); STOP
    let mut b_code = vec![0x60, 1, 0x54, 0x50];
    b_code.extend(call(0xf4, e, 4));
    b_code.push(0x00);
    // C: an invalid jump; D: ADD on an empty stack; E: REVERT
    let codes = [
        (to, a_code),
        (b, b_code),
        (c, vec![0x60, 0, 0x56]),
        (d, vec![0x01]),
        (e, vec![0x60, 0, 0x60, 0, 0xfd]),
    ];
    let mut m = Mem::default();
    for (a, code) in codes {
        let code = Bytes::from(code);
        let hash = alloy_primitives::keccak256(&code);
        m.accounts.insert(
            a,
            AccountView {
                code_hash: hash,
                code: Some(code.clone()),
                nonce: 1,
                ..Default::default()
            },
        );
        m.code.insert(hash, code);
    }
    m.slots.insert((b, U256::from(1)), U256::from(6));
    let rules = || xone_evm::spec::rules(&spec, n).unwrap();
    let traced = |engine: Engine| {
        let rec = Rc::new(RefCell::new(Record {
            to,
            out: Vec::new(),
        }));
        let mut t = LiveTracer::new(rec.clone(), u64::MAX, None);
        t.set_rules(&rules());
        let mut st = m.clone();
        let r = run_tx_routed_traced(
            engine,
            &mut st,
            &spec,
            rules(),
            &block,
            None,
            [],
            &tx,
            &mut t,
        );
        assert_eq!(r.fallback, None);
        let (r, _) = r.result.unwrap();
        assert!(r.success, "{r:?}");
        assert!(t.live_error().is_none(), "{:?}", t.live_error());
        let out = std::mem::take(&mut rec.borrow_mut().out);
        (r.gas_used, out)
    };
    let untraced = |engine: Engine| {
        run_tx_on(
            engine,
            &mut m.clone(),
            &spec,
            rules(),
            &block,
            None,
            [],
            &tx,
        )
        .unwrap()
        .0
        .gas_used
    };
    let (on_revm, on_evm2) = (traced(Engine::Revm), traced(Engine::Evm2));
    let has = |p: &str| on_revm.1.iter().filter(|l| l.starts_with(p)).count();
    // CREATE: 32,000 and 2 for the init code word (EIP-3860), not the gas it forwards. The top
    // frame and B, C, D, E and the create; faults of E's REVERT and C's jump, none for
    // D's underflow (a step error)
    assert_eq!(has("enter "), 6, "{:#?}", on_revm.1);
    assert_eq!(has("exit "), 6);
    assert_eq!(has("fault "), 2, "{:#?}", on_revm.1);
    assert!(on_revm
        .1
        .iter()
        .any(|l| l.contains("op: 1,") && l.contains("stack underflow")));
    // a step of the init code has no input
    assert!(on_revm
        .1
        .iter()
        .any(|l| l.contains("op: 243,") && l.contains("depth: 2,") && l.contains("input: 0x,")));
    let create: Vec<_> = on_revm
        .1
        .iter()
        .filter(|l| l.contains("op: 240,"))
        .collect();
    assert!(
        create.iter().any(|l| l.contains("cost: 32002,")),
        "{create:#?}"
    );
    if on_revm != on_evm2 {
        let first = on_revm.1.iter().zip(&on_evm2.1).position(|(a, b)| a != b);
        let at = first.unwrap_or(on_revm.1.len().min(on_evm2.1.len()));
        panic!(
            "first difference at {at}:\nrevm {:?}\nevm2 {:?}\n(gas {} {}, lines {} {})",
            on_revm.1.get(at),
            on_evm2.1.get(at),
            on_revm.0,
            on_evm2.0,
            on_revm.1.len(),
            on_evm2.1.len()
        );
    }
    assert_eq!(on_revm.0, untraced(Engine::Revm));
    assert_eq!(on_evm2.0, untraced(Engine::Evm2));
}
