#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! A JS (live) trace of a message runs on evm2 under `--exec.backend evm2`, with every hook call,
//! every `db` read, the call result and `result(ctx, db)` as revm gives them: calls, a REVERT, a
//! CREATE, a value transfer, and a message whose top frame halts.

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::Value;
use std::{cell::RefCell, rc::Rc, sync::atomic::AtomicBool};
use xone_evm::api::Engine;
use xone_executor::{
    call::{call_traced_live, CallMsg},
    evm2_counts,
    live::{EnterFrame, ExitFrame, LiveDb, LiveHooks, LiveTxOutcome, StepLog},
    set_exec_backend,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

/// The backend and the evm2 counts are process-wide: one test at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Every hook call with every field, and what `db` says of the step's accounts.
struct Record {
    watch: Vec<Address>,
    out: Vec<String>,
}

impl Record {
    fn reads(&self, db: &mut dyn LiveDb) -> String {
        let r: Vec<_> = self
            .watch
            .iter()
            .map(|a| {
                (
                    db.balance(*a),
                    db.nonce(*a),
                    db.code(*a).len(),
                    db.exists(*a),
                    db.state(*a, B256::with_last_byte(1)),
                    db.state(*a, B256::with_last_byte(2)),
                )
            })
            .collect();
        format!("{r:?}")
    }
}

impl LiveHooks for Record {
    fn step(&mut self, l: &StepLog, db: &mut dyn LiveDb) -> Result<(), String> {
        let r = self.reads(db);
        self.out.push(format!("step {l:?} {r}"));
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
    fn finish(&mut self, o: &LiveTxOutcome, db: &mut dyn LiveDb) -> Result<Value, String> {
        let r = self.reads(db);
        Ok(Value::from(format!("{:?} {:?} {r}", o.error, o.gas_used)))
    }
}

fn p20(a: Address) -> Vec<u8> {
    [&[0x73][..], a.as_slice()].concat()
}

#[test]
fn a_js_trace_of_a_message_runs_on_evm2_with_what_revm_gives() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // XDC mainnet rules late enough for EIP-2929 cold and warm costs
    let spec = xone_chainspec::mainnet();
    let header = Header {
        number: 120_000_000,
        gas_limit: 420_000_000,
        timestamp: 1,
        difficulty: U256::from(1),
        ..Header::default()
    };
    let (from, a, b, c) = (
        Address::repeat_byte(0x11),
        Address::repeat_byte(0xa0),
        Address::repeat_byte(0xb0),
        Address::repeat_byte(0xc0),
    );
    // A: SSTORE 2 := 9; CALL B with 3 wei; CALL C; CREATE (init code RETURNs nothing); STOP
    let call = |to: Address, value: u8| {
        let mut v = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, value];
        v.extend(p20(to));
        v.extend([0x61, 0xff, 0xff, 0xf1, 0x50]);
        v
    };
    let mut a_code = vec![0x60, 9, 0x60, 2, 0x55];
    a_code.extend(call(b, 3));
    a_code.extend(call(c, 0));
    a_code.extend([0x64, 0x60, 0x00, 0x60, 0x00, 0xf3, 0x60, 0, 0x52]);
    a_code.extend([0x60, 5, 0x60, 27, 0x60, 0, 0xf0, 0x50, 0x00]);
    // B: SLOAD 1; SSTORE 1 := 4; STOP. C: REVERT. D (the halting message's target): ADD
    let b_code = vec![0x60, 1, 0x54, 0x50, 0x60, 4, 0x60, 1, 0x55, 0x00];
    let c_code = vec![0x60, 0, 0x60, 0, 0xfd];
    let mut w = World::default();
    for (at, code, balance) in [(a, a_code, 100u64), (b, b_code, 0), (c, c_code, 0)] {
        let code = Bytes::from(code);
        let hash = alloy_primitives::keccak256(&code);
        w.accounts.insert(
            at,
            Account {
                balance: WideBalance::from(U256::from(balance)),
                nonce: 1,
                code_hash: hash,
                ..Account::default()
            },
        );
        w.codes.insert(hash, code);
    }
    w.accounts.insert(
        from,
        Account {
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(20))),
            ..Account::default()
        },
    );
    w.slots.insert((b, B256::with_last_byte(1)), U256::from(6));
    let created = a.create(1);
    let watch = vec![from, a, b, c, created];
    let msgs = [
        CallMsg {
            from,
            to: Some(a),
            gas: 1_000_000,
            ..CallMsg::default()
        },
        // a top frame that halts on a stack underflow
        CallMsg {
            from,
            gas: 100_000,
            data: Bytes::from_static(&[0x60, 1, 0x01]),
            ..CallMsg::default()
        },
    ];
    for (i, m) in msgs.iter().enumerate() {
        let run = |e: Engine| {
            set_exec_backend(e).unwrap();
            let hook = Rc::new(RefCell::new(Record {
                watch: watch.clone(),
                out: Vec::new(),
            }));
            let (r, o) = call_traced_live(
                &spec,
                &w,
                &header,
                &w,
                m,
                hook.clone(),
                u64::MAX,
                None,
                &AtomicBool::new(false),
            )
            .unwrap();
            let out = std::mem::take(&mut hook.borrow_mut().out);
            (format!("{r:?}"), format!("{o:?}"), out)
        };
        let on_revm = run(Engine::Revm);
        let before = evm2_counts().evm2;
        let on_evm2 = run(Engine::Evm2);
        set_exec_backend(Engine::Revm).unwrap();
        assert_eq!(evm2_counts().evm2, before + 1, "{:?}", evm2_counts());
        assert!(on_revm.2.len() > 3, "{:#?}", on_revm.2);
        let first = on_revm.2.iter().zip(&on_evm2.2).position(|(x, y)| x != y);
        assert!(
            first.is_none() && on_revm.2.len() == on_evm2.2.len(),
            "first difference at {first:?}:\nrevm {:?}\nevm2 {:?}",
            first.map(|i| &on_revm.2[i]),
            first.map(|i| &on_evm2.2[i])
        );
        assert_eq!(on_revm.0, on_evm2.0);
        assert_eq!(on_revm.1, on_evm2.1);
        // the halt keeps revm's text (with the step), and `result` reads the state after the run
        let want = [
            "0x0000000000000000000000000000000000000000000000000000000000000009",
            "stack underflow (1 <=> 2)",
        ];
        assert!(
            on_evm2.1.contains(want[i]) || on_evm2.0.contains(want[i]),
            "{} {}",
            on_evm2.0,
            on_evm2.1
        );
    }
}
