#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! A JS tracer's `db` reads (geth `StateDB` getters) warm nothing: a traced call spends the gas of
//! the untraced one. A journal load at a step would make the account warm, so a later BALANCE of it
//! would cost 100 instead of 2,600.

mod support;

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::Value;
use std::{cell::RefCell, rc::Rc, sync::atomic::AtomicBool};
use support::World;
use xone_executor::{
    call::{call, call_traced_live, CallMsg},
    live::{LiveDb, LiveHooks, LiveTxOutcome, StepLog},
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

/// Reads the balance, code, a slot and the existence of `who` at every step.
struct Reader {
    who: Address,
    seen: Vec<U256>,
}

impl LiveHooks for Reader {
    fn step(&mut self, _: &StepLog, db: &mut dyn LiveDb) -> Result<(), String> {
        self.seen.push(db.balance(self.who));
        let _ = (db.code(self.who), db.exists(self.who), db.nonce(self.who));
        let _ = db.state(self.who, B256::with_last_byte(1));
        Ok(())
    }

    fn finish(&mut self, _: &LiveTxOutcome, _: &mut dyn LiveDb) -> Result<Value, String> {
        Ok(Value::Null)
    }
}

#[test]
fn a_live_tracer_reading_the_state_leaves_the_gas_unchanged() {
    // XDC mainnet rules late enough for EIP-2929 cold and warm account costs
    let spec = xone_chainspec::mainnet();
    let who = Address::repeat_byte(0x77);
    let mut w = World::default();
    w.accounts.insert(
        who,
        Account {
            balance: WideBalance::from(U256::from(5)),
            ..Account::default()
        },
    );
    let header = Header {
        number: 120_000_000,
        gas_limit: 420_000_000,
        timestamp: 1,
        difficulty: U256::from(1),
        ..Header::default()
    };
    // POP(BALANCE(who)); POP(EXTCODESIZE(who)); STOP
    let mut data = vec![0x73];
    data.extend(who.as_slice());
    data.extend([0x31, 0x50, 0x73]);
    data.extend(who.as_slice());
    data.extend([0x3b, 0x50, 0x00]);
    let m = CallMsg {
        gas: 1_000_000,
        data: Bytes::from(data),
        ..CallMsg::default()
    };
    let plain = call(&spec, &w, &header, &w, &m).unwrap();
    let hook = Rc::new(RefCell::new(Reader { who, seen: vec![] }));
    let (traced, _) = call_traced_live(
        &spec,
        &w,
        &header,
        &w,
        &m,
        hook.clone(),
        u64::MAX,
        None,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(!hook.borrow().seen.is_empty());
    assert!(hook.borrow().seen.iter().all(|b| *b == U256::from(5)));
    assert_eq!(traced.gas_used, plain.gas_used);
}
