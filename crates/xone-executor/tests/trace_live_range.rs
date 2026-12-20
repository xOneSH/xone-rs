#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! A block traced by runs (the parallel JS block trace gives each worker one run) gives the same live
//! tracer outcomes as one serial pass, for every split of the block. The block mixes value transfers, a sign
//! transaction (0x89), an XDCx empty transaction (0x91), storage writes, logs and a revert. The hook keeps a
//! counter across steps that only its per-transaction reset clears, so a run that leaks tracer state from an
//! earlier transaction, or starts on the wrong pre-state, shows in the outcomes.

mod support;

use alloy_primitives::{keccak256, Address, Bytes, U256};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::{cell::RefCell, rc::Rc};
use support::World;
use xone_consensus::verify::Body;
use xone_executor::{
    live::{LiveDb, LiveHooks, LiveTxOutcome, StepLog},
    trace_block_live, trace_block_live_range,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

fn key() -> SigningKey {
    SigningKey::from_slice(&[1u8; 32]).unwrap()
}

fn sender() -> Address {
    let pk = key().verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

fn signed(to: Address, nonce: u64, chain_id: u64, data: &[u8]) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sign {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        chain_id: u64,
        r: u8,
        s: u8,
    }
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sent {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let hash = keccak256(alloy_rlp::encode(&Sign {
        nonce,
        gas_price: 1,
        gas: 100_000,
        to,
        value: U256::from(nonce),
        data: Bytes::copy_from_slice(data),
        chain_id,
        r: 0,
        s: 0,
    }));
    let (sig, rec) = key().sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    Bytes::from(alloy_rlp::encode(&Sent {
        nonce,
        gas_price: 1,
        gas: 100_000,
        to,
        value: U256::from(nonce),
        data: Bytes::copy_from_slice(data),
        v: U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2),
        r: U256::from_be_slice(&b[..32]),
        s: U256::from_be_slice(&b[32..]),
    }))
}

/// Counts steps, sums the gas seen and keeps the opcodes of one transaction.
#[derive(Default)]
struct Recorder {
    steps: u64,
    gas: u64,
    ops: Vec<u8>,
}

impl LiveHooks for Recorder {
    fn step(&mut self, log: &StepLog, _: &mut dyn LiveDb) -> Result<(), String> {
        self.steps += 1;
        self.gas = self.gas.wrapping_add(log.gas);
        self.ops.push(log.op);
        Ok(())
    }

    fn finish(&mut self, o: &LiveTxOutcome, _: &mut dyn LiveDb) -> Result<Value, String> {
        Ok(json!({
            "steps": self.steps,
            "gas": self.gas,
            "ops": self.ops,
            "used": o.gas_used,
            "output": o.output.to_string(),
            "to": o.to.map(|a| a.to_string()),
            "value": o.value.to_string(),
        }))
    }

    fn reset(&mut self) -> Result<(), String> {
        *self = Self::default();
        Ok(())
    }
}

/// A V1 header of block 1 sealed by `key()`.
fn sealed(parent: &Header) -> Header {
    let mut h = Header {
        parent_hash: parent.hash(),
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 1,
        extra_data: vec![0u8; 32 + 65].into(),
        ..Header::default()
    };
    let (sig, rec) = key()
        .sign_prehash_recoverable(h.seal_hash().as_slice())
        .unwrap();
    let mut extra = vec![0u8; 32];
    extra.extend_from_slice(&sig.to_bytes());
    extra.push(rec.to_byte());
    h.extra_data = extra.into();
    h
}

#[test]
fn every_split_of_a_block_traces_like_one_serial_pass() {
    let spec = xone_chainspec::devnet();
    let store = Address::repeat_byte(0x11);
    let reverter = Address::repeat_byte(0x12);
    let destroyer = Address::repeat_byte(0x13);
    // CALLVALUE PUSH1 0 SSTORE, CALLVALUE PUSH1 0 LOG1, STOP: a write and a log per call
    let store_code = Bytes::from_static(&[0x34, 0x60, 0, 0x55, 0x34, 0x60, 0, 0x60, 0, 0xa1, 0x00]);
    // PUSH1 0 PUSH1 0 REVERT
    let revert_code = Bytes::from_static(&[0x60, 0, 0x60, 0, 0xfd]);
    // PUSH1 0x77 SELFDESTRUCT: sends its balance away
    let destroy_code = Bytes::from_static(&[0x60, 0x77, 0xff]);
    let mut w = World::default();
    w.accounts.insert(
        sender(),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(18))),
            ..Account::default()
        },
    );
    for (a, code) in [
        (store, &store_code),
        (reverter, &revert_code),
        (destroyer, &destroy_code),
    ] {
        w.accounts.insert(
            a,
            Account {
                nonce: 1,
                code_hash: keccak256(code),
                ..Account::default()
            },
        );
        w.codes.insert(keccak256(code), code.clone());
    }
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = sealed(&parent);
    let to = [
        store,
        Address::repeat_byte(0x77),
        Address::with_last_byte(0x89),
        store,
        reverter,
        store,
        Address::repeat_byte(0x78),
        destroyer,
        reverter,
        destroyer,
        store,
        store,
        // an XDCx empty transaction leaves the nonce alone here, so it goes last
        Address::with_last_byte(0x91),
    ];
    let body = Body {
        transactions: to
            .iter()
            .enumerate()
            .map(|(n, a)| signed(*a, n as u64, spec.chain_id, &[n as u8]))
            .collect(),
        uncles: vec![],
        withdrawals: None,
    };
    let n = body.transactions.len();
    let results = |o: Vec<LiveTxOutcome>| o.into_iter().map(|o| o.result).collect::<Vec<_>>();
    let hook = || -> Rc<RefCell<dyn LiveHooks>> { Rc::new(RefCell::new(Recorder::default())) };
    let serial = results(
        trace_block_live(
            &spec,
            &w,
            &header,
            &body,
            &parent,
            &w,
            None,
            hook(),
            1 << 20,
            None,
            None,
        )
        .unwrap(),
    );
    assert_eq!(serial.len(), n);
    assert!(
        serial.iter().any(|v| v["steps"] != 0) && serial.iter().any(|v| v["steps"] == 0),
        "the block runs code and has plain transfers: {serial:?}"
    );
    for workers in 1..=n {
        let mut joined = Vec::new();
        for i in 0..workers {
            let run = i * n / workers..(i + 1) * n / workers;
            let part = trace_block_live_range(
                &spec,
                &w,
                &header,
                &body,
                &parent,
                &w,
                Some(run.clone()),
                hook(),
                1 << 20,
                None,
                None,
            )
            .unwrap();
            assert_eq!(part.len(), run.len(), "{workers} workers, run {run:?}");
            joined.extend(results(part));
        }
        assert_eq!(joined, serial, "{workers} workers");
    }
}

#[test]
fn an_empty_or_out_of_range_run_is_refused() {
    let spec = xone_chainspec::devnet();
    let w = World::default();
    let parent = Header::default();
    let header = sealed(&parent);
    let body = Body {
        transactions: vec![signed(Address::repeat_byte(1), 0, spec.chain_id, &[])],
        uncles: vec![],
        withdrawals: None,
    };
    for run in [0..0, 0..2, 1..2] {
        let hook: Rc<RefCell<dyn LiveHooks>> = Rc::new(RefCell::new(Recorder::default()));
        assert!(
            trace_block_live_range(
                &spec,
                &w,
                &header,
                &body,
                &parent,
                &w,
                Some(run.clone()),
                hook,
                1 << 20,
                None,
                None,
            )
            .is_err(),
            "{run:?}"
        );
    }
}
