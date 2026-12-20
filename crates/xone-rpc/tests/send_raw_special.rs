#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `eth_sendRawTransaction` must refuse a transaction whose `to` is the XDC
//! BlockSigners or RandomizeSMC system contract, with the canonical message,
//! before the pool sees it. Any other destination still reaches the pool.

mod common;
use common::{ask, req, Chain, Cons, Net, St};

use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::Encodable;
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use xone_evm::route::{BLOCK_SIGNERS, RANDOMIZE, XDCX};
use xone_rpc::{
    api::{Backend, PoolApi},
    server::{Limits, Rpc},
};

const SPECIAL_MSG: &str =
    "don't allow transaction sent to BlockSigners & RandomizeSMC smart contract via API";

struct Pool {
    /// Times the pool was asked to admit a raw transaction.
    admitted: AtomicU64,
}

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        Default::default()
    }
    fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
        self.admitted.fetch_add(1, Ordering::SeqCst);
        Err("nonce too low".into())
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(1u64)
    }
}

/// Replay-protected legacy transaction (EIP-155 `v` for Apothem, chain id 51).
fn legacy_raw(to: Option<Address>) -> String {
    let mut body = Vec::new();
    0u64.encode(&mut body);
    1u64.encode(&mut body); // gas price
    21_000u64.encode(&mut body);
    match to {
        Some(a) => a.encode(&mut body),
        None => Bytes::new().encode(&mut body),
    }
    U256::ZERO.encode(&mut body);
    Bytes::new().encode(&mut body);
    (51u64 * 2 + 35).encode(&mut body);
    U256::from(1u64).encode(&mut body);
    U256::from(1u64).encode(&mut body);
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    format!("0x{}", alloy_primitives::hex::encode(out))
}

fn rpc() -> (Arc<Rpc>, Arc<Pool>) {
    let pool = Arc::new(Pool {
        admitted: AtomicU64::new(0),
    });
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem())),
            state: Arc::new(St),
            pool: pool.clone(),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned()]).expect("known namespace");
    (r, pool)
}

/// A protected legacy transaction to 0x89 or 0x90 must be refused with the
/// canonical string and must not reach the pool. A call to another address,
/// and a contract creation, still reach the pool.
#[test]
fn send_raw_transaction_refuses_a_tx_to_the_block_signers_or_randomize_contracts() {
    let (r, pool) = rpc();
    for to in [BLOCK_SIGNERS, RANDOMIZE] {
        let before = pool.admitted.load(Ordering::SeqCst);
        let o = ask(
            &r,
            req(1, "eth_sendRawTransaction", json!([legacy_raw(Some(to))])),
        );
        assert_eq!(o["error"]["message"], SPECIAL_MSG, "to={to:#x} -> {o}");
        assert!(o.get("result").is_none(), "to={to:#x} -> {o}");
        assert_eq!(
            pool.admitted.load(Ordering::SeqCst),
            before,
            "special destination {to:#x} reached the pool"
        );
    }

    let ordinary = [
        Some(Address::repeat_byte(0x11)),
        Some(XDCX),
        None, // contract creation
    ];
    for (i, to) in ordinary.into_iter().enumerate() {
        let before = pool.admitted.load(Ordering::SeqCst);
        let o = ask(
            &r,
            req(
                10 + u64::try_from(i).unwrap(),
                "eth_sendRawTransaction",
                json!([legacy_raw(to)]),
            ),
        );
        assert_eq!(
            o["error"]["message"], "nonce too low",
            "ordinary {to:?} -> {o}"
        );
        assert_eq!(
            pool.admitted.load(Ordering::SeqCst),
            before + 1,
            "ordinary {to:?} did not reach the pool"
        );
    }
}
