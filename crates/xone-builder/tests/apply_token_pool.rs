#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! The pool runs the apply-token probes on an `apply(token)` call to the TRC21 issuer or the
//! XDCX listing contract, as geth's `legacypool.validateTx` does, and refuses the transaction
//! with the probe's text.
mod common;

use alloy_primitives::{Address, Bytes, B256, U256};
use common::account;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use xone_builder::txpool::{special::Authority, ApplyProber, Config, Error, Pool, PoolTx, Status};
use xone_chainspec::{smc_addresses, Network};
use xone_executor::tx::Tx;
use xone_state::testkit::MemState;
use xone_state::StateRead;

const HEAD: u64 = 85_000_000;
const NOW: u64 = 1_700_000_000;
const PRICE: u128 = 625_000_000_000;
/// `apply(address)`.
const APPLY: [u8; 4] = [0xc6, 0xb3, 0x2f, 0x34];

struct Refuse {
    calls: AtomicUsize,
}

impl ApplyProber for Refuse {
    fn probe(&self, _: &dyn StateRead, tx: &Tx) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(format!("invalid balance slot. Token: {}", token_of(tx)))
    }
}

fn token_of(tx: &Tx) -> Address {
    Address::from_slice(&tx.data[16..36])
}

fn issuer() -> Address {
    let spec = Network::Apothem.spec();
    let a = spec.trc21_issuer.unwrap_or(smc_addresses(spec.chain_id).0);
    assert!(!a.is_zero());
    a
}

fn tx(from: Address, to: Address, data: Vec<u8>) -> Arc<PoolTx> {
    let mut h = [0u8; 32];
    h[..20].copy_from_slice(from.as_slice());
    h[20..].copy_from_slice(&to.as_slice()[..12]);
    Arc::new(PoolTx {
        hash: B256::from(h),
        size: 160,
        tx: Tx {
            ty: 0,
            chain_id: Some(51),
            nonce: 0,
            gas_price: U256::from(PRICE),
            priority_fee: None,
            gas: 200_000,
            to: Some(to),
            value: U256::ZERO,
            data: Bytes::from(data),
            access_list: vec![],
            from,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            authorities: vec![],
            frame: None,
        },
        pq: None,
    })
}

fn apply_data(token: Address) -> Vec<u8> {
    let mut d = APPLY.to_vec();
    d.extend_from_slice(token.into_word().as_slice());
    d
}

fn rich(addrs: &[Address]) -> MemState {
    let mut s = MemState::default();
    for a in addrs {
        s.accounts
            .insert(*a, account(0, U256::from(10u64).pow(U256::from(24)), &[]));
    }
    s
}

fn pool() -> Pool {
    Pool::new(
        Network::Apothem.spec(),
        &Config::default(),
        Authority::Syncing,
        HEAD,
        50_000_000,
    )
    .unwrap()
}

#[test]
fn an_apply_call_the_probe_refuses_is_not_admitted() {
    let from = Address::repeat_byte(1);
    let token = Address::repeat_byte(0x44);
    let s = rich(&[from]);
    let mut p = pool();
    let prober = Arc::new(Refuse {
        calls: AtomicUsize::new(0),
    });
    p.set_apply_prober(prober.clone());
    let t = tx(from, issuer(), apply_data(token));
    let got = p.add_batch(&s, NOW, std::slice::from_ref(&t)).remove(0);
    assert_eq!(
        got,
        Err(Error::ApplyToken(format!(
            "invalid balance slot. Token: {token}"
        )))
    );
    assert!(!p.has(&t.hash));
    assert_eq!(prober.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_call_that_is_not_an_apply_is_never_probed() {
    let from = Address::repeat_byte(2);
    let s = rich(&[from]);
    let mut p = pool();
    let prober = Arc::new(Refuse {
        calls: AtomicUsize::new(0),
    });
    p.set_apply_prober(prober.clone());
    // the apply selector to an ordinary contract, and a plain call to the issuer
    let other = tx(
        from,
        Address::repeat_byte(0x99),
        apply_data(Address::repeat_byte(0x44)),
    );
    assert_eq!(
        p.add_batch(&s, NOW, std::slice::from_ref(&other)).remove(0),
        Ok(())
    );
    assert_eq!(p.status(&other.hash), Status::Pending);
    assert_eq!(prober.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn without_a_prober_an_apply_call_is_admitted() {
    let from = Address::repeat_byte(3);
    let s = rich(&[from]);
    let mut p = pool();
    let t = tx(from, issuer(), apply_data(Address::repeat_byte(0x44)));
    assert_eq!(
        p.add_batch(&s, NOW, std::slice::from_ref(&t)).remove(0),
        Ok(())
    );
}
