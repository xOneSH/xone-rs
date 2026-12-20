#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! CertiK XDC-31: a transaction promoted by a reset and then dropped by the pending cap is not announced.
//! geth `runReorg` announces every promoted transaction, including the ones `truncatePending` removed
//! (`legacypool.go:1543-1551`); xOne keeps only those still in the pool (`Pool::flush_events`).
mod common;

use alloy_primitives::{Address, Bytes, B256, U256};
use common::account;
use std::sync::Arc;
use xone_builder::txpool::{special::Authority, Config, Pool, PoolTx, Status};
use xone_chainspec::Network;
use xone_executor::tx::Tx;
use xone_state::testkit::MemState;

const HEAD: u64 = 85_000_000; // Apothem: one fee tier
const TIER: u128 = 625_000_000_000;
const NOW: u64 = 1_700_000_000;
const GAS_LIMIT: u64 = 50_000_000;

fn tx(from: Address, nonce: u64) -> Arc<PoolTx> {
    let mut h = [0u8; 32];
    h[..20].copy_from_slice(from.as_slice());
    h[20..28].copy_from_slice(&nonce.to_be_bytes());
    Arc::new(PoolTx {
        hash: B256::from(h),
        size: 120,
        tx: Tx {
            ty: 0,
            chain_id: Some(51),
            nonce,
            gas_price: U256::from(TIER),
            priority_fee: None,
            gas: 200_000,
            to: Some(Address::repeat_byte(0x99)),
            value: U256::ZERO,
            data: Bytes::new(),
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

#[test]
fn audit_xdc31_a_promoted_transaction_cut_by_the_pending_cap_is_not_announced() {
    let cfg = Config {
        global_slots: 2,
        account_slots: 1,
        ..Config::default()
    };
    let mut pool = Pool::new(
        Network::Apothem.spec(),
        &cfg,
        Authority::Syncing,
        HEAD,
        GAS_LIMIT,
    )
    .unwrap();
    let a = Address::repeat_byte(1);
    let mut s = MemState::default();
    s.accounts
        .insert(a, account(5, U256::from(10u64).pow(U256::from(24)), &[]));
    pool.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
    let txs: Vec<_> = (6..=8).map(|n| tx(a, n)).collect();
    for t in &txs {
        let r = pool.add_batch(&s, NOW, std::slice::from_ref(t));
        assert!(r.iter().all(Result::is_ok), "{r:?}");
    }
    assert!(txs.iter().all(|t| pool.status(&t.hash) == Status::Queued));
    // a block fills the gap: the three become executable, the cap of 2 cuts the last
    s.accounts.get_mut(&a).unwrap().nonce = 6;
    pool.reset(&s, NOW + 12, HEAD + 1, GAS_LIMIT).unwrap();
    let (pending, _) = pool.stats();
    assert_eq!(pending, 2, "the cap leaves two");
    let cut: Vec<_> = txs
        .iter()
        .filter(|t| pool.status(&t.hash) == Status::Unknown)
        .collect();
    assert_eq!(cut.len(), 1, "one transaction was cut");
    let announced = pool.take_new();
    assert!(!announced.is_empty());
    for t in &announced {
        assert_eq!(
            pool.status(&t.hash),
            Status::Pending,
            "an announced transaction is in the pool"
        );
    }
    assert!(
        announced.iter().all(|t| t.hash != cut[0].hash),
        "the cut one is not announced"
    );
}
