#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! local senders and the local transaction tracker.
mod common;

use alloy_primitives::{Address, Bytes, B256, U256};
use common::account;
use std::sync::Arc;
use xone_builder::txpool::{
    locals::{LocalTracker, Tracked},
    special::Authority,
    Config, Error, Pool, PoolTx,
};
use xone_chainspec::Network;
use xone_executor::tx::Tx;
use xone_state::testkit::MemState;

const HEAD: u64 = 85_000_000; // Apothem: 625 gwei tier
const TIER: u128 = 625_000_000_000;
const NOW: u64 = 1_700_000_000;

fn who(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn tx(from: Address, nonce: u64, price: u128) -> Arc<PoolTx> {
    let mut h = [0u8; 32];
    h[..20].copy_from_slice(from.as_slice());
    h[20..28].copy_from_slice(&nonce.to_be_bytes());
    h[28..].copy_from_slice(&u32::try_from(price % 1_000_000_007).unwrap().to_be_bytes());
    Arc::new(PoolTx {
        hash: B256::from(h),
        size: 120,
        tx: Tx {
            ty: 0,
            chain_id: Some(51),
            nonce,
            gas_price: U256::from(price),
            priority_fee: None,
            gas: 21_000,
            to: Some(who(0xee)),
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

fn rich(n: u8) -> MemState {
    let mut s = MemState::default();
    for i in 1..=n {
        s.accounts.insert(
            who(i),
            account(0, U256::from(10u64).pow(U256::from(24)), &[]),
        );
    }
    s
}

fn pool(cfg: &Config) -> Pool {
    Pool::new(
        Network::Apothem.spec(),
        cfg,
        Authority::Syncing,
        HEAD,
        50_000_000,
    )
    .unwrap()
}

fn one(p: &mut Pool, s: &MemState, t: &Arc<PoolTx>) -> Result<(), Error> {
    p.add_batch(s, NOW, std::slice::from_ref(t)).remove(0)
}

#[test]
fn a_local_sender_passes_the_price_floor_and_a_remote_one_does_not() {
    let s = rich(2);
    let cfg = Config {
        price_limit: 700_000_000_000,
        ..Config::default()
    };
    let mut p = pool(&cfg);
    p.set_locals([who(1)]);
    assert!(p.is_local(&who(1)) && !p.is_local(&who(2)));
    assert_eq!(one(&mut p, &s, &tx(who(1), 0, TIER)), Ok(()));
    assert!(matches!(
        one(&mut p, &s, &tx(who(2), 0, TIER)),
        Err(Error::GasPriceTooLow { .. })
    ));
}

#[test]
fn remote_spam_evicts_remote_transactions_and_keeps_the_local_one() {
    let s = rich(40);
    let cfg = Config {
        global_slots: 4,
        global_queue: 1,
        ..Config::default()
    };
    // without locals the cheap transaction is the first to go
    for locals in [false, true] {
        let mut p = pool(&cfg);
        if locals {
            p.set_locals([who(1)]);
        }
        let mine = tx(who(1), 0, TIER);
        assert_eq!(one(&mut p, &s, &mine), Ok(()));
        for i in 2..=40u8 {
            let _ = one(&mut p, &s, &tx(who(i), 0, TIER + u128::from(i) * 1_000));
        }
        assert_eq!(p.has(&mine.hash), locals, "locals {locals}");
        assert_eq!(p.len().0, 5, "the cap holds");
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
    /// Row 35: whatever the local's price and the remote prices, remote spam past the cap
    /// never evicts the local transaction.
    #[test]
    fn locals_are_never_evicted_for_price(
        local_price in TIER..2 * TIER, // the network minimum still binds a local
        remote in proptest::collection::vec(TIER..4 * TIER, 5..30),
    ) {
        let s = rich(40);
        let cfg = Config { global_slots: 4, global_queue: 1, ..Config::default() };
        let mut p = pool(&cfg);
        p.set_locals([who(1)]);
        let mine = tx(who(1), 0, local_price);
        proptest::prop_assert_eq!(one(&mut p, &s, &mine), Ok(()));
        for (i, price) in remote.iter().enumerate() {
            let from = who(u8::try_from(i).unwrap() + 2);
            let _ = one(&mut p, &s, &tx(from, 0, *price));
        }
        proptest::prop_assert!(p.has(&mine.hash));
    }
}

#[test]
fn a_missing_local_is_offered_again_and_a_spent_nonce_is_dropped() {
    let mut s = rich(2);
    let mut p = pool(&Config::default());
    let (a, b) = (tx(who(1), 0, TIER), tx(who(2), 0, TIER));
    assert_eq!(one(&mut p, &s, &a), Ok(()));
    let mut k = LocalTracker::default();
    for t in [&a, &b] {
        let raw = Bytes::from(t.hash.to_vec());
        assert!(k.track(
            t.hash,
            Tracked {
                from: t.from(),
                nonce: 0,
                raw
            }
        ));
    }
    // b is not in the pool (a reorg or an eviction took it): it is offered again
    let (again, dropped) = p.recheck_locals(&s, &mut k);
    assert_eq!((again, dropped), (vec![Bytes::from(b.hash.to_vec())], 0));
    // a block spends both nonces: both leave the tracker
    for i in [1u8, 2] {
        s.accounts.insert(
            who(i),
            account(1, U256::from(10u64).pow(U256::from(24)), &[]),
        );
    }
    let (again, dropped) = p.recheck_locals(&s, &mut k);
    assert!(again.is_empty());
    assert_eq!((dropped, k.len()), (2, 0));
}

/// a priority sender is kept under remote spam, but the price floor still applies to it.
#[test]
fn a_priority_sender_is_kept_under_spam_and_still_meets_the_price_floor() {
    let s = rich(40);
    let cfg = Config {
        global_slots: 4,
        global_queue: 1,
        ..Config::default()
    };
    let mut p = pool(&cfg);
    p.set_priority([who(1)]);
    assert!(p.priority().contains(&who(1)) && !p.is_local(&who(1)));
    let mine = tx(who(1), 0, TIER);
    assert_eq!(one(&mut p, &s, &mine), Ok(()));
    for i in 2..=40u8 {
        let _ = one(&mut p, &s, &tx(who(i), 0, TIER + u128::from(i) * 1_000));
    }
    assert!(p.has(&mine.hash));
    assert_eq!(p.len().0, 5, "the cap holds");
    let mut p = pool(&Config {
        price_limit: 700_000_000_000,
        ..Config::default()
    });
    p.set_priority([who(1)]);
    assert!(matches!(
        one(&mut p, &s, &tx(who(1), 0, TIER)),
        Err(Error::GasPriceTooLow { .. })
    ));
}
