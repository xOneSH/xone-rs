#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! PQ transaction type (F2): from `pqTxBlock` the pool refuses a classical transaction from an account with a
//! PQ registry entry, as the next block does, and drops the held ones once a registration is in
//! the chain, through both the full and the incremental reset.
mod common;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use common::account;
use std::{collections::BTreeSet, sync::Arc};
use xone_builder::txpool::{special::Authority, Config, Error, Pool, PoolTx};
use xone_chainspec::{ForkBlock, Network};
use xone_executor::tx::Tx;
use xone_state::testkit::MemState;

const HEAD: u64 = 85_000_000; // Apothem: Prague, one fee tier
const TIER: u128 = 625_000_000_000;
const NOW: u64 = 1_700_000_000;
const GAS_LIMIT: u64 = 50_000_000;

fn who(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn tx(from: Address, nonce: u64, to: Address) -> Arc<PoolTx> {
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
            gas: 21_000,
            to: Some(to),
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

fn pool(pq_tx_block: ForkBlock) -> Pool {
    let mut spec = Network::Apothem.spec();
    spec.pq_tx_block = pq_tx_block;
    Pool::new(
        spec,
        &Config::default(),
        Authority::Syncing,
        HEAD,
        GAS_LIMIT,
    )
    .unwrap()
}

fn funded() -> MemState {
    let mut s = MemState::default();
    for i in 1..=3 {
        s.accounts.insert(
            who(i),
            account(0, U256::from(10u64).pow(U256::from(24)), &[]),
        );
    }
    s
}

/// `a` registered: its entry word at 0x5050, slot `keccak256(pad32(a) || pad32(0))`.
fn registered(s: MemState, a: Address) -> MemState {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    let mut reg = [0u8; 20];
    reg[18..].copy_from_slice(&[0x50, 0x50]);
    s.with_slot(Address::from(reg), keccak256(b), U256::from(0x0201))
}

fn held(p: &Pool, t: &Arc<PoolTx>) -> bool {
    p.get(&t.hash).is_some()
}

#[test]
fn a_classical_transaction_from_a_hybrid_account_is_refused_from_pq_tx_block() {
    let s = registered(funded(), who(1));
    let to = who(9);
    // the next block is the first at the row
    let mut p = pool(ForkBlock::At(HEAD + 1));
    p.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
    let r = p.add_batch(&s, NOW, &[tx(who(1), 0, to), tx(who(2), 0, to)]);
    assert!(
        matches!(&r[0], Err(Error::HybridSender(a)) if *a == who(1)),
        "{r:?}"
    );
    assert!(r[1].is_ok(), "{r:?}");
    // F4: a sign transaction to 0x89 from a signer of the epoch is refused too while the account
    // is no candidate in the 0x88 contract, and taken once it is one
    p.set_authority(Authority::candidates([who(1)]));
    p.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
    let signers = Address::from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x89,
    ]);
    let r = p.add_batch(&s, NOW, &[tx(who(1), 0, signers)]);
    assert!(matches!(&r[0], Err(Error::HybridSender(_))), "{r:?}");
    // `validatorsState[who(1)].owner`, slot keccak256(pad32(who(1)) || pad32(1))
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(who(1).as_slice());
    b[63] = 1;
    let v88 = Address::from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
    ]);
    let s = s.with_slot(v88, keccak256(b), U256::from(0xee));
    let r = p.add_batch(&s, NOW, &[tx(who(1), 0, signers)]);
    assert!(r[0].is_ok(), "{r:?}");
    let r = p.add_batch(&s, NOW, &[tx(who(1), 1, to)]);
    assert!(matches!(&r[0], Err(Error::HybridSender(_))), "{r:?}");
    // before the row the same transaction is taken
    let mut p = pool(ForkBlock::At(HEAD + 2));
    p.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
    let r = p.add_batch(&s, NOW, &[tx(who(1), 0, to)]);
    assert!(r[0].is_ok(), "{r:?}");
}

#[test]
fn held_classical_transactions_are_dropped_once_the_sender_registers() {
    let to = who(9);
    let before = funded();
    let after = registered(funded(), who(1));
    let txs = [
        tx(who(1), 0, to),
        tx(who(1), 1, to),
        tx(who(1), 5, to), // queued
        tx(who(2), 0, to),
    ];
    for incremental in [false, true] {
        let mut p = pool(ForkBlock::At(HEAD));
        p.reset(&before, NOW, HEAD, GAS_LIMIT).unwrap();
        assert!(p.add_batch(&before, NOW, &txs).iter().all(Result::is_ok));
        assert!(txs.iter().all(|t| held(&p, t)));
        if incremental {
            let touched: BTreeSet<Address> = [who(1)].into();
            p.reset_touched(&after, NOW + 2, HEAD + 1, GAS_LIMIT, &touched)
                .unwrap();
        } else {
            p.reset(&after, NOW + 2, HEAD + 1, GAS_LIMIT).unwrap();
        }
        assert!(
            txs[..3].iter().all(|t| !held(&p, t)),
            "incremental: {incremental}"
        );
        assert!(held(&p, &txs[3]), "incremental: {incremental}");
    }
}
