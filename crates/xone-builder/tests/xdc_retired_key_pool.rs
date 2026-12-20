#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! EIP-7851 on the XDC devnet row `setSelfDelegateBlock`: from the row the pool refuses a
//! transaction from an account holding `0xef0101 || delegate` (its ECDSA key is retired, and
//! the next block refuses it on every route), and drops the held ones once the indicator is in
//! the chain, through both the full and the incremental reset. An EIP-7702 `0xef0100` sender is
//! taken as before.
mod common;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use common::account;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use xone_builder::txpool::{special::Authority, CodeReader, Config, Error, Pool, PoolTx};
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

fn indicator(version: u8, d: Address) -> Vec<u8> {
    let mut c = vec![0xef, 0x01, version];
    c.extend(d.0);
    c
}

struct Codes(BTreeMap<B256, Bytes>);

impl CodeReader for Codes {
    fn code(&self, hash: B256) -> Option<Bytes> {
        self.0.get(&hash).cloned()
    }
}

fn codes() -> Arc<Codes> {
    let c = [indicator(0, who(7)), indicator(1, who(7))];
    Arc::new(Codes(
        c.into_iter()
            .map(|c| (keccak256(&c), Bytes::from(c)))
            .collect(),
    ))
}

fn pool(row: ForkBlock, reader: bool) -> Pool {
    let mut spec = Network::Apothem.spec();
    spec.set_self_delegate = row;
    let mut p = Pool::new(
        spec,
        &Config::default(),
        Authority::Syncing,
        HEAD,
        GAS_LIMIT,
    )
    .unwrap();
    if reader {
        p.set_code_reader(codes());
    }
    p
}

/// `who(1)` holds `0xef01 || version || who(7)` (`None`: nothing); `who(2)` is plain.
fn state(version: Option<u8>) -> MemState {
    let mut s = MemState::default();
    let balance = U256::from(10u64).pow(U256::from(24));
    let code = match version {
        Some(v) => indicator(v, who(7)),
        None => Vec::new(),
    };
    s.accounts.insert(who(1), account(0, balance, &code));
    s.accounts.insert(who(2), account(0, balance, &[]));
    s
}

fn held(p: &Pool, t: &Arc<PoolTx>) -> bool {
    p.get(&t.hash).is_some()
}

#[test]
fn a_transaction_from_a_retired_key_is_refused_from_the_row() {
    let to = who(9);
    let retired = state(Some(1));
    // the next block is the first at the row
    let mut p = pool(ForkBlock::At(HEAD + 1), true);
    p.reset(&retired, NOW, HEAD, GAS_LIMIT).unwrap();
    let r = p.add_batch(&retired, NOW, &[tx(who(1), 0, to), tx(who(2), 0, to)]);
    assert!(
        matches!(&r[0], Err(Error::RetiredKeySender(a)) if *a == who(1)),
        "{r:?}"
    );
    assert!(r[1].is_ok(), "{r:?}");
    // every route: the 0x89 sign route too, from a signer of the epoch
    p.set_authority(Authority::candidates([who(1)]));
    p.reset(&retired, NOW, HEAD, GAS_LIMIT).unwrap();
    let signers = Address::with_last_byte(0x89);
    let r = p.add_batch(&retired, NOW, &[tx(who(1), 0, signers)]);
    assert!(matches!(&r[0], Err(Error::RetiredKeySender(_))), "{r:?}");
    // an EIP-7702 delegation keeps its key
    let delegated = state(Some(0));
    let mut p = pool(ForkBlock::At(HEAD + 1), true);
    p.reset(&delegated, NOW, HEAD, GAS_LIMIT).unwrap();
    let r = p.add_batch(&delegated, NOW, &[tx(who(1), 0, to)]);
    assert!(r[0].is_ok(), "{r:?}");
    // before the row, and without a code reader, the pool reads no indicator
    for (row, reader) in [
        (ForkBlock::At(HEAD + 2), true),
        (ForkBlock::At(HEAD + 1), false),
    ] {
        let mut p = pool(row, reader);
        p.reset(&retired, NOW, HEAD, GAS_LIMIT).unwrap();
        let r = p.add_batch(&retired, NOW, &[tx(who(1), 0, to)]);
        assert!(r[0].is_ok(), "{row:?} reader {reader}: {r:?}");
    }
}

#[test]
fn held_transactions_are_dropped_once_the_key_is_retired() {
    let to = who(9);
    let before = state(Some(0));
    let after = state(Some(1));
    let txs = [tx(who(1), 0, to), tx(who(2), 0, to), tx(who(2), 1, to)];
    for incremental in [false, true] {
        let mut p = pool(ForkBlock::At(HEAD), true);
        p.reset(&before, NOW, HEAD, GAS_LIMIT).unwrap();
        let r = p.add_batch(&before, NOW, &txs);
        assert!(r.iter().all(Result::is_ok), "{r:?}");
        assert!(txs.iter().all(|t| held(&p, t)));
        if incremental {
            let touched: BTreeSet<Address> = [who(1)].into();
            p.reset_touched(&after, NOW + 2, HEAD + 1, GAS_LIMIT, &touched)
                .unwrap();
        } else {
            p.reset(&after, NOW + 2, HEAD + 1, GAS_LIMIT).unwrap();
        }
        assert!(!held(&p, &txs[0]), "incremental: {incremental}");
        assert!(
            txs[1..].iter().all(|t| held(&p, t)),
            "incremental: {incremental}"
        );
    }
}
