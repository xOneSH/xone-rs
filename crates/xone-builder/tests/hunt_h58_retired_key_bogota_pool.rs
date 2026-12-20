#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! hunt H58: on a Bogota lab chain (`bogotaTime` set, no `setSelfDelegateBlock`) the block
//! rules turn SETSELFDELEGATE on from Bogota, so the executor refuses a sender holding
//! `0xef0101 || d`. The pool must refuse and sweep such senders on the same rule.
mod common;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use common::account;
use std::{collections::BTreeMap, sync::Arc};
use xone_builder::txpool::{special::Authority, CodeReader, Config, Error, Pool, PoolTx};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_executor::tx::Tx;
use xone_state::testkit::MemState;

const HEAD: u64 = 30_000;
const NOW: u64 = 1_800_000_000;
const GAS_LIMIT: u64 = 50_000_000;

fn who(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn tx(from: Address, nonce: u64, to: Address, chain: u64) -> Arc<PoolTx> {
    let mut h = [0u8; 32];
    h[..20].copy_from_slice(from.as_slice());
    h[20..28].copy_from_slice(&nonce.to_be_bytes());
    Arc::new(PoolTx {
        hash: B256::from(h),
        size: 120,
        tx: Tx {
            ty: 0,
            chain_id: Some(chain),
            nonce,
            gas_price: U256::from(10_000_000_000_000u128),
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

/// net2040 (XDC rules) with `bogotaTime` 0 and no `setSelfDelegateBlock`.
fn bogota_spec() -> ChainSpec {
    let mut g: serde_json::Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    g["config"]["bogotaTime"] = 0u64.into();
    let spec = ChainSpec::from_genesis_json(&g.to_string()).unwrap();
    assert_eq!(spec.set_self_delegate, ForkBlock::Never);
    assert!(!spec.ethereum_rules);
    spec
}

fn codes() -> Arc<Codes> {
    let c = [indicator(0, who(7)), indicator(1, who(7))];
    Arc::new(Codes(
        c.into_iter()
            .map(|c| (keccak256(&c), Bytes::from(c)))
            .collect(),
    ))
}

/// `who(1)` holds `0xef01 || version || who(7)`.
fn state(version: u8) -> MemState {
    let mut s = MemState::default();
    let bal = U256::from(10u64).pow(U256::from(24));
    s.accounts
        .insert(who(1), account(0, bal, &indicator(version, who(7))));
    s.accounts.insert(who(2), account(0, bal, &[]));
    s
}

#[test]
fn hunt_h58_pool_refuses_retired_key_sender_on_bogota_chain_without_row() {
    let spec = bogota_spec();
    let chain = spec.chain_id;
    let rules = xone_evm::spec::rules_at(&spec, HEAD + 1, NOW, U256::ONE).unwrap();
    assert!(
        rules.set_self_delegate,
        "precondition: the block rules have SETSELFDELEGATE on"
    );
    let mut p = Pool::new(
        spec,
        &Config::default(),
        Authority::Syncing,
        HEAD,
        GAS_LIMIT,
    )
    .unwrap();
    p.set_code_reader(codes());
    let retired = state(1);
    p.reset(&retired, NOW, HEAD, GAS_LIMIT).unwrap();
    let r = p.add_batch(
        &retired,
        NOW,
        &[tx(who(1), 0, who(9), chain), tx(who(2), 0, who(9), chain)],
    );
    assert!(r[1].is_ok(), "control: a plain sender is taken: {r:?}");
    assert!(
        matches!(&r[0], Err(Error::RetiredKeySender(a)) if *a == who(1)),
        "the pool takes a sender every block on this chain refuses (EIP-3607 on 0xef0101): {:?}",
        r[0]
    );
    // an EIP-7702 delegation keeps its key
    let delegated = state(0);
    let r = p.add_batch(&delegated, NOW, &[tx(who(1), 0, who(9), chain)]);
    assert!(r[0].is_ok(), "{r:?}");
}

#[test]
fn hunt_h58_pool_sweeps_held_retired_key_sender_on_bogota_chain_without_row() {
    let spec = bogota_spec();
    let chain = spec.chain_id;
    let mut p = Pool::new(
        spec,
        &Config::default(),
        Authority::Syncing,
        HEAD,
        GAS_LIMIT,
    )
    .unwrap();
    p.set_code_reader(codes());
    let before = state(0);
    let after = state(1);
    p.reset(&before, NOW, HEAD, GAS_LIMIT).unwrap();
    let t = tx(who(1), 0, who(9), chain);
    let plain = tx(who(2), 0, who(9), chain);
    let r = p.add_batch(&before, NOW, &[t.clone(), plain.clone()]);
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    p.reset(&after, NOW + 2, HEAD + 1, GAS_LIMIT).unwrap();
    assert!(
        p.get(&t.hash).is_none(),
        "a held transaction of a sender retired by SETSELFDELEGATE stays pooled on a Bogota chain without the row"
    );
    assert!(p.get(&plain.hash).is_some());
}
