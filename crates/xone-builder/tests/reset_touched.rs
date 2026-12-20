#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: the vectors are trusted inputs and a panic is the failure signal"
)]
//! `Pool::reset_touched` (revalidate the senders a block touched) must leave the pool exactly as the
//! full `Pool::reset` does, over generated block sequences, and must not read an untouched sender.
mod common;

use alloy_primitives::{Address, Bytes, B256, U256};
use common::account;
use std::{cell::RefCell, collections::BTreeSet, collections::HashMap, sync::Arc};
use xone_builder::txpool::{pending::ResetKind, special::Authority, Config, Pool, PoolTx};
use xone_chainspec::Network;
use xone_executor::tx::Tx;
use xone_state::testkit::MemState;
use xone_state::{Account, StateRead};

const HEAD: u64 = 85_000_000; // Apothem: Prague, one fee tier
const TIER: u128 = 625_000_000_000;
const NOW: u64 = 1_700_000_000;
const GAS_LIMIT: u64 = 50_000_000;
const ACCOUNTS: u8 = 8;

fn who(i: u8) -> Address {
    Address::repeat_byte(i + 1)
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
            gas: 200_000,
            to: Some(who(99)),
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

fn new_pool(number: u64) -> Pool {
    Pool::new(
        Network::Apothem.spec(),
        &Config::default(),
        Authority::Syncing,
        number,
        GAS_LIMIT,
    )
    .unwrap()
}

/// A state that counts the `account` reads per address.
struct Counting<'a>(&'a MemState, RefCell<HashMap<Address, usize>>);
impl StateRead for Counting<'_> {
    fn account(&self, a: Address) -> Option<Account> {
        *self.1.borrow_mut().entry(a).or_default() += 1;
        self.0.account(a)
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.0.storage(a, k)
    }
}

/// Everything a caller can see of a pool.
fn view(p: &mut Pool, s: &MemState, seen: &[Arc<PoolTx>]) -> String {
    let (pend, queued) = p.content();
    let hashes = |m: std::collections::BTreeMap<Address, Vec<Arc<PoolTx>>>| {
        m.into_iter()
            .map(|(a, v)| format!("{a}:{:?}", v.iter().map(|t| t.hash).collect::<Vec<_>>()))
            .collect::<Vec<_>>()
    };
    let nonces: Vec<u64> = (0..ACCOUNTS).map(|i| p.nonce(s, who(i))).collect();
    let status: Vec<String> = seen
        .iter()
        .map(|t| format!("{:?}", p.status(&t.hash)))
        .collect();
    format!(
        "{:?}\n{:?}\n{:?} {:?}\n{nonces:?}\n{status:?}",
        hashes(pend),
        hashes(queued),
        p.stats(),
        p.len()
    )
}

struct Rng(u64);
impl Rng {
    fn next(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

fn rich() -> MemState {
    let mut s = MemState::default();
    for i in 0..ACCOUNTS {
        s.accounts.insert(
            who(i),
            account(0, U256::from(10u64).pow(U256::from(24)), &[]),
        );
    }
    s
}

#[test]
fn incremental_equals_full_over_generated_blocks() {
    for seed in 1..=24u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let (mut a, mut b) = (new_pool(HEAD), new_pool(HEAD));
        let mut s = rich();
        // the node's first reset after the pool is made reads the fee tables: a full one
        a.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
        b.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
        let mut number = HEAD;
        let mut gl = GAS_LIMIT;
        let mut seen: Vec<Arc<PoolTx>> = Vec::new();
        let (mut inc, mut full) = (0, 0);
        for step in 0..60 {
            match rng.next(10) {
                // transactions: nonces from the state nonce to three above it (gaps queue them)
                0..=3 => {
                    let i = u8::try_from(rng.next(u64::from(ACCOUNTS))).unwrap();
                    let n = s.accounts[&who(i)].nonce + rng.next(4);
                    let t = tx(who(i), n, TIER + u128::from(rng.next(3)) * 1_000_000_000);
                    seen.push(t.clone());
                    let ra = a.add_batch(&s, NOW, std::slice::from_ref(&t));
                    let rb = b.add_batch(&s, NOW, std::slice::from_ref(&t));
                    assert_eq!(ra, rb);
                }
                // a block: some accounts spend (nonce up, balance down or up), the rest are untouched
                4..=8 => {
                    let mut touched = BTreeSet::new();
                    for _ in 0..rng.next(4) {
                        let i = u8::try_from(rng.next(u64::from(ACCOUNTS))).unwrap();
                        let acc = s.accounts.get_mut(&who(i)).unwrap();
                        acc.nonce += rng.next(3);
                        let low = rng.next(3) == 0;
                        acc.balance = if low {
                            U256::from(1_000_000_000u64)
                        } else {
                            U256::from(10u64).pow(U256::from(24))
                        }
                        .into();
                        touched.insert(who(i));
                    }
                    number += 1;
                    let k = a
                        .reset_touched(&s, NOW + step, number, gl, &touched)
                        .unwrap();
                    assert_eq!(k, ResetKind::Incremental, "seed {seed} step {step}");
                    inc += 1;
                    b.reset(&s, NOW + step, number, gl).unwrap();
                }
                // another gas limit: not describable by a touched set
                _ => {
                    number += 1;
                    gl = GAS_LIMIT - 1_000_000 * rng.next(3);
                    let k = a
                        .reset_touched(&s, NOW + step, number, gl, &BTreeSet::new())
                        .unwrap();
                    full += usize::from(k == ResetKind::Full);
                    b.reset(&s, NOW + step, number, gl).unwrap();
                }
            }
            assert_eq!(
                view(&mut a, &s, &seen),
                view(&mut b, &s, &seen),
                "seed {seed} step {step}"
            );
        }
        assert!(inc > 5, "the generated sequence has blocks");
        let _ = full;
    }
}

#[test]
fn a_head_going_back_the_first_reset_and_a_candidate_change_are_full_resets() {
    let s = rich();
    let mut p = new_pool(HEAD);
    assert_eq!(
        p.reset_touched(&s, NOW, HEAD + 5, GAS_LIMIT, &BTreeSet::new())
            .unwrap(),
        ResetKind::Full,
        "the first reset after the pool is made reads the fee tables: full"
    );
    assert_eq!(
        p.reset_touched(&s, NOW, HEAD + 4, GAS_LIMIT, &BTreeSet::new())
            .unwrap(),
        ResetKind::Full,
        "a head going back (a reorg) is full"
    );
    assert_eq!(
        p.reset_touched(&s, NOW, HEAD + 9, GAS_LIMIT, &BTreeSet::new())
            .unwrap(),
        ResetKind::Incremental,
        "several blocks above on one branch, with their accounts merged, are incremental"
    );
    p.set_authority(Authority::candidates([who(1)]));
    assert_eq!(
        p.reset_touched(&s, NOW, HEAD + 10, GAS_LIMIT, &BTreeSet::new())
            .unwrap(),
        ResetKind::Full,
        "a candidate change is full"
    );
    assert_eq!(
        p.reset_touched(&s, NOW, HEAD + 11, GAS_LIMIT, &BTreeSet::new())
            .unwrap(),
        ResetKind::Incremental
    );
}

#[test]
fn an_empty_block_reads_no_pooled_sender() {
    let mut s = rich();
    let mut p = new_pool(HEAD);
    let mut all = Vec::new();
    for i in 0..ACCOUNTS {
        for n in 0..3 {
            let t = tx(who(i), n + u64::from(n == 2), TIER); // nonce 2 is a gap: queued
            all.push(t.clone());
            let _ = p.add_batch(&s, NOW, std::slice::from_ref(&t));
        }
    }
    p.reset(&s, NOW, HEAD + 1, GAS_LIMIT).unwrap();
    assert!(!p.senders().is_empty());
    let c = Counting(&s, RefCell::default());
    let k = p
        .reset_touched(&c, NOW + 1, HEAD + 2, GAS_LIMIT, &BTreeSet::new())
        .unwrap();
    assert_eq!(k, ResetKind::Incremental);
    let reads: usize = p
        .senders()
        .iter()
        .map(|a| c.1.borrow().get(a).copied().unwrap_or(0))
        .sum();
    assert_eq!(reads, 0, "an empty block rereads no pooled sender");
    // one sender changed: only it is read
    s.accounts.get_mut(&who(2)).unwrap().nonce = 1;
    let c = Counting(&s, RefCell::default());
    let mut touched = BTreeSet::new();
    touched.insert(who(2));
    p.reset_touched(&c, NOW + 2, HEAD + 3, GAS_LIMIT, &touched)
        .unwrap();
    let read: Vec<Address> = c.1.borrow().keys().copied().collect();
    assert_eq!(read, vec![who(2)], "only the touched sender is read");
}

/// XDPoSChain `sweepUnderpriced` (XinFinOrg/XDPoSChain#2532): a head that moves the pending block
/// onto Gas2500x raises the floor from 12.5 to 625 gwei; every held transaction below it is dropped,
/// pending and queued, on both reset paths, so no sender keeps a pending nonce past it.
#[test]
fn a_raised_gas_tier_floor_sweeps_the_priced_out_transactions() {
    const TIER_BLOCK: u64 = 83_600_000; // Apothem gas2500xBlock (`reset-base-fee-tier`)
    let s = rich();
    for incremental in [false, true] {
        let mut p = new_pool(TIER_BLOCK - 10);
        p.reset(&s, NOW, TIER_BLOCK - 10, GAS_LIMIT).unwrap();
        let low = [tx(who(0), 0, 12_500_000_001), tx(who(0), 1, 12_500_000_001)];
        let gap = tx(who(1), 1, 12_500_000_001); // queued
        let high = tx(who(2), 0, TIER);
        for t in low.iter().chain([&gap, &high]) {
            assert!(p.add_batch(&s, NOW, std::slice::from_ref(t))[0].is_ok());
        }
        assert_eq!(p.stats(), (3, 1));
        if incremental {
            assert_eq!(
                p.reset_touched(&s, NOW, TIER_BLOCK - 1, GAS_LIMIT, &BTreeSet::new())
                    .unwrap(),
                ResetKind::Full,
                "a floor change is a full reset"
            );
        } else {
            p.reset(&s, NOW, TIER_BLOCK - 1, GAS_LIMIT).unwrap();
        }
        let (pend, queued) = p.content();
        assert_eq!(pend.keys().copied().collect::<Vec<_>>(), vec![who(2)]);
        assert!(queued.is_empty());
        assert_eq!(p.stats(), (1, 0));
        assert_eq!(
            p.nonce(&s, who(0)),
            0,
            "the pending nonce is not stuck past the dropped ones"
        );
    }
}

/// The same sweep over generated pools: whatever mix of prices, nonces and gaps is
/// held below the old floor, no transaction priced below the new floor survives either reset path,
/// (and the pool is not empty before the reset).
#[test]
fn no_generated_pool_keeps_a_transaction_below_a_raised_floor() {
    const TIER_BLOCK: u64 = 83_600_000;
    let s = rich();
    for seed in 1..=24u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut p = new_pool(TIER_BLOCK - 10);
        p.reset(&s, NOW, TIER_BLOCK - 10, GAS_LIMIT).unwrap();
        for _ in 0..24 {
            let i = u8::try_from(rng.next(u64::from(ACCOUNTS))).unwrap();
            let price = if rng.next(2) == 0 {
                12_500_000_001 + u128::from(rng.next(5))
            } else {
                TIER + u128::from(rng.next(5))
            };
            let _ = p.add_batch(&s, NOW, &[tx(who(i), rng.next(4), price)]);
        }
        let (before, _) = p.stats();
        assert!(
            before > 0,
            "seed {seed}: the generated pool holds transactions"
        );
        if rng.next(2) == 0 {
            p.reset(&s, NOW, TIER_BLOCK - 1, GAS_LIMIT).unwrap();
        } else {
            p.reset_touched(&s, NOW, TIER_BLOCK - 1, GAS_LIMIT, &BTreeSet::new())
                .unwrap();
        }
        let (pend, queued) = p.content();
        for t in pend.values().chain(queued.values()).flatten() {
            assert!(
                t.tx.gas_price >= U256::from(TIER),
                "seed {seed}: a transaction below the new floor survived"
            );
        }
    }
}
