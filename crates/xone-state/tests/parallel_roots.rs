#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! #246: hashing subtrees and storage tries on several threads gives the root of the sequential
//! hash, on a fresh trie, after later changes, and for a diff that touches many accounts.

use std::collections::BTreeMap;

use alloy_primitives::{B256, U256};
use xone_state::{trie::root_of_hashed, Account, MemFlat, StateTrie, Trie};

/// SplitMix64: the same keys on every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn key(&mut self) -> B256 {
        let mut k = [0u8; 32];
        for c in k.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_be_bytes());
        }
        B256::from(k)
    }
}

#[test]
fn a_parallel_trie_root_equals_the_sequential_root_across_changes() {
    let mut rng = Rng(1);
    let (mut par, mut seq) = (Trie::default(), Trie::default());
    let mut model: BTreeMap<B256, Vec<u8>> = BTreeMap::new();
    let keys: Vec<B256> = (0..3000).map(|_| rng.key()).collect();
    for (i, k) in keys.iter().enumerate() {
        let v = vec![1u8, u8::try_from(i % 251).unwrap(), 7];
        par.set(*k, Some(v.clone()));
        seq.set(*k, Some(v.clone()));
        model.insert(*k, v);
    }
    assert_eq!(par.root_with(0), seq.root_with(usize::MAX));
    // a second round: overwrites and removals, hashed again from the cached references
    for (i, k) in keys.iter().enumerate().take(900) {
        if i % 4 == 0 {
            par.set(*k, None);
            seq.set(*k, None);
            model.remove(k);
        } else {
            let v = vec![2u8, u8::try_from(i % 200).unwrap()];
            par.set(*k, Some(v.clone()));
            seq.set(*k, Some(v.clone()));
            model.insert(*k, v);
        }
    }
    let want = root_of_hashed(model);
    assert_eq!(par.root_with(0), want);
    assert_eq!(seq.root_with(usize::MAX), want);
    // a few leaves only: below the threshold the default root is the same again
    par.set(keys[1000], Some(vec![9]));
    seq.set(keys[1000], Some(vec![9]));
    assert_eq!(par.root(), seq.root_with(usize::MAX));
}

#[test]
fn a_diff_over_many_accounts_gives_the_root_of_one_account_at_a_time() {
    let mut rng = Rng(2);
    let acc = |n| Account {
        nonce: n,
        ..Account::default()
    };
    let hashed: Vec<B256> = (0..16).map(|_| rng.key()).collect();
    let mut accounts = BTreeMap::new();
    let mut storage = BTreeMap::new();
    for (i, ha) in hashed.iter().enumerate() {
        accounts.insert(*ha, Some(acc(u64::try_from(i).unwrap() + 1)));
        for _ in 0..150 {
            storage.insert((*ha, rng.key()), U256::from(rng.next() | 1));
        }
    }
    // 16 accounts x 150 slots: above the threshold, so the storage roots are hashed in parallel
    let mut all = StateTrie::from_flat(&MemFlat::default());
    let (root_all, _) = all.apply(&accounts, &storage);
    // one account per call: each call is below the threshold and hashes in sequence
    let mut one = StateTrie::from_flat(&MemFlat::default());
    let mut root_one = B256::ZERO;
    for ha in &hashed {
        let a: BTreeMap<_, _> = accounts
            .iter()
            .filter(|(k, _)| *k == ha)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let s: BTreeMap<_, _> = storage
            .iter()
            .filter(|((k, _), _)| k == ha)
            .map(|(k, v)| (*k, *v))
            .collect();
        root_one = one.apply(&a, &s).0;
    }
    assert_eq!(root_all, root_one);
    assert_eq!(all.root(), root_one);
    // a second diff: change some slots of every account, clear others
    let mut more = BTreeMap::new();
    for ((ha, hs), _) in storage.iter().take(700) {
        more.insert(
            (*ha, *hs),
            if rng.next().is_multiple_of(3) {
                U256::ZERO
            } else {
                U256::from(rng.next() | 1)
            },
        );
    }
    let (r2_all, _) = all.apply(&BTreeMap::new(), &more);
    let mut r2_one = B256::ZERO;
    for ha in &hashed {
        let s: BTreeMap<_, _> = more
            .iter()
            .filter(|((k, _), _)| k == ha)
            .map(|(k, v)| (*k, *v))
            .collect();
        r2_one = one.apply(&BTreeMap::new(), &s).0;
    }
    assert_eq!(r2_all, r2_one);
}
