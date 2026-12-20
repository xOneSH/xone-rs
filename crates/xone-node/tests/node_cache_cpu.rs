#![allow(clippy::unwrap_used, clippy::expect_used)]
//! CPU time of the account-trie read path with and without the decoded-node
//! cache, on a synthetic state. Run: `cargo test -p xone-node --test node_cache_cpu --release -- --ignored --nocapture`.
use alloy_primitives::{keccak256, B256};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Instant,
};

/// Counts allocation requests, so the run reports them next to the time.
struct Counting;
static REQUESTS: AtomicU64 = AtomicU64::new(0);
// SAFETY: forwards every call to `System`, which upholds the `GlobalAlloc` contract.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        REQUESTS.fetch_add(1, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        REQUESTS.fetch_add(1, Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}
#[global_allocator]
static A: Counting = Counting;
use xone_primitives::WideBalance;
use xone_state::{
    mpt::{Flush, NodeRows},
    Account, StateTrie,
};

#[derive(Default)]
struct Rows(Mutex<BTreeMap<Vec<u8>, Vec<u8>>>);
impl NodeRows for Rows {
    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.lock().unwrap().get(key).cloned()
    }
}
impl Rows {
    fn apply(&self, f: &Flush) {
        let mut m = self.0.lock().unwrap();
        for k in &f.del {
            m.remove(k);
        }
        for (k, v) in &f.put {
            m.insert(k.clone(), v.clone());
        }
    }
}

fn acc(n: u64) -> Account {
    Account {
        nonce: n,
        balance: WideBalance::from(alloy_primitives::U256::from(n)),
        ..Account::default()
    }
}

#[test]
#[ignore]
fn node_cache_cpu() {
    let keys: Vec<B256> = (0..20_000u32).map(|i| keccak256(i.to_be_bytes())).collect();
    let run = |cache: usize| {
        let rows = Arc::new(Rows::default());
        let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
            .with_prune_depth(1)
            .with_trie_cache(cache);
        let all: BTreeMap<_, _> = keys.iter().map(|k| (*k, Some(acc(1)))).collect();
        t.apply(&all, &BTreeMap::new());
        rows.apply(&t.collect());
        t.finish();
        // 1100 blocks, 40 accounts each out of a hot set of 400
        let (t0, a0) = (Instant::now(), REQUESTS.load(Relaxed));
        let mut root = B256::ZERO;
        for b in 0..1100u64 {
            let d: BTreeMap<_, _> = (0..40u64)
                .map(|i| {
                    (
                        keys[usize::try_from((b * 7 + i * 10) % 400).unwrap_or(0)],
                        Some(acc(b + 2)),
                    )
                })
                .collect();
            root = t.apply(&d, &BTreeMap::new()).0;
            rows.apply(&t.collect());
            t.finish();
        }
        (
            root,
            t0.elapsed(),
            REQUESTS.load(Relaxed) - a0,
            t.node_cache().map_or(0, |c| c.hits()),
            t.node_cache().map_or(0, |c| c.len()),
        )
    };
    let (r0, t0, n0, h0, _) = run(0);
    let (r1, t1, n1, h1, held) = run(64 << 20);
    assert_eq!(r0, r1);
    eprintln!("NUMBERS off: {t0:?}, {n0} allocation requests ({h0} hits); on: {t1:?}, {n1} allocation requests ({h1} hits, {held} nodes held)");
}
