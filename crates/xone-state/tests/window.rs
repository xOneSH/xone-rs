#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report
//! The hot changeset window: a provider that keeps `hot` changesets in memory and reads the
//! older ones from a source gives the same answers as one that keeps them all.
use alloy_primitives::{keccak256, Address, B256, U256};
use proptest::prelude::*;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use xone_state::{
    Account, ChangeSet, ChangeSetSource, MemFlat, StateDiff, StateProvider, StateRead,
};

#[derive(Default)]
struct Rows(Mutex<BTreeMap<u64, ChangeSet>>);

impl ChangeSetSource for Rows {
    fn changeset(&self, number: u64) -> Option<ChangeSet> {
        self.0.lock().unwrap().get(&number).cloned()
    }
}

fn hash(n: u64) -> B256 {
    keccak256(n.to_be_bytes())
}

/// One block: per address 1..=5 nothing, a delete, a new nonce, or a delete and create again in
/// the block (a wipe); per slot 1..=3 a value (0 = clear).
fn diff(spec: &[(u8, u8)]) -> StateDiff {
    let mut d = StateDiff::default();
    for (i, (a, s)) in spec.iter().enumerate() {
        let addr = Address::with_last_byte(i as u8 + 1);
        match a % 4 {
            0 => {}
            1 => {
                d.accounts.insert(addr, None);
            }
            _ => {
                if a % 4 == 3 {
                    d.wiped.insert(addr);
                }
                d.accounts.insert(
                    addr,
                    Some(Account {
                        nonce: u64::from(*a) + 1,
                        ..Default::default()
                    }),
                );
                d.storage
                    .insert((addr, B256::with_last_byte(*s % 3 + 1)), U256::from(*s / 3));
            }
        }
    }
    d
}

struct Pair {
    full: StateProvider<MemFlat>,
    window: StateProvider<MemFlat>,
    rows: Arc<Rows>,
}

fn pair(hot: u64) -> Pair {
    let rows = Arc::new(Rows::default());
    let mut m = MemFlat::default();
    xone_state::FlatWrite::set_account(
        &mut m,
        Address::with_last_byte(1),
        Some(Account {
            nonce: 1,
            ..Default::default()
        }),
    );
    Pair {
        full: StateProvider::new(m.clone(), 0, hash(0), 4096).with_hot_blocks(4096),
        window: StateProvider::new(m, 0, hash(0), 4096)
            .with_source(rows.clone())
            .with_hot_blocks(hot),
        rows,
    }
}

impl Pair {
    fn commit(&mut self, n: u64, d: &StateDiff) {
        self.full.commit_block(hash(n), hash(n - 1), d).unwrap();
        self.window.commit_block(hash(n), hash(n - 1), d).unwrap();
        // the store writes the rows with the block
        let cs = self.window.changesets_above(n - 1).remove(0).1;
        self.rows.0.lock().unwrap().insert(n, (*cs).clone());
    }

    /// Every retained block answers the same, with the same roots.
    fn same(&self) {
        assert_eq!(self.full.head(), self.window.head());
        let probe = diff(&[(2, 7), (2, 4), (1, 0), (5, 9), (2, 2)]);
        for n in 0..=self.full.head().0 {
            let (a, b) = (
                self.full.at(hash(n)).unwrap(),
                self.window.at(hash(n)).unwrap(),
            );
            for i in 1..=5u8 {
                let addr = Address::with_last_byte(i);
                assert_eq!(a.account(addr), b.account(addr), "block {n} account {i}");
                for s in 1..=3u8 {
                    let slot = B256::with_last_byte(s);
                    assert_eq!(a.storage(addr, slot), b.storage(addr, slot), "block {n}");
                }
            }
            assert_eq!(a.root_with(&probe), b.root_with(&probe), "block {n} root");
            let (mut ra, mut rb) = (
                self.full.rows_at(hash(n)).unwrap(),
                self.window.rows_at(hash(n)).unwrap(),
            );
            ra.0.sort_by_key(|x| x.0);
            rb.0.sort_by_key(|x| x.0);
            ra.1.sort_by_key(|x| (x.0, x.1));
            rb.1.sort_by_key(|x| (x.0, x.1));
            assert_eq!(ra, rb, "block {n} rows");
            let (oa, ob) = (
                self.full
                    .owned_at(hash(n), self.full.flat().clone())
                    .unwrap(),
                self.window
                    .owned_at(hash(n), self.window.flat().clone())
                    .unwrap(),
            );
            for i in 1..=5u8 {
                let addr = Address::with_last_byte(i);
                assert_eq!(oa.account(addr), ob.account(addr), "block {n} owned {i}");
                for s in 1..=3u8 {
                    let slot = B256::with_last_byte(s);
                    assert_eq!(
                        oa.storage(addr, slot),
                        ob.storage(addr, slot),
                        "block {n} owned slot"
                    );
                }
            }
            assert!(
                !b.read_failed() && !ob.read_failed(),
                "block {n} read failed"
            );
        }
        assert_eq!(self.full.root(), self.window.root());
    }
}

fn run(hot: u64, blocks: &[Vec<(u8, u8)>], unwind_by: u64) {
    let mut p = pair(hot);
    for (i, b) in blocks.iter().enumerate() {
        p.commit(i as u64 + 1, &diff(b));
    }
    // the memory holds the hot window only: this is the bound on RSS
    assert_eq!(
        p.window.changesets_above(0).len(),
        blocks.len().min(hot as usize)
    );
    p.same();
    // an unwind, below the hot window when `unwind_by` is larger than it
    let head = p.full.head().0;
    let to = head - unwind_by.min(head);
    p.full.unwind_to(to).unwrap();
    p.window.unwind_to(to).unwrap();
    p.same();
    // blocks go on after the unwind
    for n in to + 1..=to + 3 {
        p.commit(n, &diff(&[(2, n as u8), (2, 1)]));
    }
    p.same();
    // a restart: the head tables, the older changesets left to the source
    let head = p.full.head();
    let base = (0, hash(0));
    let all: Vec<(u64, B256, ChangeSet)> = p
        .full
        .changesets_above(0)
        .into_iter()
        .rev()
        .map(|(n, cs)| (n, hash(n), (*cs).clone()))
        .collect();
    let split = head.0.saturating_sub(hot);
    let some = |keep: bool| {
        all.iter()
            .map(|(n, h, cs)| (*n, *h, (keep || *n > split).then(|| cs.clone())))
            .collect::<Vec<_>>()
    };
    let flat = p.full.flat().clone();
    let full = StateProvider::from_head(flat.clone(), base, some(true), 4096);
    let window = StateProvider::from_head(flat, base, some(false), 4096)
        .with_source(p.rows.clone())
        .with_hot_blocks(hot);
    let r = Pair {
        full,
        window,
        rows: p.rows,
    };
    r.same();
}

fn blocks(n: std::ops::Range<usize>) -> impl Strategy<Value = Vec<Vec<(u8, u8)>>> {
    prop::collection::vec(prop::collection::vec((0u8..9, 0u8..12), 5), n)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// a small hot window: many blocks are cold, and the unwind goes below it
    #[test]
    fn small_window_same_as_all_hot(hot in 1u64..6, b in blocks(8..30), by in 0u64..30) {
        run(hot, &b, by);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(6))]

    /// the real window of 128 against 4096, with an unwind below 128 and a restart
    #[test]
    fn window_128_same_as_4096(b in blocks(140..170), by in 0u64..170) {
        run(128, &b, by);
    }
}
