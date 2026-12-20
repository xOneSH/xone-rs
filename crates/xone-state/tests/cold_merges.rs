#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report
//! Source reads per call below the hot window. A point read (`account`, `storage`) reads
//! the cold rows key by key and merges nothing. A root or a walk merges the cold changesets:
//! `StateProvider` keeps ONE merged cold changeset and extends it for a read at a lower block or a
//! higher head; a read at a higher block than the cached one merges again.
use alloy_primitives::{keccak256, Address, B256, U256};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use xone_state::{
    Account, ChangeSet, ChangeSetSource, MemFlat, StateDiff, StateProvider, StateRead,
};

const HOT: u64 = 4;

#[derive(Default)]
struct Counting {
    rows: Mutex<BTreeMap<u64, ChangeSet>>,
    /// Whole changesets read (the merge).
    reads: AtomicUsize,
    /// Per-block point reads of one key.
    points: AtomicUsize,
}

impl ChangeSetSource for Counting {
    fn changeset(&self, number: u64) -> Option<ChangeSet> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.rows.lock().unwrap().get(&number).cloned()
    }

    fn readable(&self, number: u64) -> bool {
        self.rows.lock().unwrap().contains_key(&number)
    }

    fn first_account_prior(
        &self,
        blocks: &[u64],
        _top: B256,
        ha: B256,
    ) -> Result<Option<Option<Account>>, xone_state::Missing> {
        let rows = self.rows.lock().unwrap();
        for n in blocks {
            self.points.fetch_add(1, Ordering::SeqCst);
            let cs = rows.get(n).ok_or(xone_state::Missing::ReadFailed)?;
            if let Some(a) = cs.accounts.get(&ha) {
                return Ok(Some(a.clone()));
            }
        }
        Ok(None)
    }

    fn first_slot_prior(
        &self,
        blocks: &[u64],
        _top: B256,
        ha: B256,
        hs: B256,
    ) -> Result<Option<U256>, xone_state::Missing> {
        let rows = self.rows.lock().unwrap();
        for n in blocks {
            self.points.fetch_add(1, Ordering::SeqCst);
            let cs = rows.get(n).ok_or(xone_state::Missing::ReadFailed)?;
            if let Some(v) = cs.storage.get(&(ha, hs)) {
                return Ok(Some(*v));
            }
        }
        Ok(None)
    }
}

fn hash(n: u64) -> B256 {
    keccak256(n.to_be_bytes())
}

struct Chain {
    provider: StateProvider<MemFlat>,
    source: Arc<Counting>,
    head: u64,
}

impl Chain {
    fn new() -> Self {
        let source = Arc::new(Counting::default());
        let provider = StateProvider::new(MemFlat::default(), 0, hash(0), 4096)
            .with_source(source.clone())
            .with_hot_blocks(HOT);
        Self {
            provider,
            source,
            head: 0,
        }
    }

    /// One block that sets the nonce of an account to the block number.
    fn advance(&mut self) {
        let n = self.head + 1;
        let mut d = StateDiff::default();
        d.accounts.insert(
            Address::with_last_byte(1),
            Some(Account {
                nonce: n,
                ..Default::default()
            }),
        );
        self.provider
            .commit_block(hash(n), hash(n - 1), &d)
            .unwrap();
        // the store writes the rows with the block
        let cs = self.provider.changesets_above(n - 1).remove(0).1;
        self.source.rows.lock().unwrap().insert(n, (*cs).clone());
        self.head = n;
    }

    /// The state root of an empty diff at `head - depth` (the merged path). Returns the whole
    /// changesets this one call read.
    fn root(&self, depth: u64) -> usize {
        self.root_at(self.head - depth)
    }

    fn root_at(&self, n: u64) -> usize {
        let before = self.source.reads.load(Ordering::SeqCst);
        let view = self.provider.at(hash(n)).unwrap();
        view.root_with(&StateDiff::default()).unwrap();
        self.source.reads.load(Ordering::SeqCst) - before
    }

    /// Reads `address` at `head - depth`: (whole changesets read, point reads, the nonce).
    fn point(&self, depth: u64, address: Address) -> (usize, usize, Option<u64>) {
        let (r, p) = (
            self.source.reads.load(Ordering::SeqCst),
            self.source.points.load(Ordering::SeqCst),
        );
        let view = self.provider.at(hash(self.head - depth)).unwrap();
        let nonce = view.account(address).map(|a| a.nonce);
        assert!(!view.read_failed());
        (
            self.source.reads.load(Ordering::SeqCst) - r,
            self.source.points.load(Ordering::SeqCst) - p,
            nonce,
        )
    }
}

/// Blocks above the read block that are older than the hot window: what one full merge reads.
fn cold(depth: u64) -> usize {
    (depth - HOT) as usize
}

/// A read `depth` below the head, `depth` > HOT, is below the window by `depth - HOT` blocks.
const A: u64 = 10;
const B: u64 = 20;

/// A point read with the head moving merges nothing: the touched account is found in the first
/// cold block above the read block, an untouched one costs one point read a cold block.
#[test]
fn point_reads_merge_nothing_while_the_head_moves() {
    let mut c = Chain::new();
    for _ in 0..40 {
        c.advance();
    }
    for _ in 0..6 {
        for depth in [A, B] {
            assert_eq!(
                c.point(depth, Address::with_last_byte(1)),
                (0, 1, Some(c.head - depth))
            );
            assert_eq!(
                c.point(depth, Address::with_last_byte(2)),
                (0, cold(depth), None)
            );
        }
        // a read in the hot window reads no row at all
        assert_eq!(
            c.point(HOT - 1, Address::with_last_byte(1)),
            (0, 0, Some(c.head - HOT + 1))
        );
        c.advance();
    }
}

#[test]
fn same_depth_same_head_is_one_merge() {
    let mut c = Chain::new();
    for _ in 0..40 {
        c.advance();
    }
    // the first root is the full cold merge, the repeat is served from the one cache entry
    assert_eq!(c.root(A), cold(A));
    assert_eq!(c.root(A), 0);
    assert_eq!(c.root(A), 0);
}

/// (a) the head advances by one block between two roots at the same depth below the window: the
/// block moves up too, so every root is a full cold merge (the cache cannot drop a block).
#[test]
fn head_moves_with_the_block_each_root_is_a_full_merge() {
    let mut c = Chain::new();
    for _ in 0..40 {
        c.advance();
    }
    let mut counts = Vec::new();
    for _ in 0..6 {
        counts.push(c.root(A));
        c.advance();
    }
    println!("(a) head +1 between roots, depth {A}: source reads per call {counts:?}");
    assert_eq!(counts, vec![cold(A); 6]);
}

/// (c) the head advances between roots of the same block: one new block leaves the hot window, so
/// one source read per call.
#[test]
fn head_moves_same_block_reads_one_row() {
    let mut c = Chain::new();
    for _ in 0..40 {
        c.advance();
    }
    let n = c.head - A;
    let mut counts = Vec::new();
    for _ in 0..6 {
        counts.push(c.root_at(n));
        c.advance();
    }
    assert_eq!(counts, vec![cold(A), 1, 1, 1, 1, 1]);
}

/// (b) roots alternate between two depths below the window at a fixed head: the lower block only
/// reads the blocks it adds, the higher one merges again.
#[test]
fn alternating_depths_reads_only_the_added_blocks() {
    let mut c = Chain::new();
    for _ in 0..40 {
        c.advance();
    }
    let mut counts = Vec::new();
    for i in 0..6 {
        let depth = if i % 2 == 0 { A } else { B };
        counts.push(c.root(depth));
    }
    println!("(b) alternating depths {A}/{B}, fixed head: source reads per call {counts:?}");
    assert_eq!(
        counts,
        vec![
            cold(A),
            (B - A) as usize,
            cold(A),
            (B - A) as usize,
            cold(A),
            (B - A) as usize
        ]
    );
}
