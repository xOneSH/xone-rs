#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The reconcile after a pivot move on a disk store: the root of the account trie differs, so it is
//! fetched without hashing every held account under it (minutes per move on a large state).

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
};

use alloy_primitives::{Bytes, B256, U256};
use xone_db::mdbx::{Env, T};
use xone_snap::{
    client::{
        sync, Backend, Config, HealNibbles, LeafSet, Progress, SlotSet, StorageBatch, StoreError,
    },
    server::{Limits, Server, Snapshot},
    testkit::{addr, flat_state, Loopback},
};
use xone_state::{trie::flat_root, Account, FlatRead, FlatWrite, MemFlat};
use xone_sync::mdbx::snapstate::SnapState;

type R<X> = Result<X, StoreError>;

/// A disk store that notes, per phase, the account-trie root checks the heal asks of it.
struct Noted {
    inner: SnapState,
    phase: String,
    root_checks: std::cell::RefCell<BTreeMap<String, usize>>,
}

impl Noted {
    fn note(&self, paths: &[(Option<B256>, HealNibbles)]) {
        let n = paths
            .iter()
            .filter(|(a, p)| a.is_none() && p.is_empty())
            .count();
        if n > 0 {
            *self
                .root_checks
                .borrow_mut()
                .entry(self.phase.clone())
                .or_default() += n;
        }
    }
}

impl Backend for Noted {
    fn progress(&self) -> &Progress {
        self.inner.progress()
    }
    fn summary(&self) -> String {
        self.inner.summary()
    }
    fn phase(&mut self, name: &str) {
        if !name.contains("progress") && !name.contains("heal pass") {
            self.phase = name.to_string();
        }
        self.inner.phase(name);
    }
    fn set_root(&mut self, root: B256) -> R<()> {
        self.inner.set_root(root)
    }
    fn put_accounts(&mut self, accounts: Vec<(B256, Account)>, next: Option<B256>) -> R<()> {
        self.inner.put_accounts(accounts, next)
    }
    fn put_slots(&mut self, sets: Vec<SlotSet>) -> R<()> {
        self.inner.put_slots(sets)
    }
    fn put_codes(&mut self, codes: Vec<(B256, Bytes)>) -> R<()> {
        self.inner.put_codes(codes)
    }
    fn storage_batch(&mut self, max: usize) -> R<(B256, Vec<(B256, B256)>)> {
        self.inner.storage_batch(max)
    }
    fn storage_batches(
        &mut self,
        max: usize,
        n: usize,
        held: &HashSet<B256>,
    ) -> R<Vec<StorageBatch>> {
        self.inner.storage_batches(max, n, held)
    }
    fn missing_codes(&self) -> R<Vec<B256>> {
        self.inner.missing_codes()
    }
    fn has_codes(&self, hashes: &[B256]) -> R<Vec<bool>> {
        self.inner.has_codes(hashes)
    }
    fn accounts(&self) -> R<BTreeMap<B256, Account>> {
        self.inner.accounts()
    }
    fn slots_root(&self, account: &B256) -> R<Option<B256>> {
        self.inner.slots_root(account)
    }
    fn slots(&self, account: &B256) -> R<BTreeMap<B256, U256>> {
        self.inner.slots(account)
    }
    fn reconcile(&mut self, new: BTreeMap<B256, Account>) -> R<()> {
        self.inner.reconcile(new)
    }
    fn heal(
        &mut self,
        accounts: BTreeMap<B256, Account>,
        storage: BTreeMap<B256, BTreeMap<B256, U256>>,
    ) -> R<()> {
        self.inner.heal(accounts, storage)
    }
    fn catch_up(&mut self, lists: &[Bytes]) -> R<Option<usize>> {
        self.inner.catch_up(lists)
    }
    fn finish_accounts(&mut self) -> R<()> {
        self.inner.finish_accounts()
    }
    fn root(&self) -> R<B256> {
        self.inner.root()
    }
    fn finish_root(&mut self) -> R<B256> {
        self.inner.finish_root()
    }
    fn settled(&self) -> R<bool> {
        self.inner.settled()
    }
    fn set_verified(&mut self, root: B256) -> R<()> {
        self.inner.set_verified(root)
    }
    fn ensure_account_tasks(&mut self, n: usize) -> R<()> {
        self.inner.ensure_account_tasks(n)
    }
    fn put_account_range(
        &mut self,
        accounts: Vec<(B256, Account)>,
        origin: B256,
        limit: B256,
        next: Option<B256>,
        others_done: bool,
    ) -> R<()> {
        self.inner
            .put_account_range(accounts, origin, limit, next, others_done)
    }
    fn put_heal(
        &mut self,
        root: B256,
        nodes: &HashMap<B256, Bytes>,
        front: &[(Option<B256>, HealNibbles, B256)],
    ) -> R<()> {
        self.inner.put_heal(root, nodes, front)
    }
    fn load_heal(
        &self,
        root: B256,
    ) -> R<(HashMap<B256, Bytes>, Vec<(Option<B256>, HealNibbles, B256)>)> {
        self.inner.load_heal(root)
    }
    fn clear_heal(&mut self) -> R<()> {
        self.inner.clear_heal()
    }
    fn bounded(&self) -> bool {
        self.inner.bounded()
    }
    fn leaf_root(&self, acct: Option<B256>, under: &HealNibbles) -> R<B256> {
        self.note(&[(acct, *under)]);
        self.inner.leaf_root(acct, under)
    }
    fn heal_pass_start(&self) {
        self.inner.heal_pass_start();
    }
    fn heal_check_note(&self) -> String {
        self.inner.heal_check_note()
    }
    fn leaf_roots(&self, paths: &[(Option<B256>, HealNibbles)]) -> R<Vec<B256>> {
        self.note(paths);
        self.inner.leaf_roots(paths)
    }
    fn set_leaves(
        &mut self,
        acct: Option<B256>,
        under: &HealNibbles,
        keep: Option<&HealNibbles>,
        leaves: Vec<(B256, Vec<u8>)>,
    ) -> R<()> {
        self.inner.set_leaves(acct, under, keep, leaves)
    }
    fn set_leaves_many(&mut self, sets: Vec<LeafSet>) -> R<()> {
        self.inner.set_leaves_many(sets)
    }
    fn dirty(&self) -> R<Vec<(B256, B256)>> {
        self.inner.dirty()
    }
    fn clean(&mut self, acct: &B256) -> R<()> {
        self.inner.clean(acct)
    }
    fn clean_many(&mut self, accts: &[B256]) -> R<()> {
        self.inner.clean_many(accts)
    }
    fn reconciled(&mut self) -> R<()> {
        self.inner.reconciled()
    }
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xone-reconcile-root-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn env(d: &std::path::Path) -> Arc<Env> {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Arc::new(Env::open(d, &names).unwrap())
}

fn server(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>) -> Server {
    Server::new(Snapshot::from_flat(flat, codes.clone()), Limits::default())
}

/// Every account changes a little between the two roots: a pivot move.
fn moved(n: usize) -> (MemFlat, BTreeMap<B256, Bytes>) {
    let (mut flat, codes) = flat_state(n);
    for i in (0..n).step_by(7) {
        if let Some(mut a) = flat.account(addr(i)) {
            a.nonce += 1;
            flat.set_account(addr(i), Some(a));
        }
    }
    (flat, codes)
}

#[test]
fn a_reconcile_after_a_pivot_move_fetches_the_account_root_without_hashing_the_held_accounts() {
    let (flat_a, codes_a) = flat_state(2_000);
    let (flat_b, codes_b) = moved(2_000);
    let (root_a, root_b) = (flat_root(&flat_a), flat_root(&flat_b));
    assert_ne!(root_a, root_b);
    let d = dir("move");
    let cfg = Config {
        request_bytes: 32 * 1024,
        ..Config::default()
    };
    {
        // part of the state at the first pivot, then the process stops
        let mut s = SnapState::open(env(&d), root_a).unwrap();
        let mut a = Loopback::new(server(&flat_a, &codes_a));
        a.budget = Some(40);
        let _ = sync(&mut s, &mut a, &cfg);
    }
    let mut s = Noted {
        inner: SnapState::open(env(&d), root_b).unwrap(),
        phase: String::new(),
        root_checks: Default::default(),
    };
    assert!(s.progress().stale, "the held rows are of the old pivot");
    let mut b = Loopback::new(server(&flat_b, &codes_b));
    sync(&mut s, &mut b, &cfg).unwrap();
    assert_eq!(s.progress().verified, Some(root_b));
    assert_eq!(s.root().unwrap(), root_b);
    let checks = s.root_checks.borrow().clone();
    assert_eq!(
        checks.get("reconcile"),
        None,
        "the reconcile hashed the held accounts at the account root: {checks:?}"
    );
    let _ = std::fs::remove_dir_all(&d);
}
