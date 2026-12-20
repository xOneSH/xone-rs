//! Flat account and storage tables, keyed like geth's snapshot layer: `keccak(address)` for an
//! account, `keccak(address) || keccak(slot)` for a slot (ADR-005 amendment 2026-11-12). The
//! address-taking methods hash on access. Reads here never touch a trie; the trie is only ever built
//! from these tables (`crate::trie`).

use crate::{
    changeset::{ChangeSet, HashedDiff},
    Account,
};
use alloy_primitives::{keccak256, map::HashMap, Address, B256, U256};
use std::{collections::BTreeMap, sync::Arc};

pub trait FlatRead: Sync {
    fn hashed_account(&self, ha: B256) -> Option<Account>;
    /// Zero when absent.
    fn hashed_storage(&self, ha: B256, hs: B256) -> U256;
    /// In key order.
    fn hashed_accounts(&self) -> Box<dyn Iterator<Item = (B256, Account)> + '_>;
    /// Non-zero slots of one account, in key order.
    fn hashed_slots(&self, ha: B256) -> Box<dyn Iterator<Item = (B256, U256)> + '_>;
    /// Accounts at or above `from`, in key order. The default skips from the start; a backend
    /// with an ordered index starts at `from`.
    fn hashed_accounts_from(&self, from: B256) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        Box::new(self.hashed_accounts().skip_while(move |(a, _)| *a < from))
    }

    /// bring the rows of `keys` (hashed account, and hashed slot when `Some`) close, in
    /// parallel where the backend can, before execution reads them. It returns nothing and must
    /// not change what any later read returns: a backend with nothing to warm does nothing.
    fn warm(&self, _keys: &[(B256, Option<B256>)]) {}

    fn account(&self, address: Address) -> Option<Account> {
        self.hashed_account(keccak256(address))
    }
    /// Zero when absent.
    fn storage(&self, address: Address, slot: B256) -> U256 {
        self.hashed_storage(keccak256(address), keccak256(slot))
    }
}

pub trait FlatWrite: FlatRead {
    fn set_hashed_account(&mut self, ha: B256, account: Option<Account>);
    /// A zero value removes the slot.
    fn set_hashed_slot(&mut self, ha: B256, hs: B256, value: U256);

    fn set_account(&mut self, address: Address, account: Option<Account>) {
        self.set_hashed_account(keccak256(address), account);
    }
    /// A zero value removes the slot.
    fn set_slot(&mut self, address: Address, slot: B256, value: U256) {
        self.set_hashed_slot(keccak256(address), keccak256(slot), value);
    }

    /// `diff` is already in the tables behind this flat state (a store wrote it, together with the
    /// changeset `cs` of the same block): bring this view in line. A flat state that owns its rows
    /// writes them; one that reads tables only updates its caches.
    fn commit_written(&mut self, diff: &HashedDiff, cs: &ChangeSet);

    /// The addresses and slot keys of `diff`, before it is written by hash: a flat state that
    /// lists addresses (a recording [`MemFlat`]) keeps them; any other ignores them.
    fn note_preimages(&mut self, _diff: &crate::StateDiff) {}
}

/// The addresses and slots behind the hashes of a [`MemFlat`], kept only by a recording one.
#[derive(Debug, Clone, Default)]
struct Pre {
    addresses: BTreeMap<B256, Address>,
    slots: BTreeMap<B256, B256>,
}

#[derive(Debug, Clone, Default)]
pub struct MemFlat {
    accounts: BTreeMap<B256, Account>,
    storage: BTreeMap<(B256, B256), U256>,
    /// Same slots as `storage`, for O(1) point reads. Written only by `set_hashed_slot`.
    index: HashMap<(B256, B256), U256>,
    /// Off by default: the node does not keep preimages in memory (its store has a table).
    pre: Option<Pre>,
}

/// Equal when the state is equal; recorded preimages are not state.
impl PartialEq for MemFlat {
    fn eq(&self, o: &Self) -> bool {
        self.accounts == o.accounts && self.storage == o.storage
    }
}
impl Eq for MemFlat {}

impl MemFlat {
    /// A flat state that remembers the address and slot of every key written through
    /// [`FlatWrite::set_account`] and [`FlatWrite::set_slot`], for the tools that must list
    /// addresses (the replay harness, dumps). Keys written by hash only stay unnamed.
    pub fn recording() -> Self {
        Self {
            pre: Some(Pre::default()),
            ..Self::default()
        }
    }

    /// The addresses and slot keys this recording flat state has seen, as the bytes that hash to
    /// their keys (20 and 32 bytes). Empty unless recording.
    pub fn preimages(&self) -> Vec<Vec<u8>> {
        self.pre
            .iter()
            .flat_map(|p| {
                p.addresses
                    .values()
                    .map(|a| a.to_vec())
                    .chain(p.slots.values().map(|s| s.to_vec()))
            })
            .collect()
    }

    /// Accounts whose address is known, in hash order. Empty unless the flat state is recording.
    pub fn accounts(&self) -> impl Iterator<Item = (Address, Account)> + '_ {
        self.accounts.iter().filter_map(|(h, x)| {
            let a = *self.pre.as_ref()?.addresses.get(h)?;
            Some((a, x.clone()))
        })
    }

    /// Slots of `address` whose slot key is known. Empty unless the flat state is recording.
    pub fn slots(&self, address: Address) -> impl Iterator<Item = (B256, U256)> + '_ {
        self.hashed_slots(keccak256(address)).filter_map(|(hs, v)| {
            let s = *self.pre.as_ref()?.slots.get(&hs)?;
            Some((s, v))
        })
    }
}

impl FlatRead for MemFlat {
    fn hashed_account(&self, ha: B256) -> Option<Account> {
        self.accounts.get(&ha).cloned()
    }
    fn hashed_storage(&self, ha: B256, hs: B256) -> U256 {
        // an unset slot reads as zero (EVM semantics)
        #[allow(clippy::disallowed_methods)]
        let v = self.index.get(&(ha, hs)).copied().unwrap_or_default();
        v
    }
    fn hashed_accounts(&self) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        Box::new(self.accounts.iter().map(|(a, x)| (*a, x.clone())))
    }
    fn hashed_slots(&self, ha: B256) -> Box<dyn Iterator<Item = (B256, U256)> + '_> {
        Box::new(
            self.storage
                .range((ha, B256::ZERO)..=(ha, B256::repeat_byte(0xff)))
                .map(|((_, s), v)| (*s, *v)),
        )
    }
    fn hashed_accounts_from(&self, from: B256) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        Box::new(self.accounts.range(from..).map(|(a, x)| (*a, x.clone())))
    }
}

/// Writes the rows of `diff` into a flat state that owns its rows: a deleted or wiped account
/// loses its slots first, then the slots and accounts of `diff` are set.
fn write_rows<F: FlatWrite + ?Sized>(f: &mut F, diff: &HashedDiff) {
    for (ha, new) in &diff.accounts {
        if new.is_none() || diff.wiped.contains(ha) {
            let old: Vec<_> = f.hashed_slots(*ha).map(|(hs, _)| hs).collect();
            for hs in old {
                f.set_hashed_slot(*ha, hs, U256::ZERO);
            }
        }
    }
    for (&(ha, hs), &v) in &diff.storage {
        if !matches!(diff.accounts.get(&ha), Some(None)) {
            f.set_hashed_slot(ha, hs, v);
        }
    }
    for (ha, new) in &diff.accounts {
        f.set_hashed_account(*ha, new.clone());
    }
}

impl FlatWrite for MemFlat {
    fn set_account(&mut self, address: Address, account: Option<Account>) {
        let ha = keccak256(address);
        if let (Some(p), Some(_)) = (&mut self.pre, &account) {
            p.addresses.insert(ha, address);
        }
        self.set_hashed_account(ha, account);
    }
    fn set_slot(&mut self, address: Address, slot: B256, value: U256) {
        let (ha, hs) = (keccak256(address), keccak256(slot));
        if let (Some(p), false) = (&mut self.pre, value.is_zero()) {
            p.slots.insert(hs, slot);
        }
        self.set_hashed_slot(ha, hs, value);
    }
    fn note_preimages(&mut self, diff: &crate::StateDiff) {
        let Some(p) = &mut self.pre else {
            return;
        };
        for (a, new) in &diff.accounts {
            if new.is_some() {
                p.addresses.insert(keccak256(a), *a);
            }
        }
        for (&(_, s), v) in &diff.storage {
            if !v.is_zero() {
                p.slots.insert(keccak256(s), s);
            }
        }
    }
    fn commit_written(&mut self, diff: &HashedDiff, _cs: &ChangeSet) {
        write_rows(self, diff);
    }
    fn set_hashed_account(&mut self, ha: B256, account: Option<Account>) {
        match account {
            Some(a) => self.accounts.insert(ha, a),
            None => self.accounts.remove(&ha),
        };
    }
    fn set_hashed_slot(&mut self, ha: B256, hs: B256, value: U256) {
        if value.is_zero() {
            self.storage.remove(&(ha, hs));
            self.index.remove(&(ha, hs));
        } else {
            self.storage.insert((ha, hs), value);
            self.index.insert((ha, hs), value);
        }
    }
}

/// A flat state whose [`Self::snapshot`] is O(1): a shared [`MemFlat`] base plus a persistent
/// delta. With no snapshot alive, writes go straight into the base (MemFlat cost) and reads are
/// MemFlat reads behind one empty-map check. While a snapshot shares the base, writes go into the
/// delta (O(log d), copying only the path a snapshot shares); the first write after the last
/// snapshot sharing the base is dropped folds the delta back in. So an RPC call can run on a
/// snapshot with no store lock held, and taking one never copies the state.
///
/// Calls that overlap every commit (a looping caller) keep the base shared, so the delta only
/// folds when it outgrows one eighth of the base: that write copies the base once.
///
/// It does not record preimages: [`Self::new`] drops those of a recording [`MemFlat`] (a store
/// keeps them in its own table).
// ponytail: a point read with a non-empty delta pays an extra O(log d) imbl lookup (about
// 0.2 us at 10k rows); add a hash index to the delta if sustained overlapping calls show it.
#[derive(Debug, Clone, Default)]
pub struct CowFlat {
    base: Arc<MemFlat>,
    /// Accounts written since the base was shared; `None` is a deletion.
    accounts: imbl::OrdMap<B256, Option<Account>>,
    /// Slots written since the base was shared; zero is a deletion.
    storage: imbl::OrdMap<(B256, B256), U256>,
    /// The base a write last copied away from because a snapshot shared it: alive while that
    /// snapshot (or another on it) is.
    copied_from: std::sync::Weak<MemFlat>,
}

impl CowFlat {
    /// Delta rows past one eighth of the base that make a write copy a shared base.
    const DELTA_BOUND: usize = 4096;

    pub fn new(base: MemFlat) -> Self {
        Self {
            base: Arc::new(MemFlat { pre: None, ..base }),
            ..Self::default()
        }
    }

    /// The current state, frozen: what it reads never changes, whatever this writes afterwards.
    pub fn snapshot(&self) -> Self {
        self.clone()
    }

    /// Whether a full copy of the base that an older snapshot still holds is alive beside this
    /// one. A caller that keeps snapshots for long (RPC) takes none while it is, so snapshots
    /// spread over copy intervals keep at most one extra full copy, not one each.
    pub fn holds_old_copy(&self) -> bool {
        self.copied_from.strong_count() > 0
    }

    /// The base, with the delta folded in, if no snapshot shares it or the delta has outgrown
    /// [`Self::DELTA_BOUND`]: then the base is copied once, O(n) for at least n/8 writes.
    fn base_mut(&mut self) -> Option<&mut MemFlat> {
        if Arc::get_mut(&mut self.base).is_none() {
            let base = self.base.accounts.len() + self.base.storage.len();
            if self.accounts.len() + self.storage.len() <= base / 8 + Self::DELTA_BOUND {
                return None;
            }
            // keep tracking an older copy a long snapshot still holds: a copy made while only
            // short (import pipeline) snapshots share the base must not hide it
            if !self.holds_old_copy() {
                self.copied_from = Arc::downgrade(&self.base);
            }
        }
        let b = Arc::make_mut(&mut self.base);
        for (ha, a) in std::mem::take(&mut self.accounts) {
            b.set_hashed_account(ha, a);
        }
        for ((ha, hs), v) in std::mem::take(&mut self.storage) {
            b.set_hashed_slot(ha, hs, v);
        }
        Some(b)
    }
}

/// `base` overlaid with `delta` (both in key order): a delta row replaces the base row with the
/// same key, and a `None` delta row hides it.
fn merged<'a, K: Ord + 'a, V: 'a>(
    base: impl Iterator<Item = (K, V)> + 'a,
    delta: impl Iterator<Item = (K, Option<V>)> + 'a,
) -> impl Iterator<Item = (K, V)> + 'a {
    let (mut b, mut d) = (base.peekable(), delta.peekable());
    std::iter::from_fn(move || loop {
        let take_base = match (b.peek(), d.peek()) {
            (None, None) => return None,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some((bk, _)), Some((dk, _))) => match bk.cmp(dk) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Equal => {
                    b.next();
                    false
                }
                std::cmp::Ordering::Greater => false,
            },
        };
        if take_base {
            return b.next();
        }
        if let Some((k, Some(v))) = d.next() {
            return Some((k, v));
        }
    })
}

impl FlatRead for CowFlat {
    fn hashed_account(&self, ha: B256) -> Option<Account> {
        match self.accounts.get(&ha) {
            Some(a) => a.clone(),
            None => self.base.hashed_account(ha),
        }
    }
    fn hashed_storage(&self, ha: B256, hs: B256) -> U256 {
        if !self.storage.is_empty() {
            if let Some(v) = self.storage.get(&(ha, hs)) {
                return *v;
            }
        }
        self.base.hashed_storage(ha, hs)
    }
    fn hashed_accounts(&self) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        self.hashed_accounts_from(B256::ZERO)
    }
    fn hashed_slots(&self, ha: B256) -> Box<dyn Iterator<Item = (B256, U256)> + '_> {
        let r = (ha, B256::ZERO)..=(ha, B256::repeat_byte(0xff));
        let delta = self
            .storage
            .range(r)
            .map(|((_, s), v)| (*s, (!v.is_zero()).then_some(*v)));
        Box::new(merged(self.base.hashed_slots(ha), delta))
    }
    fn hashed_accounts_from(&self, from: B256) -> Box<dyn Iterator<Item = (B256, Account)> + '_> {
        let delta = self.accounts.range(from..).map(|(a, x)| (*a, x.clone()));
        Box::new(merged(self.base.hashed_accounts_from(from), delta))
    }
}

impl FlatWrite for CowFlat {
    fn set_hashed_account(&mut self, ha: B256, account: Option<Account>) {
        match self.base_mut() {
            Some(b) => b.set_hashed_account(ha, account),
            None => {
                self.accounts.insert(ha, account);
            }
        }
    }
    fn set_hashed_slot(&mut self, ha: B256, hs: B256, value: U256) {
        match self.base_mut() {
            Some(b) => b.set_hashed_slot(ha, hs, value),
            None => {
                self.storage.insert((ha, hs), value);
            }
        }
    }
    fn commit_written(&mut self, diff: &HashedDiff, _cs: &ChangeSet) {
        write_rows(self, diff);
    }
}

#[cfg(test)]
mod cow_tests {
    use super::*;
    use proptest::prelude::*;
    use xone_primitives::WideBalance;

    fn acc(n: u8) -> Account {
        Account {
            nonce: u64::from(n),
            balance: WideBalance::from(U256::from(n)),
            ..Account::default()
        }
    }

    type Rows = (Vec<(B256, Account)>, Vec<(B256, B256, U256)>);

    /// Every row of `f`, through its ordered and point reads.
    fn rows(f: &dyn FlatRead) -> Rows {
        let accounts: Vec<_> = f.hashed_accounts().collect();
        let mut slots = Vec::new();
        for a in 0u8..4 {
            let ha = B256::repeat_byte(a);
            for (hs, v) in f.hashed_slots(ha) {
                assert_eq!(f.hashed_storage(ha, hs), v);
                slots.push((ha, hs, v));
            }
            for s in 0u8..5 {
                let hs = B256::repeat_byte(s);
                let want = slots
                    .iter()
                    .find(|(x, y, _)| *x == ha && *y == hs)
                    .map_or(U256::ZERO, |r| r.2);
                assert_eq!(f.hashed_storage(ha, hs), want);
            }
            let want = accounts.iter().find(|(x, _)| *x == ha).map(|r| r.1.clone());
            assert_eq!(f.hashed_account(ha), want);
        }
        let from = B256::repeat_byte(2);
        let tail: Vec<_> = f.hashed_accounts_from(from).collect();
        assert_eq!(
            tail,
            accounts
                .iter()
                .filter(|(a, _)| *a >= from)
                .cloned()
                .collect::<Vec<_>>()
        );
        (accounts, slots)
    }

    /// The looping-eth_call shape: a snapshot taken before each commit and dropped after the
    /// next, so one is always held. Each still reads its own block, and the part of the state no
    /// commit touched stays shared with the oldest snapshot (no state copy).
    #[test]
    fn overlapping_snapshots_never_copy_the_state() {
        let mut f = CowFlat::default();
        for n in 0..=255u8 {
            f.set_hashed_account(B256::repeat_byte(n), Some(acc(n)));
        }
        let first = f.snapshot();
        let ha = B256::repeat_byte(1);
        let mut held: Option<(CowFlat, u8)> = None;
        for n in 0..200u8 {
            let snap = f.snapshot();
            let mut d = HashedDiff::default();
            d.accounts.insert(ha, Some(acc(n)));
            d.storage
                .insert((ha, B256::repeat_byte(n)), U256::from(n) + U256::from(1));
            f.commit_written(&d, &ChangeSet::default());
            if let Some((old, m)) = held.replace((snap, n)) {
                let want = if m == 0 { acc(1) } else { acc(m - 1) };
                assert_eq!(old.hashed_account(ha), Some(want));
                assert_eq!(old.hashed_slots(ha).count(), usize::from(m));
            }
        }
        assert_eq!(f.hashed_account(ha), Some(acc(199)));
        assert_eq!(f.hashed_slots(ha).count(), 200);
        assert_eq!(first.hashed_account(ha), Some(acc(1)));
        assert_eq!(first.hashed_slots(ha).count(), 0);
        // the base was never copied: the writes all went into the delta
        assert!(Arc::ptr_eq(&first.base, &f.base));
        assert_eq!(f.accounts.len(), 1);
        // once the snapshots are gone the next write folds the delta into the same base
        drop((first, held));
        f.set_hashed_account(B256::repeat_byte(2), None);
        assert!(f.accounts.is_empty() && f.storage.is_empty());
        assert_eq!(f.hashed_account(ha), Some(acc(199)));
        assert_eq!(f.hashed_slots(ha).count(), 200);
        assert_eq!(f.hashed_account(B256::repeat_byte(2)), None);
    }

    /// Long-held snapshots taken over several copy intervals, each only when
    /// [`CowFlat::holds_old_copy`] is false (as RPC takes them), keep at most one full copy of
    /// the base beside the live one.
    #[test]
    fn staggered_snapshots_keep_at_most_one_old_base_copy() {
        staggered_snapshots(false);
    }

    /// As above, with short ungated snapshots (the import pipeline's) overlapping every write,
    /// so later copies happen while they share the base: the long snapshot's copy stays tracked.
    #[test]
    fn short_overlapping_snapshots_keep_the_old_copy_tracked() {
        staggered_snapshots(true);
    }

    fn staggered_snapshots(pipeline: bool) {
        let h = |i: u64| B256::from(U256::from(i));
        const N: u64 = 40_000;
        let mut base = MemFlat::default();
        for i in 0..N {
            base.set_hashed_account(h(i), Some(Account::default()));
        }
        let mut live = CowFlat::new(base);
        let mut snaps = Vec::new();
        let mut next = N;
        for _ in 0..3 {
            if !live.holds_old_copy() {
                snaps.push(live.snapshot());
            }
            let base_len = live.base.accounts.len() + live.base.storage.len();
            let mut short = None;
            for _ in 0..base_len / 8 + CowFlat::DELTA_BOUND + 2 {
                if pipeline {
                    short = Some(live.snapshot());
                }
                live.set_hashed_slot(h(next), h(1), U256::from(1));
                next += 1;
            }
            drop(short);
        }
        let mut distinct: Vec<&Arc<MemFlat>> = vec![&live.base];
        for s in &snaps {
            if !distinct.iter().any(|d| Arc::ptr_eq(d, &s.base)) {
                distinct.push(&s.base);
            }
        }
        println!("{} full MemFlat bases alive", distinct.len());
        assert!(distinct.len() <= 2, "{} full copies alive", distinct.len());
        // the old copy gone, snapshots are taken again
        drop(snaps);
        assert!(!live.holds_old_copy());
    }

    #[test]
    fn a_recording_base_keeps_its_rows() {
        let mut m = MemFlat::recording();
        m.set_account(Address::repeat_byte(1), Some(acc(1)));
        assert_eq!(rows(&CowFlat::new(m.clone())), rows(&m));
    }

    /// A snapshot held across more writes than the delta bound: the base is copied once, the
    /// live delta folds, and the snapshot still reads the old state.
    #[test]
    fn an_outgrown_delta_folds_into_a_copy() {
        let mut f = CowFlat::default();
        let ha = B256::repeat_byte(1);
        f.set_hashed_slot(ha, B256::ZERO, U256::from(1));
        let snap = f.snapshot();
        for i in 0..=CowFlat::DELTA_BOUND + 1 {
            f.set_hashed_slot(ha, keccak256(i.to_be_bytes()), U256::from(2));
        }
        assert!(!Arc::ptr_eq(&snap.base, &f.base));
        assert!(f.storage.len() < 2);
        assert_eq!(snap.hashed_slots(ha).count(), 1);
        assert_eq!(f.hashed_slots(ha).count(), CowFlat::DELTA_BOUND + 3);
    }

    proptest! {
        /// Random writes, commits and snapshots: the CowFlat reads like a MemFlat given the same
        /// writes, and every held snapshot reads like a copy of the MemFlat taken at its time.
        #[test]
        fn reads_match_a_memflat(ops in proptest::collection::vec((0u8..5, 0u8..4, 0u8..5, 0u8..3), 0..200)) {
            let mut f = CowFlat::default();
            let mut model = MemFlat::default();
            let mut held: Vec<(CowFlat, MemFlat)> = Vec::new();
            for (op, a, s, v) in ops {
                let (ha, hs) = (B256::repeat_byte(a), B256::repeat_byte(s));
                match op {
                    0 => {
                        let x = (v != 0).then(|| acc(v));
                        f.set_hashed_account(ha, x.clone());
                        model.set_hashed_account(ha, x);
                    }
                    1 => {
                        f.set_hashed_slot(ha, hs, U256::from(v));
                        model.set_hashed_slot(ha, hs, U256::from(v));
                    }
                    2 => {
                        let mut d = HashedDiff::default();
                        d.accounts.insert(ha, (v != 0).then(|| acc(v)));
                        if v == 2 { d.wiped.insert(ha); }
                        d.storage.insert((B256::repeat_byte(s % 4), hs), U256::from(v));
                        f.commit_written(&d, &ChangeSet::default());
                        model.commit_written(&d, &ChangeSet::default());
                    }
                    3 => held.push((f.snapshot(), model.clone())),
                    _ => { if !held.is_empty() { held.remove(usize::from(a) % held.len()); } }
                }
                prop_assert_eq!(rows(&f), rows(&model));
            }
            for (snap, want) in &held {
                prop_assert_eq!(rows(snap), rows(want));
            }
            prop_assert_eq!(rows(&CowFlat::new(model.clone())), rows(&model));
        }
    }
}

#[cfg(test)]
mod index_tests {
    use super::*;
    use proptest::prelude::*;

    /// Timing: point reads through the hash index vs the ordered map, 1M slots.
    /// `cargo test -p xone-state --release --lib point_read_timing -- --ignored --nocapture`
    #[test]
    #[ignore]
    #[allow(clippy::print_stdout, clippy::disallowed_methods)]
    fn point_read_timing() {
        let mut f = MemFlat::default();
        let key = |i: u64| {
            (
                keccak256(i.to_be_bytes()),
                keccak256((i ^ 0x5a5a).to_be_bytes()),
            )
        };
        for i in 0..1_000_000u64 {
            f.set_hashed_slot(key(i % 1000).0, key(i).1, U256::from(i + 1));
        }
        // half hits, half misses (fresh slots), as on the storage fixture
        let probes: Vec<_> = (0..2_000_000u64)
            .map(|i| (key(i % 1000).0, key(i).1))
            .collect();
        for _ in 0..3 {
            let t = std::time::Instant::now();
            let a: u64 = probes
                .iter()
                .map(|k| f.storage.get(k).map_or(0, |v| v.as_limbs()[0]))
                .sum();
            let ordered = t.elapsed();
            let t = std::time::Instant::now();
            let b: u64 = probes
                .iter()
                .map(|k| f.index.get(k).map_or(0, |v| v.as_limbs()[0]))
                .sum();
            let hashed = t.elapsed();
            assert_eq!(a, b);
            println!(
                "2M reads: BTreeMap {ordered:?} ({} ns/read), index {hashed:?} ({} ns/read)",
                ordered.as_nanos() / 2_000_000,
                hashed.as_nanos() / 2_000_000
            );
        }
        // the same reads through the trait on MemFlat and on CowFlat
        let t = std::time::Instant::now();
        let c = CowFlat::new(f.clone());
        println!("CowFlat::new of 1M slots: {:?}", t.elapsed());
        // ponytail: the timed probes write the same values as the 1M rows, so all three agree
        let snap = c.snapshot();
        // the live state while `snap` is held: 10k slot writes sit in its delta
        let mut live = c;
        for i in 0..10_000u64 {
            live.set_hashed_slot(key(i % 1000).0, key(i).1, U256::from(i + 1));
        }
        for _ in 0..3 {
            let mut per = Vec::new();
            let reads: [&dyn FlatRead; 3] = [&snap, &f, &live];
            for r in reads {
                let t = std::time::Instant::now();
                let x: u64 = probes
                    .iter()
                    .map(|&(ha, hs)| r.hashed_storage(ha, hs).as_limbs()[0])
                    .sum();
                per.push((t.elapsed().as_nanos() / 2_000_000, x));
            }
            assert_eq!(per[0].1, per[1].1);
            assert_eq!(per[0].1, per[2].1);
            println!(
                "2M hashed_storage: CowFlat {} ns/read, MemFlat {} ns/read, CowFlat with a 10k delta {} ns/read",
                per[0].0, per[1].0, per[2].0
            );
        }
    }

    proptest! {
        /// Random set/remove sequences: point reads and iteration agree with a model.
        #[test]
        fn index_matches_ordered(ops in proptest::collection::vec((0u8..3, 0u8..6, 0u8..4), 0..200)) {
            let mut f = MemFlat::default();
            let mut model = BTreeMap::new();
            for (i, (a, s, v)) in ops.into_iter().enumerate() {
                let (ha, hs) = (B256::repeat_byte(a), B256::repeat_byte(s));
                let val = U256::from(v);
                f.set_hashed_slot(ha, hs, val);
                if val.is_zero() { model.remove(&(ha, hs)); } else { model.insert((ha, hs), val); }
                if i % 7 == 0 { prop_assert_eq!(f.index.len(), f.storage.len()); }
            }
            prop_assert_eq!(f.index.len(), model.len());
            for a in 0u8..3 {
                let ha = B256::repeat_byte(a);
                let it: Vec<_> = f.hashed_slots(ha).collect();
                let want: Vec<_> = model.range((ha, B256::ZERO)..=(ha, B256::repeat_byte(0xff))).map(|((_, s), v)| (*s, *v)).collect();
                prop_assert_eq!(it, want);
                for s in 0u8..6 {
                    let hs = B256::repeat_byte(s);
                    prop_assert_eq!(f.hashed_storage(ha, hs), model.get(&(ha, hs)).map_or(U256::ZERO, |v| *v));
                }
            }
        }
    }
}
