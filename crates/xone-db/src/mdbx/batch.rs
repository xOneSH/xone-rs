//! Batched writes: while a batch is open, a write transaction does not commit to MDBX. Its
//! rows go to an in-memory overlay that every later transaction of the environment reads over the
//! committed tables, and [`super::Env::flush_batch`] writes the overlay in one MDBX transaction, the
//! rows of each table in key order. A page that several blocks touch is then copied once per batch
//! instead of once per block. A process that dies with a batch open loses the batch: MDBX holds the
//! last flushed one.
//!
//! Each commit into the overlay gets the next sequence number, and a read transaction sees the
//! overlay at the number current when it began: the snapshot rule of an MDBX reader. A key keeps
//! one version per commit that changed it; a range delete (`cut`) hides the committed rows of its
//! range at and after its number.
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
    ops::Bound,
    sync::{
        atomic::{AtomicU64, Ordering as AO},
        Arc, Condvar, Mutex, PoisonError, RwLock,
    },
};

use super::R;

pub(super) type Row = (Vec<u8>, Vec<u8>);

/// The versions of one key, oldest first: the commit's sequence number and the value (`None`
/// deletes).
type Versions = Vec<(u64, Option<Vec<u8>>)>;

/// The committed rows a merged read pages through: at most `n` rows of `[lo, hi)`, in the read's
/// order.
pub(super) type Base<'f> = dyn FnMut(&[u8], Option<&[u8]>, usize) -> R<Vec<Row>> + 'f;

/// Bytes counted per version on top of its key and value: the map entry and the version slot.
const ENTRY_COST: u64 = 48;

/// Rows with `from <= key < to` deleted at `seq`.
struct Cut {
    seq: u64,
    from: Vec<u8>,
    to: Option<Vec<u8>>,
}

impl Cut {
    fn covers(&self, k: &[u8]) -> bool {
        k >= self.from.as_slice() && self.to.as_deref().is_none_or(|t| k < t)
    }
}

/// The overlay rows of one table: every version of a key (`None` deletes it), oldest first.
#[derive(Default)]
pub(super) struct Table {
    rows: BTreeMap<Vec<u8>, Versions>,
    cuts: Vec<Cut>,
}

/// The bounds of `[from, to)` for a `BTreeMap` range; an empty range when `to < from` (a range
/// MDBX answers with nothing, where `BTreeMap::range` panics).
fn bounds<'a>(from: &'a [u8], to: Option<&'a [u8]>) -> (Bound<&'a [u8]>, Bound<&'a [u8]>) {
    match to {
        Some(t) if t < from => (Bound::Included(from), Bound::Excluded(from)),
        _ => (
            Bound::Included(from),
            to.map_or(Bound::Unbounded, Bound::Excluded),
        ),
    }
}

impl Table {
    /// The row `k` at sequence `r`: `Some(Some(v))` a value, `Some(None)` deleted, `None` not in
    /// this table (read the layer below).
    fn hit(&self, k: &[u8], r: u64) -> Option<Option<&[u8]>> {
        if let Some(vs) = self.rows.get(k) {
            if let Some((_, v)) = vs.iter().rev().find(|(s, _)| *s <= r) {
                return Some(v.as_deref());
            }
        }
        self.cut(k, r).then_some(None)
    }

    fn cut(&self, k: &[u8], r: u64) -> bool {
        self.cuts.iter().any(|c| c.seq <= r && c.covers(k))
    }

    /// Sets `k` at `seq`; returns the bytes added.
    fn set(&mut self, seq: u64, k: &[u8], v: Option<&[u8]>) -> u64 {
        let vs = self.rows.entry(k.to_vec()).or_default();
        let val = v.map(<[u8]>::to_vec);
        let size = wide(k.len()) + val.as_ref().map_or(0, |v| wide(v.len())) + ENTRY_COST;
        match vs.last_mut() {
            Some(last) if last.0 == seq => last.1 = val,
            _ => vs.push((seq, val)),
        }
        size
    }

    /// Deletes `from <= key < to` at `seq`: the keys this table holds get a deleting version, and
    /// the cut hides the committed rows below. Returns the bytes added.
    fn cut_range(&mut self, seq: u64, from: &[u8], to: Option<&[u8]>) -> u64 {
        let keys: Vec<Vec<u8>> = self
            .rows
            .range::<[u8], _>(bounds(from, to))
            .map(|(k, _)| k.clone())
            .collect();
        let mut n = 0;
        for k in keys {
            n += self.set(seq, &k, None);
        }
        self.cuts.push(Cut {
            seq,
            from: from.to_vec(),
            to: to.map(<[u8]>::to_vec),
        });
        n + wide(from.len()) + to.map_or(0, |t| wide(t.len())) + ENTRY_COST
    }

    fn keys<'a>(
        &'a self,
        from: &'a [u8],
        to: Option<&'a [u8]>,
        rev: bool,
    ) -> Box<dyn Iterator<Item = &'a [u8]> + 'a> {
        let it = self
            .rows
            .range::<[u8], _>(bounds(from, to))
            .map(|(k, _)| k.as_slice());
        if rev {
            Box::new(it.rev())
        } else {
            Box::new(it)
        }
    }

    /// The rows to write at a flush: the cuts, then the last version of each key in key order.
    pub(super) fn cuts(&self) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
        self.cuts
            .iter()
            .map(|c| (c.from.as_slice(), c.to.as_deref()))
    }

    pub(super) fn latest(&self) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
        self.rows
            .iter()
            .filter_map(|(k, vs)| vs.last().map(|(_, v)| (k.as_slice(), v.as_deref())))
    }

    pub(super) fn has_deletes(&self) -> bool {
        self.rows
            .values()
            .any(|vs| vs.last().is_some_and(|(_, v)| v.is_none()))
    }
}

fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The rows of the open batch, shared by every transaction of the environment.
#[derive(Default)]
pub(super) struct Overlay {
    pub(super) tables: RwLock<HashMap<String, Table>>,
    seq: AtomicU64,
    bytes: AtomicU64,
}

impl Overlay {
    /// The last commit that entered the overlay: a new reader sees it and everything before.
    pub(super) fn seq(&self) -> u64 {
        self.seq.load(AO::Acquire)
    }

    /// Bytes the overlay holds, an estimate (keys, values and a fixed cost per version).
    pub(super) fn bytes(&self) -> u64 {
        self.bytes.load(AO::Relaxed)
    }

    /// Commits the rows of one write transaction as the next sequence number.
    pub(super) fn merge(&self, own: HashMap<String, Table>) {
        let mut g = self.tables.write().unwrap_or_else(PoisonError::into_inner);
        let seq = self.seq.load(AO::Relaxed) + 1;
        let mut added = 0;
        for (name, t) in own {
            let dst = g.entry(name).or_default();
            for c in &t.cuts {
                added += dst.cut_range(seq, &c.from, c.to.as_deref());
            }
            for (k, v) in t.latest() {
                added += dst.set(seq, k, v);
            }
        }
        self.bytes.fetch_add(added, AO::Relaxed);
        self.seq.store(seq, AO::Release);
    }
}

/// The rows a write transaction made in a batch, not yet in the overlay.
#[derive(Default)]
pub(super) struct Own {
    pub(super) tables: Mutex<HashMap<String, Table>>,
}

impl Own {
    pub(super) fn put(&self, name: &str, k: &[u8], v: &[u8]) {
        self.with(name, |t| {
            t.set(0, k, Some(v));
        });
    }

    pub(super) fn del(&self, name: &str, k: &[u8]) {
        self.with(name, |t| {
            t.set(0, k, None);
        });
    }

    pub(super) fn del_range(&self, name: &str, from: &[u8], to: Option<&[u8]>) {
        self.with(name, |t| {
            t.cut_range(0, from, to);
        });
    }

    fn with(&self, name: &str, f: impl FnOnce(&mut Table)) {
        let mut g = self.tables.lock().unwrap_or_else(PoisonError::into_inner);
        f(g.entry(name.to_owned()).or_default());
    }

    pub(super) fn take(self) -> HashMap<String, Table> {
        self.tables
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The overlay layers one read sees, newest first, each at the sequence number it is read at.
pub(super) struct View<'a> {
    layers: Vec<(&'a Table, u64)>,
}

impl<'a> View<'a> {
    pub(super) fn new(layers: Vec<(&'a Table, u64)>) -> Option<Self> {
        (!layers.is_empty()).then_some(Self { layers })
    }

    pub(super) fn hit(&self, k: &[u8]) -> Option<Option<&'a [u8]>> {
        self.layers.iter().find_map(|(t, r)| t.hit(k, *r))
    }

    fn cut(&self, k: &[u8]) -> bool {
        self.layers.iter().any(|(t, r)| t.cut(k, *r))
    }

    /// The overlay keys in `[from, to)`, each once, ascending (descending for `rev`).
    fn keys<'b>(
        &'b self,
        from: &'b [u8],
        to: Option<&'b [u8]>,
        rev: bool,
    ) -> impl Iterator<Item = Vec<u8>> + 'b {
        let mut its: Vec<_> = self
            .layers
            .iter()
            .map(|(t, _)| t.keys(from, to, rev).peekable())
            .collect();
        std::iter::from_fn(move || {
            let mut best: Option<&[u8]> = None;
            for it in &mut its {
                if let Some(&k) = it.peek() {
                    if best.is_none_or(|b| if rev { k > b } else { k < b }) {
                        best = Some(k);
                    }
                }
            }
            let b = best?;
            for it in &mut its {
                if it.peek() == Some(&b) {
                    it.next();
                }
            }
            Some(b.to_vec())
        })
    }

    /// At most `limit` rows with `from <= key < to`, ascending (descending for `rev`): the overlay
    /// over the committed rows `base(lo, hi, n)` answers (at most `n` rows of `[lo, hi)`, in the
    /// same order).
    pub(super) fn merged(
        &self,
        from: &[u8],
        to: Option<&[u8]>,
        limit: usize,
        rev: bool,
        base: &mut Base<'_>,
    ) -> R<Vec<Row>> {
        let page = limit.clamp(16, 512);
        let mut lo = from.to_vec();
        let mut hi = to.map(<[u8]>::to_vec);
        let mut buf = base(&lo, hi.as_deref(), page)?;
        let mut more = buf.len() == page;
        let mut bi = 0;
        let mut keys = self.keys(from, to, rev).peekable();
        let mut out = Vec::new();
        let order = |a: &[u8], b: &[u8]| if rev { b.cmp(a) } else { a.cmp(b) };
        while out.len() < limit {
            if bi == buf.len() && more {
                let last = buf.last().map(|(k, _)| k.clone()).unwrap_or_default();
                if rev {
                    hi = Some(last);
                } else {
                    lo = [last.as_slice(), &[0]].concat();
                }
                buf = base(&lo, hi.as_deref(), page)?;
                more = buf.len() == page;
                bi = 0;
            }
            while keys.peek().is_some_and(|k| self.hit(k).is_none()) {
                keys.next();
            }
            let take_base = match (buf.get(bi), keys.peek()) {
                (None, None) => break,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some((b, _)), Some(k)) => match order(b, k) {
                    Ordering::Less => true,
                    Ordering::Equal => {
                        bi += 1;
                        false
                    }
                    Ordering::Greater => false,
                },
            };
            if take_base {
                let (k, v) = &buf[bi];
                bi += 1;
                if !self.cut(k) {
                    out.push((k.clone(), v.clone()));
                }
            } else if let Some(k) = keys.next() {
                if let Some(Some(v)) = self.hit(&k) {
                    out.push((k, v.to_vec()));
                }
            }
        }
        Ok(out)
    }
}

/// The one-writer gate: a write transaction holds it from its start until its rows are in MDBX or
/// in the overlay, and opening, flushing or closing a batch holds it too. So a batch opens and
/// flushes only between write transactions, and no transaction adds rows to an overlay that was
/// already flushed.
#[derive(Default)]
pub(super) struct Gate {
    busy: Mutex<bool>,
    cv: Condvar,
}

pub(super) struct GateGuard<'e>(&'e Gate);

impl Gate {
    pub(super) fn lock(&self) -> GateGuard<'_> {
        let mut b = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        while *b {
            b = self.cv.wait(b).unwrap_or_else(PoisonError::into_inner);
        }
        *b = true;
        GateGuard(self)
    }
}

impl Drop for GateGuard<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap_or_else(PoisonError::into_inner) = false;
        self.0.cv.notify_one();
    }
}

/// How a transaction reads and writes the batch.
pub(super) enum Ov<'e> {
    /// No batch: MDBX alone.
    None,
    /// A write transaction without a batch: MDBX alone. Holds the gate.
    Direct { _gate: GateGuard<'e> },
    /// A read transaction: the overlay at the sequence number current when it began.
    Read(Arc<Overlay>, u64),
    /// A write transaction of a batch: its own rows, then the whole overlay. Holds the gate.
    Write(Arc<Overlay>, Own, GateGuard<'e>),
}

#[cfg(test)]
thread_local! {
    pub(super) static READ_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::super::{Env, Rd, T};
    use proptest::prelude::*;
    use std::{collections::BTreeMap, path::PathBuf};

    fn tmp(tag: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "xone-batch-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn open(d: &std::path::Path) -> Env {
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        Env::open_with(d, &names, false).unwrap()
    }

    /// A plain table, one of `last_below`, and the DUP_SORT `HashedStorages` (64-byte keys).
    const TABLES: [T; 3] = [T::SegIdx, T::AccountHistory, T::HashedStorages];

    fn key(t: T, a: u8, b: u8) -> Vec<u8> {
        match t {
            T::HashedStorages => [[a; 32], [b; 32]].concat(),
            _ => vec![a, b],
        }
    }

    #[derive(Clone, Debug)]
    enum Op {
        Put(usize, u8, u8, u8),
        Del(usize, u8, u8),
        /// `HashedStorages`: the 32-byte account key deletes every slot of the account
        DelOwner(u8),
        DelRange(usize, u8, Option<u8>),
        Clear(usize),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            6 => (0..3usize, 0u8..6, 0u8..4, 1u8..255).prop_map(|(t, a, b, v)| Op::Put(t, a, b, v)),
            2 => (0..3usize, 0u8..6, 0u8..4).prop_map(|(t, a, b)| Op::Del(t, a, b)),
            1 => (0u8..6).prop_map(Op::DelOwner),
            1 => (0..3usize, 0u8..6, prop::option::of(0u8..7)).prop_map(|(t, a, b)| Op::DelRange(t, a, b)),
            1 => (0..2usize).prop_map(Op::Clear),
        ]
    }

    fn apply(w: &super::super::Wr<'_>, o: &Op) {
        match *o {
            Op::Put(t, a, b, v) => w.put(TABLES[t], &key(TABLES[t], a, b), &[v, v, v]).unwrap(),
            Op::Del(t, a, b) => w.del(TABLES[t], &key(TABLES[t], a, b)).unwrap(),
            Op::DelOwner(a) => w.del(T::HashedStorages, &[a; 32]).unwrap(),
            Op::DelRange(t, a, b) => {
                let to = b.map(|b| key(TABLES[t], b, 0));
                w.del_range(TABLES[t], &key(TABLES[t], a, 0), to.as_deref())
                    .unwrap()
            }
            Op::Clear(t) => w.clear(TABLES[t]).unwrap(),
        }
    }

    type Answers = Vec<String>;

    /// Every read the batch changes, over the whole key space of the test.
    fn reads<K: libmdbx::TransactionKind>(r: &super::super::Tx<'_, K>) -> Answers {
        let mut out = Vec::new();
        for t in TABLES {
            for a in 0..7u8 {
                for b in 0..5u8 {
                    let k = key(t, a, b);
                    out.push(format!("{t:?} get {a} {b}: {:?}", r.get(t, &k).unwrap()));
                }
                let from = key(t, a, 0);
                for limit in [1, 3, usize::MAX] {
                    for to in [None, Some(key(t, a + 2, 1))] {
                        out.push(format!(
                            "{t:?} range {a} {to:?} {limit}: {:?}",
                            r.range_limit(t, &from, to.as_deref(), limit).unwrap()
                        ));
                    }
                }
                if t != T::HashedStorages {
                    out.push(format!(
                        "{t:?} last_below {a}: {:?}",
                        r.last_below(t, &key(t, a, 2)).unwrap()
                    ));
                    out.push(format!(
                        "{t:?} rev {a}: {:?}",
                        r.range_rev_limit_in(t.name(), &key(t, 1, 0), &key(t, a, 2), 3)
                            .unwrap()
                    ));
                }
            }
            out.push(format!("{t:?} first: {:?}", r.first(t).unwrap()));
            out.push(format!("{t:?} last: {:?}", r.last(t).unwrap()));
            out.push(format!("{t:?} empty: {:?}", r.is_empty(t).unwrap()));
        }
        out
    }

    fn dump(r: &Rd<'_>) -> BTreeMap<String, Vec<super::Row>> {
        TABLES
            .iter()
            .map(|t| (t.name().to_owned(), r.range(*t, &[], None).unwrap()))
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]
        /// Write transactions committed into a batch (and flushed at any points between them)
        /// read the same, inside the transaction and after it, as the same transactions committed to
        /// MDBX one by one; an aborted one leaves nothing; the tables after the last flush are the same.
        #[test]
        fn a_batch_reads_and_writes_as_commits_one_by_one(
            txns in prop::collection::vec(
                (prop::collection::vec(op(), 1..6), any::<bool>(), any::<bool>()),
                1..10,
            ),
        ) {
            let (da, db) = (tmp("model-a"), tmp("model-b"));
            let (a, b) = (open(&da), open(&db));
            a.begin_batch();
            for (ops, commit, flush) in txns {
                let (wa, wb) = (a.write().unwrap(), b.write().unwrap());
                for o in &ops {
                    apply(&wa, o);
                    apply(&wb, o);
                }
                prop_assert_eq!(reads(&wa), reads(&wb));
                if commit {
                    wa.commit().unwrap();
                    wb.commit().unwrap();
                } else {
                    drop((wa, wb));
                }
                prop_assert_eq!(reads(&a.read().unwrap()), reads(&b.read().unwrap()));
                if flush {
                    a.flush_batch().unwrap();
                    prop_assert!(a.batch_open());
                    prop_assert_eq!(reads(&a.read().unwrap()), reads(&b.read().unwrap()));
                }
            }
            a.end_batch().unwrap();
            prop_assert!(!a.batch_open());
            prop_assert_eq!(dump(&a.read().unwrap()), dump(&b.read().unwrap()));
            drop((a, b));
            let _ = std::fs::remove_dir_all(&da);
            let _ = std::fs::remove_dir_all(&db);
        }
    }

    /// A reader sees the batch as it was when it began, also across a flush; a new one sees the rest.
    #[test]
    fn a_reader_keeps_its_snapshot_of_the_batch() {
        let d = tmp("snap");
        let env = open(&d);
        let k = key(T::SegIdx, 1, 1);
        let w = env.write().unwrap();
        w.put(T::SegIdx, &k, b"a").unwrap();
        w.commit().unwrap();
        env.begin_batch();
        let before = env.read().unwrap();
        let w = env.write().unwrap();
        w.put(T::SegIdx, &k, b"b").unwrap();
        w.del_range(T::SegIdx, &key(T::SegIdx, 2, 0), None).unwrap();
        w.commit().unwrap();
        let during = env.read().unwrap();
        let w = env.write().unwrap();
        w.put(T::SegIdx, &k, b"c").unwrap();
        w.commit().unwrap();
        env.flush_batch().unwrap();
        let after = env.read().unwrap();
        assert_eq!(
            before.get(T::SegIdx, &k).unwrap().as_deref(),
            Some(&b"a"[..])
        );
        assert_eq!(
            during.get(T::SegIdx, &k).unwrap().as_deref(),
            Some(&b"b"[..])
        );
        assert_eq!(
            after.get(T::SegIdx, &k).unwrap().as_deref(),
            Some(&b"c"[..])
        );
        assert_eq!(env.batch_bytes(), 0);
        drop((before, during, after));
        drop(env);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A flush that lands between a reader's overlay clone and its MDBX snapshot must not give
    /// the reader the overlay at one point and MDBX at a later one.
    #[test]
    fn a_flush_between_the_overlay_clone_and_the_snapshot_does_not_tear_a_read() {
        use std::{sync::mpsc, time::Duration};
        let d = tmp("torn");
        let env = open(&d);
        let (j, k) = (key(T::SegIdx, 1, 0), key(T::SegIdx, 2, 0));
        env.begin_batch();
        let w = env.write().unwrap();
        w.put(T::SegIdx, &j, b"old").unwrap();
        w.commit().unwrap();
        let (cloned, at_clone) = mpsc::channel();
        let (go, wait_go) = mpsc::channel::<()>();
        std::thread::scope(|sc| {
            let (env, j, k) = (&env, &j, &k);
            let reader = sc.spawn(move || {
                super::READ_HOOK.set(Some(Box::new(move || {
                    cloned.send(()).unwrap();
                    let _ = wait_go.recv_timeout(Duration::from_secs(5));
                })));
                let r = env.read().unwrap();
                (r.get(T::SegIdx, j).unwrap(), r.get(T::SegIdx, k).unwrap())
            });
            at_clone.recv().unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, j, b"new").unwrap();
            w.put(T::SegIdx, k, b"new").unwrap();
            w.commit().unwrap();
            let (flushed, at_flush) = mpsc::channel();
            sc.spawn(move || {
                env.flush_batch().unwrap();
                let _ = flushed.send(());
            });
            let _ = at_flush.recv_timeout(Duration::from_millis(500));
            go.send(()).unwrap();
            let (jv, kv) = reader.join().unwrap();
            assert_eq!(
                (jv.as_deref(), kv.as_deref()),
                (Some(&b"old"[..]), None),
                "torn read: J={jv:?} K={kv:?}"
            );
        });
        assert_eq!(
            env.read().unwrap().get(T::SegIdx, &k).unwrap().as_deref(),
            Some(&b"new"[..])
        );
        drop(env);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A process that ends with a batch open (no flush) reopens at the last flush: the rows after it
    /// are gone, the ones before it are in MDBX.
    #[test]
    fn an_unflushed_batch_is_lost_whole_and_a_flushed_one_is_kept() {
        let d = tmp("crash");
        let (k1, k2) = (key(T::SegIdx, 1, 0), key(T::SegIdx, 2, 0));
        {
            let env = open(&d);
            env.begin_batch();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &k1, b"flushed").unwrap();
            w.commit().unwrap();
            env.flush_batch().unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &k2, b"lost").unwrap();
            w.del(T::SegIdx, &k1).unwrap();
            w.commit().unwrap();
            assert_eq!(env.read().unwrap().get(T::SegIdx, &k1).unwrap(), None);
            assert!(env.batch_bytes() > 0);
        }
        let env = open(&d);
        let r = env.read().unwrap();
        assert_eq!(
            r.get(T::SegIdx, &k1).unwrap().as_deref(),
            Some(&b"flushed"[..])
        );
        assert_eq!(r.get(T::SegIdx, &k2).unwrap(), None);
        drop(r);
        drop(env);
        let _ = std::fs::remove_dir_all(&d);
    }
}
