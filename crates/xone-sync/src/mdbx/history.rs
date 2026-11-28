//! `--gcmode archive`: the state after any canonical block, read from the history tables over the
//! head's tables in one MDBX read transaction (issue #152).
//!
//! Every block commit of an archive datadir writes its changeset by block (`AccountChangeSets`,
//! for the unwind) and a per-key change-height index (`AccountHistIdx`, `StorageHistIdx`, #818).
//! The first index height of `key` above `n` locates the prior value in the changeset of that
//! block; the head's row is used when there is none. Legacy datadirs that still store a second
//! copy of each value in `AccountHistory` / `StorageHistory` are read until the `histidx` marker
//! is published.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;

use alloy_primitives::{keccak256, Address, B256, U256};
use xone_db::{
    mdbx::{prefix_end, MdbxError, Rd, T},
    segments::SegDir,
};
use xone_state::{trie::state_root_sorted, Account, StateRead};

use super::{be, codec::dec_account, StoreReader, GCMODE_KEY, R};
use crate::store::{StateRows, StoreError};

/// The state after block `n`, over one read transaction. A read error or a row that does not decode
/// is kept and reported by [`StoreReader::with_state_at`]; the read itself answers absent.
pub struct HistState<'r, 'e> {
    rd: &'r Rd<'e>,
    above: [u8; 8],
    bad: RefCell<Option<String>>,
}

impl<'r, 'e> HistState<'r, 'e> {
    pub fn new(rd: &'r Rd<'e>, n: u64) -> Self {
        Self {
            rd,
            above: be(n.saturating_add(1)),
            bad: RefCell::new(None),
        }
    }

    /// The first history row of `key` above `n`.
    fn older(&self, t: T, key: &[u8]) -> R<Option<Vec<u8>>> {
        if crate::mdbx::histidx::published(self.rd) {
            let Some((idx, sets)) = crate::mdbx::histidx::idx_of(t) else {
                return Ok(None);
            };
            let n = super::be_u64(&self.above).unwrap_or(0).saturating_sub(1);
            let Some(m) = crate::mdbx::histidx::first_height_above(self.rd, idx, key, n)? else {
                return Ok(None);
            };
            return crate::mdbx::histidx::changeset_value(self.rd, sets, key, m);
        }
        let to = prefix_end(key);
        Ok(self
            .rd
            .range_limit(t, &[key, &self.above[..]].concat(), to.as_deref(), 1)?
            .pop()
            .map(|(_, v)| v))
    }

    fn keep<V>(&self, r: Result<Option<V>, String>) -> Option<V> {
        r.unwrap_or_else(|e| {
            self.bad.borrow_mut().get_or_insert(e);
            None
        })
    }

    pub fn failed(&self) -> Option<String> {
        self.bad.borrow().clone()
    }
}

/// An `AccountHistory` value (#698): exactly `[0]` is the absent marker, `1 || rlp` the prior
/// account; an empty value, any other tag or `0` with trailing bytes is a damaged row.
/// Sorted `(key, value after the block)` rows of the keys that changed after a block; `None` is a key that did not exist.
type NewerIter<'r> = Box<dyn Iterator<Item = (Vec<u8>, Option<Vec<u8>>)> + 'r>;

fn account_change(v: &[u8]) -> Result<Option<&[u8]>, String> {
    match v {
        [0] => Ok(None),
        [1, rlp @ ..] if !rlp.is_empty() => Ok(Some(rlp)),
        _ => Err(format!(
            "account history row with tag {:?} and {} bytes",
            v.first(),
            v.len()
        )),
    }
}

/// A storage value is at most 32 bytes (#698); a longer row is damaged, not truncated.
fn storage_value(v: &[u8]) -> Result<U256, String> {
    if v.len() > 32 {
        return Err(format!("storage row of {} bytes", v.len()));
    }
    Ok(U256::from_be_slice(v))
}

impl StateRead for HistState<'_, '_> {
    fn account(&self, address: Address) -> Option<Account> {
        let ha = keccak256(address);
        let r = (|| -> Result<Option<Account>, String> {
            match self
                .older(T::AccountHistory, ha.as_slice())
                .map_err(|e| e.to_string())?
            {
                // the changeset encoding: `0` absent, `1 || rlp`
                Some(v) => match account_change(&v)? {
                    None => Ok(None),
                    Some(rlp) => dec_account(rlp)
                        .map(Some)
                        .ok_or_else(|| format!("account row of {ha}")),
                },
                None => match self
                    .rd
                    .get_with(T::HashedAccounts, ha.as_slice(), dec_account)
                    .map_err(|e| e.to_string())?
                {
                    None => Ok(None),
                    Some(Some(a)) => Ok(Some(a)),
                    Some(None) => Err(format!("account row of {ha}")),
                },
            }
        })();
        self.keep(r)
    }

    fn storage(&self, address: Address, slot: B256) -> U256 {
        let key = [keccak256(address).as_slice(), keccak256(slot).as_slice()].concat();
        let r = (|| -> Result<Option<U256>, String> {
            match self
                .older(T::StorageHistory, &key)
                .map_err(|e| e.to_string())?
            {
                Some(v) => storage_value(&v).map(Some),
                None => match self
                    .rd
                    .get_with(T::HashedStorages, &key, storage_value)
                    .map_err(|e| e.to_string())?
                {
                    None => Ok(None),
                    Some(Ok(v)) => Ok(Some(v)),
                    Some(Err(e)) => Err(e),
                },
            }
        })();
        // a damaged row is kept (so `with_state_at` fails) and never read as a value
        self.keep(r).unwrap_or(U256::ZERO)
    }
}

/// Rows of one table per page: at most `page` rows are held, and the next page starts above the last key.
struct Paged<'r, 'e> {
    rd: &'r Rd<'e>,
    t: T,
    at: Vec<u8>,
    page: usize,
    buf: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    done: bool,
    err: &'r RefCell<Option<StoreError>>,
}

/// The first error of a scan; later ones are dropped.
fn fail(err: &RefCell<Option<StoreError>>, e: StoreError) {
    err.borrow_mut().get_or_insert(e);
}

impl Iterator for Paged<'_, '_> {
    type Item = (Vec<u8>, Vec<u8>);
    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() && !self.done {
            match self.rd.range_limit(self.t, &self.at, None, self.page) {
                Ok(rows) => {
                    self.done = rows.len() < self.page;
                    if let Some((k, _)) = rows.last() {
                        self.at = [k.as_slice(), &[0]].concat();
                    }
                    self.buf.extend(rows);
                }
                Err(e) => {
                    fail(self.err, StoreError::Damaged(e.to_string()));
                    self.done = true;
                }
            }
        }
        self.buf.pop_front()
    }
}

/// Sorted `(key, value after block n)` of the keys that changed after `n`: the first history row of a key
/// above `n` (`absent` decodes the stored prior value; `None` is a key that did not exist at `n`).
/// A damaged row stops the stream and is kept in `err`.
#[allow(
    clippy::too_many_arguments,
    reason = "the read view, one table pair, the block, the key shape and the paging state; a struct would be a redesign of the history reads"
)]
fn newer_than<'r, 'e>(
    rd: &'r Rd<'e>,
    hist: T,
    n: u64,
    key_len: usize,
    from: &'r [u8],
    page: usize,
    err: &'r RefCell<Option<StoreError>>,
    absent: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, String> + 'r,
) -> NewerIter<'r> {
    if crate::mdbx::histidx::published(rd) {
        return Box::new(newer_from_idx(
            rd, hist, n, key_len, from, page, err, absent,
        ));
    }
    let mut src = Paged {
        rd,
        t: hist,
        at: from.to_vec(),
        page,
        buf: Default::default(),
        done: false,
        err,
    }
    .peekable();
    Box::new(std::iter::from_fn(move || {
        loop {
            let (k, v) = src.next()?;
            if k.len() != key_len + 8 {
                fail(
                    err,
                    StoreError::Damaged(format!(
                        "{} key of {} bytes at block {n}",
                        hist.name(),
                        k.len()
                    )),
                );
                return None;
            }
            let (key, m) = k.split_at(key_len);
            // rows of a key ascend by block: the first one above `n` is the value at `n`
            if super::be_u64(m).is_none_or(|m| m <= n) {
                continue;
            }
            while src
                .next_if(|(k2, _)| k2.get(..key_len) == Some(key))
                .is_some()
            {}
            return match absent(&v) {
                Ok(v) => Some((key.to_vec(), v)),
                Err(e) => {
                    fail(err, StoreError::Damaged(format!("{e} at block {n}")));
                    None
                }
            };
        }
    }))
}

#[allow(
    clippy::too_many_arguments,
    reason = "the read view, one table pair, the block, the key shape and the paging state; a struct would be a redesign of the history reads"
)]
fn newer_from_idx<'r, 'e>(
    rd: &'r Rd<'e>,
    hist: T,
    n: u64,
    key_len: usize,
    from: &'r [u8],
    page: usize,
    err: &'r RefCell<Option<StoreError>>,
    absent: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, String> + 'r,
) -> impl Iterator<Item = (Vec<u8>, Option<Vec<u8>>)> + 'r {
    let (idx, sets) = crate::mdbx::histidx::idx_of(hist).unwrap_or((hist, T::AccountChangeSets));
    let mut src = Paged {
        rd,
        t: idx,
        at: from.to_vec(),
        page,
        buf: Default::default(),
        done: false,
        err,
    }
    .peekable();
    std::iter::from_fn(move || loop {
        let (k, v) = src.next()?;
        if k.len() != key_len + 8 {
            fail(
                err,
                StoreError::Damaged(format!(
                    "{} key of {} bytes at block {n}",
                    idx.name(),
                    k.len()
                )),
            );
            return None;
        }
        let prefix = k[..key_len].to_vec();
        let Some(hs) = crate::mdbx::histidx::dec_shard(&v) else {
            fail(
                err,
                StoreError::Damaged(format!("index shard at block {n}")),
            );
            return None;
        };
        let Some(m) = hs.into_iter().find(|h| *h > n) else {
            continue;
        };
        while src
            .next_if(|(k2, _)| k2.get(..key_len) == Some(prefix.as_slice()))
            .is_some()
        {}
        let val = match crate::mdbx::histidx::changeset_value(rd, sets, &prefix, m) {
            Ok(Some(v)) => v,
            Ok(None) => {
                fail(
                    err,
                    StoreError::Damaged(format!(
                        "changeset of block {m} missing for a history index entry"
                    )),
                );
                return None;
            }
            Err(e) => {
                fail(err, StoreError::Damaged(e.to_string()));
                return None;
            }
        };
        return match absent(&val) {
            Ok(v) => Some((prefix, v)),
            Err(e) => {
                fail(err, StoreError::Damaged(format!("{e} at block {n}")));
                None
            }
        };
    })
}

/// The whole state after block `n` as sorted `(key, value)`: the head's rows (`now`) with the keys that
/// changed after `n` taken from `newer`; absent keys are dropped. Both inputs are streams, so memory stays
/// bounded by the page size. `key_len` is the hashed key length of `now`.
#[allow(clippy::too_many_arguments)]
fn rows_at<'r, 'e>(
    rd: &'r Rd<'e>,
    hist: T,
    now: T,
    n: u64,
    key_len: usize,
    from: &'r [u8],
    page: usize,
    err: &'r RefCell<Option<StoreError>>,
    absent: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, String> + 'r,
) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> + 'r {
    let mut now = Paged {
        rd,
        t: now,
        at: from.to_vec(),
        page,
        buf: Default::default(),
        done: false,
        err,
    }
    .map(|(k, v)| (k, Some(v)))
    .peekable();
    let mut newer = newer_than(rd, hist, n, key_len, from, page, err, absent).peekable();
    std::iter::from_fn(move || loop {
        let row = match (now.peek(), newer.peek()) {
            (None, None) => return None,
            (Some(_), None) => now.next(),
            (None, Some(_)) => newer.next(),
            (Some(a), Some(b)) => match a.0.cmp(&b.0) {
                std::cmp::Ordering::Less => now.next(),
                std::cmp::Ordering::Greater => newer.next(),
                std::cmp::Ordering::Equal => {
                    now.next();
                    newer.next()
                }
            },
        };
        if let Some((k, Some(v))) = row {
            return Some((k, v));
        }
    })
}

/// Rows per page of the scans behind [`root_at`].
const ROOT_PAGE: usize = 4096;

/// The state root after block `n`, streamed through the trie builder from the state and history tables:
/// only a page of each table is held, so memory does not grow with the number of rows. A damaged row,
/// a failed read or a row that does not decode is an error, never a root.
pub fn root_at(rd: &Rd, n: u64) -> Result<B256, StoreError> {
    root_at_paged(rd, n, ROOT_PAGE)
}

/// The decoded account and slot rows after block `n`, each ascending; a failure is left in `err`.
fn decoded_rows<'r, 'e>(
    rd: &'r Rd<'e>,
    n: u64,
    page: usize,
    err: &'r RefCell<Option<StoreError>>,
) -> (
    impl Iterator<Item = (B256, Account)> + 'r,
    impl Iterator<Item = (B256, B256, U256)> + 'r,
) {
    let bad = move || StoreError::Damaged(format!("history rows at block {n}"));
    let accounts = rows_at(
        rd,
        T::AccountHistory,
        T::HashedAccounts,
        n,
        32,
        &[],
        page,
        err,
        |v| Ok(account_change(v)?.map(<[u8]>::to_vec)),
    )
    .map_while(
        move |(k, v)| match (B256::try_from(&k[..]), dec_account(&v)) {
            (Ok(h), Some(a)) => Some((h, a)),
            _ => {
                fail(err, bad());
                None
            }
        },
    );
    let storage = rows_at(
        rd,
        T::StorageHistory,
        T::HashedStorages,
        n,
        64,
        &[],
        page,
        err,
        |v| {
            storage_value(v)?;
            Ok(Some(v.to_vec()).filter(|v| v.iter().any(|b| *b != 0)))
        },
    )
    .map_while(move |(k, v)| {
        match (
            k.get(..32).map(B256::try_from),
            k.get(32..).map(B256::try_from),
            storage_value(&v),
        ) {
            (Some(Ok(a)), Some(Ok(s)), Ok(v)) => Some((a, s, v)),
            _ => {
                fail(err, bad());
                None
            }
        }
    });
    (accounts, storage)
}

/// [`root_at`] with a chosen page size (tests use 1 and 2 to cross every page boundary).
pub fn root_at_paged(rd: &Rd, n: u64, page: usize) -> Result<B256, StoreError> {
    let err = RefCell::new(None);
    let (accounts, storage) = decoded_rows(rd, n, page.max(1), &err);
    let root = state_root_sorted(accounts, storage);
    match err.into_inner() {
        Some(e) => Err(e),
        None => Ok(root),
    }
}

/// Every account and slot row after block `n`, ascending (#2071: `eth_getProof` below the window
/// proves from these, as the head's rows are proved from `state_rows`).
pub fn rows_after(rd: &Rd, n: u64) -> Result<StateRows, StoreError> {
    let err = RefCell::new(None);
    let (accounts, storage) = decoded_rows(rd, n, ROOT_PAGE, &err);
    let rows = StateRows {
        accounts: accounts.collect(),
        storage: storage.collect(),
    };
    match err.into_inner() {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

/// Prior values of keys changed after `n`, from per-block changesets, in key order.
/// Changesets are stored as `block || key`, so they are spilled into bounded sorted
/// runs and merged: memory stays a page of rows plus the merge heads, not the whole window (#824).
fn changeset_newer<'r>(
    rd: &'r Rd<'_>,
    sets: T,
    n: u64,
    key_len: usize,
    page: usize,
    err: &'r RefCell<Option<StoreError>>,
    absent: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, String> + 'r,
) -> NewerIter<'r> {
    match spill_changes(rd, sets, n, key_len, page.max(1), err, absent) {
        Ok(it) => Box::new(it),
        Err(e) => {
            fail(err, e);
            Box::new(std::iter::empty())
        }
    }
}

struct ChangeRec {
    key: Vec<u8>,
    block: u64,
    val: Option<Vec<u8>>,
}

fn spill_changes<'r>(
    rd: &Rd<'_>,
    sets: T,
    n: u64,
    key_len: usize,
    page: usize,
    err: &'r RefCell<Option<StoreError>>,
    absent: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, String>,
) -> Result<MergeChanges<'r>, StoreError> {
    let disk = |e: io::Error| {
        StoreError::Damaged(format!(
            "temporary disk for history root after block {n}: {e}"
        ))
    };
    let mut runs: Vec<PathBuf> = Vec::new();
    let mut buf: Vec<ChangeRec> = Vec::with_capacity(page);
    let flush = |buf: &mut Vec<ChangeRec>, runs: &mut Vec<PathBuf>| -> Result<(), StoreError> {
        if buf.is_empty() {
            return Ok(());
        }
        buf.sort_by(|a, b| a.key.cmp(&b.key).then(a.block.cmp(&b.block)));
        let path = std::env::temp_dir().join(format!(
            "xone-hist-{}-{}-{}-{}.run",
            std::process::id(),
            n,
            sets.name(),
            runs.len()
        ));
        let mut w = BufWriter::new(File::create(&path).map_err(&disk)?);
        for r in buf.drain(..) {
            write_rec(&mut w, &r).map_err(&disk)?;
        }
        w.flush().map_err(&disk)?;
        runs.push(path);
        Ok(())
    };
    let cleanup = |runs: &[PathBuf]| {
        for p in runs {
            let _ = std::fs::remove_file(p);
        }
    };
    let mut at = super::be(n.saturating_add(1)).to_vec();
    loop {
        let rows = rd
            .range_limit(sets, &at, None, page)
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        for (k, v) in &rows {
            if k.len() != key_len + 8 {
                let _ = flush(&mut buf, &mut runs);
                cleanup(&runs);
                return Err(StoreError::Damaged(format!(
                    "{} key of {} bytes after block {n}",
                    sets.name(),
                    k.len()
                )));
            }
            let block = super::be_u64(&k[..8]).unwrap_or(0);
            let key = k[8..].to_vec();
            match absent(v) {
                Ok(val) => buf.push(ChangeRec { key, block, val }),
                Err(e) => {
                    let _ = flush(&mut buf, &mut runs);
                    cleanup(&runs);
                    return Err(StoreError::Damaged(format!("{e} at block {n}")));
                }
            }
            if buf.len() >= page {
                flush(&mut buf, &mut runs)?;
            }
        }
        match rows.last() {
            Some((k, _)) if rows.len() == page => at = [k.as_slice(), &[0]].concat(),
            _ => break,
        }
    }
    flush(&mut buf, &mut runs)?;
    MergeChanges::open(runs, err, disk)
}

fn len_u32(n: usize) -> io::Result<u32> {
    u32::try_from(n).map_err(|_| io::Error::other("change record longer than 4 GiB"))
}

fn len_usize(n: u32) -> io::Result<usize> {
    usize::try_from(n).map_err(|_| io::Error::other("change record length does not fit in memory"))
}

fn write_rec(w: &mut impl Write, r: &ChangeRec) -> io::Result<()> {
    w.write_all(&len_u32(r.key.len())?.to_be_bytes())?;
    w.write_all(&r.key)?;
    w.write_all(&r.block.to_be_bytes())?;
    match &r.val {
        None => w.write_all(&[0]),
        Some(v) => {
            w.write_all(&[1])?;
            w.write_all(&len_u32(v.len())?.to_be_bytes())?;
            w.write_all(v)
        }
    }
}

fn read_rec(r: &mut impl Read) -> io::Result<Option<ChangeRec>> {
    let mut lenb = [0u8; 4];
    match r.read_exact(&mut lenb) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = len_usize(u32::from_be_bytes(lenb))?;
    let mut key = vec![0; n];
    r.read_exact(&mut key)?;
    let mut bb = [0u8; 8];
    r.read_exact(&mut bb)?;
    let block = u64::from_be_bytes(bb);
    let mut tag = [0u8; 1];
    r.read_exact(&mut tag)?;
    let val = if tag[0] == 0 {
        None
    } else {
        r.read_exact(&mut lenb)?;
        let mut v = vec![0; len_usize(u32::from_be_bytes(lenb))?];
        r.read_exact(&mut v)?;
        Some(v)
    };
    Ok(Some(ChangeRec { key, block, val }))
}

struct MergeChanges<'a> {
    heap: BinaryHeap<Reverse<(Vec<u8>, u64, usize)>>,
    peek: Vec<Option<ChangeRec>>,
    readers: Vec<BufReader<File>>,
    paths: Vec<PathBuf>,
    last: Option<Vec<u8>>,
    err: &'a RefCell<Option<StoreError>>,
}

impl<'a> MergeChanges<'a> {
    fn open(
        paths: Vec<PathBuf>,
        err: &'a RefCell<Option<StoreError>>,
        disk: impl Fn(io::Error) -> StoreError,
    ) -> Result<Self, StoreError> {
        let mut readers = Vec::new();
        let mut peek = Vec::new();
        let mut heap = BinaryHeap::new();
        for (i, p) in paths.iter().enumerate() {
            let mut r = BufReader::new(File::open(p).map_err(&disk)?);
            let rec = read_rec(&mut r).map_err(&disk)?;
            if let Some(ref rec) = rec {
                heap.push(Reverse((rec.key.clone(), rec.block, i)));
            }
            peek.push(rec);
            readers.push(r);
        }
        Ok(Self {
            heap,
            peek,
            readers,
            paths,
            last: None,
            err,
        })
    }
}

impl Drop for MergeChanges<'_> {
    fn drop(&mut self) {
        self.readers.clear();
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Iterator for MergeChanges<'_> {
    type Item = (Vec<u8>, Option<Vec<u8>>);
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Reverse((_, _, i)) = self.heap.pop()?;
            let rec = self.peek[i].take()?;
            match read_rec(&mut self.readers[i]) {
                Ok(Some(next)) => {
                    self.heap.push(Reverse((next.key.clone(), next.block, i)));
                    self.peek[i] = Some(next);
                }
                Ok(None) => {}
                Err(e) => {
                    fail(
                        self.err,
                        StoreError::Damaged(format!("temporary disk for history root: {e}")),
                    );
                    return None;
                }
            }
            if self.last.as_ref() == Some(&rec.key) {
                continue;
            }
            self.last = Some(rec.key.clone());
            return Some((rec.key, rec.val));
        }
    }
}

fn merge_rows<'r, 'e>(
    rd: &'r Rd<'e>,
    now: T,
    newer: NewerIter<'r>,
    page: usize,
    err: &'r RefCell<Option<StoreError>>,
) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> + 'r {
    let mut now = Paged {
        rd,
        t: now,
        at: Vec::new(),
        page,
        buf: Default::default(),
        done: false,
        err,
    }
    .map(|(k, v)| (k, Some(v)))
    .peekable();
    let mut newer = newer.peekable();
    std::iter::from_fn(move || loop {
        let row = match (now.peek(), newer.peek()) {
            (None, None) => return None,
            (Some(_), None) => now.next(),
            (None, Some(_)) => newer.next(),
            (Some(a), Some(b)) => match a.0.cmp(&b.0) {
                std::cmp::Ordering::Less => now.next(),
                std::cmp::Ordering::Greater => newer.next(),
                std::cmp::Ordering::Equal => {
                    now.next();
                    newer.next()
                }
            },
        };
        if let Some((k, Some(v))) = row {
            return Some((k, v));
        }
    })
}

/// An archive datadir keeps the history index of every block, so a block below the head reads
/// from it. Only the `gcmode` row says so (#2342): the index format marker is also written on a
/// datadir that is not an archive (its history tables were empty when it opened), and the index
/// of such a datadir is empty, so the old marker test gave the head rows for every block.
pub(crate) fn is_archive(rd: &Rd<'_>) -> bool {
    rd.get(T::Meta, GCMODE_KEY).ok().flatten().as_deref() == Some(b"archive")
}

#[allow(
    clippy::too_many_arguments,
    reason = "the read view, one table pair, the block, the key shape and the paging state; a struct would be a redesign of the history reads"
)]
fn raw_rows_at<'r, 'e>(
    rd: &'r Rd<'e>,
    hist: T,
    now: T,
    sets: T,
    n: u64,
    head: u64,
    key_len: usize,
    from: &'r [u8],
    page: usize,
    err: &'r RefCell<Option<StoreError>>,
    absent: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, String> + 'r,
) -> Box<dyn Iterator<Item = (Vec<u8>, Vec<u8>)> + 'r> {
    if n == head || is_archive(rd) {
        return Box::new(rows_at(rd, hist, now, n, key_len, from, page, err, absent));
    }
    let newer = changeset_newer(rd, sets, n, key_len, page, err, absent);
    Box::new(merge_rows(rd, now, newer, page, err))
}

/// State root after canonical block `n` (head number `head`): archive index, head tables, or the
/// retained changeset window (#517).
pub fn root_of_block(rd: &Rd<'_>, n: u64, head: u64) -> Result<B256, StoreError> {
    if n == head || is_archive(rd) {
        return root_at(rd, n);
    }
    let page = ROOT_PAGE;
    let err = RefCell::new(None);
    let accounts = raw_rows_at(
        rd,
        T::AccountHistory,
        T::HashedAccounts,
        T::AccountChangeSets,
        n,
        head,
        32,
        &[],
        page,
        &err,
        |v| Ok(account_change(v)?.map(<[u8]>::to_vec)),
    )
    .map_while(
        |(k, v)| match (B256::try_from(k.as_slice()), dec_account(&v)) {
            (Ok(h), Some(a)) => Some((h, a)),
            _ => {
                fail(
                    &err,
                    StoreError::Damaged(format!("history rows at block {n}")),
                );
                None
            }
        },
    );
    let storage = raw_rows_at(
        rd,
        T::StorageHistory,
        T::HashedStorages,
        T::StorageChangeSets,
        n,
        head,
        64,
        &[],
        page,
        &err,
        |v| {
            storage_value(v)?;
            Ok(Some(v.to_vec()).filter(|v| v.iter().any(|b| *b != 0)))
        },
    )
    .map_while(|(k, v)| {
        match (
            k.get(..32).map(B256::try_from),
            k.get(32..).map(B256::try_from),
            storage_value(&v),
        ) {
            (Some(Ok(a)), Some(Ok(s)), Ok(v)) => Some((a, s, v)),
            _ => {
                fail(
                    &err,
                    StoreError::Damaged(format!("history rows at block {n}")),
                );
                None
            }
        }
    });
    let root = state_root_sorted(accounts, storage);
    match err.into_inner() {
        Some(e) => Err(e),
        None => Ok(root),
    }
}

/// Hashed accounts after block `n`, in key order, with bounded pages (#517).
pub fn walk_accounts_at(
    rd: &Rd<'_>,
    n: u64,
    head: u64,
    mut f: impl FnMut(B256, Account),
) -> Result<(), StoreError> {
    let err = RefCell::new(None);
    for (k, v) in raw_rows_at(
        rd,
        T::AccountHistory,
        T::HashedAccounts,
        T::AccountChangeSets,
        n,
        head,
        32,
        &[],
        ROOT_PAGE,
        &err,
        |v| Ok(account_change(v)?.map(<[u8]>::to_vec)),
    ) {
        let (Ok(h), Some(a)) = (B256::try_from(k.as_slice()), dec_account(&v)) else {
            fail(
                &err,
                StoreError::Damaged(format!("account row at block {n}")),
            );
            break;
        };
        f(h, a);
    }
    match err.into_inner() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Hashed slots after block `n`, in key order, with bounded pages (#517).
pub fn walk_slots_at(
    rd: &Rd<'_>,
    n: u64,
    head: u64,
    mut f: impl FnMut(B256, B256, U256),
) -> Result<(), StoreError> {
    let err = RefCell::new(None);
    for (k, v) in raw_rows_at(
        rd,
        T::StorageHistory,
        T::HashedStorages,
        T::StorageChangeSets,
        n,
        head,
        64,
        &[],
        ROOT_PAGE,
        &err,
        |v| {
            storage_value(v)?;
            Ok(Some(v.to_vec()).filter(|v| v.iter().any(|b| *b != 0)))
        },
    ) {
        let row = match (
            k.get(..32).map(B256::try_from),
            k.get(32..).map(B256::try_from),
            storage_value(&v),
        ) {
            (Some(Ok(a)), Some(Ok(s)), Ok(v)) => Some((a, s, v)),
            _ => None,
        };
        let Some((a, s, v)) = row else {
            fail(
                &err,
                StoreError::Damaged(format!("storage row at block {n}")),
            );
            break;
        };
        f(a, s, v);
    }
    match err.into_inner() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// [`walk_accounts_at`] starting at hashed key `from`, stopping when `f` returns false (#285).
pub fn walk_accounts_from(
    rd: &Rd<'_>,
    n: u64,
    head: u64,
    from: &[u8],
    mut f: impl FnMut(B256, Account) -> bool,
) -> Result<(), StoreError> {
    let err = RefCell::new(None);
    for (k, v) in raw_rows_at(
        rd,
        T::AccountHistory,
        T::HashedAccounts,
        T::AccountChangeSets,
        n,
        head,
        32,
        from,
        ROOT_PAGE,
        &err,
        |v| Ok(account_change(v)?.map(<[u8]>::to_vec)),
    ) {
        let (Ok(h), Some(a)) = (B256::try_from(k.as_slice()), dec_account(&v)) else {
            fail(
                &err,
                StoreError::Damaged(format!("account row at block {n}")),
            );
            break;
        };
        if !f(h, a) {
            break;
        }
    }
    match err.into_inner() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// [`walk_slots_at`] starting at hashed `account || slot` `from`, stopping when `f` returns false (#285).
pub fn walk_slots_from(
    rd: &Rd<'_>,
    n: u64,
    head: u64,
    from: &[u8],
    mut f: impl FnMut(B256, B256, U256) -> bool,
) -> Result<(), StoreError> {
    let err = RefCell::new(None);
    for (k, v) in raw_rows_at(
        rd,
        T::StorageHistory,
        T::HashedStorages,
        T::StorageChangeSets,
        n,
        head,
        64,
        from,
        ROOT_PAGE,
        &err,
        |v| {
            storage_value(v)?;
            Ok(Some(v.to_vec()).filter(|v| v.iter().any(|b| *b != 0)))
        },
    ) {
        let row = match (
            k.get(..32).map(B256::try_from),
            k.get(32..).map(B256::try_from),
            storage_value(&v),
        ) {
            (Some(Ok(a)), Some(Ok(s)), Ok(v)) => Some((a, s, v)),
            _ => None,
        };
        let Some((a, s, v)) = row else {
            fail(
                &err,
                StoreError::Damaged(format!("storage row at block {n}")),
            );
            break;
        };
        if !f(a, s, v) {
            break;
        }
    }
    match err.into_inner() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

impl<D: SegDir> StoreReader<D> {
    /// Runs `f` on the state after canonical block `n`, which must be `hash`, of an archive datadir.
    /// `Ok(false)`: the datadir is not an archive or `hash` is not canonical block `n`; nothing ran.
    pub fn with_state_at(
        &self,
        n: u64,
        hash: B256,
        f: &mut dyn FnMut(&dyn StateRead),
    ) -> Result<bool, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let rd = self.env.read().map_err(db)?;
        let archive = rd.get(T::Meta, GCMODE_KEY).map_err(db)?.as_deref() == Some(b"archive");
        let canonical =
            rd.get(T::CanonicalHeaders, &be(n)).map_err(db)?.as_deref() == Some(hash.as_slice());
        if !(archive && canonical) {
            return Ok(false);
        }
        let s = HistState::new(&rd, n);
        f(&s);
        match s.failed() {
            Some(e) => Err(StoreError::Damaged(e)),
            None => Ok(true),
        }
    }

    /// The rows of `AccountHistory` and `StorageHistory` (from the table metadata).
    pub fn history_rows(&self) -> Result<(usize, usize), StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let rd = self.env.read().map_err(db)?;
        if crate::mdbx::histidx::published(&rd) {
            // Shard rows are not a stable count: an unwind that empties a trailing
            // shard, followed by a reimport, may append the same heights into the
            // previous shard. The changeset tables hold one row per change.
            return Ok((
                rd.entries(T::AccountChangeSets).map_err(db)?,
                rd.entries(T::StorageChangeSets).map_err(db)?,
            ));
        }
        Ok((
            rd.entries(T::AccountHistory).map_err(db)?,
            rd.entries(T::StorageHistory).map_err(db)?,
        ))
    }

    /// The rows of the state after canonical block `n`, which must be `hash`, of an archive datadir;
    /// `None` when the datadir is not an archive or `hash` is not canonical block `n`.
    pub fn rows_at_block(&self, n: u64, hash: B256) -> Result<Option<StateRows>, StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let rd = self.env.read().map_err(db)?;
        let archive = rd.get(T::Meta, GCMODE_KEY).map_err(db)?.as_deref() == Some(b"archive");
        let canonical =
            rd.get(T::CanonicalHeaders, &be(n)).map_err(db)?.as_deref() == Some(hash.as_slice());
        if !(archive && canonical) {
            return Ok(None);
        }
        rows_after(&rd, n).map(Some)
    }

    /// The state root after block `n` of an archive datadir, from every row ([`root_at`]).
    pub fn state_root_at(&self, n: u64) -> Result<B256, StoreError> {
        let rd = self
            .env
            .read()
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        root_at(&rd, n)
    }
}

#[cfg(test)]
mod malformed_rows {
    use super::{account_change, storage_value};
    use alloy_primitives::U256;

    #[test]
    fn damaged_history_values_are_errors_not_absent_or_zero() {
        assert_eq!(account_change(&[0]), Ok(None));
        assert_eq!(account_change(&[1, 0xc0]), Ok(Some(&[0xc0][..])));
        for bad in [&[][..], &[1], &[2, 0xc0], &[0, 0]] {
            assert!(account_change(bad).is_err(), "{bad:?}");
        }
        assert_eq!(storage_value(&[]), Ok(U256::ZERO));
        assert_eq!(storage_value(&[0; 32]), Ok(U256::ZERO));
        assert_eq!(storage_value(&[7]), Ok(U256::from(7)));
        assert!(storage_value(&[1; 33]).is_err());
    }
}

/// One change of an account or a slot (#524): block `block` changed it from `before` to `after`.
/// Accounts are `None` when absent; a slot's absent value is zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change<V> {
    pub block: u64,
    pub before: V,
    pub after: V,
}

/// The changes found by [`account_changes`] or [`storage_changes`], with where they came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes<V> {
    pub changes: Vec<Change<V>>,
    /// `"history"` (an archive datadir's per-key index) or `"changesets"` (the retained window).
    pub source: &'static str,
    /// More changes in the range than `limit`.
    pub truncated: bool,
}

/// The widest block span read from the per-block changesets (no per-key index there).
pub const CHANGESET_SPAN_MAX: u64 = 1_000_000;

/// `(block, prior value)` rows of `key` changed in `from..=to`, oldest first, up to `limit + 1`,
/// and the prior value of the first change above the last returned one (the value it was changed
/// to), if any. Archive datadirs answer from `hist` (`key || block`), others from `sets`
/// (`block || key`) over the blocks they retain.
#[allow(clippy::type_complexity)]
fn key_changes(
    rd: &Rd<'_>,
    key: &[u8],
    hist: T,
    sets: T,
    from: u64,
    to: u64,
    limit: usize,
) -> Result<(Vec<(u64, Vec<u8>)>, Option<Vec<u8>>, &'static str), String> {
    let block_of = |k: &[u8], at: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&k[at..at + 8]);
        u64::from_be_bytes(b)
    };
    if crate::mdbx::histidx::published(rd) {
        let Some((idx, sets)) = crate::mdbx::histidx::idx_of(hist) else {
            return Ok((Vec::new(), None, "history"));
        };
        let (hs, next_h) = crate::mdbx::histidx::heights_in(rd, idx, key, from, to, limit)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for m in hs {
            let v = crate::mdbx::histidx::changeset_value(rd, sets, key, m)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| {
                    format!("changeset of block {m} missing for a history index entry")
                })?;
            out.push((m, v));
        }
        let next = match next_h {
            Some(m) => crate::mdbx::histidx::changeset_value(rd, sets, key, m)
                .map_err(|e| e.to_string())?,
            None => None,
        };
        return Ok((out, next, "history"));
    }
    let archive = !rd.is_empty(hist).map_err(|e| e.to_string())?;
    if archive {
        let end = prefix_end(key);
        let rows = rd
            .range_limit(
                hist,
                &[key, &be(from)[..]].concat(),
                end.as_deref(),
                limit.saturating_add(2),
            )
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let mut next = None;
        for (k, v) in rows {
            let m = block_of(&k, key.len());
            if m > to || out.len() > limit {
                next = Some(v);
                break;
            }
            out.push((m, v));
        }
        return Ok((out, next, "history"));
    }
    let Some((last, _)) = rd.last(sets).map_err(|e| e.to_string())? else {
        return Ok((Vec::new(), None, "changesets"));
    };
    let max = block_of(&last, 0);
    let (lo, _) = match rd.first(sets).map_err(|e| e.to_string())? {
        Some((k, _)) => (block_of(&k, 0).max(from), ()),
        None => (from, ()),
    };
    if max.saturating_sub(lo) > CHANGESET_SPAN_MAX {
        return Err(format!(
            "blocks {lo}..{max} are more than {CHANGESET_SPAN_MAX} changesets to read without an archive index; give a later --from"
        ));
    }
    let mut out = Vec::new();
    let mut next = None;
    for m in lo..=max {
        if let Some(v) = rd
            .get(sets, &[&be(m)[..], key].concat())
            .map_err(|e| e.to_string())?
        {
            if m > to || out.len() > limit {
                next = Some(v);
                break;
            }
            out.push((m, v));
        }
    }
    Ok((out, next, "changesets"))
}

fn assemble<V: Clone>(
    rows: Vec<(u64, V)>,
    next: Option<V>,
    head: V,
    limit: usize,
    source: &'static str,
) -> Changes<V> {
    let truncated = rows.len() > limit;
    let mut changes = Vec::new();
    for i in 0..rows.len().min(limit) {
        let after = match rows.get(i + 1) {
            Some((_, v)) => v.clone(),
            None => next.clone().unwrap_or_else(|| head.clone()),
        };
        changes.push(Change {
            block: rows[i].0,
            before: rows[i].1.clone(),
            after,
        });
    }
    Changes {
        changes,
        source,
        truncated,
    }
}

/// The changes of `address` in blocks `from..=to` (#524), at most `limit`: read-only, from the
/// archive index when the datadir has one, else from the retained changesets.
pub fn account_changes(
    rd: &Rd<'_>,
    address: Address,
    from: u64,
    to: u64,
    limit: usize,
) -> Result<Changes<Option<Account>>, String> {
    let ha = keccak256(address);
    let (rows, next, source) = key_changes(
        rd,
        ha.as_slice(),
        T::AccountHistory,
        T::AccountChangeSets,
        from,
        to,
        limit,
    )?;
    let dec = |v: &[u8]| -> Result<Option<Account>, String> {
        match account_change(v)? {
            None => Ok(None),
            Some(rlp) => dec_account(rlp)
                .map(Some)
                .ok_or_else(|| format!("account row of {ha}")),
        }
    };
    let rows = rows
        .iter()
        .map(|(m, v)| Ok((*m, dec(v)?)))
        .collect::<Result<Vec<_>, String>>()?;
    let next = next.as_deref().map(dec).transpose()?;
    let head = match rd
        .get_with(T::HashedAccounts, ha.as_slice(), dec_account)
        .map_err(|e| e.to_string())?
    {
        Some(Some(a)) => Some(a),
        Some(None) => return Err(format!("account row of {ha}")),
        None => None,
    };
    Ok(assemble(rows, next, head, limit, source))
}

/// The changes of slot `slot` of `address` in blocks `from..=to` (#524), as [`account_changes`].
pub fn storage_changes(
    rd: &Rd<'_>,
    address: Address,
    slot: B256,
    from: u64,
    to: u64,
    limit: usize,
) -> Result<Changes<U256>, String> {
    let key = [keccak256(address).as_slice(), keccak256(slot).as_slice()].concat();
    let (rows, next, source) = key_changes(
        rd,
        &key,
        T::StorageHistory,
        T::StorageChangeSets,
        from,
        to,
        limit,
    )?;
    let rows = rows
        .iter()
        .map(|(m, v)| Ok((*m, storage_value(v)?)))
        .collect::<Result<Vec<_>, String>>()?;
    let next = next.as_deref().map(storage_value).transpose()?;
    let head = match rd
        .get_with(T::HashedStorages, &key, storage_value)
        .map_err(|e| e.to_string())?
    {
        Some(Ok(v)) => v,
        Some(Err(e)) => return Err(e),
        None => U256::ZERO,
    };
    Ok(assemble(rows, next, head, limit, source))
}
