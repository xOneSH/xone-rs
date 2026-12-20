//! EIP-8070 sparse blobpool sampler state: the custody set the consensus client sends in
//! `engine_forkchoiceUpdatedV4`, and the per-announcement choice between provider and sampler.
//! Spec: EIP-8070 (fetch probability p = 0.15, custody plus `C_extra` random columns otherwise);
//! geth `eth/fetcher/blob_fetcher.go` `DefaultFetchProbability = 15`.
//!
//! [`Held`] keeps the verified cells per transaction and column. When the custody set grows, the
//! new columns a sampled transaction lacks are fetched from a peer that served it (the delta);
//! when it shrinks, the dropped columns are pruned two slots later (EIP-8070 contraction rule);
//! announcements carry the columns actually held.

use alloy_primitives::{Bytes, B256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use xone_net::eth::{CustodyBitmap, CUSTODY_BITMAP_ALL};

/// geth `DefaultFetchProbability` (percent): a node fetches full blob payloads this often.
pub const FETCH_PROBABILITY_PERCENT: u8 = 15;
/// EIP-8070 `C_extra`: random columns a sampler asks for beside its custody set.
pub const C_EXTRA: usize = 1;

static CUSTODY: Mutex<CustodyBitmap> = Mutex::new(CUSTODY_BITMAP_ALL);

/// The current custody set (all columns until a consensus client sends one).
pub fn current() -> CustodyBitmap {
    *CUSTODY.lock().unwrap_or_else(|e| e.into_inner())
}

/// Adopt a custody set. Returns whether it changed.
pub fn set(mask: CustodyBitmap) -> bool {
    let mut g = CUSTODY.lock().unwrap_or_else(|e| e.into_inner());
    let changed = *g != mask;
    *g = mask;
    changed
}

/// The `GetCells` mask for one announcement. `roll` in 0..100 picks the role (provider below
/// [`FETCH_PROBABILITY_PERCENT`]); `extra` seeds the random extra columns.
pub fn fetch_mask(custody: &CustodyBitmap, roll: u8, extra: u64) -> CustodyBitmap {
    if roll < FETCH_PROBABILITY_PERCENT {
        return CUSTODY_BITMAP_ALL;
    }
    let mut out = *custody;
    let mut x = extra;
    for _ in 0..C_EXTRA {
        let free: Vec<usize> = (0..128)
            .filter(|i| out[i / 8] & (1 << (i % 8)) == 0)
            .collect();
        if free.is_empty() {
            break;
        }
        let i = free[(x % free.len() as u64) as usize];
        out[i / 8] |= 1 << (i % 8);
        x /= 128;
    }
    out
}

/// Two slots: how long dropped custody columns are kept after a contraction (EIP-8070).
pub const PRUNE_AFTER: Duration = Duration::from_secs(24);
/// Transactions whose cells are held at most (the oldest go first).
pub const MAX_HELD: usize = 4096;
/// Cell bytes held at most, the oldest transactions go first (4096 transactions of six
/// blobs in all 128 columns are 6 GiB). The default of `--blobpool.datacap`.
/// ponytail: a constant, tie it to `--blobpool.datacap` if an operator needs to raise it.
pub const MAX_HELD_BYTES: usize = 1 << 30;

/// Hashes looked at for one inbound `GetCells` (the eth/72 soft limit and the EIP-8408 cap).
pub const MAX_SERVE_CELL_HASHES: usize = 64;

fn cell_bytes(cells: &[Bytes]) -> usize {
    cells.iter().map(|c| c.len()).sum()
}

fn has(m: &CustodyBitmap, i: usize) -> bool {
    m[i / 8] & (1 << (i % 8)) != 0
}

fn and_not(a: &CustodyBitmap, b: &CustodyBitmap) -> CustodyBitmap {
    std::array::from_fn(|i| a[i] & !b[i])
}

fn is_empty(m: &CustodyBitmap) -> bool {
    m.iter().all(|b| *b == 0)
}

/// The cells of one transaction: per column, one cell per blob.
#[derive(Debug, Clone, Default)]
struct HeldTx<P> {
    cols: BTreeMap<u8, Vec<Bytes>>,
    /// Peers that served cells of it: where a delta is asked.
    peers: Vec<P>,
}

impl<P> HeldTx<P> {
    fn mask(&self) -> CustodyBitmap {
        let mut m = [0u8; 16];
        for c in self.cols.keys() {
            m[*c as usize / 8] |= 1 << (c % 8);
        }
        m
    }
}

/// The verified cells this node holds, and the custody changes it has acted on.
#[derive(Debug)]
pub struct Held<P> {
    txs: HashMap<B256, HeldTx<P>>,
    order: VecDeque<B256>,
    /// The cell bytes in `txs`.
    bytes: usize,
    /// The custody set last acted on.
    custody: CustodyBitmap,
    /// Columns dropped from custody, and when they may be pruned.
    shrunk: Vec<(Instant, CustodyBitmap)>,
}

impl<P> Default for Held<P> {
    fn default() -> Self {
        Self {
            txs: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            custody: CUSTODY_BITMAP_ALL,
            shrunk: Vec::new(),
        }
    }
}

/// A delta fetch: `GetCells` of `hashes` for `mask` to `peer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta<P> {
    pub peer: P,
    pub hashes: Vec<B256>,
    pub mask: CustodyBitmap,
}

impl<P: Copy + Eq + std::hash::Hash> Held<P> {
    /// Keep the verified `cells` of `hash` for the columns of `mask`: blob-major
    /// (`cells[b * columns + k]`) or index-major (`cells[k * blobs + b]`).
    pub fn record(
        &mut self,
        hash: B256,
        peer: P,
        mask: &CustodyBitmap,
        blobs: usize,
        cells: &[Bytes],
        index_major: bool,
    ) {
        let cols: Vec<usize> = (0..128).filter(|i| has(mask, *i)).collect();
        if blobs == 0 || cells.len() != blobs * cols.len() {
            return;
        }
        if !self.txs.contains_key(&hash) {
            self.order.push_back(hash);
        }
        let t = self.txs.entry(hash).or_insert_with(|| HeldTx {
            cols: BTreeMap::new(),
            peers: Vec::new(),
        });
        for (k, c) in cols.iter().enumerate() {
            let per_blob = (0..blobs)
                .map(|b| {
                    let i = if index_major {
                        k * blobs + b
                    } else {
                        b * cols.len() + k
                    };
                    cells[i].clone()
                })
                .collect::<Vec<_>>();
            self.bytes += cell_bytes(&per_blob);
            if let Some(old) = t.cols.insert(*c as u8, per_blob) {
                self.bytes -= cell_bytes(&old);
            }
        }
        if !t.peers.contains(&peer) {
            t.peers.push(peer);
        }
        while self.order.len() > MAX_HELD || (self.bytes > MAX_HELD_BYTES && self.order.len() > 1) {
            if let Some(old) = self.order.pop_front() {
                if let Some(t) = self.txs.remove(&old) {
                    self.bytes -= t.cols.values().map(|v| cell_bytes(v)).sum::<usize>();
                }
            }
        }
    }

    /// The columns held of `hash`.
    pub fn mask(&self, hash: &B256) -> Option<CustodyBitmap> {
        self.txs.get(hash).map(HeldTx::mask)
    }

    /// The cells held of `hash` at column `col`, one per blob.
    pub fn cells(&self, hash: &B256, col: u8) -> Option<&[Bytes]> {
        self.txs.get(hash)?.cols.get(&col).map(Vec::as_slice)
    }

    /// The held cells of `hash` among the columns `want`: the columns actually held and the
    /// cells in EIP-8408 `Cells` order (blob order, then increasing column). `None` when none of
    /// `want` is held.
    pub fn answer(&self, hash: &B256, want: &CustodyBitmap) -> Option<(CustodyBitmap, Vec<Bytes>)> {
        let t = self.txs.get(hash)?;
        let cols: Vec<&Vec<Bytes>> = t
            .cols
            .iter()
            .filter(|(c, _)| has(want, usize::from(**c)))
            .map(|(_, v)| v)
            .collect();
        let blobs = cols.first()?.len();
        if cols.iter().any(|v| v.len() != blobs) {
            return None;
        }
        let mut mask = [0u8; 16];
        for (c, _) in t.cols.iter().filter(|(c, _)| has(want, usize::from(**c))) {
            mask[usize::from(*c) / 8] |= 1 << (c % 8);
        }
        let cells = (0..blobs)
            .flat_map(|b| cols.iter().map(move |v| v[b].clone()))
            .collect();
        Some((mask, cells))
    }

    /// The answer to a shared (eth/72) `GetCells`: one mask for every returned transaction, so
    /// only transactions holding all of `want` are returned. At most [`MAX_SERVE_CELL_HASHES`]
    /// hashes are looked at, and the answer stops once `soft_bytes` of cells are in it.
    pub fn shared_answer(
        &self,
        hashes: &[B256],
        want: &CustodyBitmap,
        soft_bytes: usize,
    ) -> (Vec<B256>, Vec<Vec<Bytes>>) {
        let (mut hs, mut cells, mut bytes) = (Vec::new(), Vec::new(), 0usize);
        for h in hashes.iter().take(MAX_SERVE_CELL_HASHES) {
            if bytes >= soft_bytes {
                break;
            }
            if let Some((got, c)) = self.answer(h, want) {
                if got == *want && !hs.contains(h) {
                    bytes += cell_bytes(&c);
                    hs.push(*h);
                    cells.push(c);
                }
            }
        }
        (hs, cells)
    }

    /// The answer to an eth/73 indexed `GetCells` whose table already passed
    /// `xone_net::eth::indexed::validate`: per returned transaction the held part of its
    /// requested mask (a subset, EIP-8408 `Cells` rule 4), and the canonical table of those
    /// masks. Bounded like [`Self::shared_answer`].
    #[allow(clippy::type_complexity)]
    pub fn indexed_answer(
        &self,
        hashes: &[B256],
        masks: &[CustodyBitmap],
        ids: &[u8],
        soft_bytes: usize,
    ) -> (Vec<B256>, Vec<Vec<Bytes>>, Vec<CustodyBitmap>, Vec<u8>) {
        let (mut hs, mut cells, mut got, mut bytes) = (Vec::new(), Vec::new(), Vec::new(), 0usize);
        for (h, id) in hashes.iter().zip(ids).take(MAX_SERVE_CELL_HASHES) {
            if bytes >= soft_bytes {
                break;
            }
            let Some(want) = masks.get(usize::from(*id)) else {
                continue;
            };
            if let Some((m, c)) = self.answer(h, want) {
                bytes += cell_bytes(&c);
                hs.push(*h);
                cells.push(c);
                got.push(m);
            }
        }
        // at most 64 hashes, so at most 64 distinct masks
        let (table, ids) = xone_net::eth::indexed::table(&got).unwrap_or_default();
        (hs, cells, table, ids)
    }

    /// Forget `hash` (it left the pool or was included).
    pub fn remove(&mut self, hash: &B256) {
        if let Some(t) = self.txs.remove(hash) {
            self.bytes -= t.cols.values().map(|v| cell_bytes(v)).sum::<usize>();
            self.order.retain(|h| h != hash);
        }
    }

    /// Act on the custody set `now_custody`: the columns it adds that a held transaction lacks
    /// are returned as delta fetches (one per peer and mask); the columns it drops are pruned
    /// after [`PRUNE_AFTER`] by [`Self::prune`].
    pub fn on_custody(&mut self, now_custody: CustodyBitmap, now: Instant) -> Vec<Delta<P>> {
        let old = std::mem::replace(&mut self.custody, now_custody);
        if old == now_custody {
            return Vec::new();
        }
        let dropped = and_not(&old, &now_custody);
        if !is_empty(&dropped) {
            self.shrunk.push((now + PRUNE_AFTER, dropped));
        }
        let grown = and_not(&now_custody, &old);
        if is_empty(&grown) {
            return Vec::new();
        }
        // a column added back is not pruned
        for (_, d) in &mut self.shrunk {
            *d = and_not(d, &grown);
        }
        let mut by: BTreeMap<(usize, CustodyBitmap), (P, Vec<B256>)> = BTreeMap::new();
        let mut peers: Vec<P> = Vec::new();
        for h in &self.order {
            let t = &self.txs[h];
            let Some(&p) = t.peers.first() else { continue };
            let missing = and_not(&grown, &t.mask());
            if is_empty(&missing) {
                continue;
            }
            let pi = peers.iter().position(|x| *x == p).unwrap_or_else(|| {
                peers.push(p);
                peers.len() - 1
            });
            by.entry((pi, missing))
                .or_insert((p, Vec::new()))
                .1
                .push(*h);
        }
        by.into_iter()
            .map(|((_, mask), (peer, hashes))| Delta { peer, hashes, mask })
            .collect()
    }

    /// Drop the columns whose contraction is two slots old, unless the custody set holds them
    /// again. Returns the cells dropped.
    pub fn prune(&mut self, now: Instant) -> usize {
        let due: Vec<CustodyBitmap> = self
            .shrunk
            .iter()
            .filter(|(at, _)| *at <= now)
            .map(|(_, d)| and_not(d, &self.custody))
            .collect();
        self.shrunk.retain(|(at, _)| *at > now);
        let (mut n, mut freed) = (0, 0);
        for d in due {
            for t in self.txs.values_mut() {
                t.cols.retain(|c, v| {
                    let drop = has(&d, *c as usize);
                    if drop {
                        n += v.len();
                        freed += cell_bytes(v);
                    }
                    !drop
                });
            }
        }
        self.bytes -= freed;
        self.txs.retain(|_, t| !t.cols.is_empty());
        let txs = &self.txs;
        self.order.retain(|h| txs.contains_key(h));
        n
    }
}

static HELD: std::sync::LazyLock<Mutex<Held<xone_net::rlpx::PeerId>>> =
    std::sync::LazyLock::new(|| Mutex::new(Held::default()));

/// The process-wide held cells (one node per process).
pub fn held() -> std::sync::MutexGuard<'static, Held<xone_net::rlpx::PeerId>> {
    HELD.lock().unwrap_or_else(|e| e.into_inner())
}

/// The mask an eth/72 announcement of `hashes` carries: the columns held of every one of them
/// that has held cells, or the custody set when none has (a transaction with its whole sidecar
/// in the pool).
pub fn announce_mask(hashes: &[B256]) -> CustodyBitmap {
    let g = held();
    let mut out: Option<CustodyBitmap> = None;
    for h in hashes {
        if let Some(m) = g.mask(h) {
            out = Some(match out {
                None => m,
                Some(o) => std::array::from_fn(|i| o[i] & m[i]),
            });
        }
    }
    drop(g);
    out.unwrap_or_else(current)
}

/// A fresh random `(roll, extra)` pair.
pub fn rolls() -> (u8, u64) {
    let mut b = [0u8; 9];
    let _ = getrandom::fill(&mut b);
    let mut e = [0u8; 8];
    e.copy_from_slice(&b[..8]);
    (b[8] % 100, u64::from_le_bytes(e))
}

/// EIP-8070 "minimum providers to sample": a sampler waits for this many distinct peers that
/// announced full availability before it asks for custody cells (geth `availabilityThreshold`).
pub const AVAILABILITY_THRESHOLD: usize = 2;
/// How long a sampler waits for [`AVAILABILITY_THRESHOLD`] providers before it falls back to a
/// full fetch from the providers it saw (geth `blobAvailabilityTimeout`).
pub const AVAILABILITY_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the providers of a hash are remembered.
pub const PROVIDERS_TTL: Duration = Duration::from_secs(120);
/// Hashes whose providers are remembered at most (the oldest go first).
pub const MAX_TRACKED: usize = 4096;
/// EIP-7594 reconstruction threshold: a `GetCells` mask with this many columns is a full fetch.
pub const DATA_COLUMNS: u32 = 64;

/// Whether a `GetCells` mask asks for enough columns to rebuild the blobs (a full fetch).
pub fn is_full_fetch(mask: &CustodyBitmap) -> bool {
    mask.iter().map(|b| b.count_ones()).sum::<u32>() >= DATA_COLUMNS
}

/// A transaction delivered without blobs whose cell fetch waits for availability.
#[derive(Debug, Clone)]
struct Waiting {
    since: Instant,
    mask: CustodyBitmap,
}

/// EIP-8070 availability check for eth/72 cell fetches. A full fetch is asked from one peer that
/// announced every column. A partial (sampler) fetch is asked only once
/// [`AVAILABILITY_THRESHOLD`] distinct peers announced full availability of the transaction, so
/// a single announcer never gets a partial `GetCells`. A sampler that does not see enough
/// providers within [`AVAILABILITY_TIMEOUT`] fetches the whole payload instead.
#[derive(Debug)]
pub struct Availability<P> {
    /// Distinct peers that announced each hash with every column, oldest hash first.
    providers: HashMap<B256, (Instant, Vec<P>)>,
    order: VecDeque<B256>,
    /// Delivered transactions waiting for providers.
    waiting: HashMap<B256, Waiting>,
}

impl<P> Default for Availability<P> {
    fn default() -> Self {
        Self {
            providers: HashMap::new(),
            order: VecDeque::new(),
            waiting: HashMap::new(),
        }
    }
}

impl<P: Copy + Eq + std::hash::Hash + Ord> Availability<P> {
    /// Record that `peer` announced `hashes` (type-3 only) with `mask`. Returns the cell fetches
    /// of waiting transactions that now have enough providers.
    pub fn announced(
        &mut self,
        peer: P,
        hashes: &[B256],
        mask: &CustodyBitmap,
        now: Instant,
    ) -> Vec<Delta<P>> {
        if *mask != CUSTODY_BITMAP_ALL {
            return Vec::new();
        }
        let mut ready = Vec::new();
        for h in hashes {
            if !self.providers.contains_key(h) {
                self.order.push_back(*h);
            }
            let e = self
                .providers
                .entry(*h)
                .or_insert_with(|| (now, Vec::new()));
            if !e.1.contains(&peer) {
                e.1.push(peer);
            }
            if let Some(w) = self.waiting.get(h) {
                let need = if is_full_fetch(&w.mask) {
                    1
                } else {
                    AVAILABILITY_THRESHOLD
                };
                if e.1.len() >= need {
                    ready.push((*h, e.1[0], w.mask));
                }
            }
        }
        for (h, _, _) in &ready {
            self.waiting.remove(h);
        }
        self.evict(now);
        group(ready)
    }

    /// `peer` delivered `hash` without blobs; `mask` is the role's `GetCells` mask
    /// ([`fetch_mask`]). Returns where to ask the cells now, or `None` when the transaction
    /// waits for providers.
    pub fn delivered(
        &mut self,
        peer: P,
        hash: B256,
        mask: CustodyBitmap,
        now: Instant,
    ) -> Option<Delta<P>> {
        let providers = self.providers.get(&hash).map(|(_, v)| v.as_slice());
        let full = is_full_fetch(&mask);
        let need = if full { 1 } else { AVAILABILITY_THRESHOLD };
        match providers {
            Some(v) if v.len() >= need => {
                // ask the delivering peer when it is a provider, else the first provider
                let from = if v.contains(&peer) { peer } else { v[0] };
                self.waiting.remove(&hash);
                Some(Delta {
                    peer: from,
                    hashes: vec![hash],
                    mask,
                })
            }
            _ => {
                self.waiting
                    .entry(hash)
                    .or_insert(Waiting { since: now, mask });
                None
            }
        }
    }

    /// Waiting transactions past [`AVAILABILITY_TIMEOUT`]: a sampler becomes a full fetch from a
    /// provider it saw; one with no provider at all is dropped (EIP-8070 sampler eviction).
    pub fn expire(&mut self, now: Instant) -> Vec<Delta<P>> {
        let due: Vec<B256> = self
            .waiting
            .iter()
            .filter(|(_, w)| now.saturating_duration_since(w.since) >= AVAILABILITY_TIMEOUT)
            .map(|(h, _)| *h)
            .collect();
        let mut ready = Vec::new();
        for h in due {
            self.waiting.remove(&h);
            if let Some(p) = self.providers.get(&h).and_then(|(_, v)| v.first()) {
                ready.push((h, *p, CUSTODY_BITMAP_ALL));
            }
        }
        self.evict(now);
        group(ready)
    }

    /// A peer went: it no longer counts as a provider.
    pub fn forget_peer(&mut self, peer: &P) {
        for (_, v) in self.providers.values_mut() {
            v.retain(|p| p != peer);
        }
    }

    /// Forget `hash` (its cells were asked elsewhere, or it left the pool).
    pub fn remove(&mut self, hash: &B256) {
        self.waiting.remove(hash);
        if self.providers.remove(hash).is_some() {
            self.order.retain(|h| h != hash);
        }
    }

    /// Whether `hash` waits for providers.
    pub fn is_waiting(&self, hash: &B256) -> bool {
        self.waiting.contains_key(hash)
    }

    /// The distinct full-availability announcers of `hash`.
    pub fn provider_count(&self, hash: &B256) -> usize {
        self.providers.get(hash).map_or(0, |(_, v)| v.len())
    }

    fn evict(&mut self, now: Instant) {
        while let Some(h) = self.order.front().copied() {
            let old = self
                .providers
                .get(&h)
                .is_none_or(|(at, _)| now.saturating_duration_since(*at) >= PROVIDERS_TTL);
            if !(old || self.order.len() > MAX_TRACKED) {
                break;
            }
            self.order.pop_front();
            self.providers.remove(&h);
        }
        while self.waiting.len() > MAX_TRACKED {
            let Some(h) = self
                .waiting
                .iter()
                .min_by_key(|(_, w)| w.since)
                .map(|(h, _)| *h)
            else {
                break;
            };
            self.waiting.remove(&h);
        }
    }
}

/// Merge single-hash fetches into one per peer and mask.
pub fn merge_fetches<P: Copy + Ord>(fetches: Vec<Delta<P>>) -> Vec<Delta<P>> {
    group(
        fetches
            .into_iter()
            .flat_map(|d| d.hashes.into_iter().map(move |h| (h, d.peer, d.mask)))
            .collect(),
    )
}

/// One fetch per peer and mask.
fn group<P: Copy + Ord>(ready: Vec<(B256, P, CustodyBitmap)>) -> Vec<Delta<P>> {
    let mut by: BTreeMap<(P, CustodyBitmap), Vec<B256>> = BTreeMap::new();
    for (h, p, m) in ready {
        by.entry((p, m)).or_default().push(h);
    }
    by.into_iter()
        .map(|((peer, mask), hashes)| Delta { peer, hashes, mask })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EIGHT: CustodyBitmap = [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    fn count(m: &CustodyBitmap) -> u32 {
        m.iter().map(|b| b.count_ones()).sum()
    }

    #[test]
    fn sampler_asks_custody_plus_extra_never_all() {
        for extra in 0..500 {
            let m = fetch_mask(&EIGHT, 50, extra);
            assert_eq!(count(&m), 8 + C_EXTRA as u32);
            assert_eq!(m[0], 0xff, "custody columns are kept");
            assert_ne!(m, CUSTODY_BITMAP_ALL);
        }
    }

    #[test]
    fn provider_asks_all_columns() {
        assert_eq!(fetch_mask(&EIGHT, 0, 7), CUSTODY_BITMAP_ALL);
        assert_eq!(
            fetch_mask(&EIGHT, FETCH_PROBABILITY_PERCENT - 1, 7),
            CUSTODY_BITMAP_ALL
        );
        assert_ne!(
            fetch_mask(&EIGHT, FETCH_PROBABILITY_PERCENT, 7),
            CUSTODY_BITMAP_ALL
        );
    }

    fn cell(b: usize, c: usize) -> Bytes {
        Bytes::from(vec![b as u8, c as u8])
    }

    /// held cells are bounded by bytes, not only by count: six blobs in all 128 columns
    /// (1.5 MiB a transaction) keep at most `MAX_HELD_BYTES`, the oldest go first, and the count
    /// stays exact through a replaced column and a removal.
    #[test]
    fn held_cells_are_bounded_by_bytes() {
        let mut h: Held<u8> = Held::default();
        let cells: Vec<Bytes> = (0..6 * 128).map(|_| Bytes::from(vec![0u8; 2048])).collect();
        let per_tx = 6 * 128 * 2048;
        let n = MAX_HELD_BYTES / per_tx + 10;
        for i in 0..n {
            let hash = B256::from(alloy_primitives::U256::from(i));
            h.record(hash, 1, &CUSTODY_BITMAP_ALL, 6, &cells, false);
        }
        assert!(h.bytes <= MAX_HELD_BYTES, "{} bytes held", h.bytes);
        assert_eq!(h.bytes, h.txs.len() * per_tx);
        assert!(h.mask(&B256::ZERO).is_none(), "the oldest went first");
        let last = B256::from(alloy_primitives::U256::from(n - 1));
        assert!(h.mask(&last).is_some());
        h.record(last, 2, &CUSTODY_BITMAP_ALL, 6, &cells, false);
        assert_eq!(
            h.bytes,
            h.txs.len() * per_tx,
            "a column delivered again is counted once"
        );
        h.remove(&last);
        assert_eq!(h.bytes, h.txs.len() * per_tx);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]
        /// Through any run of records (1 to 6 blobs, cells up to 64 KiB, all 128
        /// columns) and removals, the byte count is exact and stays within `MAX_HELD_BYTES`
        /// unless one transaction alone is larger.
        #[test]
        fn prop_held_cells_stay_within_the_byte_cap(
            run in crate::services::bounded_ops::ops(400, 300)
        ) {
            use crate::services::bounded_ops::Op;
            let mut h: Held<u8> = Held::default();
            for op in run {
                let hash = |k: u32| B256::from(alloy_primitives::U256::from(k));
                match op {
                    Op::Push(k) => {
                        let blobs = 1 + usize::try_from(k % 6).unwrap();
                        let size = 2048 << (k % 6);
                        let cell = Bytes::from(vec![0u8; size]);
                        let cells = vec![cell; blobs * 128];
                        h.record(hash(k), 1, &CUSTODY_BITMAP_ALL, blobs, &cells, k % 2 == 0);
                    }
                    Op::Remove(k) => h.remove(&hash(k)),
                }
                let exact: usize = h
                    .txs
                    .values()
                    .map(|t| t.cols.values().map(|v| cell_bytes(v)).sum::<usize>())
                    .sum();
                proptest::prop_assert_eq!(h.bytes, exact);
                proptest::prop_assert_eq!(h.order.len(), h.txs.len());
                proptest::prop_assert!(
                    h.bytes <= MAX_HELD_BYTES || h.txs.len() == 1,
                    "{} bytes in {} transactions",
                    h.bytes,
                    h.txs.len()
                );
            }
        }
    }

    #[test]
    fn held_cells_are_kept_per_column_in_either_order() {
        let mut h: Held<u8> = Held::default();
        let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let mask: CustodyBitmap = [0b101, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; // 0 and 2
                                                                                        // two blobs, blob-major: b0c0 b0c2 b1c0 b1c2
        h.record(
            a,
            9,
            &mask,
            2,
            &[cell(0, 0), cell(0, 2), cell(1, 0), cell(1, 2)],
            false,
        );
        // index-major: b0c0 b1c0 b0c2 b1c2
        h.record(
            b,
            9,
            &mask,
            2,
            &[cell(0, 0), cell(1, 0), cell(0, 2), cell(1, 2)],
            true,
        );
        for x in [a, b] {
            assert_eq!(h.mask(&x), Some(mask));
            assert_eq!(h.cells(&x, 2).unwrap(), &[cell(0, 2), cell(1, 2)]);
            assert_eq!(h.cells(&x, 0).unwrap(), &[cell(0, 0), cell(1, 0)]);
        }
        // a wrong count is not kept
        h.record(B256::repeat_byte(3), 9, &mask, 2, &[cell(0, 0)], false);
        assert_eq!(h.mask(&B256::repeat_byte(3)), None);
        h.remove(&a);
        assert_eq!(h.mask(&a), None);
    }

    #[test]
    fn growth_fetches_the_delta_and_shrink_prunes_two_slots_later() {
        let t0 = Instant::now();
        let mut h: Held<u8> = Held::default();
        assert!(h.on_custody(EIGHT, t0).is_empty()); // from all to eight: a shrink only
        let x = B256::repeat_byte(7);
        let cells: Vec<Bytes> = (0..8).map(|c| cell(0, c)).collect();
        h.record(x, 5, &EIGHT, 1, &cells, false);
        // grow by column 8: one delta to the peer that served it, for column 8 only
        let mut nine = EIGHT;
        nine[1] = 1;
        let d = h.on_custody(nine, t0);
        let mut want = [0u8; 16];
        want[1] = 1;
        assert_eq!(
            d,
            vec![Delta {
                peer: 5,
                hashes: vec![x],
                mask: want
            }]
        );
        h.record(x, 5, &want, 1, &[cell(0, 8)], false);
        assert_eq!(h.mask(&x), Some(nine));
        // shrink back to columns 0..=3: nothing is dropped before two slots
        let four: CustodyBitmap = [0x0f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(h.on_custody(four, t0).is_empty());
        assert_eq!(h.prune(t0 + PRUNE_AFTER - Duration::from_secs(1)), 0);
        assert_eq!(h.mask(&x), Some(nine));
        assert_eq!(h.prune(t0 + PRUNE_AFTER), 5);
        assert_eq!(h.mask(&x), Some(four));
        // a column dropped and added back within the two slots stays
        assert!(h
            .on_custody([0x07, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], t0)
            .is_empty());
        assert!(h.on_custody(four, t0).is_empty()); // column 3 is held: no delta
        assert_eq!(h.prune(t0 + PRUNE_AFTER * 2), 0);
        assert_eq!(h.mask(&x), Some(four));
    }

    /// An announcement carries the columns held of the announced transactions.
    #[test]
    fn announcements_carry_the_held_columns() {
        let x = B256::repeat_byte(0xa7);
        let peer = xone_net::rlpx::PeerId::repeat_byte(1);
        let two: CustodyBitmap = [0b11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        held().record(x, peer, &two, 1, &[cell(0, 0), cell(0, 1)], false);
        assert_eq!(announce_mask(&[x, B256::repeat_byte(0xa8)]), two);
        held().remove(&x);
    }

    fn sampler_mask() -> CustodyBitmap {
        fetch_mask(&EIGHT, FETCH_PROBABILITY_PERCENT, 5)
    }

    /// Hive devp2p `eth/BlobTxAvailabilityFailure`: one peer announces blob txs with every
    /// column; no partial `GetCells` may go out on that single announcement.
    #[test]
    fn a_single_announcer_never_gets_a_partial_fetch() {
        let t0 = Instant::now();
        let mut a: Availability<u8> = Availability::default();
        let hashes: Vec<B256> = (0..10u8).map(B256::repeat_byte).collect();
        assert!(a.announced(1, &hashes, &CUSTODY_BITMAP_ALL, t0).is_empty());
        let mut sent = Vec::new();
        for (i, h) in hashes.iter().enumerate() {
            let roll = (i as u8 * 11) % 100; // providers and samplers both
            let mask = fetch_mask(&EIGHT, roll, i as u64);
            sent.extend(a.delivered(1, *h, mask, t0));
        }
        sent.extend(a.expire(t0 + AVAILABILITY_TIMEOUT - Duration::from_millis(1)));
        sent.extend(a.expire(t0 + AVAILABILITY_TIMEOUT));
        assert!(!sent.is_empty());
        for d in &sent {
            assert_eq!(d.peer, 1);
            assert!(
                is_full_fetch(&d.mask),
                "partial fetch from one announcer: {d:?}"
            );
        }
        let asked: usize = sent.iter().map(|d| d.hashes.len()).sum();
        assert_eq!(asked, 10, "every tx is fetched in full in the end");
    }

    #[test]
    fn a_sampler_waits_for_a_second_provider() {
        let t0 = Instant::now();
        let mut a: Availability<u8> = Availability::default();
        let x = B256::repeat_byte(0x51);
        a.announced(1, &[x], &CUSTODY_BITMAP_ALL, t0);
        assert_eq!(a.delivered(1, x, sampler_mask(), t0), None);
        assert!(a.is_waiting(&x));
        // a partial announcer is not a provider
        assert!(a.announced(2, &[x], &EIGHT, t0).is_empty());
        assert_eq!(a.provider_count(&x), 1);
        let ready = a.announced(3, &[x], &CUSTODY_BITMAP_ALL, t0);
        assert_eq!(
            ready,
            vec![Delta {
                peer: 1,
                hashes: vec![x],
                mask: sampler_mask()
            }]
        );
        assert!(!a.is_waiting(&x));
        // nothing is asked twice
        assert!(a.expire(t0 + AVAILABILITY_TIMEOUT).is_empty());
        assert!(a.announced(4, &[x], &CUSTODY_BITMAP_ALL, t0).is_empty());
    }

    #[test]
    fn two_providers_let_a_sampler_fetch_at_once_from_the_deliverer() {
        let t0 = Instant::now();
        let mut a: Availability<u8> = Availability::default();
        let x = B256::repeat_byte(0x52);
        a.announced(1, &[x], &CUSTODY_BITMAP_ALL, t0);
        a.announced(2, &[x], &CUSTODY_BITMAP_ALL, t0);
        let d = a.delivered(2, x, sampler_mask(), t0).unwrap();
        assert_eq!(d.peer, 2);
        assert!(!is_full_fetch(&d.mask));
        // a deliverer that is not a provider: the first provider is asked
        let y = B256::repeat_byte(0x53);
        a.announced(1, &[y], &CUSTODY_BITMAP_ALL, t0);
        a.announced(2, &[y], &CUSTODY_BITMAP_ALL, t0);
        assert_eq!(a.delivered(9, y, sampler_mask(), t0).unwrap().peer, 1);
    }

    #[test]
    fn a_provider_fetches_in_full_from_one_announcer() {
        let t0 = Instant::now();
        let mut a: Availability<u8> = Availability::default();
        let x = B256::repeat_byte(0x54);
        a.announced(1, &[x], &CUSTODY_BITMAP_ALL, t0);
        let d = a.delivered(1, x, fetch_mask(&EIGHT, 0, 0), t0).unwrap();
        assert_eq!(d.mask, CUSTODY_BITMAP_ALL);
        // with no full announcer yet it waits, and the first one releases it
        let y = B256::repeat_byte(0x55);
        assert_eq!(a.delivered(1, y, CUSTODY_BITMAP_ALL, t0), None);
        assert_eq!(a.announced(2, &[y], &CUSTODY_BITMAP_ALL, t0).len(), 1);
    }

    #[test]
    fn a_sampler_without_any_provider_is_dropped_on_timeout() {
        let t0 = Instant::now();
        let mut a: Availability<u8> = Availability::default();
        let x = B256::repeat_byte(0x56);
        a.announced(1, &[x], &EIGHT, t0);
        assert_eq!(a.delivered(1, x, sampler_mask(), t0), None);
        assert!(a.expire(t0 + AVAILABILITY_TIMEOUT).is_empty());
        assert!(!a.is_waiting(&x));
    }

    #[test]
    fn a_gone_peer_stops_counting_as_a_provider() {
        let t0 = Instant::now();
        let mut a: Availability<u8> = Availability::default();
        let x = B256::repeat_byte(0x57);
        a.announced(1, &[x], &CUSTODY_BITMAP_ALL, t0);
        a.announced(2, &[x], &CUSTODY_BITMAP_ALL, t0);
        a.forget_peer(&2);
        assert_eq!(a.provider_count(&x), 1);
        assert_eq!(a.delivered(1, x, sampler_mask(), t0), None);
    }

    #[test]
    fn providers_are_bounded_and_expire() {
        let t0 = Instant::now();
        let mut a: Availability<u8> = Availability::default();
        let x = B256::repeat_byte(0x58);
        a.announced(1, &[x], &CUSTODY_BITMAP_ALL, t0);
        a.expire(t0 + PROVIDERS_TTL);
        assert_eq!(a.provider_count(&x), 0);
        for i in 0..(MAX_TRACKED + 10) {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&(i as u64).to_le_bytes());
            a.announced(1, &[B256::from(h)], &CUSTODY_BITMAP_ALL, t0);
        }
        assert!(a.providers.len() <= MAX_TRACKED);
        assert_eq!(a.providers.len(), a.order.len());
    }

    #[test]
    fn fetches_merge_per_peer_and_mask() {
        let (x, y, z) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let one = |peer: u8, h, mask| Delta {
            peer,
            hashes: vec![h],
            mask,
        };
        let m = merge_fetches(vec![
            one(1, x, CUSTODY_BITMAP_ALL),
            one(2, y, CUSTODY_BITMAP_ALL),
            one(1, z, CUSTODY_BITMAP_ALL),
            one(1, y, EIGHT),
        ]);
        assert_eq!(m.len(), 3);
        assert!(m.contains(&Delta {
            peer: 1,
            hashes: vec![x, z],
            mask: CUSTODY_BITMAP_ALL
        }));
    }

    #[test]
    fn full_fetch_needs_the_reconstruction_threshold() {
        assert!(is_full_fetch(&CUSTODY_BITMAP_ALL));
        let mut half = [0u8; 16];
        half[..8].fill(0xff);
        assert!(is_full_fetch(&half));
        half[0] = 0x7f;
        assert!(!is_full_fetch(&half));
        assert!(!is_full_fetch(&sampler_mask()));
    }

    #[test]
    fn store_defaults_to_all_and_updates_once() {
        // the only test that touches the process-wide set
        assert_eq!(current(), CUSTODY_BITMAP_ALL);
        assert!(set(EIGHT));
        assert_eq!(current(), EIGHT);
        assert!(!set(EIGHT), "an unchanged set is a no-op");
        assert_eq!(fetch_mask(&current(), 99, 3)[0], 0xff);
        let (roll, _) = rolls();
        assert!(roll < 100);
        set(CUSTODY_BITMAP_ALL);
    }

    /// Cell `b`,`col` of the synthetic held transaction: 2048 bytes of `b * 16 + col`.
    fn cell73(b: usize, col: usize) -> Bytes {
        Bytes::from(vec![u8::try_from(b * 16 + col).unwrap(); 2048])
    }

    /// `Held` with one transaction of `blobs` blobs whose columns `cols` are held.
    fn held_with(hash: B256, blobs: usize, cols: &[usize]) -> Held<u8> {
        let mut h = Held::<u8>::default();
        let mut mask = [0u8; 16];
        for c in cols {
            mask[c / 8] |= 1 << (c % 8);
        }
        // record takes blob-major cells: blob 0's columns, then blob 1's
        let cells: Vec<Bytes> = (0..blobs)
            .flat_map(|b| cols.iter().map(move |c| cell73(b, *c)))
            .collect();
        h.record(hash, 1, &mask, blobs, &cells, false);
        h
    }

    fn mask_of(cols: &[usize]) -> CustodyBitmap {
        let mut m = [0u8; 16];
        for c in cols {
            m[c / 8] |= 1 << (c % 8);
        }
        m
    }

    /// EIP-8408 `Cells` rule 5: blob order first, then increasing column; only held columns
    /// of the request come back, and the answer mask says which.
    #[test]
    fn an_answer_is_the_held_part_of_the_request_in_blob_then_column_order() {
        let x = B256::repeat_byte(0x31);
        let h = held_with(x, 2, &[3, 9, 70]);
        let (m, cells) = h.answer(&x, &mask_of(&[9, 3, 100])).unwrap();
        assert_eq!(m, mask_of(&[3, 9]));
        assert_eq!(
            cells,
            vec![cell73(0, 3), cell73(0, 9), cell73(1, 3), cell73(1, 9)]
        );
        assert!(h.answer(&x, &mask_of(&[100])).is_none());
        assert!(h.answer(&B256::ZERO, &mask_of(&[3])).is_none());
    }

    /// The shared (eth/72) answer has one mask, so a transaction that holds only part of it
    /// is left out; unknown hashes are left out too.
    #[test]
    fn a_shared_answer_returns_only_full_holders() {
        let (a, b) = (B256::repeat_byte(0x41), B256::repeat_byte(0x42));
        let mut h = held_with(a, 1, &[1, 2]);
        let more = held_with(b, 1, &[1]);
        h.txs.extend(more.txs);
        let (hs, cells) = h.shared_answer(&[B256::ZERO, a, b], &mask_of(&[1, 2]), 1 << 20);
        assert_eq!(hs, vec![a]);
        assert_eq!(cells, vec![vec![cell73(0, 1), cell73(0, 2)]]);
        // the soft limit stops the answer after the first transaction that reaches it
        let (hs, _) = h.shared_answer(&[a, a], &mask_of(&[1, 2]), 1);
        assert_eq!(hs, vec![a]);
    }

    /// The indexed (eth/73) answer gives each transaction its held subset and a canonical
    /// table, which passes the same validation a requester runs, and survives the wire codec.
    #[test]
    fn an_indexed_answer_has_per_transaction_subsets_and_a_valid_table() {
        use xone_net::eth::{self, indexed, Framing, Message, Raw};
        let (a, b, c) = (
            B256::repeat_byte(0x51),
            B256::repeat_byte(0x52),
            B256::repeat_byte(0x53),
        );
        let mut h = held_with(a, 1, &[1, 2]);
        h.txs.extend(held_with(b, 2, &[2]).txs);
        let req_masks = [mask_of(&[1, 2]), mask_of(&[2, 5])];
        let (hs, cells, masks, ids) = h.indexed_answer(&[a, b, c], &req_masks, &[0, 1, 0], 1 << 20);
        assert_eq!(hs, vec![a, b]);
        assert_eq!(masks, vec![mask_of(&[1, 2]), mask_of(&[2])]);
        assert_eq!(ids, vec![0, 1]);
        assert_eq!(cells[1], vec![cell73(0, 2), cell73(1, 2)]);
        indexed::validate(&hs, &masks, &ids, true).unwrap();
        let reply = Message::CellsIndexed {
            id: Some(4),
            hashes: hs,
            cells: Raw(alloy_rlp::encode(&cells).into()),
            masks,
            mask_ids: ids,
        };
        let (code, body) = eth::encode_for(Framing::RequestId, 73, &reply).unwrap();
        assert_eq!(
            eth::decode_for(Framing::RequestId, 73, code, &body).unwrap(),
            reply
        );
        // nothing held: the EIP-8408 empty answer
        let (hs, cells, masks, ids) = h.indexed_answer(&[c], &req_masks[..1], &[0], 1 << 20);
        assert!(hs.is_empty() && cells.is_empty() && masks.is_empty() && ids.is_empty());
    }
}
