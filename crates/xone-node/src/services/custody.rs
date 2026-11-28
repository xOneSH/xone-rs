//! EIP-8070 sparse blobpool sampler state (#2628): the custody set the consensus client sends in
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
                .collect();
            t.cols.insert(*c as u8, per_blob);
        }
        if !t.peers.contains(&peer) {
            t.peers.push(peer);
        }
        while self.order.len() > MAX_HELD {
            if let Some(old) = self.order.pop_front() {
                self.txs.remove(&old);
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

    /// Forget `hash` (it left the pool or was included).
    pub fn remove(&mut self, hash: &B256) {
        if self.txs.remove(hash).is_some() {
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
        let mut n = 0;
        for d in due {
            for t in self.txs.values_mut() {
                t.cols.retain(|c, v| {
                    let drop = has(&d, *c as usize);
                    if drop {
                        n += v.len();
                    }
                    !drop
                });
            }
        }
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
}
