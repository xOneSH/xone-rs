//! Per-transaction propagation statistics.
//!
//! First-seen and last-propagated times, full vs announced counts, retries, and a bounded
//! per-peer summary. Peer identifiers are the numeric [`super::propagate::PeerId`] values, not
//! connection tokens. Recently evicted or removed transactions stay in a bounded recent view.

use super::propagate::{Effect, PeerId};
use alloy_primitives::B256;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Safety cap on currently tracked pool transactions.
pub const MAX_CURRENT: usize = 4096;
/// Safety cap on the recently admitted / evicted view.
pub const MAX_RECENT: usize = 4096;
/// Peer outcomes retained per transaction.
pub const MAX_PEERS: usize = 16;

#[derive(Debug, Clone, Default)]
struct PeerOut {
    full: u64,
    announced: u64,
}

#[derive(Debug, Clone)]
struct Rec {
    first_seen: u64,
    last_propagated: Option<u64>,
    full: u64,
    announced: u64,
    retries: u64,
    peers: BTreeMap<PeerId, PeerOut>,
}

impl Rec {
    fn json(&self) -> Value {
        let mut peers = Map::new();
        for (id, o) in &self.peers {
            peers.insert(
                format!("{id:#x}"),
                json!({"full": o.full, "announced": o.announced}),
            );
        }
        json!({
            "firstSeen": self.first_seen,
            "lastPropagated": self.last_propagated,
            "full": self.full,
            "announced": self.announced,
            "retries": self.retries,
            "peers": Value::Object(peers),
        })
    }
}

#[derive(Debug, Default)]
struct Inner {
    current: HashMap<B256, Rec>,
    /// Oldest first.
    current_order: VecDeque<B256>,
    recent: HashMap<B256, Rec>,
    recent_order: VecDeque<B256>,
}

/// Shared, thread-safe propagation statistics for the pool and the gossip path.
#[derive(Debug, Clone, Default)]
pub struct PropStats(Arc<Mutex<Inner>>);

impl PropStats {
    pub fn new() -> Self {
        Self::default()
    }

    /// A transaction was admitted (or already held). First-seen is recorded once.
    pub fn seen(&self, hash: B256, now: u64) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.current.contains_key(&hash) {
            return;
        }
        let rec = g.recent.get(&hash).cloned().unwrap_or(Rec {
            first_seen: now,
            last_propagated: None,
            full: 0,
            announced: 0,
            retries: 0,
            peers: BTreeMap::new(),
        });
        g.put_current(hash, rec.clone());
        g.put_recent(hash, rec);
    }

    pub fn full(&self, hash: B256, peer: PeerId, now: u64) {
        self.propagate(hash, peer, now, true);
    }

    pub fn announced(&self, hash: B256, peer: PeerId, now: u64) {
        self.propagate(hash, peer, now, false);
    }

    fn propagate(&self, hash: B256, peer: PeerId, now: u64, full: bool) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let rec = if g.current.contains_key(&hash) {
            g.current.get_mut(&hash)
        } else {
            g.recent.get_mut(&hash)
        };
        let Some(rec) = rec else { return };
        rec.last_propagated = Some(now);
        if full {
            rec.full = rec.full.saturating_add(1);
        } else {
            rec.announced = rec.announced.saturating_add(1);
        }
        let entry = rec.peers.entry(peer).or_default();
        let prev = if full { entry.full } else { entry.announced };
        if prev > 0 {
            rec.retries = rec.retries.saturating_add(1);
        }
        if full {
            entry.full = entry.full.saturating_add(1);
        } else {
            entry.announced = entry.announced.saturating_add(1);
        }
        if rec.peers.len() > MAX_PEERS {
            if let Some(k) = rec.peers.keys().next().copied() {
                rec.peers.remove(&k);
            }
        }
        if let Some(c) = g.current.get(&hash).cloned() {
            g.recent.insert(hash, c);
        }
    }

    /// The transaction left the pool; it stays in the recent view.
    pub fn remove(&self, hash: B256) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = g.current.remove(&hash) {
            g.current_order.retain(|h| *h != hash);
            g.put_recent(hash, rec);
        }
    }

    pub fn apply_effects(&self, fx: &[Effect], now: u64) {
        for e in fx {
            match e {
                Effect::Transactions { peer, hashes } => {
                    for h in hashes {
                        self.full(*h, *peer, now);
                    }
                }
                Effect::Announce { peer, hashes, .. } => {
                    for h in hashes {
                        self.announced(*h, *peer, now);
                    }
                }
            }
        }
    }

    pub fn current_json(&self) -> Value {
        self.snapshot(true)
    }

    pub fn recent_json(&self) -> Value {
        self.snapshot(false)
    }

    fn snapshot(&self, current: bool) -> Value {
        let g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (map, order) = if current {
            (&g.current, &g.current_order)
        } else {
            (&g.recent, &g.recent_order)
        };
        let mut out = Map::new();
        for h in order {
            if let Some(r) = map.get(h) {
                out.insert(format!("{h:#x}"), r.json());
            }
        }
        Value::Object(out)
    }
}

impl Inner {
    fn put_current(&mut self, hash: B256, rec: Rec) {
        put(
            &mut self.current,
            &mut self.current_order,
            hash,
            rec,
            MAX_CURRENT,
        );
    }
    fn put_recent(&mut self, hash: B256, rec: Rec) {
        put(
            &mut self.recent,
            &mut self.recent_order,
            hash,
            rec,
            MAX_RECENT,
        );
    }
}

fn put(map: &mut HashMap<B256, Rec>, order: &mut VecDeque<B256>, hash: B256, rec: Rec, cap: usize) {
    if let std::collections::hash_map::Entry::Occupied(mut e) = map.entry(hash) {
        e.insert(rec);
        return;
    }
    while map.len() >= cap {
        if let Some(old) = order.pop_front() {
            map.remove(&old);
        } else {
            break;
        }
    }
    map.insert(hash, rec);
    order.push_back(hash);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    #[test]
    fn first_seen_full_announced_retries_removed_and_bounds() {
        let s = PropStats::new();
        s.seen(h(1), 100);
        s.seen(h(1), 101); // first-seen sticks
        s.full(h(1), 0xaa, 110);
        s.announced(h(1), 0xbb, 111);
        s.full(h(1), 0xaa, 112); // retry to the same peer
        let cur = s.current_json();
        let rec = &cur[format!("{:#x}", h(1))];
        assert_eq!(rec["firstSeen"], 100);
        assert_eq!(rec["lastPropagated"], 112);
        assert_eq!(rec["full"], 2);
        assert_eq!(rec["announced"], 1);
        assert_eq!(rec["retries"], 1);
        assert_eq!(rec["peers"]["0xaa"]["full"], 2);
        assert_eq!(rec["peers"]["0xbb"]["announced"], 1);

        let recent_before = s.recent_json();
        assert_eq!(recent_before[format!("{:#x}", h(1))]["firstSeen"], 100);

        s.remove(h(1));
        assert!(s.current_json().as_object().unwrap().is_empty());
        let rec = &s.recent_json()[format!("{:#x}", h(1))];
        assert_eq!(rec["full"], 2);
        assert_eq!(rec["firstSeen"], 100);

        // bounds: overflow current
        for i in 0..(MAX_CURRENT + 3) {
            let mut b = [0u8; 32];
            let n = u64::try_from(i).unwrap();
            b[..8].copy_from_slice(&n.to_be_bytes());
            s.seen(B256::from(b), 200 + n);
        }
        assert!(s.current_json().as_object().unwrap().len() <= MAX_CURRENT);
    }

    #[test]
    fn apply_effects_records_full_and_announced() {
        let s = PropStats::new();
        s.seen(h(2), 1);
        s.apply_effects(
            &[
                Effect::Transactions {
                    peer: 1,
                    hashes: vec![h(2)],
                },
                Effect::Announce {
                    peer: 2,
                    hashes: vec![h(2)],
                    kinds: vec![2],
                    sizes: vec![100],
                    sources: vec![alloy_primitives::Address::ZERO],
                    nonces: vec![0],
                },
            ],
            5,
        );
        let rec = &s.current_json()[format!("{:#x}", h(2))];
        assert_eq!(rec["full"], 1);
        assert_eq!(rec["announced"], 1);
        assert_eq!(rec["lastPropagated"], 5);
    }
}
