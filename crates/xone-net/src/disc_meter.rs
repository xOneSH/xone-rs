//! Discovery counters: packets by direction and type for discv4 and discv5, and the latency of
//! the discv4 table operations. Every label set is fixed; node identities are never labels.
//! Cost is a few relaxed atomic adds per packet, so there is nothing to switch off.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// discv4 packet types, in [`crate::discv4::Packet`] order.
pub const V4_TYPES: [&str; 6] = [
    "ping",
    "pong",
    "findnode",
    "neighbors",
    "enrrequest",
    "enrresponse",
];

/// discv5 messages the node sees. The `discv5` crate keeps wire packets to itself, so these are
/// what the node itself sends (`findnode`, `ping`) and the events it gets (`talkreq`, a new
/// `session`, a `node_inserted` into its table).
pub const V5_TYPES: [&str; 5] = ["findnode", "ping", "talkreq", "session", "node_inserted"];

/// Table operations: `lookup` (closest nodes), `insert` and `revalidate` (one probe pick).
pub const OPS: [&str; 3] = ["lookup", "insert", "revalidate"];

/// Upper bounds, microseconds, of the table operation histogram.
pub const BUCKETS_US: [u64; 8] = [10, 50, 100, 500, 1_000, 5_000, 10_000, 50_000];

/// Directions, in array order.
pub const DIRS: [&str; 2] = ["in", "out"];
pub const IN: usize = 0;
pub const OUT: usize = 1;

#[derive(Default)]
struct Hist {
    buckets: [AtomicU64; BUCKETS_US.len()],
    count: AtomicU64,
    sum_us: AtomicU64,
}

/// The shared counters of one node's discovery.
#[derive(Default)]
pub struct DiscMeter {
    v4: [[AtomicU64; V4_TYPES.len()]; 2],
    v5: [[AtomicU64; V5_TYPES.len()]; 2],
    ops: [Hist; OPS.len()],
    enr_clients: [AtomicU64; crate::enr_client::LABELS.len()],
}

/// A copy of the counters; `ops` buckets are cumulative.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscSnapshot {
    pub v4: [[u64; V4_TYPES.len()]; 2],
    pub v5: [[u64; V5_TYPES.len()]; 2],
    /// Per op: cumulative bucket counts, count, sum in microseconds.
    pub ops: [([u64; BUCKETS_US.len()], u64, u64); OPS.len()],
    /// Node records first seen with a valid client entry, per [`crate::enr_client::LABELS`] index.
    pub enr_clients: [u64; crate::enr_client::LABELS.len()],
}

impl DiscMeter {
    /// One discv4 packet; `ty` indexes [`V4_TYPES`].
    pub fn v4(&self, dir: usize, ty: usize) {
        self.v4[dir][ty].fetch_add(1, Relaxed);
    }

    /// One discv5 message; `ty` indexes [`V5_TYPES`].
    pub fn v5(&self, dir: usize, ty: usize) {
        self.v5[dir][ty].fetch_add(1, Relaxed);
    }

    /// One node record whose client entry was read for the first time; [`label`] indexes
    /// [`crate::enr_client::LABELS`].
    pub fn enr_client(&self, label: usize) {
        if let Some(a) = self.enr_clients.get(label) {
            a.fetch_add(1, Relaxed);
        }
    }

    /// One table operation of `took`; `op` indexes [`OPS`].
    pub fn op(&self, op: usize, took: Duration) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        let h = &self.ops[op];
        h.count.fetch_add(1, Relaxed);
        h.sum_us.fetch_add(us, Relaxed);
        if let Some(i) = BUCKETS_US.iter().position(|b| us <= *b) {
            h.buckets[i].fetch_add(1, Relaxed);
        }
    }

    pub fn snapshot(&self) -> DiscSnapshot {
        let mut s = DiscSnapshot::default();
        for d in 0..2 {
            for (o, a) in s.v4[d].iter_mut().zip(&self.v4[d]) {
                *o = a.load(Relaxed);
            }
            for (o, a) in s.v5[d].iter_mut().zip(&self.v5[d]) {
                *o = a.load(Relaxed);
            }
        }
        for (o, a) in s.enr_clients.iter_mut().zip(&self.enr_clients) {
            *o = a.load(Relaxed);
        }
        for (o, h) in s.ops.iter_mut().zip(&self.ops) {
            let mut run = 0;
            for (c, b) in o.0.iter_mut().zip(&h.buckets) {
                run += b.load(Relaxed);
                *c = run;
            }
            o.1 = h.count.load(Relaxed);
            o.2 = h.sum_us.load(Relaxed);
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_by_label_and_buckets_are_cumulative() {
        let m = DiscMeter::default();
        m.v4(IN, 0);
        m.v4(OUT, 3);
        m.v4(OUT, 3);
        m.v5(OUT, 0);
        m.op(1, Duration::from_micros(40));
        m.op(1, Duration::from_micros(700));
        m.op(1, Duration::from_secs(1));
        let s = m.snapshot();
        assert_eq!((s.v4[IN][0], s.v4[OUT][3], s.v5[OUT][0]), (1, 2, 1));
        assert_eq!(s.ops[1].0, [0, 1, 1, 1, 2, 2, 2, 2]);
        assert_eq!((s.ops[1].1, s.ops[1].2), (3, 1_000_740));
        assert_eq!(s.ops[0].1, 0);
        m.enr_client(8);
        m.enr_client(8);
        m.enr_client(99);
        assert_eq!(s.enr_clients, [0; 17]);
        assert_eq!(
            m.snapshot().enr_clients[8],
            2,
            "an index past the labels is ignored"
        );
    }
}
