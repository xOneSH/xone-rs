//! Per-method RPC latency and outcome counts, shared by the node's transports and read
//! by its metrics.
//!
//! Only methods the registry serves get a row, so the label set is bounded by the registered
//! methods; a call of an unknown method adds to one `unknown` counter. Outcomes: `ok`, `error`
//! (any JSON-RPC error the handler returned) and `limited` (`-32005`: shed or over a limit).
//! Latency is the handler's own run time, in a fixed-bucket histogram.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, PoisonError,
    },
    time::Duration,
};

/// Upper bounds of the latency buckets, in microseconds (`+Inf` is the count).
pub const BUCKETS_US: [u64; 10] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000, 5_000_000, 30_000_000,
];

/// Upper bounds of the `eth_getLogs` block-range buckets, in blocks (`+Inf` is the count).
pub const LOGS_RANGE_BUCKETS: [u64; 8] = [1, 10, 100, 1_000, 5_000, 10_000, 100_000, 1_000_000];

/// The block span of every `eth_getLogs`-style range query, as asked (before the range limit),
/// in a fixed-bucket histogram.
#[derive(Debug)]
pub struct RangeHistogram {
    buckets: [AtomicU64; 8],
    count: AtomicU64,
    sum: AtomicU64,
}

/// Counts of a [`RangeHistogram`]: cumulative buckets, count and sum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RangeCounts {
    pub buckets: [u64; 8],
    pub count: u64,
    pub sum: u64,
}

impl RangeHistogram {
    pub const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; 8],
            count: AtomicU64::new(0),
            sum: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, blocks: u64) {
        for (b, n) in LOGS_RANGE_BUCKETS.iter().zip(&self.buckets) {
            if blocks <= *b {
                n.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .sum
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |s| {
                Some(s.saturating_add(blocks))
            });
    }

    pub fn snapshot(&self) -> RangeCounts {
        RangeCounts {
            buckets: std::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed)),
            count: self.count.load(Ordering::Relaxed),
            sum: self.sum.load(Ordering::Relaxed),
        }
    }
}

impl Default for RangeHistogram {
    fn default() -> Self {
        Self::new()
    }
}

/// What one method did since the start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stat {
    pub ok: u64,
    pub error: u64,
    pub limited: u64,
    /// Calls at or below each bound of [`BUCKETS_US`] (cumulative, as Prometheus).
    pub buckets: [u64; 10],
    pub sum_us: u64,
    /// Bytes of the encoded JSON-RPC responses sent for this method (envelope included).
    pub response_bytes: u64,
}

impl Stat {
    pub fn count(&self) -> u64 {
        self.ok + self.error + self.limited
    }
}

/// How a call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Error,
    Limited,
}

#[derive(Debug, Default)]
pub struct MethodStats {
    by_method: Mutex<BTreeMap<String, Stat>>,
    unknown: AtomicU64,
    /// handlers running now, by cost class C0..C3.
    in_flight: [AtomicU64; 4],
    /// HTTP requests waiting for an in-flight slot now.
    http_waiting: AtomicU64,
    /// Block spans of `eth_getLogs` queries (a `blockHash` query is one block).
    logs_range: RangeHistogram,
}

/// Counts one live item of a gauge until it is dropped (success, error, panic or cancellation).
pub struct Live<'a>(&'a AtomicU64);

impl Drop for Live<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl MethodStats {
    /// A handler of cost class `class` (0..=3) starts; it ends when the guard drops.
    pub fn enter(&self, class: usize) -> Live<'_> {
        let g = &self.in_flight[class.min(3)];
        g.fetch_add(1, Ordering::Relaxed);
        Live(g)
    }

    /// Handlers running now, by class C0..C3.
    pub fn in_flight(&self) -> [u64; 4] {
        std::array::from_fn(|i| self.in_flight[i].load(Ordering::Relaxed))
    }

    /// An HTTP request starts waiting for an in-flight slot; it stops when the guard drops.
    pub fn waiting(&self) -> Live<'_> {
        self.http_waiting.fetch_add(1, Ordering::Relaxed);
        Live(&self.http_waiting)
    }

    /// HTTP requests waiting for an in-flight slot now.
    pub fn http_waiting(&self) -> u64 {
        self.http_waiting.load(Ordering::Relaxed)
    }

    pub fn record(&self, method: &str, took: Duration, outcome: Outcome) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        let mut m = self
            .by_method
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let s = match m.get_mut(method) {
            Some(s) => s,
            None => m.entry(method.to_owned()).or_default(),
        };
        match outcome {
            Outcome::Ok => s.ok += 1,
            Outcome::Error => s.error += 1,
            Outcome::Limited => s.limited += 1,
        }
        s.sum_us = s.sum_us.saturating_add(us);
        for (b, n) in BUCKETS_US.iter().zip(s.buckets.iter_mut()) {
            if us <= *b {
                *n += 1;
            }
        }
    }

    /// Adds `n` response bytes to a method that already has a row; an unserved method adds
    /// nothing, so the label set stays the registered methods.
    pub fn response_bytes(&self, method: &str, n: u64) {
        let mut m = self
            .by_method
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = m.get_mut(method) {
            s.response_bytes = s.response_bytes.saturating_add(n);
        }
    }

    /// One `eth_getLogs` query spanning `blocks` blocks, as asked.
    pub fn logs_range(&self, blocks: u64) {
        self.logs_range.observe(blocks);
    }

    pub fn logs_range_snapshot(&self) -> RangeCounts {
        self.logs_range.snapshot()
    }

    pub fn unknown_method(&self) {
        self.unknown.fetch_add(1, Ordering::Relaxed);
    }

    /// Every method with a call, sorted by name.
    pub fn snapshot(&self) -> Vec<(String, Stat)> {
        self.by_method
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn unknown(&self) -> u64 {
        self.unknown.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_range_buckets_are_cumulative() {
        let h = RangeHistogram::new();
        for n in [1, 50, 5_000, 2_000_000] {
            h.observe(n);
        }
        let c = h.snapshot();
        assert_eq!(c.buckets, [1, 1, 2, 2, 3, 3, 3, 3]);
        assert_eq!(c.count, 4);
        assert_eq!(c.sum, 2_005_051);
    }

    #[test]
    fn response_bytes_only_for_served_methods() {
        let m = MethodStats::default();
        m.response_bytes("eth_call", 10);
        assert!(m.snapshot().is_empty());
        m.record("eth_call", Duration::from_millis(1), Outcome::Ok);
        m.response_bytes("eth_call", 10);
        m.response_bytes("eth_call", 32);
        assert_eq!(m.snapshot()[0].1.response_bytes, 42);
    }

    #[test]
    fn buckets_are_cumulative_and_outcomes_counted() {
        let s = MethodStats::default();
        s.record("eth_call", Duration::from_micros(700), Outcome::Ok);
        s.record("eth_call", Duration::from_millis(30), Outcome::Error);
        s.record("eth_call", Duration::from_secs(60), Outcome::Limited);
        s.unknown_method();
        let v = s.snapshot();
        assert_eq!(v.len(), 1);
        let (name, st) = &v[0];
        assert_eq!(name, "eth_call");
        assert_eq!((st.ok, st.error, st.limited, st.count()), (1, 1, 1, 3));
        assert_eq!(st.buckets, [1, 1, 1, 1, 2, 2, 2, 2, 2, 2]);
        assert_eq!(st.sum_us, 700 + 30_000 + 60_000_000);
        assert_eq!(s.unknown(), 1);
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;

    /// the gauges count what is live and return to zero when the guards drop, including
    /// on unwind.
    #[test]
    fn in_flight_and_waiting_return_to_zero() {
        let m = MethodStats::default();
        {
            let _a = m.enter(3);
            let _b = m.enter(3);
            let _c = m.enter(1);
            let _w = m.waiting();
            assert_eq!(m.in_flight(), [0, 1, 0, 2]);
            assert_eq!(m.http_waiting(), 1);
        }
        assert_eq!(m.in_flight(), [0; 4]);
        assert_eq!(m.http_waiting(), 0);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _a = m.enter(2);
            panic!("handler panicked");
        }));
        assert!(r.is_err());
        assert_eq!(m.in_flight(), [0; 4]);
    }
}
