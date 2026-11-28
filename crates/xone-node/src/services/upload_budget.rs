//! #2308 `--p2p.maxupload <GiB/day>`: a daily budget for bulk serving, as Bitcoin Core
//! `-maxuploadtarget`. Block bodies, receipts and snap answers count against it. When it is spent,
//! those requests get the protocol's empty answer (the peer asks another peer) until the 24 h
//! window rolls over. Headers, new blocks, votes, timeouts and transactions are never limited.

use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Mutex, PoisonError,
};
use std::time::{Duration, Instant};

/// The window the budget covers.
pub const WINDOW: Duration = Duration::from_secs(24 * 3600);

/// The configured budget in bytes (0: off) and what is left of it, for the metric.
static LIMIT: AtomicU64 = AtomicU64::new(0);
static REMAINING: AtomicU64 = AtomicU64::new(0);

/// `xone_p2p_upload_budget_remaining_bytes`; None when no budget is set.
pub fn remaining() -> Option<u64> {
    (LIMIT.load(Relaxed) > 0).then(|| REMAINING.load(Relaxed))
}

#[derive(Debug)]
pub struct UploadBudget {
    limit: u64,
    /// The window start and the bytes served in it.
    used: Mutex<(Instant, u64)>,
}

impl UploadBudget {
    /// A budget of `bytes` per day; None for 0 (off).
    pub fn per_day(bytes: u64) -> Option<Self> {
        if bytes == 0 {
            return None;
        }
        Some(Self::new(bytes, Instant::now()))
    }

    pub fn new(limit: u64, now: Instant) -> Self {
        LIMIT.store(limit, Relaxed);
        REMAINING.store(limit, Relaxed);
        Self {
            limit,
            used: Mutex::new((now, 0)),
        }
    }

    fn with<T>(&self, now: Instant, f: impl FnOnce(&mut u64) -> T) -> T {
        let mut g = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if now.saturating_duration_since(g.0) >= WINDOW {
            *g = (now, 0);
        }
        let out = f(&mut g.1);
        REMAINING.store(self.limit.saturating_sub(g.1), Relaxed);
        out
    }

    /// Whether a bulk request may be answered now.
    pub fn allows(&self, now: Instant) -> bool {
        self.with(now, |used| *used < self.limit)
    }

    /// Counts `bytes` of a bulk answer sent.
    pub fn charge(&self, bytes: usize, now: Instant) {
        let b = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.with(now, |used| *used = used.saturating_add(b));
    }

    /// Bytes left in the current window.
    pub fn left(&self, now: Instant) -> u64 {
        self.with(now, |used| self.limit.saturating_sub(*used))
    }
}

/// `Some(budget)` allows; None (no budget) always allows.
pub fn allows(b: Option<&UploadBudget>) -> bool {
    b.is_none_or(|b| b.allows(Instant::now()))
}

/// Charges `bytes` when a budget is set.
pub fn charge(b: Option<&UploadBudget>, bytes: usize) {
    if let Some(b) = b {
        b.charge(bytes, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_stops_at_the_budget_and_the_window_rolls_over() {
        let t0 = Instant::now();
        let b = UploadBudget::new(1000, t0);
        assert!(b.allows(t0));
        b.charge(600, t0);
        assert!(b.allows(t0));
        assert_eq!(b.left(t0), 400);
        b.charge(600, t0);
        assert!(!b.allows(t0), "spent");
        assert_eq!(b.left(t0), 0);
        assert!(!b.allows(t0 + WINDOW - Duration::from_secs(1)));
        let next = t0 + WINDOW;
        assert!(b.allows(next), "a new window");
        assert_eq!(b.left(next), 1000);
    }

    #[test]
    fn no_budget_always_allows_and_zero_is_off() {
        assert!(allows(None));
        charge(None, usize::MAX);
        assert!(UploadBudget::per_day(0).is_none());
        let b = UploadBudget::per_day(2 << 30).unwrap();
        assert_eq!(b.left(Instant::now()), 2 << 30);
    }
}
