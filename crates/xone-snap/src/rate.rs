//! What one peer has shown it can carry (geth `msgrate`, `eth/protocols/snap/sync.go`): an
//! exponential average of its answer time and throughput, from which a request is sized
//! ([`Rates::size`], between [`MIN_REQUEST`] and [`MAX_REQUEST`]) and given a deadline
//! ([`Rates::timeout`]). No clock: the caller passes the elapsed time.

use std::{collections::HashMap, hash::Hash, time::Duration};

/// Smallest and largest response a request asks for (geth `minRequestSize`; the largest is what
/// geth's server answers, `softResponseLimit`, GAP-1222).
pub const MIN_REQUEST: u64 = 64 * 1024;
pub const MAX_REQUEST: u64 = 2 * 1024 * 1024;
/// A request is sized to be answered in about this long (geth `targetRTT`).
pub const TARGET_RTT: Duration = Duration::from_secs(3);
/// Bounds of the deadline of a request. A peer without a measurement gets the largest.
pub const MIN_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_TIMEOUT: Duration = Duration::from_secs(15);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rate {
    /// Milliseconds from request to answer, averaged.
    rtt_ms: u64,
    /// Answered bytes per second, averaged.
    bps: u64,
}

/// An average that moves a tenth of the way to a new measurement (geth `measurementImpact` 0.1).
fn ewma(old: u64, new: u64) -> u64 {
    old.saturating_mul(9).saturating_add(new) / 10
}

#[derive(Debug, Clone)]
pub struct Rates<K> {
    peers: HashMap<K, Rate>,
}

impl<K> Default for Rates<K> {
    fn default() -> Self {
        Self {
            peers: HashMap::new(),
        }
    }
}

impl<K: Hash + Eq + Copy> Rates<K> {
    /// `peer` answered a request in `elapsed` with `bytes` of payload.
    pub fn update(&mut self, peer: K, elapsed: Duration, bytes: u64) {
        let rtt_ms = u64::try_from(elapsed.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let bps = bytes.saturating_mul(1000) / rtt_ms;
        let r = self.peers.entry(peer).or_insert(Rate { rtt_ms, bps });
        r.rtt_ms = ewma(r.rtt_ms, rtt_ms);
        r.bps = ewma(r.bps, bps);
    }

    /// A peer that timed out: its measured speed is halved, so the next request is smaller.
    pub fn slow(&mut self, peer: K) {
        if let Some(r) = self.peers.get_mut(&peer) {
            r.bps /= 2;
            r.rtt_ms = r.rtt_ms.saturating_mul(2);
        }
    }

    pub fn forget(&mut self, peer: &K) {
        self.peers.remove(peer);
    }

    /// Response bytes to ask `peer` for: what it carries in [`TARGET_RTT`], within the bounds. Not
    /// yet measured: the largest.
    pub fn size(&self, peer: &K) -> u64 {
        match self.peers.get(peer) {
            None => MAX_REQUEST,
            Some(r) => r
                .bps
                .saturating_mul(TARGET_RTT.as_secs())
                .clamp(MIN_REQUEST, MAX_REQUEST),
        }
    }

    /// How long to wait for `peer`: four times its average answer time, within the bounds. Not yet
    /// measured: the largest.
    pub fn timeout(&self, peer: &K) -> Duration {
        match self.peers.get(peer) {
            None => MAX_TIMEOUT,
            Some(r) => {
                Duration::from_millis(r.rtt_ms.saturating_mul(4)).clamp(MIN_TIMEOUT, MAX_TIMEOUT)
            }
        }
    }

    /// Bytes per second of `peer`, 0 when unmeasured (a ranking key: the fastest peer first).
    pub fn speed(&self, peer: &K) -> u64 {
        self.peers.get(peer).map_or(0, |r| r.bps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unmeasured_peer_gets_the_largest_request_and_the_longest_wait() {
        let r = Rates::<u8>::default();
        assert_eq!((r.size(&1), r.timeout(&1)), (MAX_REQUEST, MAX_TIMEOUT));
        assert_eq!(r.speed(&1), 0);
    }

    #[test]
    fn a_fast_peer_keeps_the_largest_request_and_a_slow_one_is_sized_down() {
        let mut r = Rates::<u8>::default();
        for _ in 0..20 {
            r.update(1, Duration::from_millis(200), 512 * 1024); // 2.5 MB/s
            r.update(2, Duration::from_secs(2), 40 * 1024); // 20 KB/s
        }
        assert_eq!(r.size(&1), MAX_REQUEST);
        assert_eq!(r.size(&2), MIN_REQUEST);
        // a peer in between: 100 KB/s for 3 s is 300 KB
        for _ in 0..50 {
            r.update(3, Duration::from_secs(1), 100 * 1000);
        }
        let s = r.size(&3);
        assert!((MIN_REQUEST..MAX_REQUEST).contains(&s), "{s}");
        assert!(r.speed(&1) > r.speed(&3) && r.speed(&3) > r.speed(&2));
    }

    #[test]
    fn the_deadline_follows_the_answer_time_within_the_bounds() {
        let mut r = Rates::<u8>::default();
        for _ in 0..30 {
            r.update(1, Duration::from_millis(100), 1000);
            r.update(2, Duration::from_secs(2), 1000);
            r.update(3, Duration::from_secs(10), 1000);
        }
        assert_eq!(r.timeout(&1), MIN_TIMEOUT);
        assert!(r.timeout(&2) > MIN_TIMEOUT && r.timeout(&2) < MAX_TIMEOUT);
        assert_eq!(r.timeout(&3), MAX_TIMEOUT);
    }

    #[test]
    fn a_timeout_slows_the_peer_and_forget_resets_it() {
        let mut r = Rates::<u8>::default();
        for _ in 0..20 {
            r.update(1, Duration::from_millis(200), 512 * 1024);
        }
        let before = r.speed(&1);
        r.slow(1);
        assert_eq!(r.speed(&1), before / 2);
        r.slow(9); // unknown: nothing
        r.forget(&1);
        assert_eq!(r.size(&1), MAX_REQUEST);
    }
}
