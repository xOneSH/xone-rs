//! Peer churn at full slots (#2650; behaviour of geth `eth/dropper.go`): every 3 to 7 minutes one
//! random peer of a full slot category is disconnected, so a node with full slots keeps finding
//! fresh peers. Trusted, static and young peers, and the 10% of a category that delivered the most
//! transactions that were later included, are never picked.

use std::time::Duration;

use tokio::time::Instant;

use crate::rlpx::PeerId;

/// Shortest and longest wait between two drops (geth `peerDropIntervalMin`, `peerDropIntervalMax`).
pub const INTERVAL_MIN: Duration = Duration::from_secs(3 * 60);
pub const INTERVAL_MAX: Duration = Duration::from_secs(7 * 60);
/// A peer younger than this is not dropped (geth `doNotDropBefore`).
pub const MIN_AGE: Duration = Duration::from_secs(10 * 60);
/// One in this many peers of a category, by inclusion score, is kept (geth
/// `inclusionProtectionFrac` = 0.1).
pub const PROTECT_DIV: usize = 10;
/// Per canonical block, the inclusion score of every peer is multiplied by this (an EMA).
pub const SCORE_DECAY: f64 = 0.99;

/// A connected peer as the dropper sees it.
#[derive(Debug, Clone, Copy)]
pub struct Cand {
    pub id: PeerId,
    pub inbound: bool,
    pub started: Instant,
    /// Trusted or static.
    pub reserved: bool,
    /// EMA of the transactions this peer delivered first that a canonical block later included.
    pub score: f64,
}

/// The wait to the next tick for a random `r`: uniform in [`INTERVAL_MIN`], [`INTERVAL_MAX`].
pub fn interval(r: u64) -> Duration {
    let span = u64::try_from((INTERVAL_MAX - INTERVAL_MIN).as_millis()).unwrap_or(u64::MAX);
    INTERVAL_MIN + Duration::from_millis(r % (span + 1))
}

/// The peer to drop, or `None`. A category is full when `inbound >= max_in`; the dialled one when
/// all `max_peers` slots are taken. `r` is a random number.
pub fn pick(
    peers: &[Cand],
    now: Instant,
    max_peers: usize,
    max_in: usize,
    r: u64,
) -> Option<PeerId> {
    if max_peers == 0 {
        return None;
    }
    let n_in = peers.iter().filter(|p| p.inbound).count();
    let mut eligible: Vec<&Cand> = Vec::new();
    for inbound in [true, false] {
        let full = if inbound {
            n_in >= max_in
        } else {
            peers.len() >= max_peers
        };
        if !full {
            continue;
        }
        let mut cat: Vec<&Cand> = peers.iter().filter(|p| p.inbound == inbound).collect();
        let keep = cat.len() / PROTECT_DIV;
        cat.sort_by(|a, b| b.score.total_cmp(&a.score));
        let protected: Vec<PeerId> = cat
            .iter()
            .take(keep)
            .filter(|p| p.score > 0.0)
            .map(|p| p.id)
            .collect();
        eligible.extend(cat.into_iter().filter(|p| {
            !p.reserved
                && now.saturating_duration_since(p.started) >= MIN_AGE
                && !protected.contains(&p.id)
        }));
    }
    let n = u64::try_from(eligible.len()).ok().filter(|n| *n > 0)?;
    eligible.get(usize::try_from(r % n).ok()?).map(|p| p.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B512;

    fn c(i: u8, inbound: bool, started: Instant, score: f64) -> Cand {
        Cand {
            id: B512::repeat_byte(i),
            inbound,
            started,
            reserved: false,
            score,
        }
    }

    fn base() -> (Instant, Instant) {
        let t0 = Instant::now();
        (t0, t0 + MIN_AGE)
    }

    #[test]
    fn interval_stays_in_range() {
        for r in [0, 1, u64::MAX, 123_456_789] {
            let d = interval(r);
            assert!((INTERVAL_MIN..=INTERVAL_MAX).contains(&d), "{d:?}");
        }
    }

    #[test]
    fn nothing_below_the_limit() {
        let (t0, now) = base();
        let ps: Vec<_> = (1..=3).map(|i| c(i, false, t0, 0.0)).collect();
        assert_eq!(pick(&ps, now, 4, 4, 0), None, "not full");
        assert!(pick(&ps, now, 3, 3, 0).is_some(), "full");
        assert_eq!(pick(&[], now, 0, 0, 0), None);
    }

    #[test]
    fn trusted_static_and_young_peers_are_never_picked() {
        let (t0, now) = base();
        let mut a = c(1, false, t0, 0.0);
        a.reserved = true; // trusted or static
        let young = c(2, false, now - MIN_AGE / 2, 0.0);
        let old = c(3, false, t0, 0.0);
        for r in 0..8 {
            assert_eq!(pick(&[a, young, old], now, 3, 3, r), Some(old.id));
        }
        assert_eq!(pick(&[a, young], now, 2, 2, 0), None);
    }

    #[test]
    fn the_top_tenth_by_score_is_kept() {
        let (t0, now) = base();
        let ps: Vec<_> = (1..=10).map(|i| c(i, false, t0, f64::from(i))).collect();
        for r in 0..20 {
            let id = pick(&ps, now, 10, 10, r).unwrap();
            assert_ne!(id, B512::repeat_byte(10), "the best peer is kept");
        }
        // a zero score is no protection
        let zero: Vec<_> = (1..=10).map(|i| c(i, false, t0, 0.0)).collect();
        let hit: std::collections::BTreeSet<_> = (0..10)
            .filter_map(|r| pick(&zero, now, 10, 10, r))
            .collect();
        assert_eq!(hit.len(), 10);
    }

    #[test]
    fn only_a_full_category_is_dropped_from() {
        let (t0, now) = base();
        let out = c(3, false, t0, 0.0);
        let ps = [c(1, true, t0, 0.0), c(2, true, t0, 0.0), out];
        // inbound full (2 of 2), total not full (3 of 10): only inbound peers are candidates
        for r in 0..6 {
            assert!(pick(&ps, now, 10, 2, r).is_some_and(|id| id != out.id));
        }
    }
}
