//! Stale-head eviction on Ethereum chains (#1519): a peer whose advertised latest block stays
//! more than [`LAG_BLOCKS`] behind our head for [`AFTER`] gives its slot to a new peer.

use std::time::Duration;

use tokio::time::Instant;

use crate::rlpx::PeerId;

/// Blocks a peer may trail our head before the clock starts.
pub const LAG_BLOCKS: u64 = 128;
/// Time a peer must trail continuously before it can be evicted.
pub const AFTER: Duration = Duration::from_secs(300);

/// The new "behind since" of a peer that advertises `latest` (0 = unknown, never behind) while our
/// head is `head`: the clock keeps its start while the peer trails, and resets when it catches up.
pub fn behind_since(
    prev: Option<Instant>,
    latest: u64,
    head: u64,
    now: Instant,
) -> Option<Instant> {
    if latest != 0 && head.saturating_sub(latest) > LAG_BLOCKS {
        prev.or(Some(now))
    } else {
        None
    }
}

/// The peer to evict for a new one: among the untrusted `(id, useful, latest, behind_since)` peers
/// that have trailed for [`AFTER`], the one that answered fewest of our requests (positive
/// reputation, #1519), then the one furthest behind.
pub fn pick(
    peers: impl IntoIterator<Item = (PeerId, u64, u64, Option<Instant>)>,
    now: Instant,
    after: Duration,
) -> Option<PeerId> {
    peers
        .into_iter()
        .filter(|(_, _, _, since)| since.is_some_and(|s| now.saturating_duration_since(s) >= after))
        .min_by_key(|(_, useful, latest, _)| (*useful, *latest))
        .map(|(id, _, _, _)| id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B512;

    fn id(i: u8) -> PeerId {
        B512::repeat_byte(i)
    }

    #[test]
    fn the_clock_starts_keeps_and_resets() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(60);
        let s = behind_since(None, 100, 1_000, t0);
        assert_eq!(s, Some(t0));
        assert_eq!(behind_since(s, 100, 1_000, t1), Some(t0), "keeps its start");
        assert_eq!(behind_since(s, 900, 1_000, t1), None, "caught up");
        assert_eq!(behind_since(None, 0, 1_000, t0), None, "unknown head");
        assert_eq!(behind_since(None, 872, 1_000, t0), None, "exactly the lag");
    }

    #[test]
    fn only_a_long_trailing_peer_is_picked_and_the_furthest_first() {
        let t0 = Instant::now();
        let late = t0 + AFTER;
        let peers = [
            (id(1), 0, 500, Some(t0)),
            (id(2), 0, 100, Some(t0)),
            (id(3), 0, 50, Some(late)), // trails, but not long enough
            (id(4), 0, 900, None),
        ];
        assert_eq!(pick(peers, late, AFTER), Some(id(2)));
        assert_eq!(pick(peers, t0 + AFTER / 2, AFTER), None);
    }

    /// #1519: a trailing peer that answers our requests keeps its slot over one that does not.
    #[test]
    fn a_useful_trailing_peer_is_kept_over_a_useless_one() {
        let t0 = Instant::now();
        let late = t0 + AFTER;
        let peers = [
            (id(1), 7, 100, Some(t0)), // furthest behind, but it answers
            (id(2), 0, 500, Some(t0)),
        ];
        assert_eq!(pick(peers, late, AFTER), Some(id(2)));
        let peers = [(id(1), 3, 100, Some(t0)), (id(2), 3, 500, Some(t0))];
        assert_eq!(
            pick(peers, late, AFTER),
            Some(id(1)),
            "equal: furthest behind"
        );
    }
}
