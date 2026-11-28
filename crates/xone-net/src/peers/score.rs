//! Score accounting per peer identity, on top of `xone_primitives::limits::PeerBudget` (ADR-007 section 5).
//! A peer that crosses the threshold is disconnected; unless it is trusted it is also banned.
//! A ban lasts until a time and survives a reconnect, because it is keyed by node id.

use std::collections::HashMap;

use xone_primitives::limits::{Offence, PeerBudget, PeerLimits};

use crate::rlpx::PeerId;

/// Peers and bans remembered. At the limit, budgets that have fully decayed are released
/// first; if every slot still holds a live penalty, only the single lowest-scoring budget is
/// evicted, so a new identity never resets other offenders. Bans drop expired entries first,
/// then the ban expiring soonest.
const MAX_TRACKED: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Keep,
    /// Disconnect now. `ban_until_ms` is `None` for a trusted peer: it may reconnect at once.
    Disconnect {
        reason: Offence,
        ban_until_ms: Option<u64>,
    },
}

#[derive(Debug)]
pub struct Scoreboard {
    limits: PeerLimits,
    budgets: HashMap<PeerId, PeerBudget>,
    bans: HashMap<PeerId, u64>,
}

impl Scoreboard {
    pub fn new(limits: PeerLimits) -> Self {
        Self {
            limits,
            budgets: HashMap::new(),
            bans: HashMap::new(),
        }
    }

    /// Count one offence. `trusted` only decides whether a ban follows; the score and the
    /// disconnect are the same for every peer.
    pub fn record(&mut self, now_ms: u64, id: &PeerId, offence: Offence, trusted: bool) -> Verdict {
        if self.budgets.len() >= MAX_TRACKED && !self.budgets.contains_key(id) {
            self.make_budget_room(now_ms);
        }
        let limits = self.limits;
        let budget = self
            .budgets
            .entry(*id)
            .or_insert_with(|| PeerBudget::new(limits, now_ms));
        let Some(d) = budget.record(now_ms, offence) else {
            return Verdict::Keep;
        };
        // a fresh start after a disconnect, banned or not
        self.budgets.remove(id);
        if trusted {
            return Verdict::Disconnect {
                reason: d.reason,
                ban_until_ms: None,
            };
        }
        if self.bans.len() >= MAX_TRACKED {
            self.bans.retain(|_, until| *until > now_ms);
            if self.bans.len() >= MAX_TRACKED {
                let first = self.bans.iter().min_by_key(|(_, u)| **u).map(|(k, _)| *k);
                if let Some(k) = first {
                    self.bans.remove(&k);
                }
            }
        }
        self.bans.insert(*id, d.ban_until_ms);
        Verdict::Disconnect {
            reason: d.reason,
            ban_until_ms: Some(d.ban_until_ms),
        }
    }

    /// Frees at least one budget slot without touching unrelated live penalties: drop every
    /// budget whose score has decayed to zero, and only if none has, evict the one with the
    /// lowest remaining score.
    fn make_budget_room(&mut self, now_ms: u64) {
        self.budgets.retain(|_, b| b.decayed_score(now_ms) > 0);
        if self.budgets.len() >= MAX_TRACKED {
            let lowest = self
                .budgets
                .iter()
                .min_by_key(|(_, b)| b.decayed_score(now_ms))
                .map(|(k, _)| *k);
            if let Some(k) = lowest {
                self.budgets.remove(&k);
            }
        }
    }

    #[cfg(test)]
    fn tracked_budgets(&self) -> usize {
        self.budgets.len()
    }

    pub fn is_banned(&mut self, id: &PeerId, now_ms: u64) -> bool {
        match self.bans.get(id) {
            Some(until) if *until > now_ms => true,
            Some(_) => {
                self.bans.remove(id);
                false
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B512;

    fn id(i: u8) -> PeerId {
        B512::repeat_byte(i)
    }

    #[test]
    fn threshold_disconnects_and_bans_until_expiry() {
        let mut s = Scoreboard::new(PeerLimits::default());
        for _ in 0..9 {
            assert_eq!(
                s.record(1_000, &id(1), Offence::Malformed, false),
                Verdict::Keep
            );
        }
        let v = s.record(1_000, &id(1), Offence::Malformed, false);
        let until = 1_000 + 30 * 60 * 1000;
        assert_eq!(
            v,
            Verdict::Disconnect {
                reason: Offence::Malformed,
                ban_until_ms: Some(until)
            }
        );
        assert!(s.is_banned(&id(1), 1_001) && s.is_banned(&id(1), until - 1));
        assert!(!s.is_banned(&id(1), until));
        assert!(!s.is_banned(&id(2), 1_001));
    }

    #[test]
    fn oversized_is_immediate_and_trusted_is_disconnected_but_not_banned() {
        let mut s = Scoreboard::new(PeerLimits::default());
        assert!(matches!(
            s.record(0, &id(1), Offence::Oversized, false),
            Verdict::Disconnect {
                ban_until_ms: Some(_),
                ..
            }
        ));
        // the same offence from a trusted peer: the same disconnect, no ban
        assert_eq!(
            s.record(0, &id(2), Offence::Oversized, true),
            Verdict::Disconnect {
                reason: Offence::Oversized,
                ban_until_ms: None
            }
        );
        assert!(!s.is_banned(&id(2), 1));
        // and it starts again from zero
        assert_eq!(s.record(0, &id(2), Offence::Malformed, true), Verdict::Keep);
    }

    fn cap() -> u32 {
        u32::try_from(MAX_TRACKED).unwrap_or(u32::MAX)
    }

    fn wide_id(i: u32) -> PeerId {
        let mut b = [0u8; 64];
        b[..4].copy_from_slice(&i.to_be_bytes());
        B512::from(b)
    }

    #[test]
    fn full_cache_does_not_reset_existing_offender() {
        let mut s = Scoreboard::new(PeerLimits::default());
        // the offender: nine malformed messages, one short of the threshold
        let offender = wide_id(u32::MAX);
        for _ in 0..9 {
            assert_eq!(
                s.record(0, &offender, Offence::Malformed, false),
                Verdict::Keep
            );
        }
        // fill the rest of the cache with lighter offenders at the same instant
        for i in 0..(cap() - 1) {
            assert_eq!(
                s.record(0, &wide_id(i), Offence::Malformed, false),
                Verdict::Keep
            );
        }
        assert_eq!(s.tracked_budgets(), MAX_TRACKED);
        // the 8193rd identity arrives: only one light entry is evicted
        assert_eq!(
            s.record(0, &wide_id(cap()), Offence::Malformed, false),
            Verdict::Keep
        );
        assert_eq!(s.tracked_budgets(), MAX_TRACKED);
        // and the offender still reaches the threshold with its tenth offence
        assert!(matches!(
            s.record(0, &offender, Offence::Malformed, false),
            Verdict::Disconnect {
                reason: Offence::Malformed,
                ban_until_ms: Some(_)
            }
        ));
    }

    #[test]
    fn expiry_releases_only_decayed_budgets() {
        let mut s = Scoreboard::new(PeerLimits::default());
        let limits = PeerLimits::default();
        // one malformed offence decays fully after this many ms
        let decay_ms =
            (u64::from(limits.malformed) * 60_000).div_ceil(u64::from(limits.decay_per_min));
        for i in 0..(cap() - 1) {
            s.record(0, &wide_id(i), Offence::Malformed, false);
        }
        // a recent offender that has not decayed
        let recent = wide_id(u32::MAX);
        for _ in 0..9 {
            s.record(decay_ms, &recent, Offence::Malformed, false);
        }
        // a new identity after the old entries decayed: they are released, the recent one stays
        s.record(decay_ms, &wide_id(cap()), Offence::Malformed, false);
        assert_eq!(s.tracked_budgets(), 2);
        assert!(matches!(
            s.record(decay_ms, &recent, Offence::Malformed, false),
            Verdict::Disconnect { .. }
        ));
    }
}
