#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Invariant ledger rows for the ADR-007 limits primitives, as properties over random operation
//! sequences (the Kani harnesses in `src/limits` cover the single-step cases).

use proptest::prelude::*;
use std::collections::VecDeque;
use xone_primitives::limits::{
    BoundedQueue, Offence, Overflow, PeerBudget, PeerLimits, Push, TokenBucket,
};

proptest! {
    // Rate bound: tokens granted up to time T never exceed burst + per_sec * (max clock - start),
    // for any clock (it may go backwards) and any costs.
    #[test]
    fn bucket_never_grants_more_than_burst_plus_rate(
        burst in 0u64..2_000,
        per_sec in 0u64..500,
        ops in prop::collection::vec((0u64..5_000, 0u64..3_000), 1..64),
    ) {
        let start = 1_000u64;
        let mut b = TokenBucket::new(burst, per_sec, start);
        let (mut granted, mut maxt) = (0u128, start);
        for (t, cost) in ops {
            let now = start + t;
            maxt = maxt.max(now);
            if b.try_take(now, cost) {
                granted += u128::from(cost);
            }
            let allowed = u128::from(burst) + u128::from(per_sec) * u128::from(maxt - start) / 1000;
            prop_assert!(granted <= allowed, "granted {granted} > allowed {allowed}");
        }
    }

    // Queue model: FIFO order, len <= cap, `dropped` counts exactly the overflow pushes.
    #[test]
    fn queue_matches_fifo_model(
        cap in 0usize..6,
        pol in 0u8..4,
        ops in prop::collection::vec(prop::option::of(0u32..1000), 0..80),
    ) {
        let policy = [Overflow::DropOldest, Overflow::Reject, Overflow::DisconnectPeer, Overflow::Backpressure][usize::from(pol)];
        let capn = cap.max(1);
        let mut q = BoundedQueue::new(cap, policy);
        let (mut m, mut dropped) = (VecDeque::new(), 0u64);
        for op in ops {
            match op {
                Some(x) => {
                    let r = q.push(x);
                    if m.len() < capn {
                        m.push_back(x);
                        prop_assert_eq!(r, Push::Accepted);
                    } else {
                        dropped += 1;
                        match policy {
                            Overflow::DropOldest => {
                                prop_assert_eq!(r, Push::Evicted(m.pop_front().unwrap()));
                                m.push_back(x);
                            }
                            Overflow::Reject => prop_assert_eq!(r, Push::Rejected(x)),
                            Overflow::DisconnectPeer => prop_assert_eq!(r, Push::Disconnect(x)),
                            Overflow::Backpressure => prop_assert_eq!(r, Push::Full(x)),
                        }
                    }
                }
                None => prop_assert_eq!(q.pop(), m.pop_front()),
            }
            prop_assert!(q.len() <= capn);
            prop_assert_eq!(q.len(), m.len());
            prop_assert_eq!(q.dropped(), dropped);
        }
    }

    // `decayed_score` is non-increasing in time, and a budget whose decayed score is zero gives
    // the same verdict as a fresh one (so the peer manager may forget it).
    #[test]
    fn peer_budget_decay_monotone_and_forgettable(
        offences in prop::collection::vec((0u64..120_000, 0u8..5), 0..20),
        t1 in 0u64..600_000,
        dt in 0u64..600_000,
        next in 0u8..5,
    ) {
        let off = [Offence::Malformed, Offence::Invalid, Offence::Oversized, Offence::RateExceeded, Offence::Useless];
        let lim = PeerLimits::default();
        let mut b = PeerBudget::new(lim, 0);
        let mut now = 0;
        for (d, o) in offences {
            now += d;
            if let Some(dc) = b.record(now, off[usize::from(o)]) {
                prop_assert!(dc.ban_until_ms >= now);
            }
        }
        let a = now + t1;
        prop_assert!(b.decayed_score(a + dt) <= b.decayed_score(a));
        let later = a + dt;
        if b.decayed_score(later) == 0 {
            let mut fresh = PeerBudget::new(lim, later);
            let mut old = b.clone();
            prop_assert_eq!(old.record(later, off[usize::from(next)]), fresh.record(later, off[usize::from(next)]));
        }
    }
}
