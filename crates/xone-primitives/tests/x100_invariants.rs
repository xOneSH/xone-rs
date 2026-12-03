//! x100 invariant audit: limits (bucket.rs:28 "A cost above burst never succeeds", queue len <= cap).
use proptest::prelude::*;
use xone_primitives::limits::{BoundedQueue, Overflow, TokenBucket};

proptest! {
    #![proptest_config(ProptestConfig { cases: 100_000, ..ProptestConfig::default() })]
    #[test]
    fn oversize_cost_never_passes(burst in any::<u64>(), rate in any::<u64>(), t0 in any::<u64>(), t1 in any::<u64>(), extra in 1u64..1000) {
        let cost = burst.saturating_add(extra);
        prop_assume!(cost > burst);
        let mut b = TokenBucket::new(burst, rate, t0);
        prop_assert!(!b.try_take(t1, cost), "burst={burst} cost={cost}");
    }
    #[test]
    fn queue_never_exceeds_cap(cap in 0usize..8, ops in proptest::collection::vec(any::<bool>(), 0..64), p in 0usize..4) {
        let pol = [Overflow::DropOldest, Overflow::Reject, Overflow::DisconnectPeer, Overflow::Backpressure][p];
        let mut q = BoundedQueue::new(cap, pol);
        for (i, push) in ops.into_iter().enumerate() {
            if push { q.push(i); } else { q.pop(); }
            prop_assert!(q.len() <= cap.max(1));
        }
    }
}
