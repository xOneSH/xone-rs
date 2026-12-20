#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! Property (P8, outbox family): for any sequence of sends, receives and receiver drops on
//! byte-bounded queues sharing one budget, the bytes held stay within the configured caps, the
//! shared budget equals what the queues hold, and a connection outbox never refuses a reply into
//! an empty queue (a refused reply would leave its sender waiting forever).
//!
//! The queues run under all three overflow policies (refuse, drain-and-close, drop-oldest), so the
//! per-queue byte cap is checked on each path.
//!
//! Covers three earlier fixes: queues capped by bytes, a reply larger than the outbox never
//! blocking forever, and a shared budget for all polling filters.

use proptest::prelude::*;
use tokio::sync::mpsc::error::TrySendError;
use xone_rpc::outbox::{Budget, Inbox, Outbox, Overflow};

#[derive(Debug, Clone)]
enum Op {
    Send(usize, usize),
    Recv(usize),
    DropInbox(usize),
}

const QUEUES: usize = 4;

fn op(max_len: usize) -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0..QUEUES, 0..=max_len).prop_map(|(q, n)| Op::Send(q, n)),
        3 => (0..QUEUES).prop_map(Op::Recv),
        1 => (0..QUEUES).prop_map(Op::DropInbox),
    ]
}

struct Lane {
    tx: Outbox,
    rx: Option<Inbox>,
    /// Model: messages the receiver can still read.
    msgs: usize,
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn queues_stay_within_their_caps(
        cap_msgs in 1usize..8,
        cap_bytes in 1usize..64,
        policy in 0u8..3,
        shared in prop::option::of(1usize..160),
        ops in prop::collection::vec(op(160), 1..80),
    ) {
        let refuse = policy == 0;
        // DropOldest evicts and may close queues, so its message count is only an upper bound
        let drop_oldest = policy == 2;
        let overflow = match policy {
            0 => Overflow::Refuse,
            1 => Overflow::DrainAndClose,
            _ => Overflow::DropOldest,
        };
        let budget = shared.map(Budget::new);
        let mut lanes: Vec<Lane> = (0..QUEUES)
            .map(|_| {
                let (tx, rx) = Outbox::channel_in(cap_msgs, cap_bytes, overflow, budget.clone());
                Lane { tx, rx: Some(rx), msgs: 0 }
            })
            .collect();
        for op in ops {
            match op {
                Op::Send(q, n) => {
                    let room = budget.as_ref().is_none_or(|b| b.used() + n <= shared.unwrap_or(0));
                    let l = &mut lanes[q];
                    let empty = l.rx.is_some() && l.msgs == 0;
                    let r = l.tx.try_send("x".repeat(n));
                    match &r {
                        Ok(()) => l.msgs += 1,
                        Err(TrySendError::Full(_)) if !refuse => l.msgs = 0,
                        Err(TrySendError::Closed(_)) if drop_oldest => l.msgs = 0,
                        Err(_) => {}
                    }
                    // A reply larger than the outbox: a connection outbox admits any one reply into an empty queue
                    if refuse && empty && room {
                        prop_assert!(r.is_ok(), "reply of {} bytes refused by an empty outbox", n);
                    }
                }
                Op::Recv(q) => {
                    let l = &mut lanes[q];
                    if let Some(rx) = &l.rx {
                        if rx.try_recv().is_ok() {
                            l.msgs -= 1;
                        }
                    }
                }
                Op::DropInbox(q) => {
                    lanes[q].rx = None;
                    lanes[q].msgs = 0;
                }
            }
            let mut held = 0;
            for l in &lanes {
                let b = l.tx.queued_bytes();
                held += b;
                // Bytes are capped; only an outbox may hold one reply past the cap
                let slack = if refuse && l.msgs > 0 { 160 } else { 0 };
                prop_assert!(b <= cap_bytes + slack, "{} bytes held, cap {}", b, cap_bytes);
                prop_assert!(drop_oldest || l.msgs <= cap_msgs, "{} msgs, cap {}", l.msgs, cap_msgs);
            }
            // The shared budget is what the queues hold, and never past its cap
            if let (Some(b), Some(cap)) = (&budget, shared) {
                prop_assert!(held <= cap, "{} bytes held under a shared cap of {}", held, cap);
                prop_assert_eq!(b.used(), held);
            }
        }
    }
}
