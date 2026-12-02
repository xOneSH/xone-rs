#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! Polling-filter and subscription queues must cap buffered bytes, not only
//! message count, and must release an overflowed subscriber's buffer at once.

use alloy_primitives::Address;
use serde_json::json;
use tokio::sync::mpsc::error::TryRecvError;
use xone_rpc::{
    outbox::{Outbox, Overflow},
    subscriptions::{Hub, Kind, LogEvent, LogFilter},
};

fn log_event(payload: usize) -> LogEvent {
    LogEvent {
        address: Address::ZERO,
        topics: vec![],
        json: json!({
            "address": "0x0000000000000000000000000000000000000000",
            "topics": [],
            "data": format!("0x{}", "ab".repeat(payload / 2)),
            "blockNumber": "0x1",
            "transactionHash": format!("0x{}", "11".repeat(32)),
            "transactionIndex": "0x0",
            "blockHash": format!("0x{}", "22".repeat(32)),
            "logIndex": "0x0",
        }),
    }
}

/// A hub of default log subscribers, given more large logs than a 64 KiB cap
/// can hold but fewer than the 1,024-message cap, must drop each subscriber
/// and leave its queue disconnected with no residual messages.
#[test]
fn log_queues_are_bounded_by_bytes_and_overflow_releases_the_buffer() {
    let hub = Hub::default();
    let cap_msgs = 1024;
    let cap_bytes = 64 * 1024;
    let n_subs = 8_usize;
    let mut rxs = Vec::new();
    for i in 0..n_subs {
        let (tx, rx) = Outbox::channel(cap_msgs, cap_bytes, Overflow::DrainAndClose);
        hub.subscribe(
            u64::try_from(i).unwrap(),
            Kind::Logs(LogFilter::default()),
            tx,
        );
        rxs.push(rx);
    }
    // ~8 KiB of log data plus the notification envelope; twenty copies exceed
    // 64 KiB per queue while staying well under the message-count cap.
    let ev = log_event(8 * 1024);
    for _ in 0..20 {
        let _ = hub.publish_logs(std::slice::from_ref(&ev), false);
    }
    let mut total = 0_usize;
    for rx in &rxs {
        total += rx.queued_bytes();
        assert!(
            rx.queued_bytes() <= cap_bytes,
            "one queue held {} bytes over the {cap_bytes} cap",
            rx.queued_bytes()
        );
        assert!(
            matches!(rx.try_recv(), Err(TryRecvError::Disconnected)),
            "overflow must drop the subscriber and release buffered messages"
        );
        assert_eq!(rx.queued_bytes(), 0);
    }
    assert!(
        total <= n_subs * cap_bytes,
        "queued {total} bytes over 8 x {cap_bytes} cap"
    );
}
