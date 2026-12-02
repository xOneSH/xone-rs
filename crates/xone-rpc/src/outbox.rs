//! Queues bounded by message count and by bytes.
//!
//! Tokio `mpsc` only counts messages. A polling filter or a WebSocket that never
//! reads can therefore pin an arbitrary amount of memory: one large log, copied
//! once per subscriber. [`Outbox`] also caps the sum of queued UTF-8 bytes.
//!
//! [`Overflow::DrainAndClose`] is for a 1:1 polling-filter queue: on overflow the
//! buffered messages are dropped at once and the receiver sees `Disconnected`.
//! [`Overflow::Refuse`] is for a shared connection outbox: the new message is
//! refused, the queued messages stay for the client to read, and further sends
//! wait (async) or fail (`try_send`) until there is room. A single message larger
//! than the byte cap is admitted into an empty queue, so a reply up to the server's
//! response limit is delivered instead of waiting for room that can never appear.
//! That one message is counted apart from the byte cap: messages behind it are
//! admitted under the normal cap, a second oversize message waits until the first
//! is taken, and the queue holds at most the byte cap plus one message.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, PoisonError,
    },
};
use tokio::sync::{
    mpsc::error::{SendError, TryRecvError, TrySendError},
    Notify,
};

/// Bytes one filter queue or WebSocket / IPC out buffer may hold.
pub const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// What happens when a send would exceed the message or byte cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overflow {
    /// Drop every buffered message and close the queue (polling filters).
    DrainAndClose,
    /// Leave buffered messages; refuse the new one (shared WebSocket / IPC outbox).
    Refuse,
}

/// The sending side of a byte-bounded queue. Cheap to clone; the last sender
/// to drop lets the receiver drain remaining messages and then disconnect.
pub struct Outbox {
    inner: Arc<Inner>,
}

/// The receiving side of a byte-bounded queue. One consumer.
pub struct Inbox {
    inner: Arc<Inner>,
}

struct Inner {
    q: Mutex<Q>,
    notify: Notify,
    cap_msgs: usize,
    cap_bytes: usize,
    overflow: Overflow,
    txs: AtomicUsize,
}

enum Q {
    Open {
        msgs: VecDeque<String>,
        /// Bytes of the queued messages within the cap (the oversize one excluded).
        bytes: usize,
        /// Bytes of the one queued message larger than the cap, or 0.
        big: usize,
    },
    Closed,
}

impl Outbox {
    /// A queue that holds at most `cap_msgs` messages and `cap_bytes` bytes.
    pub fn channel(cap_msgs: usize, cap_bytes: usize, overflow: Overflow) -> (Self, Inbox) {
        let inner = Arc::new(Inner {
            q: Mutex::new(Q::Open {
                msgs: VecDeque::new(),
                bytes: 0,
                big: 0,
            }),
            notify: Notify::new(),
            cap_msgs: cap_msgs.max(1),
            cap_bytes: cap_bytes.max(1),
            overflow,
            txs: AtomicUsize::new(1),
        });
        (
            Self {
                inner: Arc::clone(&inner),
            },
            Inbox { inner },
        )
    }

    /// Enqueue `msg`, or fail without waiting. On [`Overflow::DrainAndClose`] a
    /// full queue is emptied and closed so the receiver cannot read leftovers.
    pub fn try_send(&self, msg: String) -> Result<(), TrySendError<String>> {
        let mut g = self.inner.q.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *g {
            Q::Closed => Err(TrySendError::Closed(msg)),
            Q::Open { msgs, bytes, big } => {
                let n = msg.len();
                // a shared outbox admits one oversize message into an empty queue: refusing it
                // would leave its sender waiting forever, as no amount of draining makes room
                // for it. It is counted apart, so messages behind it wait under the normal cap
                // instead of being refused for its size; the memory held stays the byte cap
                // plus that one message
                let oversize =
                    matches!(self.inner.overflow, Overflow::Refuse) && n > self.inner.cap_bytes;
                let fits = if oversize {
                    *big == 0 && msgs.is_empty()
                } else {
                    msgs.len() < self.inner.cap_msgs
                        && bytes
                            .checked_add(n)
                            .is_some_and(|t| t <= self.inner.cap_bytes)
                };
                if fits {
                    if oversize {
                        *big = n;
                    } else {
                        *bytes += n;
                    }
                    msgs.push_back(msg);
                    drop(g);
                    self.inner.notify.notify_waiters();
                    return Ok(());
                }
                match self.inner.overflow {
                    Overflow::DrainAndClose => {
                        *g = Q::Closed;
                        drop(g);
                        self.inner.notify.notify_waiters();
                        Err(TrySendError::Full(msg))
                    }
                    Overflow::Refuse => Err(TrySendError::Full(msg)),
                }
            }
        }
    }

    /// Enqueue `msg`, waiting for room when the policy is [`Overflow::Refuse`].
    /// A closed queue, or a [`Overflow::DrainAndClose`] overflow, fails at once.
    pub async fn send(&self, msg: String) -> Result<(), SendError<String>> {
        let mut msg = msg;
        loop {
            let notified = self.inner.notify.notified();
            match self.try_send(msg) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Closed(m)) => return Err(SendError(m)),
                Err(TrySendError::Full(m)) => {
                    if matches!(self.inner.overflow, Overflow::DrainAndClose) {
                        return Err(SendError(m));
                    }
                    msg = m;
                    notified.await;
                }
            }
        }
    }

    /// Bytes currently held, or 0 when the queue is closed.
    pub fn queued_bytes(&self) -> usize {
        queued(&self.inner)
    }
}

impl Clone for Outbox {
    fn clone(&self) -> Self {
        self.inner.txs.fetch_add(1, Ordering::AcqRel);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        if self.inner.txs.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.notify.notify_waiters();
        }
    }
}

fn queued(inner: &Inner) -> usize {
    match &*inner.q.lock().unwrap_or_else(PoisonError::into_inner) {
        Q::Open { bytes, big, .. } => bytes.saturating_add(*big),
        Q::Closed => 0,
    }
}

impl Inbox {
    pub fn try_recv(&self) -> Result<String, TryRecvError> {
        let mut g = self.inner.q.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *g {
            Q::Closed => Err(TryRecvError::Disconnected),
            Q::Open { msgs, bytes, big } => match msgs.pop_front() {
                Some(m) => {
                    if m.len() > self.inner.cap_bytes && *big == m.len() {
                        *big = 0;
                    } else {
                        *bytes = bytes.saturating_sub(m.len());
                    }
                    drop(g);
                    self.inner.notify.notify_waiters();
                    Ok(m)
                }
                None if self.inner.txs.load(Ordering::Acquire) == 0 => {
                    *g = Q::Closed;
                    Err(TryRecvError::Disconnected)
                }
                None => Err(TryRecvError::Empty),
            },
        }
    }

    pub async fn recv(&self) -> Option<String> {
        loop {
            let notified = self.inner.notify.notified();
            match self.try_recv() {
                Ok(m) => return Some(m),
                Err(TryRecvError::Disconnected) => return None,
                Err(TryRecvError::Empty) => notified.await,
            }
        }
    }

    /// Bytes currently held, or 0 when the queue is closed.
    pub fn queued_bytes(&self) -> usize {
        queued(&self.inner)
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        *self.inner.q.lock().unwrap_or_else(PoisonError::into_inner) = Q::Closed;
        self.inner.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn fill(tx: &Outbox, n: usize, len: usize) -> usize {
        let mut ok = 0;
        for _ in 0..n {
            match tx.try_send("x".repeat(len)) {
                Ok(()) => ok += 1,
                Err(_) => break,
            }
        }
        ok
    }

    #[test]
    fn drain_and_close_releases_the_buffer_on_a_byte_cap() {
        let cap = 64;
        let (tx, rx) = Outbox::channel(1024, cap, Overflow::DrainAndClose);
        assert_eq!(fill(&tx, 10, 20), 3); // 3*20 = 60, the fourth (80) overflows
        assert_eq!(
            tx.try_send("y".repeat(20)).unwrap_err().into_inner().len(),
            20
        );
        assert_eq!(rx.queued_bytes(), 0);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
    }

    #[test]
    fn refuse_keeps_queued_messages_when_the_cap_is_hit() {
        let cap = 64;
        let (tx, rx) = Outbox::channel(1024, cap, Overflow::Refuse);
        assert_eq!(fill(&tx, 10, 20), 3);
        assert!(tx.try_send("y".repeat(20)).is_err());
        assert_eq!(rx.queued_bytes(), 60);
        assert_eq!(rx.try_recv().unwrap().len(), 20);
        assert_eq!(rx.queued_bytes(), 40);
        assert!(tx.try_send("z".repeat(20)).is_ok());
        assert_eq!(rx.queued_bytes(), 60);
    }

    #[test]
    fn a_message_larger_than_the_cap_overflows_an_empty_polling_queue() {
        let (tx, rx) = Outbox::channel(8, 16, Overflow::DrainAndClose);
        assert!(tx.try_send("x".repeat(17)).is_err());
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
    }

    #[test]
    fn refuse_admits_one_oversize_message_into_an_empty_queue_only() {
        let (tx, rx) = Outbox::channel(8, 16, Overflow::Refuse);
        // behind a queued message the oversize one is refused, the queue keeps what it had
        tx.try_send("a".into()).unwrap();
        assert!(matches!(
            tx.try_send("x".repeat(17)),
            Err(TrySendError::Full(_))
        ));
        assert_eq!(rx.try_recv().unwrap(), "a");
        // into the empty queue it is admitted, over the cap
        tx.try_send("x".repeat(40)).unwrap();
        assert_eq!(rx.queued_bytes(), 40);
        // small messages are admitted behind it under the normal cap; a second oversize is not
        tx.try_send("b".into()).unwrap();
        assert!(matches!(
            tx.try_send("y".repeat(40)),
            Err(TrySendError::Full(_))
        ));
        assert_eq!(rx.queued_bytes(), 41);
        assert_eq!(rx.try_recv().unwrap().len(), 40);
        assert_eq!(rx.queued_bytes(), 1);
        assert_eq!(rx.try_recv().unwrap(), "b");
        assert_eq!(rx.queued_bytes(), 0);
        tx.try_send("y".repeat(40)).unwrap();
    }

    #[test]
    fn messages_behind_an_oversize_one_fill_the_normal_cap_then_are_refused() {
        let (tx, rx) = Outbox::channel(1024, 64, Overflow::Refuse);
        tx.try_send("x".repeat(1000)).unwrap();
        // notifications behind it use the whole byte cap, not the oversize message's room
        assert_eq!(fill(&tx, 10, 20), 3);
        assert!(matches!(
            tx.try_send("z".repeat(20)),
            Err(TrySendError::Full(_))
        ));
        assert_eq!(rx.queued_bytes(), 1060);
        // the oversize one is taken: the cap-bounded messages stay, still at the cap
        assert_eq!(rx.try_recv().unwrap().len(), 1000);
        assert_eq!(rx.queued_bytes(), 60);
        assert!(tx.try_send("z".repeat(20)).is_err());
        assert_eq!(rx.try_recv().unwrap().len(), 20);
        assert!(tx.try_send("z".repeat(20)).is_ok());
    }

    #[tokio::test]
    async fn send_of_an_oversize_message_completes_once_the_queue_drains() {
        use std::time::Duration;
        let (tx, rx) = Outbox::channel(8, 16, Overflow::Refuse);
        tx.try_send("a".repeat(500)).unwrap();
        let tx2 = tx.clone();
        let big = tokio::spawn(async move { tx2.send("x".repeat(1000)).await });
        tokio::task::yield_now().await;
        assert_eq!(rx.recv().await.unwrap().len(), 500);
        let sent = tokio::time::timeout(Duration::from_secs(5), big)
            .await
            .expect("an oversize send waits only for the queue to drain");
        assert!(sent.unwrap().is_ok());
        assert_eq!(rx.recv().await.unwrap().len(), 1000);
    }

    #[tokio::test]
    async fn an_oversize_send_fails_when_the_receiver_goes_away() {
        use std::time::Duration;
        let (tx, rx) = Outbox::channel(8, 16, Overflow::Refuse);
        tx.try_send("x".repeat(40)).unwrap();
        let tx2 = tx.clone();
        let next = tokio::spawn(async move { tx2.send("y".repeat(40)).await });
        tokio::task::yield_now().await;
        drop(rx);
        let sent = tokio::time::timeout(Duration::from_secs(5), next)
            .await
            .expect("a waiting send ends when the connection closes");
        assert!(sent.unwrap().is_err());
    }

    #[test]
    fn last_sender_drop_lets_the_receiver_drain_then_disconnect() {
        let (tx, rx) = Outbox::channel(8, 1024, Overflow::Refuse);
        tx.try_send("a".into()).unwrap();
        drop(tx);
        assert_eq!(rx.try_recv().unwrap(), "a");
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
    }

    #[test]
    fn dropping_the_inbox_closes_senders_and_releases_the_buffer() {
        let (tx, rx) = Outbox::channel(8, 1024, Overflow::Refuse);
        tx.try_send("a".into()).unwrap();
        assert_eq!(tx.queued_bytes(), 1);
        drop(rx);
        assert_eq!(tx.queued_bytes(), 0);
        assert!(matches!(
            tx.try_send("b".into()),
            Err(TrySendError::Closed(_))
        ));
    }
}
