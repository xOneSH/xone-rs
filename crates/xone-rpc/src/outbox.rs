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
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, PoisonError, Weak,
    },
};
use tokio::sync::{
    mpsc::error::{SendError, TryRecvError, TrySendError},
    Notify,
};

/// Bytes one filter queue or WebSocket / IPC out buffer may hold.
pub const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// Bytes all polling-filter queues of one transport may hold together: without it,
/// [`crate::filters::MAX_FILTERS`] idle filters could each pin up to [`MAX_QUEUE_BYTES`].
pub const MAX_SHARED_BYTES: usize = 16 * MAX_QUEUE_BYTES;

/// A byte budget shared by several queues. A send that would take the shared total past the
/// cap first closes, one at a time until the send fits, the other non-[`Overflow::Refuse`]
/// queues that hold bytes and were last read before the queue sent to (a queue never read
/// ranks below every read one, by creation), least recently read first. When none is left the
/// queue sent to overflows, as its own byte cap does. So queues that are not read are closed
/// before one that is, whatever their sizes, and a queue is never closed on behalf of one that
/// was read less recently.
#[derive(Debug)]
pub struct Budget {
    used: AtomicUsize,
    cap: usize,
    queues: Mutex<Vec<Weak<Inner>>>,
    /// Ticks for [`Inner::read`]: a higher value is a more recent read (or creation).
    clock: AtomicU64,
}

impl Budget {
    pub fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            cap,
            queues: Mutex::default(),
            clock: AtomicU64::new(0),
        })
    }

    fn queues(&self) -> std::sync::MutexGuard<'_, Vec<Weak<Inner>>> {
        self.queues.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Closes the least recently read non-refuse queue that holds bytes and was read
    /// before `me`. No queue lock is held by the caller, so locks are never nested.
    fn evict_staler(&self, me: &Arc<Inner>) -> bool {
        let mine = me.read.load(Ordering::Acquire);
        let qs: Vec<Arc<Inner>> = self.queues().iter().filter_map(Weak::upgrade).collect();
        let victim = qs
            .iter()
            .filter(|i| !Arc::ptr_eq(i, me) && i.overflow != Overflow::Refuse)
            .map(|i| (i.read.load(Ordering::Acquire), i))
            .filter(|(t, i)| *t < mine && queued(i) > 0)
            .min_by_key(|(t, _)| *t);
        match victim {
            Some((_, v)) => {
                v.close();
                true
            }
            None => false,
        }
    }

    /// Bytes held by every queue on this budget.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn take(&self, n: usize) -> bool {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                u.checked_add(n).filter(|t| *t <= self.cap)
            })
            .is_ok()
    }

    fn give(&self, n: usize) {
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                Some(u.saturating_sub(n))
            });
    }
}

/// Set in [`Inner::read`] once the queue has been read.
const READ: u64 = 1 << 63;

/// What happens when a send would exceed the message or byte cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overflow {
    /// Drop every buffered message and close the queue (polling filters).
    DrainAndClose,
    /// Leave buffered messages; refuse the new one (shared WebSocket / IPC outbox).
    Refuse,
    /// Drop the oldest buffered messages until the new one fits; the queue stays open (the
    /// pending-transaction filter: geth keeps its hashes until the poll and never fails it).
    /// A message that cannot fit even alone is dropped. When the shared budget is full it
    /// first closes staler queues, and is closed itself when a more recently read one needs
    /// room, as a [`Overflow::DrainAndClose`] queue.
    DropOldest,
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
    budget: Option<Arc<Budget>>,
    /// [`Budget`] tick of the last read with [`READ`] set, or of creation until the first read;
    /// 0 without a budget. Any queue that was read thus ranks above every unread one.
    read: AtomicU64,
    /// Messages enqueued so far; the n-th one enqueued is the n-th one a FIFO reader takes.
    pushed: AtomicU64,
}

impl Inner {
    fn give(&self, n: usize) {
        if let Some(b) = &self.budget {
            b.give(n);
        }
    }

    /// Drops the buffered messages, returns their bytes to the budget and closes the queue.
    fn close(&self) {
        let mut g = self.q.lock().unwrap_or_else(PoisonError::into_inner);
        if let Q::Open { bytes, big, .. } = &*g {
            self.give(bytes.saturating_add(*big));
        }
        *g = Q::Closed;
        drop(g);
        self.notify.notify_waiters();
    }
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
        Self::channel_in(cap_msgs, cap_bytes, overflow, None)
    }

    /// [`Outbox::channel`] whose bytes also count against the shared `budget`.
    pub fn channel_in(
        cap_msgs: usize,
        cap_bytes: usize,
        overflow: Overflow,
        budget: Option<Arc<Budget>>,
    ) -> (Self, Inbox) {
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
            read: AtomicU64::new(budget.as_ref().map_or(0, |b| b.tick())),
            pushed: AtomicU64::new(0),
            budget,
        });
        if let Some(b) = &inner.budget {
            let mut qs = b.queues();
            qs.retain(|w| w.strong_count() > 0);
            qs.push(Arc::downgrade(&inner));
        }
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
        self.send_now(msg, true).map(|_| ())
    }

    /// Enqueues `msg` under the lock it holds: its sequence number (1 for the first message).
    fn pushed(&self) -> u64 {
        self.inner.pushed.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn send_now(&self, msg: String, evict: bool) -> Result<u64, TrySendError<String>> {
        let mut g = self.inner.q.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *g {
            Q::Closed => Err(TrySendError::Closed(msg)),
            Q::Open { msgs, bytes, big } => {
                let n = msg.len();
                if self.inner.overflow == Overflow::DropOldest {
                    loop {
                        let local = msgs.len() < self.inner.cap_msgs
                            && bytes
                                .checked_add(n)
                                .is_some_and(|t| t <= self.inner.cap_bytes);
                        let fits = local && self.inner.budget.as_ref().is_none_or(|b| b.take(n));
                        if fits {
                            *bytes += n;
                            msgs.push_back(msg);
                            let seq = self.pushed();
                            drop(g);
                            self.inner.notify.notify_waiters();
                            return Ok(seq);
                        }
                        // the budget, not this queue, is full: close staler queues first, as a
                        // drain-and-close send does, so unread filters cannot starve a read one
                        if local && evict {
                            if let Some(b) = &self.inner.budget {
                                drop(g);
                                let evicted = b.evict_staler(&self.inner);
                                return self.send_now(msg, evicted);
                            }
                        }
                        let Some(old) = msgs.pop_front() else {
                            return Ok(self.inner.pushed.load(Ordering::Acquire));
                        };
                        *bytes = bytes.saturating_sub(old.len());
                        self.inner.give(old.len());
                    }
                }
                // a shared outbox admits one oversize message into an empty queue: refusing it
                // would leave its sender waiting forever, as no amount of draining makes room
                // for it. It is counted apart, so messages behind it wait under the normal cap
                // instead of being refused for its size; the memory held stays the byte cap
                // plus that one message
                let oversize =
                    matches!(self.inner.overflow, Overflow::Refuse) && n > self.inner.cap_bytes;
                let local = if oversize {
                    *big == 0 && msgs.is_empty()
                } else {
                    msgs.len() < self.inner.cap_msgs
                        && bytes
                            .checked_add(n)
                            .is_some_and(|t| t <= self.inner.cap_bytes)
                };
                let fits = local && self.inner.budget.as_ref().is_none_or(|b| b.take(n));
                if local && !fits && evict && self.inner.overflow == Overflow::DrainAndClose {
                    if let Some(b) = &self.inner.budget {
                        drop(g);
                        // retry after each eviction until it fits; each one closes a queue, so
                        // the depth is bounded by the queue count. With none left, overflow.
                        let evicted = b.evict_staler(&self.inner);
                        return self.send_now(msg, evicted);
                    }
                }
                if fits {
                    if oversize {
                        *big = n;
                    } else {
                        *bytes += n;
                    }
                    msgs.push_back(msg);
                    let seq = self.pushed();
                    drop(g);
                    self.inner.notify.notify_waiters();
                    return Ok(seq);
                }
                match self.inner.overflow {
                    Overflow::DrainAndClose => {
                        self.inner.give(bytes.saturating_add(*big));
                        *g = Q::Closed;
                        drop(g);
                        self.inner.notify.notify_waiters();
                        Err(TrySendError::Full(msg))
                    }
                    Overflow::Refuse | Overflow::DropOldest => Err(TrySendError::Full(msg)),
                }
            }
        }
    }

    /// Enqueue `msg`, waiting for room when the policy is [`Overflow::Refuse`].
    /// A closed queue, or a [`Overflow::DrainAndClose`] overflow, fails at once.
    pub async fn send(&self, msg: String) -> Result<(), SendError<String>> {
        self.send_seq(msg).await.map(|_| ())
    }

    /// [`Outbox::send`], returning the message's sequence number: a FIFO reader that counts
    /// the messages it has written knows this one is out once its count reaches the number.
    pub async fn send_seq(&self, msg: String) -> Result<u64, SendError<String>> {
        let mut msg = msg;
        loop {
            let notified = self.inner.notify.notified();
            match self.send_now(msg, true) {
                Ok(seq) => return Ok(seq),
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

    /// The message and byte caps of the queue.
    pub fn caps(&self) -> (usize, usize) {
        (self.inner.cap_msgs, self.inner.cap_bytes)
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
        if let Some(b) = &self.inner.budget {
            self.inner.read.store(b.tick() | READ, Ordering::Release);
        }
        let mut g = self.inner.q.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *g {
            Q::Closed => Err(TryRecvError::Disconnected),
            Q::Open { msgs, bytes, big } => match msgs.pop_front() {
                Some(m) => {
                    self.inner.give(m.len());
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
        self.inner.close();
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
    fn a_full_shared_budget_closes_unread_queues_not_the_read_one() {
        let b = Budget::new(100);
        let open = |b: &Arc<Budget>| {
            Outbox::channel_in(1024, 100, Overflow::DrainAndClose, Some(Arc::clone(b)))
        };
        // ten unread queues of 10 bytes fill the budget; a read queue needs 15: two are closed
        let idle: Vec<_> = (0..10).map(|_| open(&b)).collect();
        for (tx, _) in &idle {
            assert_eq!(fill(tx, 1, 10), 1);
        }
        let (polled, polled_rx) = open(&b);
        assert!(matches!(polled_rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(polled.try_send("y".repeat(15)).is_ok());
        assert_eq!(polled_rx.try_recv().unwrap(), "y".repeat(15));
        let closed = idle
            .iter()
            .filter(|(_, rx)| matches!(rx.try_recv(), Err(TryRecvError::Disconnected)))
            .count();
        assert_eq!(closed, 2);
        drop(idle);
        assert_eq!(b.used(), 0);

        // a read queue holding the most bytes is not closed for a send to an unread queue
        assert_eq!(fill(&polled, 3, 10), 3);
        let _ = polled_rx.try_recv();
        let unread: Vec<_> = (0..9).map(|_| open(&b)).collect();
        for (tx, _) in &unread {
            assert_eq!(fill(tx, 1, 7), 1);
        }
        assert_eq!(b.used(), 83);
        assert_eq!(fill(&unread[0].0, 1, 20), 0);
        assert!(matches!(
            unread[0].1.try_recv(),
            Err(TryRecvError::Disconnected)
        ));
        assert_eq!(polled_rx.try_recv().unwrap(), "x".repeat(10));
    }

    #[test]
    fn a_read_drop_oldest_queue_evicts_unread_queues_on_a_full_budget() {
        let b = Budget::new(100);
        let open = |o| Outbox::channel_in(1024, 100, o, Some(Arc::clone(&b)));
        let idle: Vec<_> = (0..10).map(|_| open(Overflow::DropOldest)).collect();
        for (tx, _) in &idle {
            assert_eq!(fill(tx, 1, 10), 1);
        }
        let (polled, polled_rx) = open(Overflow::DropOldest);
        assert!(matches!(polled_rx.try_recv(), Err(TryRecvError::Empty)));
        for i in 0..3 {
            assert!(polled.try_send(format!("{i}").repeat(10)).is_ok());
            assert_eq!(polled_rx.try_recv().unwrap(), format!("{i}").repeat(10));
        }
        let closed = idle
            .iter()
            .filter(|(_, rx)| matches!(rx.try_recv(), Err(TryRecvError::Disconnected)))
            .count();
        assert_eq!(closed, 1);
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
