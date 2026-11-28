//! #2862: a status line while the head does not move. geth logs its peer count every 10 s; a
//! node that only logs on import is silent through a network fault.

use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};

use super::stats::NodeStats;

/// How often the task looks at the head.
pub const TICK: Duration = Duration::from_secs(30);
/// The least time between two warnings of one stall.
const REPEAT_SECS: u64 = 60;

/// The head age above which a following node is stalled: 60 s, or 10 block periods when longer.
pub fn limit_secs(period_secs: u64) -> u64 {
    period_secs.saturating_mul(10).max(60)
}

/// What one tick writes.
#[derive(Debug, PartialEq, Eq)]
pub enum Say {
    Nothing,
    /// The head is `age` seconds old.
    Warn {
        age: u64,
    },
    /// The head moves again after a stall that started `stalled_for` seconds ago.
    Recovered {
        stalled_for: u64,
    },
}

/// The task's memory between ticks.
#[derive(Debug, Default)]
pub struct Watch {
    /// Unix seconds of the first warning of the current stall.
    since: Option<u64>,
    /// Unix seconds of the last warning.
    last_warn: u64,
    /// The head number at the last warning.
    head: u64,
}

impl Watch {
    /// One tick: `now` and `head_ts` in Unix seconds. A node still in its initial sync says
    /// nothing; its download logs its own progress.
    pub fn tick(
        &mut self,
        now: u64,
        head: u64,
        head_ts: u64,
        initial_sync_done: bool,
        limit: u64,
    ) -> Say {
        if !initial_sync_done {
            *self = Self::default();
            return Say::Nothing;
        }
        let age = now.saturating_sub(head_ts);
        if age > limit {
            if self.since.is_some()
                && head == self.head
                && now.saturating_sub(self.last_warn) < REPEAT_SECS
            {
                return Say::Nothing;
            }
            self.since.get_or_insert(now);
            self.last_warn = now;
            self.head = head;
            return Say::Warn { age };
        }
        match self.since.take() {
            Some(since) => {
                *self = Self::default();
                Say::Recovered {
                    stalled_for: now.saturating_sub(since),
                }
            }
            None => Say::Nothing,
        }
    }
}

/// Seconds since `at` (Unix seconds), or `never` for 0.
fn ago(now: u64, at: u64) -> String {
    if at == 0 {
        "never".into()
    } else {
        format!("{} s ago", now.saturating_sub(at))
    }
}

/// Runs for the node's lifetime.
pub async fn run(stats: Arc<NodeStats>, period_secs: u64) {
    let limit = limit_secs(period_secs);
    let mut w = Watch::default();
    let mut t = tokio::time::interval(TICK);
    loop {
        t.tick().await;
        let (head, head_ts) = {
            let g = stats.core.hist.read();
            let h = &g.tip().header;
            (h.number, h.timestamp)
        };
        let now = super::core::now();
        match w.tick(now, head, head_ts, stats.initial_sync_done(), limit) {
            Say::Nothing => {}
            Say::Warn { age } => {
                let peers = stats.peers.snapshot();
                let snap = peers.iter().filter(|p| p.snap_version > 0).count();
                let eth = peers.iter().filter(|p| p.eth_version > 0).count();
                let last = ago(now, stats.progress.last_peer_block.load(Relaxed));
                tracing::warn!(
                    target: "chain",
                    "head {head} is {age} s old; peers {} (snap {snap}, eth {eth}); last block from a peer {last}",
                    peers.len()
                );
            }
            Say::Recovered { stalled_for } => {
                tracing::info!(target: "chain", "head moving again after {stalled_for} s (head {head})");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: u64 = 60;

    #[test]
    fn the_limit_is_60_s_or_ten_periods() {
        assert_eq!(limit_secs(2), 60);
        assert_eq!(limit_secs(12), 120);
        assert_eq!(limit_secs(0), 60);
    }

    #[test]
    fn a_fresh_head_says_nothing() {
        let mut w = Watch::default();
        assert_eq!(w.tick(1_000, 5, 998, true, L), Say::Nothing);
    }

    #[test]
    fn the_initial_sync_says_nothing() {
        let mut w = Watch::default();
        assert_eq!(w.tick(10_000, 5, 1, false, L), Say::Nothing);
    }

    #[test]
    fn a_stall_warns_then_repeats_each_60_s_then_recovers() {
        let mut w = Watch::default();
        assert_eq!(w.tick(1_000, 5, 900, true, L), Say::Warn { age: 100 });
        assert_eq!(w.tick(1_030, 5, 900, true, L), Say::Nothing, "rate limit");
        assert_eq!(w.tick(1_060, 5, 900, true, L), Say::Warn { age: 160 });
        assert_eq!(
            w.tick(1_090, 6, 1_089, true, L),
            Say::Recovered { stalled_for: 90 }
        );
        assert_eq!(w.tick(1_120, 7, 1_119, true, L), Say::Nothing);
    }

    #[test]
    fn a_new_stall_after_a_recovery_warns_at_once() {
        let mut w = Watch::default();
        let _ = w.tick(1_000, 5, 900, true, L);
        let _ = w.tick(1_010, 6, 1_009, true, L);
        assert_eq!(w.tick(1_100, 6, 1_009, true, L), Say::Warn { age: 91 });
    }

    #[test]
    fn the_last_peer_block_reads_never_before_the_first() {
        assert_eq!(ago(100, 0), "never");
        assert_eq!(ago(100, 40), "60 s ago");
    }
}
