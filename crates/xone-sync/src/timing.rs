//! Per-stage sync timers: where an import spends its time, counted where each stage runs,
//! so the `imported N blocks` log line, the metrics and `xone bench sync` read the same numbers
//! without strace. Process-wide counters, as `xone_db::mdbx::commit_stats`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A timed stage of the block import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Execution and the state root of a block (the import thread).
    Exec,
    /// The import thread waiting for the previous block's commit to publish.
    Wait,
    /// The store commit of a block: journal, segment frames, MDBX rows and commit (the commit thread).
    Commit,
    /// History, head publication and checkpoint after the commit (the node).
    History,
    /// Pruning and freezing after a run of blocks (the node, once per run).
    Prune,
}

impl Stage {
    /// Every stage, in [`Splits::ns`] order.
    pub const ALL: [Stage; 5] = [
        Stage::Exec,
        Stage::Wait,
        Stage::Commit,
        Stage::History,
        Stage::Prune,
    ];

    /// The stage's slot in [`Splits::ns`].
    pub fn index(self) -> usize {
        match self {
            Stage::Exec => 0,
            Stage::Wait => 1,
            Stage::Commit => 2,
            Stage::History => 3,
            Stage::Prune => 4,
        }
    }

    /// The stage's name in the log line and the metrics label.
    pub fn name(self) -> &'static str {
        match self {
            Stage::Exec => "exec",
            Stage::Wait => "wait",
            Stage::Commit => "commit",
            Stage::History => "history",
            Stage::Prune => "prune",
        }
    }
}

static NANOS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
static BLOCKS: AtomicU64 = AtomicU64::new(0);
static GAS: AtomicU64 = AtomicU64::new(0);
/// Nanoseconds of the newest block commit not yet taken by [`take_last_commit`].
static LAST_COMMIT: AtomicU64 = AtomicU64::new(0);

/// Add `d` to `stage`.
pub fn add(stage: Stage, d: Duration) {
    let n = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    NANOS[stage.index()].fetch_add(n, Ordering::Relaxed);
}

/// Run `f` and add its time to `stage`.
pub fn time<T>(stage: Stage, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let r = f();
    add(stage, t.elapsed());
    r
}

/// Count one committed block of `gas`.
pub fn block(gas: u64) {
    BLOCKS.fetch_add(1, Ordering::Relaxed);
    GAS.fetch_add(gas, Ordering::Relaxed);
}

/// Note the store commit time of the block the commit thread just finished. The commit thread
/// stores it before it acknowledges the block, so the importer that waited for the
/// acknowledgement reads that block's commit with [`take_last_commit`].
pub fn set_last_commit(d: Duration) {
    LAST_COMMIT.store(
        u64::try_from(d.as_nanos()).unwrap_or(u64::MAX),
        Ordering::Release,
    );
}

/// The commit time noted by [`set_last_commit`] since the previous call, zero when none was.
pub fn take_last_commit() -> Duration {
    Duration::from_nanos(LAST_COMMIT.swap(0, Ordering::Acquire))
}

/// The counters at one moment; [`Splits::since`] gives an interval.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Splits {
    /// Nanoseconds per stage, [`Stage::ALL`] order.
    pub ns: [u64; 5],
    pub blocks: u64,
    pub gas: u64,
}

/// The counters since the start of the process.
pub fn get() -> Splits {
    Splits {
        ns: std::array::from_fn(|i| NANOS[i].load(Ordering::Relaxed)),
        blocks: BLOCKS.load(Ordering::Relaxed),
        gas: GAS.load(Ordering::Relaxed),
    }
}

impl Splits {
    /// `self - earlier`.
    pub fn since(&self, earlier: &Splits) -> Splits {
        Splits {
            ns: std::array::from_fn(|i| self.ns[i].saturating_sub(earlier.ns[i])),
            blocks: self.blocks.saturating_sub(earlier.blocks),
            gas: self.gas.saturating_sub(earlier.gas),
        }
    }

    /// Milliseconds of `stage`.
    pub fn ms(&self, stage: Stage) -> u64 {
        self.ns[stage.index()] / 1_000_000
    }
}

impl std::fmt::Display for Splits {
    /// `exec 12 ms, wait 3 ms, commit 40 ms, history 5 ms, prune 2 ms`
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, s) in Stage::ALL.into_iter().enumerate() {
            let sep = if i == 0 { "" } else { ", " };
            write!(f, "{sep}{} {} ms", s.name(), self.ms(s))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_count_each_stage_and_subtract() {
        let a = get();
        add(Stage::Commit, Duration::from_millis(7));
        add(Stage::Exec, Duration::from_millis(2));
        block(21_000);
        let d = get().since(&a);
        // other tests in the process may add too: at least what this one added
        assert!(d.ms(Stage::Commit) >= 7 && d.ms(Stage::Exec) >= 2);
        assert!(d.blocks >= 1 && d.gas >= 21_000);
        let s = Splits {
            ns: [2_000_000, 0, 7_000_000, 1_000_000, 3_000_000],
            blocks: 1,
            gas: 0,
        };
        assert_eq!(
            s.to_string(),
            "exec 2 ms, wait 0 ms, commit 7 ms, history 1 ms, prune 3 ms"
        );
    }
}
