//! `--snapshot.background-verify`: after a snapshot bootstrap, re-execute history from
//! genesis in the background and check that it reaches the snapshot's anchor, as Bitcoin Core
//! `assumeutxo` background validation does.
//!
//! The pass runs on its own store under `<datadir>/xone/verify` (disk state, so it does not hold a
//! second copy of the state in memory) and never touches the live chain. Blocks come from a
//! [`Blocks`] source: the node's own committed history ([`StoreBlocks`]). A snapshot-bootstrapped
//! node holds only the window its snapshot carried (on V1 the bodies the epoch reward needs); at
//! the first block it does not hold, the pass stops with status `no-history` and names it. Every replayed block is executed and checked as an import
//! is; at the anchor the replayed head must be the anchor's hash and state root. A mismatch is
//! logged as an ERROR, `xone_snapshot_verified` becomes -1 and `/readyz` fails with
//! `snapshot_verify_failed`; the node keeps running. The pass pauses while the node catches up
//! (more than [`BUSY_BLOCKS`] blocks imported in a second), and its store keeps its progress, so
//! a restart resumes.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use xone_consensus::verify::Body;
use xone_primitives::Header;

use crate::services::core::{now, Core};

/// Imports per second above which the node counts as catching up and the pass waits.
pub const BUSY_BLOCKS: u64 = 32;

const OFF: i64 = i64::MIN;
pub const RUNNING: i64 = 0;
pub const VERIFIED: i64 = 1;
pub const MISMATCH: i64 = -1;
pub const NO_HISTORY: i64 = -2;
/// The verify store could not be opened (a local I/O fault, not a bad snapshot): the pass does not
/// run and `/readyz` is not affected.
pub const OPEN_FAILED: i64 = -3;

static STATUS: AtomicI64 = AtomicI64::new(OFF);
static BLOCK: AtomicU64 = AtomicU64::new(0);

/// (`xone_snapshot_verified`, `xone_snapshot_verify_block`); None when the pass is off.
pub fn status() -> Option<(i64, u64)> {
    let s = STATUS.load(Relaxed);
    (s != OFF).then(|| (s, BLOCK.load(Relaxed)))
}

/// Whether the pass found a mismatch (`/readyz` fails).
pub fn failed() -> bool {
    STATUS.load(Relaxed) == MISMATCH
}

/// The block the pass must reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
}

/// Where replayed blocks come from.
pub trait Blocks {
    fn block(&self, n: u64) -> Option<(Header, Body)>;
    /// Whether the pass should wait (the node is catching up).
    fn busy(&self) -> bool {
        false
    }
}

/// Import rate over windows of at least one second: `(window start, counter then, busy)`.
struct Rate(Instant, u64, bool);

impl Rate {
    /// Whether more than [`BUSY_BLOCKS`] blocks per second were imported. The answer is
    /// re-measured once a second and cached in between.
    fn busy(&mut self, at: Instant, counter: u64) -> bool {
        let secs = at.saturating_duration_since(self.0).as_secs_f64();
        if secs >= 1.0 {
            self.2 = counter.saturating_sub(self.1) as f64 / secs > BUSY_BLOCKS as f64;
            (self.0, self.1) = (at, counter);
        }
        self.2
    }
}

/// The node's own committed history, read with no chain lock.
pub struct StoreBlocks<'a> {
    pub core: &'a Core,
    rate: Mutex<Rate>,
}

impl<'a> StoreBlocks<'a> {
    pub fn new(core: &'a Core) -> Self {
        Self {
            core,
            rate: Mutex::new(Rate(Instant::now(), core.imported.load(Relaxed), false)),
        }
    }
}

impl Blocks for StoreBlocks<'_> {
    fn block(&self, n: u64) -> Option<(Header, Body)> {
        let r = self.core.store_reader();
        let hash = r.hash(n).ok().flatten()?;
        let header = r.header(n).ok().flatten()?;
        let body = r.body(n, hash).ok().flatten()?;
        Some((header, body))
    }

    fn busy(&self) -> bool {
        let counter = self.core.imported.load(Relaxed);
        self.rate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .busy(Instant::now(), counter)
    }
}

/// How a pass ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Verified,
    /// The replay disagrees with the snapshot or a block failed to import.
    Mismatch(String),
    /// The source has no block `n`.
    NoHistory(u64),
}

/// Replay from the verify store's head to `target`, waiting `pause` whenever the source is busy.
pub fn run(verify: &Core, blocks: &dyn Blocks, target: Target, pause: Duration) -> Outcome {
    STATUS.store(RUNNING, Relaxed);
    let from = verify.head().0.saturating_add(1);
    BLOCK.store(from.saturating_sub(1), Relaxed);
    for n in from..=target.number {
        while blocks.busy() {
            std::thread::sleep(pause);
        }
        let Some((header, body)) = blocks.block(n) else {
            STATUS.store(NO_HISTORY, Relaxed);
            tracing::warn!(target: "xone::snapshot", block = n, "background verification stopped: no local block; fill the history (xone download-era --import) and restart");
            return Outcome::NoHistory(n);
        };
        if let Err(e) = verify.import(header, body, now()) {
            return mismatch(format!("block {n} does not import: {e}"));
        }
        BLOCK.store(n, Relaxed);
    }
    let (n, hash) = verify.head();
    let root = verify
        .chain
        .with_store(|s| xone_sync::store::Store::header(s, hash))
        .map(|h| h.state_root);
    if (n, hash) != (target.number, target.hash) || root != Some(target.state_root) {
        return mismatch(format!(
            "replayed block {n} {hash} root {root:?}; the snapshot anchor is {} {} root {}",
            target.number, target.hash, target.state_root
        ));
    }
    STATUS.store(VERIFIED, Relaxed);
    tracing::info!(target: "xone::snapshot", block = n, "background verification: history replays to the snapshot anchor");
    Outcome::Verified
}

fn mismatch(why: String) -> Outcome {
    STATUS.store(MISMATCH, Relaxed);
    tracing::error!(target: "xone::snapshot", %why, "background verification failed: the snapshot does not match the replayed history");
    Outcome::Mismatch(why)
}

/// Start the pass for a node that was bootstrapped from a snapshot with anchor `target`.
pub fn spawn(
    core: Arc<Core>,
    genesis: xone_chainspec::Genesis,
    target: Target,
) -> Result<(), String> {
    STATUS.store(RUNNING, Relaxed);
    let dir = core.dir.join("verify");
    std::thread::Builder::new()
        .name("xone-snapverify".into())
        .spawn(move || {
            let opts = crate::services::core::Opts {
                disk_state: true,
                ..Default::default()
            };
            let verify = match Core::open_opts(core.spec.clone(), &genesis, &dir, 0, opts) {
                Ok(v) => v,
                Err(e) => {
                    STATUS.store(OPEN_FAILED, Relaxed);
                    tracing::error!(target: "xone::snapshot", dir = %dir.display(), error = %e, "background verification did not start: cannot open the verify store");
                    return;
                }
            };
            let src = StoreBlocks::new(&core);
            let _ = run(&verify, &src, target, Duration::from_secs(1));
        })
        .map_err(|e| e.to_string())?;
    eprintln!(
        "snapshot: background verification of the anchor at block {} started",
        target.number
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_is_blocks_per_second_and_cached_within_a_second() {
        let t0 = Instant::now();
        let mut r = Rate(t0, 0, false);
        let at = |ms| t0 + Duration::from_millis(ms);
        // 100 blocks in 1 s: busy; asked again inside the next second it keeps the answer.
        assert!(r.busy(at(1000), 100));
        assert!(r.busy(at(1100), 100));
        // 32 blocks in the next second: not above the limit.
        assert!(!r.busy(at(2000), 132));
        // 40 blocks in 2 s is 20 per second: not busy.
        assert!(!r.busy(at(4000), 172));
        // Many calls within one second (one per replayed block) never flip the answer.
        assert!(!r.busy(at(4100), 5000));
        assert!(r.busy(at(5000), 5000));
    }
}
