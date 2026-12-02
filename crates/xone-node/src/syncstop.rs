//! `--synctarget` and `--exitwhensynced` (geth-XDC `cmd/utils/flags.go:203,810`, `eth/syncer/syncer.go`).
//!
//! `--synctarget <hash>` imports up to and including that block and imports nothing above it; the
//! follower then stops asking peers for headers. `--exitwhensynced` stops the node through the normal
//! shutdown path (exit 0): with a target, once the target block is held; without one, once the
//! head is less than [`RECENT_SECS`] old (the oracle's rule) and at least one sync round has run.
//! As in the oracle, a target without `--exitwhensynced` leaves the node running, idle at the
//! target. Neither flag is accepted together with `--mine`.
//!
//! `--halt.block <n>` and `--halt.time <unix>` (Cosmos SDK `halt-height` / `halt-time`, Agave
//! `--dev-halt-at-slot`): the importer takes no block above `n` and no block whose header time is
//! at or after the given time ([`Halt::allows`]); the node then stops through the same shutdown
//! path and exits [`HALT_EXIT_CODE`], so `xone upgrade run` can tell a reached halt from any other
//! clean exit. A restart without the flags continues from there. Not with `--mine`.

use crate::{
    lifecycle::{Service, ServiceError},
    services::{chain::Progress, core::Core},
    Shutdown,
};
use alloy_primitives::B256;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// A head younger than this is "synced" for `--exitwhensynced` without a target
/// (`eth/syncer/syncer.go`: `time.Since(timestamp) < 10*time.Minute`).
pub const RECENT_SECS: u64 = 600;

/// The exit code of a node stopped by `--halt.block` / `--halt.time`: the proof `xone upgrade run`
/// needs before it switches binaries. Unused by [`crate::NodeError`] (1, 3, 4, 5) and clap (2).
pub const HALT_EXIT_CODE: u8 = 6;

static HALTED: AtomicBool = AtomicBool::new(false);

/// Whether the stop watcher stopped this process because the halt was reached.
pub fn halted() -> bool {
    HALTED.load(Ordering::SeqCst)
}

/// Whether `target` is a block the node holds on its canonical chain.
pub fn reached(core: &Core, target: Option<B256>) -> bool {
    target.is_some_and(|t| core.hist.read().number_of(t).is_some())
}

/// `--halt.block` and `--halt.time`, shared by the importer and the stop watcher.
#[derive(Debug, Default)]
pub struct Halt {
    pub block: Option<u64>,
    pub time: Option<u64>,
    /// The importer refused a block because of the halt.
    hit: AtomicBool,
}

impl Halt {
    pub fn new(block: Option<u64>, time: Option<u64>) -> Self {
        Self {
            block,
            time,
            hit: AtomicBool::new(false),
        }
    }

    pub fn is_set(&self) -> bool {
        self.block.is_some() || self.time.is_some()
    }

    /// Whether a block with this number and header time may be imported. A refusal is remembered.
    pub fn allows(&self, number: u64, time: u64) -> bool {
        let ok = self.permits(number, time);
        if !ok {
            self.hit.store(true, Ordering::Relaxed);
        }
        ok
    }

    /// [`Self::allows`] without remembering a refusal: for a block that does not extend the head,
    /// whose refusal says nothing about the head reaching the halt.
    pub fn permits(&self, number: u64, time: u64) -> bool {
        self.block.is_none_or(|b| number <= b) && self.time.is_none_or(|t| time < t)
    }

    /// Whether the node has reached the halt: the head is at or above the halt block, its time is
    /// at or after the halt time, or the importer refused a block because of the halt.
    pub fn done(&self, head: u64, head_time: u64) -> bool {
        self.hit.load(Ordering::Relaxed)
            || self.block.is_some_and(|b| head >= b)
            || self.time.is_some_and(|t| head_time >= t)
    }
}

/// What the stop rule decides from one look at the node.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Running,
    /// Stop the node, exit 0.
    Done,
}

/// The pure rule. `synced_once`: a peer confirmed our head, or a block was imported since start.
pub fn verdict(
    exit_when_synced: bool,
    target: Option<B256>,
    target_held: bool,
    head_time: u64,
    now_secs: u64,
    synced_once: bool,
) -> Verdict {
    if !exit_when_synced {
        return Verdict::Running;
    }
    let done = match target {
        Some(_) => target_held,
        None => synced_once && now_secs.saturating_sub(head_time) < RECENT_SECS,
    };
    if done {
        Verdict::Done
    } else {
        Verdict::Running
    }
}

/// Watches the head and asks the node to stop when [`verdict`] says so.
pub struct SyncStop {
    core: Arc<Core>,
    progress: Arc<Progress>,
    target: Option<B256>,
    exit_when_synced: bool,
    halt: Arc<Halt>,
    finish: Shutdown,
    quit: Shutdown,
    task: Option<JoinHandle<()>>,
}

impl SyncStop {
    pub fn new(
        core: Arc<Core>,
        progress: Arc<Progress>,
        target: Option<B256>,
        exit_when_synced: bool,
        halt: Arc<Halt>,
        finish: Shutdown,
    ) -> Self {
        Self {
            core,
            progress,
            target,
            exit_when_synced,
            halt,
            finish,
            quit: Shutdown::default(),
            task: None,
        }
    }
}

impl Service for SyncStop {
    fn name(&self) -> &str {
        "syncstop"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (core, progress, target, ews, finish, quit) = (
            self.core.clone(),
            self.progress.clone(),
            self.target,
            self.exit_when_synced,
            self.finish.clone(),
            self.quit.clone(),
        );
        let halt = self.halt.clone();
        let start = progress.start.load(Ordering::Relaxed);
        let task = thread::Builder::new()
            .name("syncstop".into())
            .spawn(move || {
                let mut told = false;
                while !quit.is_requested() {
                    let held = reached(&core, target);
                    if held && !told {
                        told = true;
                        let (n, h) = core.head();
                        eprintln!("sync: target reached, number {n} hash {h}");
                    }
                    let (head, head_time) = {
                        let g = core.hist.read();
                        (g.tip_number(), g.tip().header.timestamp)
                    };
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    if halt.done(head, head_time) {
                        eprintln!(
                            "halt: reached (head {head}, time {head_time}; --halt.block {:?}, --halt.time {:?}), stopping the node",
                            halt.block, halt.time
                        );
                        HALTED.store(true, Ordering::SeqCst);
                        finish.request();
                        return;
                    }
                    let synced_once = head > start || progress.confirmed.load(Ordering::Relaxed);
                    if verdict(ews, target, held, head_time, now, synced_once) == Verdict::Done {
                        eprintln!("sync: synced, stopping the node (--exitwhensynced)");
                        finish.request();
                        return;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.task = Some(task);
        Ok(())
    }

    fn stop(&mut self) {
        self.quit.request();
        if let Some(t) = self.task.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the halt refuses blocks above the height or at and after the time, and is done once
    /// the head is there or a block was refused.
    #[test]
    fn the_halt_refuses_blocks_past_the_height_or_the_time() {
        let off = Halt::default();
        assert!(!off.is_set() && off.allows(u64::MAX, u64::MAX) && !off.done(u64::MAX, u64::MAX));
        let h = Halt::new(Some(100), None);
        assert!(h.allows(100, 0) && !h.done(99, 0));
        assert!(h.done(100, 0), "head at the halt block");
        let h = Halt::new(Some(100), None);
        assert!(!h.allows(101, 0));
        assert!(h.done(99, 0), "a refusal is remembered");
        let t = Halt::new(None, Some(1_000));
        assert!(t.allows(5, 999) && !t.done(5, 999));
        assert!(
            !t.allows(6, 1_000),
            "a block at the halt time is not imported"
        );
        assert!(t.done(5, 999));
        assert!(Halt::new(None, Some(1_000)).done(7, 1_000));
    }

    #[test]
    fn exit_rules_follow_the_oracle() {
        let t = Some(B256::repeat_byte(1));
        // nothing without --exitwhensynced, even at the target
        assert_eq!(verdict(false, t, true, 0, 0, true), Verdict::Running);
        // with a target: only once the target is held
        assert_eq!(verdict(true, t, false, 100, 100, true), Verdict::Running);
        assert_eq!(verdict(true, t, true, 0, 10_000, false), Verdict::Done);
        // without one: a head younger than 10 minutes, after a sync round
        assert_eq!(
            verdict(true, None, false, 1_000, 1_599, true),
            Verdict::Done
        );
        assert_eq!(
            verdict(true, None, false, 1_000, 1_600, true),
            Verdict::Running
        );
        assert_eq!(
            verdict(true, None, false, 1_000, 1_001, false),
            Verdict::Running
        );
    }
}
