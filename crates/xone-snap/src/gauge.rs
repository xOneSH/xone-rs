//! Process-wide snap-sync progress for the Prometheus exporter (#2083): what the run has
//! stored, the phase and the pivot. Plain atomics; the exporter reads them, the client writes.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static PHASE: AtomicU64 = AtomicU64::new(0);
static ACCOUNTS: AtomicU64 = AtomicU64::new(0);
static SLOTS: AtomicU64 = AtomicU64::new(0);
static CODES: AtomicU64 = AtomicU64::new(0);
static HEAL_NODES: AtomicU64 = AtomicU64::new(0);
static PIVOT: AtomicU64 = AtomicU64::new(0);
static MOVES: AtomicU64 = AtomicU64::new(0);
static PEERS: AtomicU64 = AtomicU64::new(0);
static PROGRESS_AT: AtomicU64 = AtomicU64::new(0);

/// Phase names in the order of [`crate::client::sync`]; the gauge is the 1-based index, 0 is idle.
pub const PHASES: [&str; 7] = [
    "accounts",
    "reconcile",
    "storage",
    "codes",
    "heal",
    "codes after heal",
    "verify",
];

/// What the exporter prints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub phase: u64,
    pub accounts: u64,
    pub slots: u64,
    pub codes: u64,
    pub heal_nodes: u64,
    pub pivot: u64,
    pub moves: u64,
    pub peers: u64,
    /// Unix time of the last stored batch; 0 before the first.
    pub progress_at: u64,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn touch() {
    PROGRESS_AT.store(now(), Relaxed);
}

/// A phase of the run begins; a name outside [`PHASES`] (progress lines) is ignored.
pub fn phase(name: &str) {
    if let Some(i) = PHASES.iter().position(|p| *p == name) {
        PHASE.store(wide(i).saturating_add(1), Relaxed);
        touch();
    }
}

/// The run ended (done or failed): the phase gauge is idle again.
pub fn idle() {
    PHASE.store(0, Relaxed);
}

pub fn add_accounts(n: usize) {
    ACCOUNTS.fetch_add(wide(n), Relaxed);
    touch();
}

pub fn add_slots(n: usize) {
    SLOTS.fetch_add(wide(n), Relaxed);
    touch();
}

pub fn add_codes(n: usize) {
    CODES.fetch_add(wide(n), Relaxed);
    touch();
}

pub fn add_heal_nodes(n: usize) {
    HEAL_NODES.fetch_add(wide(n), Relaxed);
    touch();
}

/// A pivot block is chosen.
pub fn pivot(number: u64) {
    PIVOT.store(number, Relaxed);
    touch();
}

/// The pivot moved after the download had started (a re-pivot).
pub fn moved() {
    MOVES.fetch_add(1, Relaxed);
    touch();
}

/// Peers that serve snap, as last counted by the driver.
pub fn peers(n: usize) {
    PEERS.store(wide(n), Relaxed);
}

pub fn snapshot() -> Snapshot {
    Snapshot {
        phase: PHASE.load(Relaxed),
        accounts: ACCOUNTS.load(Relaxed),
        slots: SLOTS.load(Relaxed),
        codes: CODES.load(Relaxed),
        heal_nodes: HEAL_NODES.load(Relaxed),
        pivot: PIVOT.load(Relaxed),
        moves: MOVES.load(Relaxed),
        peers: PEERS.load(Relaxed),
        progress_at: PROGRESS_AT.load(Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_move_and_phase_follows_the_run() {
        let before = snapshot();
        add_accounts(3);
        add_slots(5);
        add_codes(2);
        add_heal_nodes(7);
        pivot(100);
        pivot(200);
        moved();
        phase("storage");
        phase("codes progress: 1 fetched");
        let s = snapshot();
        assert_eq!(s.accounts - before.accounts, 3);
        assert_eq!(s.slots - before.slots, 5);
        assert_eq!(s.codes - before.codes, 2);
        assert_eq!(s.heal_nodes - before.heal_nodes, 7);
        assert_eq!((s.pivot, s.moves - before.moves), (200, 1));
        assert_eq!(s.phase, 3);
        assert!(s.progress_at > 0);
        idle();
        assert_eq!(snapshot().phase, 0);
    }
}
