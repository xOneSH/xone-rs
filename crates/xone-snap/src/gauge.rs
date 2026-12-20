//! Process-wide snap-sync progress for the Prometheus exporter: what the run has
//! stored, the phase and the pivot. Plain atomics; the exporter reads them, the client writes.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The process-wide counters; the free functions below act on [`G`]. Tests build their own.
struct Gauge {
    phase: AtomicU64,
    accounts: AtomicU64,
    slots: AtomicU64,
    codes: AtomicU64,
    heal_nodes: AtomicU64,
    pivot: AtomicU64,
    moves: AtomicU64,
    peers: AtomicU64,
    progress_at: AtomicU64,
    /// The counters when the current download started or the phase that counts them first began,
    /// moved up by what a re-pivot counted; see [`progress`].
    base: [AtomicU64; 4],
    /// The furthest phase this download has reached: a run after a pivot move goes through the
    /// earlier phases again over the same store, and they mark nothing.
    high: AtomicU64,
}

static G: Gauge = Gauge::new();

/// Phase names; the gauge is the 1-based index, 0 is idle. 1 to 7 are in the order of
/// [`crate::client::sync`]. 8, the snap/2 access-list catch-up, runs before the accounts phase and
/// is outside that order: it is shown, but it does not raise the furthest phase and marks nothing
/// (see [`phase_marks`]), so the accounts phase after it still starts the counters.
pub const PHASES: [&str; 8] = [
    "accounts",
    "reconcile",
    "storage",
    "codes",
    "heal",
    "codes after heal",
    "verify",
    "access lists",
];

/// The gauge value of the last phase in the order of [`crate::client::sync`] ("verify").
const LAST_ORDERED: u64 = 7;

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

impl Gauge {
    const fn new() -> Self {
        Self {
            phase: AtomicU64::new(0),
            accounts: AtomicU64::new(0),
            slots: AtomicU64::new(0),
            codes: AtomicU64::new(0),
            heal_nodes: AtomicU64::new(0),
            pivot: AtomicU64::new(0),
            moves: AtomicU64::new(0),
            peers: AtomicU64::new(0),
            progress_at: AtomicU64::new(0),
            base: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            high: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        self.progress_at.store(now(), Relaxed);
    }

    fn phase(&self, name: &str) {
        let found = PHASES.iter().position(|p| *p == name);
        debug_assert!(
            found.is_some(),
            "snap gauge: phase {name:?} is not in PHASES"
        );
        let Some(i) = found else {
            return;
        };
        let next = wide(i).saturating_add(1);
        self.phase.store(next, Relaxed);
        if next <= LAST_ORDERED {
            let high = self.high.fetch_max(next, Relaxed);
            self.mark(phase_marks(high, next));
        }
        self.touch();
    }

    fn fresh(&self) {
        self.high.store(0, Relaxed);
        self.mark([true; 4]);
    }

    fn mark(&self, which: [bool; 4]) {
        let s = self.snapshot();
        for ((b, v), on) in self
            .base
            .iter()
            .zip([s.accounts, s.slots, s.codes, s.heal_nodes])
            .zip(which)
        {
            if on {
                b.store(v, Relaxed);
            }
        }
    }

    fn counters(&self) -> [u64; 4] {
        let s = self.snapshot();
        [s.accounts, s.slots, s.codes, s.heal_nodes]
    }

    fn uncounted<T>(&self, f: impl FnOnce() -> T) -> T {
        let before = self.counters();
        let out = f();
        for ((b, now), was) in self.base.iter().zip(self.counters()).zip(before) {
            b.fetch_add(now.saturating_sub(was), Relaxed);
        }
        out
    }

    fn idle(&self) {
        self.phase.store(0, Relaxed);
        self.high.store(0, Relaxed);
    }

    fn add(&self, c: &AtomicU64, n: usize) {
        c.fetch_add(wide(n), Relaxed);
        self.touch();
    }

    fn pivot(&self, number: u64) {
        self.pivot.store(number, Relaxed);
        self.touch();
    }

    fn moved(&self) {
        self.moves.fetch_add(1, Relaxed);
        self.touch();
    }

    fn progress(&self) -> Progress {
        let base = self.base.each_ref().map(|b| b.load(Relaxed));
        progress_of(&self.snapshot(), base)
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            phase: self.phase.load(Relaxed),
            accounts: self.accounts.load(Relaxed),
            slots: self.slots.load(Relaxed),
            codes: self.codes.load(Relaxed),
            heal_nodes: self.heal_nodes.load(Relaxed),
            pivot: self.pivot.load(Relaxed),
            moves: self.moves.load(Relaxed),
            peers: self.peers.load(Relaxed),
            progress_at: self.progress_at.load(Relaxed),
        }
    }
}

/// A phase of the run begins; the name must be in [`PHASES`] (a debug build asserts it, a release
/// build ignores another name). A phase this
/// download reaches for the first time marks the counters it starts (see [`phase_marks`]).
pub fn phase(name: &str) {
    G.phase(name);
}

/// Which of the [`Progress`] counters (accounts, slots, codes, heal nodes) entering phase `next`
/// starts again when the download had reached phase `high`: only a phase reached for the first
/// time marks anything (the accounts phase all four; storage, codes and heal their own). A run
/// after a pivot move goes through the phases again over the same store and marks nothing, and
/// the codes pass after heal goes on counting codes.
fn phase_marks(high: u64, next: u64) -> [bool; 4] {
    if next <= high {
        return [false; 4];
    }
    match next {
        1 => [true; 4],
        3 => [false, true, false, false],
        4 => [false, false, true, false],
        5 => [false, false, false, true],
        _ => [false; 4],
    }
}

/// A fresh download starts (a new store, or one opened again for a new run): every counter is
/// marked and the phases start over. A pivot move over the same store does not call this.
pub fn fresh() {
    G.fresh();
}

/// Runs `f` (a re-pivot over the same store: the new pivot's headers and gap walk) without
/// counting what it stores toward [`progress`]; the exporter's counters still count it.
pub fn uncounted<T>(f: impl FnOnce() -> T) -> T {
    G.uncounted(f)
}

/// The run ended (done or failed): the phase gauge is idle again, and the next run starts over.
pub fn idle() {
    G.idle();
}

pub fn add_accounts(n: usize) {
    G.add(&G.accounts, n);
}

pub fn add_slots(n: usize) {
    G.add(&G.slots, n);
}

pub fn add_codes(n: usize) {
    G.add(&G.codes, n);
}

pub fn add_heal_nodes(n: usize) {
    G.add(&G.heal_nodes, n);
}

/// A pivot block is chosen. It marks nothing: a fresh download is marked by [`fresh`], and a move
/// to a new pivot keeps the rows already stored, so [`progress`] keeps counting them.
pub fn pivot(number: u64) {
    G.pivot(number);
}

/// The pivot moved after the download had started (a re-pivot).
pub fn moved() {
    G.moved();
}

/// Peers that serve snap, as last counted by the driver.
pub fn peers(n: usize) {
    G.peers.store(wide(n), Relaxed);
}

/// Rows stored for the current pivot (the sync-status RPC of a snap download).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress {
    pub accounts: u64,
    pub slots: u64,
    pub codes: u64,
    pub heal_nodes: u64,
}

/// What the current download stored, each counter since the phase that counts it first began and
/// across pivot moves: zero while there is no pivot, and no healed nodes before the heal phase. The
/// exporter's counters ([`snapshot`]) stay monotonic.
pub fn progress() -> Progress {
    G.progress()
}

fn progress_of(s: &Snapshot, base: [u64; 4]) -> Progress {
    if s.pivot == 0 {
        return Progress::default();
    }
    Progress {
        accounts: s.accounts.saturating_sub(base[0]),
        slots: s.slots.saturating_sub(base[1]),
        codes: s.codes.saturating_sub(base[2]),
        // heal, codes after heal, verify (not the access-list catch-up, 8)
        heal_nodes: if (5..=LAST_ORDERED).contains(&s.phase) {
            s.heal_nodes.saturating_sub(base[3])
        } else {
            0
        },
    }
}

pub fn snapshot() -> Snapshot {
    G.snapshot()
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

    /// Without a pivot nothing is reported; with one, each counter is counted from its base, and
    /// healed nodes only from the heal phase on.
    #[test]
    fn progress_counts_only_the_current_pivot() {
        let gap_walk = Snapshot {
            slots: 0x1612,
            codes: 2,
            heal_nodes: 0x33,
            ..Snapshot::default()
        };
        assert_eq!(progress_of(&gap_walk, [0; 4]), Progress::default());
        let reconcile = Snapshot {
            phase: 2,
            pivot: 1000,
            accounts: 50,
            slots: 0x1612 + 7,
            codes: 2,
            heal_nodes: 0x33,
            ..Snapshot::default()
        };
        assert_eq!(
            progress_of(&reconcile, [0, 0x1612, 2, 0]),
            Progress {
                accounts: 50,
                slots: 7,
                codes: 0,
                heal_nodes: 0
            }
        );
        let heal = Snapshot {
            phase: 5,
            ..reconcile
        };
        assert_eq!(progress_of(&heal, [0, 0x1612, 2, 0x30]).heal_nodes, 3);
        // a base above the counters (a test reset elsewhere) is never a wrap
        assert_eq!(progress_of(&heal, [u64::MAX; 4]), Progress::default());
    }

    /// A phase reached for the first time marks its counters (the accounts phase all four); an
    /// earlier or repeated phase, and the codes pass after heal, mark nothing.
    #[test]
    fn a_phase_change_marks_the_counters_it_starts() {
        assert_eq!(phase_marks(0, 1), [true; 4]);
        assert_eq!(phase_marks(1, 2), [false; 4]);
        assert_eq!(phase_marks(2, 3), [false, true, false, false]);
        assert_eq!(phase_marks(3, 4), [false, false, true, false]);
        assert_eq!(phase_marks(4, 5), [false, false, false, true]);
        assert_eq!(phase_marks(5, 6), [false; 4]);
        assert_eq!(phase_marks(3, 3), [false; 4]);
        // a run after a move goes through the earlier phases again
        assert_eq!(phase_marks(3, 1), [false; 4]);
        assert_eq!(phase_marks(7, 3), [false; 4]);
    }

    /// The access-list catch-up shows as phase 8 and marks nothing; the accounts phase after it
    /// still marks every counter and the later phases keep their marks.
    #[test]
    fn the_access_list_catch_up_is_shown_and_the_accounts_phase_still_marks() {
        let g = Gauge::new();
        g.pivot(1000);
        g.fresh();
        g.add(&g.accounts, 9); // rows a previous run left in the store
        g.add(&g.heal_nodes, 4);
        let before = g.snapshot().progress_at;
        g.phase("access lists");
        assert_eq!(g.snapshot().phase, 8);
        assert_eq!(
            g.high.load(Relaxed),
            0,
            "the catch-up is not a step of the ordered run"
        );
        assert!(g.snapshot().progress_at >= before && g.snapshot().progress_at > 0);
        // no healed nodes are reported outside the heal phases
        assert_eq!(g.progress().heal_nodes, 0);
        run_to_codes(&g, [10, 5, 2]);
        assert_eq!(
            g.progress(),
            Progress {
                accounts: 10,
                slots: 5,
                codes: 2,
                heal_nodes: 0
            },
            "the accounts phase after the catch-up reset the baselines"
        );
        assert_eq!(g.snapshot().phase, 4);
        assert_eq!(g.high.load(Relaxed), 4);
    }

    /// Every name the client sets is a known phase.
    #[test]
    fn every_phase_the_client_sets_is_known() {
        let src = include_str!("client.rs");
        let mut n = 0;
        for part in src.split("crate::gauge::phase(\"").skip(1) {
            let name = &part[..part.find('"').unwrap_or(0)];
            assert!(PHASES.contains(&name), "{name:?} is not in PHASES");
            n += 1;
        }
        assert_eq!(n, PHASES.len());
    }

    /// The run of `client::sync` up to the codes phase, storing as it goes.
    fn run_to_codes(g: &Gauge, rows: [usize; 3]) {
        g.phase("accounts");
        g.add(&g.accounts, rows[0]);
        g.phase("reconcile");
        g.phase("storage");
        g.add(&g.slots, rows[1]);
        g.phase("codes");
        g.add(&g.codes, rows[2]);
    }

    /// A pivot move keeps what the store kept: the run after it goes through the phases again and
    /// the new pivot's gap walk is not counted. A fresh download starts every counter again.
    #[test]
    fn a_pivot_move_keeps_the_counters_and_a_fresh_start_resets_them() {
        let g = Gauge::new();
        g.add(&g.slots, 0x1612); // a gap walk before the first pivot
        g.pivot(1000);
        g.fresh();
        run_to_codes(&g, [10, 5, 2]);
        let first = Progress {
            accounts: 10,
            slots: 5,
            codes: 2,
            heal_nodes: 0,
        };
        assert_eq!(g.progress(), first);

        // pivot moved ... kept: the same store, a new pivot and its gap walk
        g.moved();
        g.uncounted(|| {
            g.add(&g.slots, 0x1612);
            g.pivot(1064);
        });
        assert_eq!(g.progress(), first);
        run_to_codes(&g, [1, 1, 1]);
        assert_eq!(
            g.progress(),
            Progress {
                accounts: 11,
                slots: 6,
                codes: 3,
                heal_nodes: 0
            }
        );
        g.phase("heal");
        g.add(&g.heal_nodes, 4);
        assert_eq!(g.progress().heal_nodes, 4);

        // a fresh download (a new store) counts from zero
        g.pivot(2000);
        g.fresh();
        assert_eq!(g.progress(), Progress::default());
        run_to_codes(&g, [3, 0, 0]);
        assert_eq!(g.progress().accounts, 3);
        assert_eq!(g.snapshot().moves, 1);

        // the run ended: the next one starts its phases over
        g.idle();
        assert_eq!(g.high.load(Relaxed), 0);
    }
}
