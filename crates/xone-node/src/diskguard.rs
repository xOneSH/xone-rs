//! The disk watermark at work (ADR-007 section 7): samples free space of the datadir filesystem,
//! stops block import below the stop line with one alarm, resumes above the resume line, and asks
//! the node to exit when free space stays below the exit line for two samples in a row.
//! Import stops at a block boundary: the chain service reads [`ImportGate`] before each block, and
//! the producer before it seals one. The first sample is taken in `start`, before any writer runs
//! ([`admit`] does the same check before snap sync). A reading has [`SAMPLE_TIMEOUT`]; after
//! [`STALE_SAMPLES`] failed samples in a row the gate closes until a sample succeeds again.

use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        mpsc, Arc, Condvar, Mutex, PoisonError,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::{
    config::Limits,
    lifecycle::{Service, ServiceError, Shutdown},
    Action, DiskWatermark,
};

/// Read by the chain service; written by the guards. Open by default. Each guarded filesystem
/// (the datadir, and a history tree on another one) owns one bit: the gate is closed
/// while any bit is set, so it reopens only when every filesystem is admissible.
#[derive(Clone, Default)]
pub struct ImportGate(Arc<AtomicU32>);

/// The gate bit `admin_pauseBlockProcessing` sets (Nethermind); the disk guards use the
/// low bits.
pub const PAUSE_SLOT: u8 = 31;

impl ImportGate {
    pub fn stopped(&self) -> bool {
        self.0.load(Ordering::Relaxed) != 0
    }
    /// An operator paused block processing.
    pub fn paused(&self) -> bool {
        self.0.load(Ordering::Relaxed) & (1u32 << PAUSE_SLOT) != 0
    }
    /// A disk guard closed the gate; a pause does not count.
    pub fn guarded(&self) -> bool {
        self.0.load(Ordering::Relaxed) & !(1u32 << PAUSE_SLOT) != 0
    }
    /// The bit of the first guard (the datadir).
    #[cfg(test)]
    pub(crate) fn set(&self, stop: bool) {
        self.slot(0).set(stop);
    }
    /// The bit `n` (0..32) of this gate.
    pub fn slot(&self, n: u8) -> GateSlot {
        GateSlot {
            gate: self.clone(),
            bit: 1u32 << (n % 32),
        }
    }
}

/// One guard's bit of an [`ImportGate`].
#[derive(Clone)]
pub struct GateSlot {
    gate: ImportGate,
    bit: u32,
}

impl GateSlot {
    pub(crate) fn set(&self, stop: bool) {
        if stop {
            self.gate.0.fetch_or(self.bit, Ordering::Relaxed);
        } else {
            self.gate.0.fetch_and(!self.bit, Ordering::Relaxed);
        }
    }
}

/// Whether `a` and `b` lie on one filesystem (one device): a history tree on the datadir's own
/// filesystem needs no second guard.
pub fn same_filesystem(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev(),
        _ => false,
    }
}

/// What one sample changed. The caller prints the alarm; the pure step only decides.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    None,
    /// Transition into the stop state: raise the alarm once.
    Alarm,
    Resumed,
    /// Two samples in a row below the exit line.
    Exit,
}

/// Pure state of the guard.
pub struct Guard {
    wm: DiskWatermark,
    state: Action,
    below_exit: u32,
}

impl Guard {
    pub fn new(wm: DiskWatermark) -> Self {
        Self {
            wm,
            state: Action::Continue,
            below_exit: 0,
        }
    }

    pub fn state(&self) -> Action {
        self.state
    }

    /// The watermark of a volume whose size changed (an online resize): the state and the
    /// two-sample exit count stay, the lines move with the new size.
    pub fn set_watermark(&mut self, wm: DiskWatermark) {
        self.wm = wm;
    }

    pub fn sample(&mut self, free: u64) -> Event {
        let mut next = self.wm.decide(free, self.state);
        // `Exit` is terminal in `decide`, so the two-sample rule is counted here: one low reading
        // (a snapshot being written, a log burst) stops import but must not stop the node.
        if next == Action::Exit {
            self.below_exit += 1;
            if self.below_exit >= 2 {
                self.state = Action::Exit;
                return Event::Exit;
            }
            next = Action::StopImportAlarm;
        } else {
            self.below_exit = 0;
        }
        let was = std::mem::replace(&mut self.state, next);
        match (was, next) {
            (Action::Continue, Action::StopImportAlarm) => Event::Alarm,
            (Action::StopImportAlarm, Action::Continue) => Event::Resumed,
            _ => Event::None,
        }
    }
}

/// How long one free-space reading may take; a hung network mount must not freeze the guard.
pub const SAMPLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Failed samples in a row after which the gate closes: no reading is not "enough space".
pub const STALE_SAMPLES: u32 = 3;

/// `(total, available)` bytes of the filesystem that holds `path`: one `statvfs` call on a helper
/// thread, so a hung mount costs [`SAMPLE_TIMEOUT`] and not the guard. It starts no program: the
/// earlier `df` child missed its deadline three times in a row on a loaded host, which closed the
/// gate on a healthy disk and held the first payload past the consensus client's deadline (Hive
/// engine-api `Invalid Missing Ancestor ReOrg, StateRoot` P9 and P10).
pub fn space(path: &Path) -> io::Result<(u64, u64)> {
    let v = read_once(path, SAMPLE_TIMEOUT, |p| rustix::fs::statvfs(&p))?;
    sizes(v.f_frsize, v.f_bsize, v.f_blocks, v.f_bavail)
        .ok_or_else(|| io::Error::other("statvfs sizes overflow"))
}

/// Paths with a reading still running on its helper thread, and its signal when one returns.
static IN_FLIGHT: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static RETURNED: Condvar = Condvar::new();

/// `read(path)` on a helper thread, all within `timeout`. At most one helper runs per path: a
/// second reading waits for the running one, and while a hung mount keeps it blocked the waiting
/// reading times out without a thread, so the mount holds one thread and not one per sample.
fn read_once<T: Send + 'static>(
    path: &Path,
    timeout: Duration,
    read: impl FnOnce(PathBuf) -> rustix::io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let p = path.to_path_buf();
    let busy = || IN_FLIGHT.lock().unwrap_or_else(PoisonError::into_inner);
    let deadline = std::time::Instant::now() + timeout;
    {
        let (mut b, _) = RETURNED
            .wait_timeout_while(busy(), timeout, |b| b.contains(&p))
            .unwrap_or_else(PoisonError::into_inner);
        if b.contains(&p) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the previous free-space reading has not returned",
            ));
        }
        b.push(p.clone());
    }
    let (tx, rx) = mpsc::sync_channel(1);
    let key = p.clone();
    let spawned = thread::Builder::new()
        .name("disk-sample".into())
        .spawn(move || {
            let r = read(p);
            busy().retain(|x| *x != key);
            RETURNED.notify_all();
            let _ = tx.send(r);
        });
    if let Err(e) = spawned {
        busy().retain(|x| x != path);
        RETURNED.notify_all();
        return Err(e);
    }
    match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
        Ok(r) => r.map_err(Into::into),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "free-space reading timed out",
        )),
    }
}

/// `(total, available)` bytes from statvfs counts. The block counts are in fragment units
/// (`f_frsize`); a filesystem that reports no fragment size uses `f_bsize`.
fn sizes(frsize: u64, bsize: u64, blocks: u64, avail: u64) -> Option<(u64, u64)> {
    let unit = if frsize == 0 { bsize } else { frsize };
    Some((blocks.checked_mul(unit)?, avail.checked_mul(unit)?))
}

/// The admission check before a writer that runs outside the services (snap sync): refused when
/// free space is below the stop line, or cannot be read.
pub fn admit(path: &Path, limits: &Limits) -> Result<(), String> {
    let (total, free) =
        space(path).map_err(|e| format!("cannot read free space of the datadir: {e}"))?;
    let wm = DiskWatermark::from_limits(total, limits)
        .ok_or("disk watermark: exit < stop < resume does not hold (limits.disk_*)")?;
    if free < wm.stop_below() {
        return Err(format!(
            "disk_low free={free} stop_below={}: not starting to write",
            wm.stop_below()
        ));
    }
    Ok(())
}

/// The gate and the log for one sample's event. `true`: the node must exit.
fn apply(ev: Event, free: u64, wm: &DiskWatermark, gate: &GateSlot) -> bool {
    match ev {
        Event::Alarm => {
            gate.set(true);
            eprintln!(
                "xone-node: disk_low free={free} stop_below={}; block import stopped",
                wm.stop_below()
            );
        }
        Event::Resumed => {
            gate.set(false);
            eprintln!("xone-node: disk_ok free={free}; block import resumed");
        }
        Event::Exit => {
            gate.set(true);
            eprintln!(
                "xone-node: disk_full free={free} exit_below={}; stopping the node",
                wm.exit_below()
            );
            return true;
        }
        Event::None => {}
    }
    false
}

/// Failed-sample bookkeeping: the gate closes at [`STALE_SAMPLES`] failures in a row, and opens
/// again at the next good sample when the watermark state allows it.
#[derive(Default)]
struct Staleness {
    fails: u32,
    closed: bool,
}

impl Staleness {
    /// A failed sample. `true` when this one closes the gate.
    fn failed(&mut self) -> bool {
        self.fails = self.fails.saturating_add(1);
        let close = self.fails >= STALE_SAMPLES && !self.closed;
        self.closed |= close;
        close
    }

    /// A good sample. `true` when the gate was closed for staleness (the caller reopens it if the
    /// watermark allows).
    fn ok(&mut self) -> bool {
        self.fails = 0;
        std::mem::take(&mut self.closed)
    }
}

/// Whether free space calls for a triggered prune: below the line, off the archive mode, and a
/// cooldown after the last one. A zero line is off. Pure; the guard keeps the clock.
pub fn should_prune(
    free: u64,
    below: u64,
    archive: bool,
    since_last: Option<Duration>,
    cooldown: Duration,
) -> bool {
    below != 0 && !archive && free < below && since_last.is_none_or(|d| d >= cooldown)
}

/// `--prune.trigger.free-space`: the line, the cooldown and the prune to run.
pub struct PruneTrigger {
    pub below: u64,
    pub cooldown: Duration,
    pub run: Arc<dyn Fn() + Send + Sync>,
}

pub struct DiskGuard {
    prune: Option<PruneTrigger>,
    path: PathBuf,
    /// [`space`] in the node; a test gives a fixed reading, so it does not depend on the host's disk.
    read: fn(&Path) -> io::Result<(u64, u64)>,
    limits: Limits,
    gate: GateSlot,
    name: String,
    exit: Shutdown,
    exited: Arc<AtomicBool>,
    quit: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl DiskGuard {
    /// `exit` is asked to stop the node when free space is exhausted.
    pub fn new(path: PathBuf, limits: Limits, gate: ImportGate, exit: Shutdown) -> Self {
        Self {
            prune: None,
            path,
            read: space,
            limits,
            gate: gate.slot(0),
            name: "disk-guard".into(),
            exit,
            exited: Arc::default(),
            quit: None,
            worker: None,
        }
    }

    /// A guard of a further filesystem: it owns gate bit `n` (the datadir's guard owns 0) and
    /// `name` in the service list and the log.
    pub fn on_slot(mut self, n: u8, name: &str) -> Self {
        self.gate = self.gate.gate.slot(n);
        self.name = name.to_owned();
        self
    }

    /// Run `t.run` when free space falls below `t.below` (never on an archive node: the caller
    /// does not set it there).
    pub fn with_prune(mut self, t: PruneTrigger) -> Self {
        self.prune = Some(t);
        self
    }

    #[cfg(test)]
    fn reading(mut self, read: fn(&Path) -> io::Result<(u64, u64)>) -> Self {
        self.read = read;
        self
    }

    /// Whether the guard asked the node to exit for lack of space.
    pub fn exited(&self) -> bool {
        self.exited.load(Ordering::Relaxed)
    }
}

impl Service for DiskGuard {
    fn name(&self) -> &str {
        &self.name
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (total, free) = (self.read)(&self.path)
            .map_err(|e| ServiceError(format!("cannot read free space of the datadir: {e}")))?;
        let wm = DiskWatermark::from_limits(total, &self.limits).ok_or_else(|| {
            ServiceError(
                "disk watermark: exit < stop < resume does not hold (limits.disk_*)".into(),
            )
        })?;
        // the first sample decides the gate before any writer starts (the guard is the first service)
        let mut g = Guard::new(wm);
        if apply(g.sample(free), free, &wm, &self.gate) {
            self.exited.store(true, Ordering::Relaxed);
            self.exit.request();
        }
        let (limits, read) = (self.limits.clone(), self.read);
        let (path, gate, exit, exited) = (
            self.path.clone(),
            self.gate.clone(),
            self.exit.clone(),
            self.exited.clone(),
        );
        let every = Duration::from_secs(u64::from(self.limits.disk_sample_secs.max(1)));
        let prune = self.prune.take();
        let (tx, rx) = mpsc::channel::<()>();
        self.quit = Some(tx);
        self.worker = thread::Builder::new()
            .name("disk-guard".into())
            .spawn(move || {
                if exited.load(Ordering::Relaxed) {
                    return;
                }
                // a failed sample is not a reason to stop the node, but enough of them close the gate
                let mut stale = Staleness::default();
                let (mut wm, mut total_seen) = (wm, total);
                let mut last_prune: Option<std::time::Instant> = None;
                // the prune runs on its own thread, one at a time, so sampling goes on meanwhile
                let pruning = Arc::new(AtomicBool::new(false));
                let mut in_flight: Option<JoinHandle<()>> = None;
                loop {
                    match read(&path) {
                        Ok((total, free)) => {
                            // an online resize moves the lines: they are percentages of the size
                            if total != total_seen {
                                if let Some(w) = DiskWatermark::from_limits(total, &limits) {
                                    eprintln!(
                                        "xone-node: disk-guard: volume size changed {total_seen} -> {total} bytes; stop line now {}",
                                        w.stop_below()
                                    );
                                    g.set_watermark(w);
                                    wm = w;
                                }
                                total_seen = total;
                            }
                            if stale.ok() && g.state() == Action::Continue {
                                gate.set(false);
                                eprintln!("xone-node: disk-guard sampling again, free={free}; block import resumed");
                            }
                            if apply(g.sample(free), free, &wm, &gate) {
                                exited.store(true, Ordering::Relaxed);
                                exit.request();
                                break;
                            }
                            if let Some(t) = &prune {
                                if should_prune(free, t.below, false, last_prune.map(|i| i.elapsed()), t.cooldown)
                                    && !pruning.swap(true, Ordering::AcqRel)
                                {
                                    last_prune = Some(std::time::Instant::now());
                                    crate::observe::metrics::PRUNE_TRIGGERED.fetch_add(1, Ordering::Relaxed);
                                    eprintln!("xone-node: prune_triggered free={free} below={}; one bounded prune", t.below);
                                    let (run, done) = (t.run.clone(), pruning.clone());
                                    let spawned = thread::Builder::new().name("disk-prune".into()).spawn(move || {
                                        // a panicking prune must not leave the flag set for the rest of the process
                                        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run())).is_err() {
                                            eprintln!("xone-node: triggered prune panicked");
                                        }
                                        done.store(false, Ordering::Release);
                                    });
                                    match spawned {
                                        // the previous one has cleared the flag, so this join does not wait
                                        Ok(h) => {
                                            if let Some(old) = in_flight.replace(h) {
                                                let _ = old.join();
                                            }
                                        }
                                        Err(e) => {
                                            pruning.store(false, Ordering::Release);
                                            eprintln!("xone-node: triggered prune not started: {e}");
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            if stale.fails == 0 {
                                eprintln!("xone-node: disk-guard cannot sample free space: {e}");
                            }
                            if stale.failed() {
                                gate.set(true);
                                eprintln!("xone-node: disk-guard has no valid sample for {STALE_SAMPLES} tries; block import stopped until one succeeds");
                            }
                        }
                    }
                    if rx.recv_timeout(every) != Err(mpsc::RecvTimeoutError::Timeout) {
                        break;
                    }
                }
                // stop() returns only after a running prune is done: it writes the database, which
                // closes after the guard stops. The prune is one budgeted step, so this is short.
                if let Some(h) = in_flight {
                    let _ = h.join();
                }
            })
            .map(Some)
            .map_err(|e| ServiceError(e.to_string()))?;
        Ok(())
    }

    fn stop(&mut self) {
        self.quit.take();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_is_its_own_gate_bit() {
        let gate = ImportGate::default();
        gate.slot(PAUSE_SLOT).set(true);
        assert!(gate.stopped() && gate.paused() && !gate.guarded());
        gate.slot(0).set(true);
        gate.slot(PAUSE_SLOT).set(false);
        assert!(gate.stopped() && !gate.paused() && gate.guarded());
        gate.slot(0).set(false);
        assert!(!gate.stopped());
    }

    #[test]
    fn prune_trigger_decision() {
        let (hr, gb) = (Duration::from_secs(3600), 1u64 << 30);
        let go = |free, below, archive, since| should_prune(free, below, archive, since, hr);
        assert!(go(gb, 2 * gb, false, None), "below the line, first time");
        assert!(!go(3 * gb, 2 * gb, false, None), "above the line");
        assert!(!go(gb, 0, false, None), "off");
        assert!(!go(gb, 2 * gb, true, None), "never on an archive node");
        assert!(!go(gb, 2 * gb, false, Some(hr / 2)), "inside the cooldown");
        assert!(go(gb, 2 * gb, false, Some(hr)), "cooldown over");
    }

    fn g() -> Guard {
        Guard::new(DiskWatermark::new(20, 100, 150).unwrap())
    }

    #[test]
    fn one_alarm_then_resume_only_above_the_resume_line() {
        let mut g = g();
        let ev: Vec<Event> = [500, 99, 98, 120, 149, 151].map(|f| g.sample(f)).into();
        assert_eq!(
            ev,
            [
                Event::None,
                Event::Alarm,
                Event::None,
                Event::None,
                Event::None,
                Event::Resumed
            ]
        );
    }

    #[test]
    fn exit_needs_two_low_samples_and_a_single_dip_does_not_count() {
        let mut g = g();
        assert_eq!(g.sample(10), Event::Alarm); // first low sample: import stops, no exit yet
        assert_eq!(g.state(), Action::StopImportAlarm);
        assert_eq!(g.sample(90), Event::None); // dip over, still stopped (below resume)
        assert_eq!(g.sample(10), Event::None); // counted from zero again: stopped, not exiting
        assert_eq!(g.sample(10), Event::Exit);
    }

    #[test]
    fn two_low_samples_in_a_row_exit() {
        let mut g = g();
        assert_eq!(g.sample(10), Event::Alarm);
        assert_eq!(g.sample(10), Event::Exit);
        assert_eq!(g.state(), Action::Exit);
    }

    #[test]
    fn stale_sampler_closes_then_reopens() {
        let mut s = Staleness::default();
        assert!(!s.failed());
        assert!(!s.failed());
        assert!(s.failed()); // the third failure in a row closes the gate
        assert!(!s.failed()); // once
        assert!(s.ok()); // a good sample reports the staleness close
        assert!(!s.ok());
        assert!(!s.failed()); // counted from zero again
    }

    #[test]
    fn first_sample_closes_the_gate_before_writers_start() {
        let wm = DiskWatermark::new(20, 100, 150).unwrap();
        let gate = ImportGate::default();
        let mut g = Guard::new(wm);
        assert!(!apply(g.sample(50), 50, &wm, &gate.slot(0)));
        assert!(gate.stopped());
        let gate = ImportGate::default();
        let mut g = Guard::new(wm);
        assert!(!apply(g.sample(500), 500, &wm, &gate.slot(0)));
        assert!(!gate.stopped());
    }

    /// the gate is closed while any filesystem's bit is set, and reopens only when every bit
    /// is clear.
    #[test]
    fn the_gate_reopens_only_when_every_filesystem_is_admissible() {
        let gate = ImportGate::default();
        let (data, history) = (gate.slot(0), gate.slot(1));
        assert!(!gate.stopped());
        history.set(true);
        assert!(gate.stopped(), "a full history volume stops block writes");
        data.set(true);
        data.set(false);
        assert!(
            gate.stopped(),
            "the datadir recovering does not open the gate"
        );
        history.set(false);
        assert!(!gate.stopped());
        // the legacy single-bit setter is the datadir's bit
        gate.set(true);
        history.set(true);
        gate.set(false);
        assert!(gate.stopped());
    }

    #[test]
    fn a_tree_inside_the_datadir_is_on_its_filesystem() {
        let d = std::env::temp_dir();
        assert!(same_filesystem(&d, &d.join(".")));
        assert!(!same_filesystem(&d, &d.join("no-such-dir-673")));
    }

    #[test]
    fn admit_reads_this_filesystem() {
        // a stop line of one byte: admitted on any filesystem with space left, so the test does not
        // depend on how full the test host is (the default stop line is 2 GiB)
        let low = Limits {
            disk_exit_pct: 0,
            disk_exit_min_bytes: 0,
            disk_stop_pct: 0,
            disk_stop_min_bytes: 1,
            disk_resume_pct: 0,
            disk_resume_min_bytes: 2,
            ..Limits::default()
        };
        assert!(admit(Path::new("."), &low).is_ok());
        // a stop line above any disk: refused
        let l = Limits {
            disk_stop_pct: 99,
            disk_resume_pct: 100,
            disk_stop_min_bytes: u64::MAX / 4,
            disk_resume_min_bytes: u64::MAX / 2,
            ..Limits::default()
        };
        assert!(admit(Path::new("."), &l).is_err());
    }

    #[test]
    fn statvfs_counts_are_fragment_units() {
        assert_eq!(
            sizes(4096, 4096, 1000, 600),
            Some((4096 * 1000, 4096 * 600))
        );
        // no fragment size: the block size counts
        assert_eq!(sizes(0, 1024, 1000, 600), Some((1024 * 1000, 1024 * 600)));
        assert_eq!(sizes(u64::MAX, 1, 2, 1), None);
    }

    /// Hive engine-api P9/P10: a reading that needs a child program fails when the host cannot
    /// run one in time, and three such failures closed the gate on a healthy disk. The test
    /// binary runs this test again with an empty PATH, where no `df` can be found.
    #[test]
    fn reading_free_space_starts_no_program() {
        if std::env::var_os("XONE_DISKGUARD_NO_PATH").is_some() {
            let (total, free) = space(Path::new(".")).unwrap();
            assert!(total > 0 && free <= total);
            return;
        }
        let name = "diskguard::tests::reading_free_space_starts_no_program";
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads", "1"])
            .env("PATH", "")
            .env("XONE_DISKGUARD_NO_PATH", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "reading free space without PATH failed: {text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A hung mount holds one helper thread, not one per sample, and readings run
    /// again once it returns.
    #[test]
    fn a_hung_reading_holds_one_thread_not_one_per_sample() {
        let ran = Arc::new(AtomicU32::new(0));
        let (release_tx, release) = mpsc::channel::<()>();
        let release = Arc::new(Mutex::new(release));
        let p = Path::new("/xone-test-hung-mount");
        for _ in 0..5 {
            let (ran, release) = (ran.clone(), release.clone());
            let r = read_once(p, Duration::from_millis(50), move |_| {
                ran.fetch_add(1, Ordering::SeqCst);
                let _ = release.lock().unwrap().recv();
                Ok(())
            });
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
        assert_eq!(ran.load(Ordering::SeqCst), 1, "one helper thread");
        drop(release_tx);
        let again = (0..200).any(|_| {
            thread::sleep(Duration::from_millis(10));
            read_once(p, Duration::from_secs(1), |_| Ok(())).is_ok()
        });
        assert!(again, "readings run again after the hung one returns");
    }

    /// 100 GiB with 50 GiB free: above the default stop and exit lines on any host. The real
    /// reading of the temp dir made both prune tests fail on a nearly full test host.
    fn half_free(_: &Path) -> io::Result<(u64, u64)> {
        Ok((100 << 30, 50 << 30))
    }

    fn prune_guard(run: impl Fn() + Send + Sync + 'static) -> DiskGuard {
        DiskGuard::new(
            std::env::temp_dir(),
            Limits {
                disk_sample_secs: 1,
                ..Limits::default()
            },
            ImportGate::default(),
            Shutdown::default(),
        )
        .reading(half_free)
        .with_prune(PruneTrigger {
            below: u64::MAX,
            cooldown: Duration::ZERO,
            run: Arc::new(run),
        })
    }

    /// A long triggered prune runs off the sampling thread, one at a time, and `stop()`
    /// returns only once it is done: it writes the database, which closes after the guard.
    #[test]
    fn a_long_prune_does_not_hold_the_sampler() {
        let (started_tx, started) = mpsc::channel::<()>();
        let (release_tx, release) = mpsc::channel::<()>();
        let (started_tx, release) = (Mutex::new(started_tx), Mutex::new(release));
        let mut guard = prune_guard(move || {
            let _ = started_tx.lock().unwrap().send(());
            let _ = release.lock().unwrap().recv();
        });
        guard.start().unwrap();
        started.recv_timeout(Duration::from_secs(10)).unwrap();
        let (stopped_tx, stopped) = mpsc::channel();
        thread::spawn(move || {
            guard.stop();
            let _ = stopped_tx.send(());
        });
        // longer than one sample period: the sampler went round and did not start a second prune
        assert!(
            stopped.recv_timeout(Duration::from_millis(1500)).is_err(),
            "stop() waits for the running prune"
        );
        assert!(started.try_recv().is_err(), "one prune at a time");
        drop(release_tx);
        assert!(
            stopped.recv_timeout(Duration::from_secs(5)).is_ok(),
            "the guard stopped once the prune finished"
        );
    }

    /// A panic in the prune clears the in-flight flag, so the next trigger runs again.
    #[test]
    fn a_panicked_prune_does_not_block_the_next_one() {
        let runs = Arc::new(AtomicU32::new(0));
        let r = runs.clone();
        let mut guard = prune_guard(move || {
            if r.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("first prune fails");
            }
        });
        guard.start().unwrap();
        let t = std::time::Instant::now();
        while runs.load(Ordering::SeqCst) < 2 && t.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(50));
        }
        guard.stop();
        assert!(
            runs.load(Ordering::SeqCst) >= 2,
            "a prune ran after the panic"
        );
    }

    #[test]
    fn a_real_reading_of_this_filesystem() {
        let (total, free) = space(Path::new(".")).unwrap();
        assert!(total > 0 && free <= total);
    }

    /// when the volume grows, the stop line follows its new size: a free amount that was
    /// below the old line is above the new one only if the line moved, and the state is kept.
    #[test]
    fn a_resized_volume_moves_the_lines_and_keeps_the_state() {
        let small = DiskWatermark::new(20, 100, 150).unwrap();
        let big = DiskWatermark::new(200, 1000, 1500).unwrap();
        let mut g = Guard::new(small);
        assert_eq!(g.sample(500), Event::None);
        // 500 free is plenty for the small volume; on the grown one it is below the stop line
        g.set_watermark(big);
        assert_eq!(g.sample(500), Event::Alarm);
        assert_eq!(g.state(), Action::StopImportAlarm);
        // and shrinking the lines back resumes it above the old resume line
        g.set_watermark(small);
        assert_eq!(g.sample(500), Event::Resumed);
    }
}
