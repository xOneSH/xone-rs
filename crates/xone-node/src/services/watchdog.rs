//! A liveness watchdog that survives a deadlock. Off unless systemd sets
//! `WATCHDOG_USEC` (the unit has `WatchdogSec=`). A plain thread sends `WATCHDOG=1` every half
//! interval, but only while the node shows progress: the head moved or the Engine API answered
//! within [`super::stall::limit_secs`]. It reads the history with `try_read`, so a lock held for
//! ever never parks it. On the first missed ping it logs every thread's kernel state, then stops
//! pinging and systemd kills the unit.
//!
//! Two deliberate limits. During the initial sync (`!initial_sync_done()`) it always pings, as
//! the stall task stays quiet then: snap sync moves state, not the head, and a node with no peer
//! yet shows no progress. After it, a chain that halts with no fault in this process (lost
//! quorum, a down consensus client) also counts as no progress, so the unit restarts every
//! limit + `WatchdogSec=`. That is the intended trade; set `WatchdogSec=` well above the
//! longest halt the fleet should ride out.

use std::{
    os::unix::net::UnixDatagram,
    sync::{atomic::Ordering::Relaxed, Arc},
    time::{Duration, Instant},
};

use super::stats::NodeStats;

/// What shows progress: head number and Engine API call time.
pub type Signal = (u64, u64);

/// Pure progress check: the signal must change at least once in `limit`.
pub struct Liveness {
    last: Option<Signal>,
    moved: Instant,
    limit: Duration,
}

impl Liveness {
    pub fn new(now: Instant, limit: Duration) -> Self {
        Self {
            last: None,
            moved: now,
            limit,
        }
    }

    /// True while the node is alive. `None` (the history lock could not be taken) is no news,
    /// not progress. `syncing` (initial sync not done) is always alive and restarts the clock.
    pub fn check(&mut self, now: Instant, sig: Option<Signal>, syncing: bool) -> bool {
        if syncing {
            self.moved = now;
            return true;
        }
        if sig.is_some() && sig != self.last {
            self.last = sig;
            self.moved = now;
        }
        now.saturating_duration_since(self.moved) <= self.limit
    }
}

/// `WATCHDOG_USEC` as a duration; `None` when unset, not a number or zero. `WATCHDOG_PID`, when
/// set, must be this process.
pub fn interval(usec: Option<&str>, pid: Option<&str>) -> Option<Duration> {
    if pid.is_some_and(|p| p.parse() != Ok(std::process::id())) {
        return None;
    }
    let u: u64 = usec?.parse().ok()?;
    (u > 0).then(|| Duration::from_micros(u))
}

fn notify(path: &str, msg: &str) {
    let Ok(s) = UnixDatagram::unbound() else {
        return;
    };
    let _ = match path.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name)
                .and_then(|a| s.send_to_addr(msg.as_bytes(), &a))
        }
        #[cfg(not(target_os = "linux"))]
        Some(_) => return,
        None => s.send_to(msg.as_bytes(), path),
    };
}

/// Kernel state of every thread (name, syscall, wchan, stack when readable). Best effort:
/// `stack` needs privileges.
fn dump_threads() -> String {
    let mut out = String::new();
    let Ok(dir) = std::fs::read_dir("/proc/self/task") else {
        return out;
    };
    for t in dir.flatten() {
        let p = t.path();
        let rd = |f: &str| {
            std::fs::read_to_string(p.join(f))
                .unwrap_or_default()
                .trim()
                .replace('\n', " | ")
        };
        out += &format!(
            "\n  tid {} {}: wchan {} syscall {} stack {}",
            t.file_name().to_string_lossy(),
            rd("comm"),
            rd("wchan"),
            rd("syscall"),
            rd("stack")
        );
    }
    out
}

fn signal(stats: &NodeStats) -> Option<Signal> {
    let core = &stats.core;
    let head = core.hist.inner.try_read().ok()?.tip().header.number;
    Some((head, core.engine_tallies.last_call.load(Relaxed)))
}

/// Start the watchdog thread when the unit asks for it.
pub fn spawn(stats: Arc<NodeStats>, period_secs: u64) {
    let Some(iv) = interval(
        std::env::var("WATCHDOG_USEC").ok().as_deref(),
        std::env::var("WATCHDOG_PID").ok().as_deref(),
    ) else {
        return;
    };
    let limit = Duration::from_secs(super::stall::limit_secs(period_secs));
    let Ok(sock) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    let stats2 = stats.clone();
    // Read only the latch: initial_sync_done() can block on the chain lock and peers mutex.
    // The stall watcher (stall.rs) sets the latch.
    run_thread(
        iv,
        limit,
        sock,
        move || signal(&stats),
        move || !stats2.initial_sync.load(Relaxed),
    );
}

fn run_thread(
    iv: Duration,
    limit: Duration,
    sock: String,
    signal: impl Fn() -> Option<Signal> + Send + 'static,
    syncing: impl Fn() -> bool + Send + 'static,
) {
    let _ = std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || {
            let mut l = Liveness::new(Instant::now(), limit);
            let mut dumped = false;
            loop {
                if l.check(Instant::now(), signal(), syncing()) {
                    dumped = false;
                    notify(&sock, "WATCHDOG=1");
                } else if !dumped {
                    dumped = true;
                    tracing::error!(target: "chain", "watchdog: no progress for {} s, no longer notifying systemd; threads:{}", limit.as_secs(), dump_threads());
                }
                std::thread::sleep(iv / 2);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pings_only_while_the_signal_moves() {
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        let mut l = Liveness::new(t0, Duration::from_secs(60));
        assert!(l.check(s(10), Some((1, 0)), false));
        // same signal: alive until the limit, then not
        assert!(l.check(s(70), Some((1, 0)), false));
        assert!(!l.check(s(71), Some((1, 0)), false));
        // a lock that cannot be read is no progress either
        assert!(!l.check(s(100), None, false));
        // the head moves: alive again
        assert!(l.check(s(101), Some((2, 0)), false));
        // an Engine API answer alone also counts
        assert!(l.check(s(150), Some((2, 9)), false));
    }

    #[test]
    fn off_without_watchdog_usec() {
        assert_eq!(interval(None, None), None);
        assert_eq!(interval(Some("0"), None), None);
        assert_eq!(interval(Some("x"), None), None);
        assert_eq!(
            interval(Some("60000000"), None),
            Some(Duration::from_secs(60))
        );
        let me = std::process::id().to_string();
        assert!(interval(Some("1"), Some(&me)).is_some());
        assert_eq!(interval(Some("1"), Some("1")), None);
    }

    #[test]
    fn initial_sync_with_a_pinned_head_stays_alive() {
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        let mut l = Liveness::new(t0, Duration::from_secs(60));
        assert!(l.check(s(1000), Some((1, 0)), true));
        // sync ends: the clock starts then, not at boot
        assert!(l.check(s(1030), Some((1, 0)), false));
        assert!(!l.check(s(1091), Some((1, 0)), false));
    }

    #[test]
    fn a_write_held_lock_gives_no_signal_and_no_progress() {
        let h = std::sync::RwLock::new(1u64);
        let _w = h.write().unwrap();
        let sig = h.try_read().ok().map(|g| (*g, 0));
        let t0 = Instant::now();
        let mut l = Liveness::new(t0, Duration::from_secs(60));
        assert!(!l.check(t0 + Duration::from_secs(61), sig, false));
    }

    /// End to end: a fake NOTIFY_SOCKET receives pings while the chain lock is free and none
    /// once a thread parks on it (the engine thread stuck on the history lock).
    #[test]
    fn parked_engine_thread_stops_the_pings() {
        let dir = std::env::temp_dir().join(format!("wd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let hist = Arc::new(std::sync::RwLock::new(1u64));
        let h = hist.clone();
        run_thread(
            Duration::from_millis(40),
            Duration::from_millis(300),
            path.to_str().unwrap().into(),
            move || h.try_read().ok().map(|g| (*g, 0)),
            || false,
        );
        let mut buf = [0u8; 16];
        let n = rx.recv(&mut buf).expect("a ping while the lock is free");
        assert_eq!(&buf[..n], b"WATCHDOG=1");
        let _parked = hist.write().unwrap();
        // pings in flight, then the limit passes
        std::thread::sleep(Duration::from_millis(700));
        // bounded drain: a regression that keeps pinging fails instead of hanging
        let end = Instant::now() + Duration::from_secs(2);
        while rx.recv(&mut buf).is_ok() && Instant::now() < end {}
        assert!(rx.recv(&mut buf).is_err(), "pinged while parked");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
