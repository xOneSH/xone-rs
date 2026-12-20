//! Bounded node lifecycle: services start in order and stop in reverse, each with a
//! deadline, so a service that blocks cannot make shutdown hang.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex, PoisonError,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// The least a service gets to stop once the total budget is spent.
const STOP_GRACE: Duration = Duration::from_millis(100);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ServiceError(pub String);

pub trait Service: Send {
    fn name(&self) -> &str;
    fn start(&mut self) -> Result<(), ServiceError>;
    /// May block; the node gives up on it at its deadline. Also called after `start` failed part
    /// way, so it must release whatever `start` acquired before the failure and must not
    /// assume the service ever ran.
    fn stop(&mut self);
}

/// Why the node did not exit cleanly.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeError {
    #[error("service `{service}` failed to start: {reason}")]
    StartFailed { service: String, reason: String },
    #[error("services did not stop within their deadline: {0:?}")]
    StopTimeout(Vec<String>),
    #[error("the datadir filesystem is out of free space (disk watermark exit line)")]
    DiskFull,
    #[error("critical worker `{worker}` ended while the node ran: {reason}")]
    WorkerFailed { worker: String, reason: String },
}

impl NodeError {
    /// Code 6 is taken by [`crate::syncstop::HALT_EXIT_CODE`].
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::StartFailed { .. } => 1,
            Self::StopTimeout(_) => 3,
            Self::DiskFull => 4,
            Self::WorkerFailed { .. } => 5,
        }
    }
}

/// Stop requests from signals or callers. Only the first one counts.
#[derive(Clone, Default)]
pub struct Shutdown(Arc<AtomicBool>);

impl Shutdown {
    /// True for the first request only; later ones are no-ops.
    pub fn request(&self) -> bool {
        !self.0.swap(true, Ordering::SeqCst)
    }

    pub fn is_requested(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// SIGTERM and SIGINT request a stop. The handlers stay installed, so a second
    /// signal during the stop does not kill the process or start another stop.
    /// SIGHUP (a closed terminal, `kill -HUP`, a logrotate hook) is caught and logged so its
    /// default action does not end the node without the bounded stop; with
    /// `--permissions.nodes` the net service also reloads the allowlist on it.
    pub fn install_signals(&self) -> std::io::Result<()> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        let mut signals = signal_hook::iterator::Signals::new([SIGTERM, SIGINT, SIGHUP])?;
        let me = self.clone();
        thread::Builder::new()
            .name("signals".into())
            .spawn(move || {
                for sig in signals.forever() {
                    if sig == SIGHUP {
                        eprintln!("node: SIGHUP received; not stopping (send SIGTERM to stop)");
                    } else {
                        me.request();
                    }
                }
            })
            .map(|_| ())
    }
}

/// Watches the critical workers: a worker that returns or panics while the node is not
/// draining is a fault. The first fault is the node's one terminal event: it is logged once, readiness
/// fails at once, and [`Node::run_with`] stops the services in order and returns
/// [`NodeError::WorkerFailed`]. Later faults (the knock-on ends of other workers) are ignored.
#[derive(Clone, Default)]
pub struct Supervisor {
    fault: Arc<Mutex<Option<(String, String)>>>,
    draining: Shutdown,
}

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic".into())
}

impl Supervisor {
    /// Records the fault of `worker` unless the node is draining or another fault came first.
    /// True when this call was the terminal event.
    pub fn fail(&self, worker: &str, reason: &str) -> bool {
        if self.draining.is_requested() {
            return false;
        }
        let mut f = self.fault.lock().unwrap_or_else(PoisonError::into_inner);
        if f.is_some() {
            return false;
        }
        eprintln!("node: critical worker `{worker}` ended: {reason}; stopping the node");
        *f = Some((worker.to_owned(), reason.to_owned()));
        true
    }

    /// The first fault: (worker, reason).
    pub fn fault(&self) -> Option<(String, String)> {
        self.fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn is_faulted(&self) -> bool {
        self.fault().is_some()
    }

    /// Runs `f` on a thread of its own; its return or panic outside a drain is a fault.
    pub fn thread(
        &self,
        name: &str,
        f: impl FnOnce() + Send + 'static,
    ) -> std::io::Result<JoinHandle<()>> {
        let me = self.clone();
        let worker = name.to_owned();
        thread::Builder::new().name(name.into()).spawn(move || {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
                Ok(()) => me.fail(&worker, "returned"),
                Err(p) => me.fail(&worker, &format!("panicked: {}", panic_text(&*p))),
            };
        })
    }

    /// Spawns `f` on `rt`; its return or panic outside a drain is a fault. The handle ends when `f` does.
    pub fn task(
        &self,
        rt: &tokio::runtime::Handle,
        name: &'static str,
        f: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        let inner = rt.spawn(f);
        rt.spawn(async move {
            match inner.await {
                Ok(()) => me.fail(name, "returned"),
                Err(e) if e.is_panic() => {
                    me.fail(name, &format!("panicked: {}", panic_text(&*e.into_panic())))
                }
                // cancelled: the runtime is shutting down
                Err(_) => false,
            };
        })
    }
}

pub struct Node {
    services: Vec<Box<dyn Service>>,
    started: usize,
    stopped: bool,
    /// Asked by a service (the disk guard), as opposed to the operator's signal.
    internal_stop: Shutdown,
    /// Set when [`Node::stop`] begins, before any service drains: readiness reads it.
    draining: Shutdown,
    /// Asked by a service whose work is done (`--exitwhensynced`): a clean stop, exit 0.
    finished: Shutdown,
    supervisor: Supervisor,
    per_service: Duration,
    total: Duration,
}

impl Node {
    /// `per_service` bounds one stop, `total` the whole shutdown.
    pub fn new(per_service: Duration, total: Duration) -> Self {
        let draining = Shutdown::default();
        Self {
            supervisor: Supervisor {
                fault: Arc::default(),
                draining: draining.clone(),
            },
            services: vec![],
            started: 0,
            stopped: false,
            internal_stop: Shutdown::default(),
            draining,
            finished: Shutdown::default(),
            per_service,
            total,
        }
    }

    /// A handle a service can use to stop the node: `run` then stops and returns [`NodeError::DiskFull`].
    pub fn internal_stop(&self) -> Shutdown {
        self.internal_stop.clone()
    }

    /// Requested once [`Node::stop`] starts (operator signal, internal stop or a failed start),
    /// before the first service stops. `/readyz` turns 503 on it while the listeners still run.
    pub fn draining(&self) -> Shutdown {
        self.draining.clone()
    }

    /// A handle a service can use to end the run cleanly: `run` then stops and returns `Ok`.
    pub fn finished(&self) -> Shutdown {
        self.finished.clone()
    }

    /// The handle the services register their critical workers with.
    pub fn supervisor(&self) -> Supervisor {
        self.supervisor.clone()
    }

    pub fn add(&mut self, s: Box<dyn Service>) {
        self.services.push(s);
    }

    /// Start in order. On a failure the failing service is stopped first, releasing what it
    /// acquired before it failed (a bound port, spawned tasks), then the services already started,
    /// in reverse.
    pub fn start(&mut self) -> Result<(), NodeError> {
        for i in 0..self.services.len() {
            if let Err(e) = self.services[i].start() {
                let service = self.services[i].name().to_owned();
                // the partly started service is the first one `stop` pops
                self.started = i + 1;
                let _ = self.stop();
                return Err(NodeError::StartFailed {
                    service,
                    reason: e.0,
                });
            }
            self.started = i + 1;
        }
        Ok(())
    }

    /// Stop the started services in reverse. Runs once; later calls return Ok.
    pub fn stop(&mut self) -> Result<(), NodeError> {
        if std::mem::replace(&mut self.stopped, true) {
            return Ok(());
        }
        self.draining.request();
        self.services.truncate(self.started);
        let begin = Instant::now();
        let mut late = vec![];
        while let Some(mut s) = self.services.pop() {
            let name = s.name().to_owned();
            // A slow service must not zero the budget of the ones after it: they would be
            // reported late though they stop at once, and exit 3 follows. Each gets a short grace.
            let budget = self
                .per_service
                .min(self.total.saturating_sub(begin.elapsed()).max(STOP_GRACE));
            let (tx, rx) = mpsc::channel();
            let spawned = thread::Builder::new()
                .name(format!("stop-{name}"))
                .spawn(move || {
                    s.stop();
                    // Release the service (datadir lock, runtime, `Arc<Core>`) before
                    // acknowledging: the caller may reopen the same datadir at once.
                    drop(s);
                    let _ = tx.send(());
                });
            // A service still blocked at its deadline keeps its thread; the process exit
            // reaps it.
            if spawned.is_err() || rx.recv_timeout(budget).is_err() {
                late.push(name);
            }
        }
        if late.is_empty() {
            Ok(())
        } else {
            Err(NodeError::StopTimeout(late))
        }
    }

    /// Start, wait for a shutdown request, stop. Calls `started` once every service has
    /// started; a failed start never calls it.
    pub fn run_with(
        &mut self,
        shutdown: &Shutdown,
        started: impl FnOnce(),
    ) -> Result<(), NodeError> {
        self.start()?;
        started();
        while !shutdown.is_requested()
            && !self.internal_stop.is_requested()
            && !self.finished.is_requested()
            && !self.supervisor.is_faulted()
        {
            thread::sleep(Duration::from_millis(10));
        }
        let cause = match self.supervisor.fault() {
            Some((worker, reason)) => Some(NodeError::WorkerFailed { worker, reason }),
            None if self.internal_stop.is_requested() => Some(NodeError::DiskFull),
            None => None,
        };
        let stopped = self.stop();
        // The stop cause sets the exit code; a late service must not hide it.
        match (cause, stopped) {
            (Some(cause), Err(NodeError::StopTimeout(late))) => {
                eprintln!("node: services did not stop within their deadline: {late:?}");
                Err(cause)
            }
            (Some(cause), _) => Err(cause),
            (None, stopped) => stopped,
        }
    }
}

#[cfg(test)]
mod sighup_tests {
    use super::Shutdown;

    /// SIGHUP neither kills the process (its default action) nor starts a stop.
    #[test]
    fn sighup_is_caught_and_does_not_stop() {
        let s = Shutdown::default();
        s.install_signals().unwrap();
        signal_hook::low_level::raise(signal_hook::consts::SIGHUP).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!s.is_requested());
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{atomic::AtomicU64, Mutex};

    use super::*;

    /// Does nothing.
    struct NoopService(pub &'static str);

    impl Service for NoopService {
        fn name(&self) -> &str {
            self.0
        }
        fn start(&mut self) -> Result<(), ServiceError> {
            Ok(())
        }
        fn stop(&mut self) {}
    }

    /// Counts ticks on its own thread.
    struct TickingService {
        ticks: Arc<AtomicU64>,
        quit: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl TickingService {
        fn new() -> (Self, Arc<AtomicU64>) {
            let ticks = Arc::new(AtomicU64::new(0));
            let s = Self {
                ticks: ticks.clone(),
                quit: Arc::new(AtomicBool::new(false)),
                worker: None,
            };
            (s, ticks)
        }
    }

    impl Service for TickingService {
        fn name(&self) -> &str {
            "ticking"
        }
        fn start(&mut self) -> Result<(), ServiceError> {
            let (ticks, quit) = (self.ticks.clone(), self.quit.clone());
            let h = thread::Builder::new()
                .name("ticking".into())
                .spawn(move || {
                    while !quit.load(Ordering::SeqCst) {
                        ticks.fetch_add(1, Ordering::SeqCst);
                        thread::sleep(Duration::from_millis(1));
                    }
                })
                .map_err(|e| ServiceError(e.to_string()))?;
            self.worker = Some(h);
            Ok(())
        }
        fn stop(&mut self) {
            self.quit.store(true, Ordering::SeqCst);
            if let Some(h) = self.worker.take() {
                let _ = h.join();
            }
        }
    }

    /// Records start/stop into a shared log; optionally blocks in stop or fails start.
    struct Fake {
        name: &'static str,
        log: Arc<Mutex<Vec<String>>>,
        stops: Arc<AtomicU64>,
        block_stop: bool,
        fail_start: bool,
    }

    fn fake(name: &'static str, log: &Arc<Mutex<Vec<String>>>) -> Fake {
        Fake {
            name,
            log: log.clone(),
            stops: Arc::new(AtomicU64::new(0)),
            block_stop: false,
            fail_start: false,
        }
    }

    fn push(log: &Arc<Mutex<Vec<String>>>, s: String) {
        if let Ok(mut l) = log.lock() {
            l.push(s);
        }
    }

    fn snapshot(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        log.lock().map(|l| l.clone()).unwrap_or_default()
    }

    impl Service for Fake {
        fn name(&self) -> &str {
            self.name
        }
        fn start(&mut self) -> Result<(), ServiceError> {
            if self.fail_start {
                return Err(ServiceError("boom".into()));
            }
            push(&self.log, format!("start {}", self.name));
            Ok(())
        }
        fn stop(&mut self) {
            self.stops.fetch_add(1, Ordering::SeqCst);
            push(&self.log, format!("stop {}", self.name));
            if self.block_stop {
                thread::sleep(Duration::from_secs(60));
            }
        }
    }

    fn node() -> Node {
        Node::new(Duration::from_millis(200), Duration::from_millis(500))
    }

    /// Starts one supervised worker that panics after `after`, and one that would end only on stop.
    struct Crashy {
        sup: Supervisor,
        after: Duration,
        stop: Arc<AtomicBool>,
        log: Arc<Mutex<Vec<String>>>,
        rt: tokio::runtime::Runtime,
    }

    impl Service for Crashy {
        fn name(&self) -> &str {
            "sync"
        }
        fn start(&mut self) -> Result<(), ServiceError> {
            let after = self.after;
            self.sup
                .thread("sync-worker", move || {
                    thread::sleep(after);
                    panic!("forced sync-worker panic");
                })
                .map_err(|e| ServiceError(e.to_string()))?;
            let stop = self.stop.clone();
            // a worker that the stop ends: never a fault
            self.sup.task(self.rt.handle(), "follower", async move {
                while !stop.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
            Ok(())
        }
        fn stop(&mut self) {
            push(&self.log, "stop sync".into());
            self.stop.store(true, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// a critical worker's panic is one terminal event; readiness (the fault) is set at once,
    /// the services stop in order, and the knock-on end of the other worker during the stop is not
    /// a second event.
    #[test]
    fn a_worker_panic_stops_the_node_once_and_in_order() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = node();
        let sup = n.supervisor();
        n.add(Box::new(fake("net", &log)));
        n.add(Box::new(Crashy {
            sup: sup.clone(),
            after: Duration::from_millis(30),
            stop: Arc::default(),
            log: log.clone(),
            rt: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap(),
        }));
        let t = Instant::now();
        let r = n.run_with(&Shutdown::default(), || {});
        assert!(t.elapsed() < Duration::from_secs(2));
        let want = NodeError::WorkerFailed {
            worker: "sync-worker".into(),
            reason: "panicked: forced sync-worker panic".into(),
        };
        assert_eq!(r, Err(want.clone()));
        assert_eq!(want.exit_code(), 5);
        assert!(sup.is_faulted());
        assert_eq!(snapshot(&log), ["start net", "stop sync", "stop net"]);
        // a later end is ignored: the first fault stays the terminal one
        assert!(!sup.fail("other", "returned"));
        assert_eq!(sup.fault().unwrap().0, "sync-worker");
    }

    /// A worker that returns on its own is a fault too; one that ends after the drain began is not.
    #[test]
    fn worker_returns_are_faults_only_outside_a_drain() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let n = node();
        let sup = n.supervisor();
        let h = sup.task(rt.handle(), "peer-events", async {});
        rt.block_on(h).unwrap();
        assert_eq!(sup.fault(), Some(("peer-events".into(), "returned".into())));

        let mut n = node();
        let sup = n.supervisor();
        n.stop().unwrap(); // draining from here
        let h = sup.thread("producer", || {}).unwrap();
        h.join().unwrap();
        assert!(!sup.is_faulted());
    }

    #[test]
    fn an_internal_stop_ends_run_with_disk_full_after_stopping_services() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = node();
        n.add(Box::new(fake("a", &log)));
        n.internal_stop().request();
        assert_eq!(
            n.run_with(&Shutdown::default(), || {}),
            Err(NodeError::DiskFull)
        );
        assert_eq!(snapshot(&log), ["start a", "stop a"]);
        assert_eq!(NodeError::DiskFull.exit_code(), 4);
    }

    #[test]
    fn draining_is_set_before_the_first_service_stops() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = node();
        n.add(Box::new(fake("a", &log)));
        let draining = n.draining();
        n.start().unwrap();
        assert!(!draining.is_requested());
        n.stop().unwrap();
        assert!(draining.is_requested());
    }

    #[test]
    fn starts_in_order_stops_in_reverse() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = node();
        for name in ["a", "b", "c"] {
            n.add(Box::new(fake(name, &log)));
        }
        assert_eq!(n.start(), Ok(()));
        assert_eq!(n.stop(), Ok(()));
        assert_eq!(
            snapshot(&log),
            ["start a", "start b", "start c", "stop c", "stop b", "stop a"]
        );
    }

    #[test]
    fn failed_start_releases_the_partial_service_then_earlier_ones() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = node();
        n.add(Box::new(fake("a", &log)));
        let mut bad = fake("b", &log);
        bad.fail_start = true;
        n.add(Box::new(bad));
        n.add(Box::new(fake("c", &log)));
        let err = n.start();
        assert!(matches!(err, Err(NodeError::StartFailed { ref service, .. }) if service == "b"));
        // the failed service releases its partial start first, then the earlier one; the later
        // one never started and is not stopped
        assert_eq!(snapshot(&log), ["start a", "stop b", "stop a"]);
    }

    #[test]
    fn blocked_service_cannot_hang_shutdown() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = node();
        n.add(Box::new(fake("good", &log)));
        let mut slow = fake("slow", &log);
        slow.block_stop = true;
        n.add(Box::new(slow));
        let sd = Shutdown::default();
        sd.request();
        let begin = Instant::now();
        let r = n.run_with(&sd, || {});
        assert!(
            begin.elapsed() < Duration::from_millis(900),
            "{:?}",
            begin.elapsed()
        );
        assert_eq!(r, Err(NodeError::StopTimeout(vec!["slow".into()])));
        assert_eq!(r.as_ref().err().map(NodeError::exit_code), Some(3));
        // the service after the blocked one (in stop order) still stopped
        assert!(snapshot(&log).contains(&"stop good".to_owned()));
    }

    /// Stops in a few ms.
    struct Brief(Fake);

    impl Service for Brief {
        fn name(&self) -> &str {
            self.0.name
        }
        fn start(&mut self) -> Result<(), ServiceError> {
            self.0.start()
        }
        fn stop(&mut self) {
            thread::sleep(Duration::from_millis(20));
            self.0.stop();
        }
    }

    /// A slow service that stops first spends the whole total budget; the instant ones after it
    /// are not reported late (the 6 Dec exit-3 cascade: ethstats, pool, chain, ... all "late").
    #[test]
    fn slow_first_stop_does_not_make_instant_services_late() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = Node::new(Duration::from_millis(300), Duration::from_millis(300));
        // a few ms each, so a zero budget cannot be met by luck
        for name in ["a", "b", "c"] {
            n.add(Box::new(Brief(fake(name, &log))));
        }
        let mut slow = fake("slow", &log);
        slow.block_stop = true;
        n.add(Box::new(slow));
        n.start().unwrap();
        assert_eq!(n.stop(), Err(NodeError::StopTimeout(vec!["slow".into()])));
    }

    #[test]
    fn ten_stop_requests_make_one_stop() {
        let sd = Shutdown::default();
        assert_eq!((0..10).filter(|_| sd.request()).count(), 1);
        let log = Arc::new(Mutex::new(vec![]));
        let f = fake("a", &log);
        let stops = f.stops.clone();
        let mut n = node();
        n.add(Box::new(f));
        assert_eq!(n.run_with(&sd, || {}), Ok(()));
        for _ in 0..10 {
            assert_eq!(n.stop(), Ok(()));
        }
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn ticking_service_runs_and_stops() {
        let (t, ticks) = TickingService::new();
        let mut n = node();
        n.add(Box::new(NoopService("noop")));
        n.add(Box::new(t));
        assert_eq!(n.start(), Ok(()));
        let begin = Instant::now();
        while ticks.load(Ordering::SeqCst) == 0 && begin.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(ticks.load(Ordering::SeqCst) > 0);
        assert_eq!(n.stop(), Ok(()));
        let after = ticks.load(Ordering::SeqCst);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(ticks.load(Ordering::SeqCst), after);
    }

    #[test]
    fn a_finished_service_stops_the_node_cleanly() {
        let mut node = Node::new(Duration::from_secs(1), Duration::from_secs(2));
        node.add(Box::new(NoopService("x")));
        node.finished().request();
        assert_eq!(node.run_with(&Shutdown::default(), || {}), Ok(()));
    }

    /// a worker fault while a service blocks in stop still exits with the fault (5), not 3.
    #[test]
    fn a_stop_timeout_does_not_hide_a_worker_fault() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = node();
        let mut slow = fake("slow", &log);
        slow.block_stop = true;
        n.add(Box::new(slow));
        assert!(n.supervisor().fail("import", "panicked: boom"));
        let r = n.run_with(&Shutdown::default(), || {});
        assert_eq!(
            r,
            Err(NodeError::WorkerFailed {
                worker: "import".into(),
                reason: "panicked: boom".into(),
            })
        );
        assert_eq!(r.unwrap_err().exit_code(), 5);
    }

    /// The disk guard's stop wins over a stop timeout too.
    #[test]
    fn a_stop_timeout_does_not_hide_disk_full() {
        let log = Arc::new(Mutex::new(vec![]));
        let mut n = node();
        let mut slow = fake("slow", &log);
        slow.block_stop = true;
        n.add(Box::new(slow));
        n.internal_stop().request();
        assert_eq!(
            n.run_with(&Shutdown::default(), || {}),
            Err(NodeError::DiskFull)
        );
    }
}
