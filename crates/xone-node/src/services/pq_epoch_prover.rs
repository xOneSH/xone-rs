//! Off-critical-path epoch prover daemon for non-masternode full nodes (Option B driver of
//! the epoch prover hook in `xone-consensus`, `spec/consensus/pq-epoch-prover-hook.md`).
//!
//! Off by default. The daemon runs [`EpochProverBackend`] jobs on a small pool of named OS
//! threads, never on the consensus path. Every backend call runs inside `catch_unwind`, so a
//! panicking backend records a failure and trips the circuit breaker instead of taking the node
//! down. No prover is linked: an enabled daemon needs a backend and a verifier supplied by the
//! caller, and refuses to start without them.

use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use alloy_primitives::B256;
use std::thread::JoinHandle;

use xone_consensus::v2::pq_epoch_prover::{
    Completion, EpochProofEnvelope, EpochProofInput, EpochProofVerifier, EpochProverBackend,
    EpochProverError, EpochProverQueue, NodeRole, OptionBEpochProofVerifier, OptionBEpochProver,
};

/// Default worker threads.
pub const DEFAULT_PROVER_THREADS: usize = 1;
/// Hard cap on worker threads.
pub const MAX_PROVER_THREADS: usize = 4;
/// Consecutive backend failures or panics that open the circuit breaker.
pub const CIRCUIT_BREAKER_FAILURES: u32 = 3;
/// Completed proofs kept until taken; the oldest is dropped beyond this.
pub const MAX_COMPLETED_PROOFS: usize = 64;

/// Prover backend selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EpochProverBackendKind {
    /// No prover configured.
    #[default]
    None,
    /// Built-in concrete Option B epoch prover and verifier (`0xe6`-`0xe8`).
    OptionB,
    /// A backend and verifier supplied by the caller ([`EpochProverBackends`]).
    External,
}

impl EpochProverBackendKind {
    pub fn parse(v: &str) -> Option<Self> {
        match v {
            "none" => Some(Self::None),
            "option-b" | "optionb" => Some(Self::OptionB),
            "external" => Some(Self::External),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::OptionB => "option-b",
            Self::External => "external",
        }
    }
}

/// Built-in Option B backend factory and verifier for `--pq.epoch-prover.backend=option-b`.
pub fn builtin_option_b_backends() -> EpochProverBackends {
    EpochProverBackends {
        factory: Arc::new(|| Box::new(OptionBEpochProver)),
        verifier: Arc::new(OptionBEpochProofVerifier),
    }
}

/// Operator configuration (`--pq.epoch-prover*`). Off by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochProverConfig {
    pub enabled: bool,
    pub threads: usize,
    pub backend: EpochProverBackendKind,
}

impl Default for EpochProverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threads: DEFAULT_PROVER_THREADS,
            backend: EpochProverBackendKind::None,
        }
    }
}

/// A backend factory (one backend per worker thread) and the verifier for its proofs.
#[derive(Clone)]
pub struct EpochProverBackends {
    pub factory: Arc<dyn Fn() -> Box<dyn EpochProverBackend + Send> + Send + Sync>,
    pub verifier: Arc<dyn EpochProofVerifier + Send + Sync>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EpochProverStartError {
    #[error(
        "--pq.epoch-prover runs the epoch prover only on a non-masternode full node; this node is a validator/masternode signer (--mine or --mine.shadow). Remove --pq.epoch-prover or run the prover on a separate full node"
    )]
    MasternodeRole,
    #[error("--pq.epoch-prover.threads must be 1..={MAX_PROVER_THREADS}, got {0}")]
    BadThreads(usize),
    #[error(
        "--pq.epoch-prover is set with --pq.epoch-prover.backend=none: pass --pq.epoch-prover.backend=option-b (or register an external backend), or remove --pq.epoch-prover"
    )]
    NoBackend,
    #[error(
        "--pq.epoch-prover.backend=external needs a registered backend and verifier; none is registered in this build"
    )]
    ExternalNotRegistered,
    #[error("the epoch prover daemon is disabled")]
    Disabled,
    #[error("cannot spawn epoch prover worker thread: {0}")]
    Spawn(String),
    #[error(transparent)]
    Queue(#[from] EpochProverError),
}

/// Startup role and configuration guard. Refuses an enabled prover on a validator/masternode
/// signer, out-of-range thread counts, and an enabled prover without a usable backend.
pub fn validate_epoch_prover_startup(
    config: &EpochProverConfig,
    is_masternode_or_validator: bool,
    backend_registered: bool,
) -> Result<(), EpochProverStartError> {
    if !(1..=MAX_PROVER_THREADS).contains(&config.threads) {
        return Err(EpochProverStartError::BadThreads(config.threads));
    }
    if !config.enabled {
        return Ok(());
    }
    validate_epoch_prover_role(config, is_masternode_or_validator)?;
    match config.backend {
        EpochProverBackendKind::None => Err(EpochProverStartError::NoBackend),
        EpochProverBackendKind::OptionB => Ok(()),
        EpochProverBackendKind::External if !backend_registered => {
            Err(EpochProverStartError::ExternalNotRegistered)
        }
        EpochProverBackendKind::External => Ok(()),
    }
}

/// Role guard: an enabled epoch prover is refused on a validator/masternode signer.
pub fn validate_epoch_prover_role(
    config: &EpochProverConfig,
    is_masternode_or_validator: bool,
) -> Result<(), EpochProverStartError> {
    if config.enabled && is_masternode_or_validator {
        return Err(EpochProverStartError::MasternodeRole);
    }
    Ok(())
}

/// Counters and circuit-breaker state of the daemon.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochProverStats {
    pub queued: u64,
    pub completed: u64,
    pub failed: u64,
    pub panicked: u64,
    pub cancelled: u64,
    pub circuit_open: bool,
}

/// A verified completed proof paired with the epoch's `last_block_hash` and `headers_root`
/// so the node can publish it over `0xe6..=0xe8`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedEpochProof {
    pub envelope: EpochProofEnvelope,
    pub last_block_hash: B256,
    pub headers_root: B256,
}

/// Process-wide Prometheus snapshot of the Option B epoch prover daemon.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochProverMetricsSnapshot {
    pub queued: u64,
    pub completed: u64,
    pub failed: u64,
    pub panicked: u64,
    pub cancelled: u64,
    pub circuit_open: bool,
    pub last_prove_ms: u64,
    pub last_proof_bytes: u64,
}

static PROVER_QUEUED: AtomicU64 = AtomicU64::new(0);
static PROVER_COMPLETED: AtomicU64 = AtomicU64::new(0);
static PROVER_FAILED: AtomicU64 = AtomicU64::new(0);
static PROVER_PANICKED: AtomicU64 = AtomicU64::new(0);
static PROVER_CANCELLED: AtomicU64 = AtomicU64::new(0);
static PROVER_CIRCUIT_OPEN: AtomicBool = AtomicBool::new(false);
static PROVER_LAST_PROVE_MS: AtomicU64 = AtomicU64::new(0);
static PROVER_LAST_PROOF_BYTES: AtomicU64 = AtomicU64::new(0);

/// Snapshot of process-wide Option B epoch prover counters for `/metrics`.
pub fn epoch_prover_metrics_snapshot() -> EpochProverMetricsSnapshot {
    EpochProverMetricsSnapshot {
        queued: PROVER_QUEUED.load(Ordering::Relaxed),
        completed: PROVER_COMPLETED.load(Ordering::Relaxed),
        failed: PROVER_FAILED.load(Ordering::Relaxed),
        panicked: PROVER_PANICKED.load(Ordering::Relaxed),
        cancelled: PROVER_CANCELLED.load(Ordering::Relaxed),
        circuit_open: PROVER_CIRCUIT_OPEN.load(Ordering::Relaxed),
        last_prove_ms: PROVER_LAST_PROVE_MS.load(Ordering::Relaxed),
        last_proof_bytes: PROVER_LAST_PROOF_BYTES.load(Ordering::Relaxed),
    }
}

struct State {
    queue: EpochProverQueue,
    completed: VecDeque<EpochProofEnvelope>,
    unannounced: VecDeque<CompletedEpochProof>,
    stats: EpochProverStats,
    consecutive_failures: u32,
    stop: bool,
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
    backends: EpochProverBackends,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Option B driver: bounded queue plus a capped pool of panic-isolated worker threads.
pub struct EpochProverDaemon {
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
}

impl EpochProverDaemon {
    /// Start the daemon on a non-masternode full node. `is_masternode_or_validator` must be the
    /// node's signer role; an enabled prover is refused there.
    pub fn start(
        config: &EpochProverConfig,
        is_masternode_or_validator: bool,
        backends: Option<EpochProverBackends>,
    ) -> Result<Self, EpochProverStartError> {
        validate_epoch_prover_startup(config, is_masternode_or_validator, backends.is_some())?;
        if !config.enabled {
            return Err(EpochProverStartError::Disabled);
        }
        let backends = match (config.backend, backends) {
            (EpochProverBackendKind::OptionB, None) => builtin_option_b_backends(),
            (_, Some(b)) => b,
            _ => return Err(EpochProverStartError::NoBackend),
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                queue: EpochProverQueue::new(NodeRole::FullNode),
                completed: VecDeque::new(),
                unannounced: VecDeque::new(),
                stats: EpochProverStats::default(),
                consecutive_failures: 0,
                stop: false,
            }),
            wake: Condvar::new(),
            backends,
        });
        let threads = config.threads.clamp(1, MAX_PROVER_THREADS);
        let mut workers = Vec::with_capacity(threads);
        for i in 0..threads {
            let s = Arc::clone(&shared);
            match std::thread::Builder::new()
                .name(format!("pq-epoch-prover-{i}"))
                .spawn(move || worker(&s))
            {
                Ok(h) => workers.push(h),
                Err(e) => {
                    let mut d = Self { shared, workers };
                    d.shutdown();
                    return Err(EpochProverStartError::Spawn(e.to_string()));
                }
            }
        }
        Ok(Self { shared, workers })
    }

    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Queue an epoch proof job.
    pub fn enqueue(&self, input: EpochProofInput) -> Result<(), EpochProverError> {
        let mut st = self.shared.lock();
        if st.stop {
            return Err(EpochProverError::BackendFailed);
        }
        st.queue.enqueue(input)?;
        st.stats.queued += 1;
        PROVER_QUEUED.fetch_add(1, Ordering::Relaxed);
        drop(st);
        self.shared.wake.notify_one();
        Ok(())
    }

    /// An accepted proof for `epoch` arrived from peers: cancel local work for it. Returns true
    /// when pending or running work was cancelled.
    pub fn on_peer_proof_accepted(&self, epoch: u64) -> bool {
        let mut st = self.shared.lock();
        let cancelled = st.queue.peer_proof_accepted(epoch);
        if cancelled {
            st.stats.cancelled += 1;
            PROVER_CANCELLED.fetch_add(1, Ordering::Relaxed);
        }
        cancelled
    }

    /// Completed, verified proofs not yet taken.
    pub fn completed_proofs(&self) -> Vec<EpochProofEnvelope> {
        self.shared.lock().completed.iter().cloned().collect()
    }

    /// Take completed, verified proofs.
    pub fn take_completed(&self) -> Vec<EpochProofEnvelope> {
        self.shared.lock().completed.drain(..).collect()
    }

    /// Drain newly completed proofs awaiting `0xe6` wire announcement without clearing `completed_proofs`.
    pub fn take_unannounced(&self) -> Vec<CompletedEpochProof> {
        self.shared.lock().unannounced.drain(..).collect()
    }

    pub fn stats(&self) -> EpochProverStats {
        let st = self.shared.lock();
        let mut s = st.stats;
        s.circuit_open = st.consecutive_failures >= CIRCUIT_BREAKER_FAILURES;
        s
    }

    pub fn metrics(&self) -> EpochProverStats {
        self.stats()
    }

    /// Pending jobs.
    pub fn pending_len(&self) -> usize {
        self.shared.lock().queue.pending_len()
    }

    /// Stop the workers and join them. An in-flight backend call finishes first.
    pub fn shutdown(&mut self) {
        {
            let mut st = self.shared.lock();
            st.stop = true;
        }
        self.shared.wake.notify_all();
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for EpochProverDaemon {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn worker(shared: &Shared) {
    let backend = catch_unwind(AssertUnwindSafe(|| (shared.backends.factory)()));
    let mut backend = match backend {
        Ok(b) => b,
        Err(_) => {
            let mut st = shared.lock();
            st.stats.panicked += 1;
            st.consecutive_failures = CIRCUIT_BREAKER_FAILURES;
            PROVER_PANICKED.fetch_add(1, Ordering::Relaxed);
            PROVER_CIRCUIT_OPEN.store(true, Ordering::Relaxed);
            return;
        }
    };
    loop {
        let job = {
            let mut st = shared.lock();
            loop {
                if st.stop {
                    return;
                }
                if st.consecutive_failures < CIRCUIT_BREAKER_FAILURES {
                    if let Ok(Some(job)) = st.queue.start_next() {
                        break job;
                    }
                }
                st = shared.wake.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
        };
        let t0 = Instant::now();
        let outcome = catch_unwind(AssertUnwindSafe(|| backend.prove(&job)));
        let prove_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut st = shared.lock();
        let panicked = outcome.is_err();
        let result = match outcome {
            Ok(r) => r,
            Err(_) => Err(EpochProverError::BackendFailed),
        };
        if panicked {
            st.stats.panicked += 1;
            PROVER_PANICKED.fetch_add(1, Ordering::Relaxed);
        }
        let verifier = Arc::clone(&shared.backends.verifier);
        match st.queue.complete(job.epoch, result, verifier.as_ref()) {
            Ok(Completion::Proved(env)) => {
                st.stats.completed += 1;
                st.consecutive_failures = 0;
                PROVER_COMPLETED.fetch_add(1, Ordering::Relaxed);
                PROVER_CIRCUIT_OPEN.store(false, Ordering::Relaxed);
                PROVER_LAST_PROVE_MS.store(prove_ms, Ordering::Relaxed);
                PROVER_LAST_PROOF_BYTES.store(
                    u64::try_from(env.proof_bytes.len()).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
                if st.completed.len() >= MAX_COMPLETED_PROOFS {
                    st.completed.pop_front();
                }
                st.completed.push_back(env.clone());
                if st.unannounced.len() >= MAX_COMPLETED_PROOFS {
                    st.unannounced.pop_front();
                }
                st.unannounced.push_back(CompletedEpochProof {
                    envelope: env,
                    last_block_hash: job.last_block_hash,
                    headers_root: job.headers_root,
                });
            }
            Ok(Completion::Cancelled) => {
                // already counted when the peer proof cancelled the running job
            }
            Err(_) => {
                st.stats.failed += 1;
                st.consecutive_failures = st.consecutive_failures.saturating_add(1);
                PROVER_FAILED.fetch_add(1, Ordering::Relaxed);
                if st.consecutive_failures >= CIRCUIT_BREAKER_FAILURES {
                    PROVER_CIRCUIT_OPEN.store(true, Ordering::Relaxed);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use alloy_primitives::B256;
    use xone_consensus::v2::pq_epoch_prover::EPOCH_PROOF_ENVELOPE_VERSION;

    use super::*;

    fn job(epoch: u64) -> EpochProofInput {
        EpochProofInput {
            epoch,
            last_block_hash: B256::repeat_byte(0x11),
            headers_root: B256::repeat_byte(0x22),
            pq_keys_root: B256::repeat_byte(0xa0),
            prev_epoch_proof_hash: B256::ZERO,
            sidecar_commitment: B256::repeat_byte(0xc0),
            quorum_cert_count: 900,
            quorum_threshold: 3,
            attestations: Vec::new(),
        }
    }

    /// Test-only backend: echoes the sidecar commitment. Makes no soundness claim.
    struct EchoBackend {
        panic_on: Option<u64>,
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
        calls: Arc<AtomicUsize>,
    }

    impl EpochProverBackend for EchoBackend {
        fn prove(
            &mut self,
            input: &EpochProofInput,
        ) -> Result<EpochProofEnvelope, EpochProverError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(g) = &self.gate {
                let mut open = g.0.lock().unwrap();
                while !*open {
                    open = g.1.wait(open).unwrap();
                }
            }

            assert!(self.panic_on.is_none(), "test backend panic");
            Ok(EpochProofEnvelope {
                version: EPOCH_PROOF_ENVELOPE_VERSION,
                epoch: input.epoch,
                pq_keys_root: input.pq_keys_root,
                prover_scheme_id: 1,
                proof_bytes: input.sidecar_commitment.as_slice().to_vec(),
            })
        }
    }

    struct EchoVerifier;
    impl EpochProofVerifier for EchoVerifier {
        fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool {
            envelope.proof_bytes == input.sidecar_commitment.as_slice()
        }
    }

    fn backends(
        panic_on: Option<u64>,
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    ) -> (EpochProverBackends, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        (
            EpochProverBackends {
                factory: Arc::new(move || {
                    Box::new(EchoBackend {
                        panic_on,
                        gate: gate.clone(),
                        calls: Arc::clone(&c),
                    })
                }),
                verifier: Arc::new(EchoVerifier),
            },
            calls,
        )
    }

    fn enabled(threads: usize) -> EpochProverConfig {
        EpochProverConfig {
            enabled: true,
            threads,
            backend: EpochProverBackendKind::External,
        }
    }

    fn wait_for(mut f: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < end, "condition not reached");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn default_config_is_disabled_and_threads_are_capped() {
        let d = EpochProverConfig::default();
        assert!(!d.enabled);
        assert_eq!(d.threads, 1);
        assert_eq!(d.backend, EpochProverBackendKind::None);
        assert!(validate_epoch_prover_startup(&d, true, false).is_ok());
        for n in [0, 5, 64] {
            let c = EpochProverConfig { threads: n, ..d };
            assert_eq!(
                validate_epoch_prover_startup(&c, false, false),
                Err(EpochProverStartError::BadThreads(n))
            );
        }
        for n in 1..=MAX_PROVER_THREADS {
            let c = EpochProverConfig { threads: n, ..d };
            assert!(validate_epoch_prover_startup(&c, false, false).is_ok());
        }
        assert_eq!(
            EpochProverBackendKind::parse("none"),
            Some(EpochProverBackendKind::None)
        );
        assert_eq!(EpochProverBackendKind::parse("stub"), None);
    }

    #[test]
    fn role_guard_refuses_validator_and_allows_full_node() {
        let c = enabled(1);
        assert_eq!(
            validate_epoch_prover_role(&c, true),
            Err(EpochProverStartError::MasternodeRole)
        );
        assert!(validate_epoch_prover_role(&c, false).is_ok());
        assert_eq!(
            validate_epoch_prover_startup(&c, true, true),
            Err(EpochProverStartError::MasternodeRole)
        );
        assert!(validate_epoch_prover_startup(&c, false, true).is_ok());
        // enabled without a backend: refused cleanly
        assert_eq!(
            validate_epoch_prover_startup(&c, false, false),
            Err(EpochProverStartError::ExternalNotRegistered)
        );
        let none = EpochProverConfig {
            backend: EpochProverBackendKind::None,
            ..c
        };
        assert_eq!(
            validate_epoch_prover_startup(&none, false, false),
            Err(EpochProverStartError::NoBackend)
        );
        let (b, _) = backends(None, None);
        assert!(matches!(
            EpochProverDaemon::start(&c, true, Some(b.clone())),
            Err(EpochProverStartError::MasternodeRole)
        ));
        assert!(matches!(
            EpochProverDaemon::start(&c, false, None),
            Err(EpochProverStartError::ExternalNotRegistered)
        ));
        assert!(matches!(
            EpochProverDaemon::start(&EpochProverConfig::default(), false, Some(b)),
            Err(EpochProverStartError::Disabled)
        ));
    }

    #[test]
    fn daemon_proves_verifies_and_binds_pq_keys_root() {
        let (b, _) = backends(None, None);
        let mut d = EpochProverDaemon::start(&enabled(2), false, Some(b)).unwrap();
        assert_eq!(d.worker_count(), 2);
        for e in 1..=5 {
            d.enqueue(job(e)).unwrap();
        }
        assert_eq!(d.enqueue(job(3)), Err(EpochProverError::Duplicate));
        wait_for(|| d.stats().completed == 5);
        let done = d.completed_proofs();
        assert_eq!(done.len(), 5);
        for env in &done {
            assert_eq!(env.pq_keys_root, job(env.epoch).pq_keys_root);
            assert_eq!(env.check_binding(&job(env.epoch)), Ok(()));
        }
        let s = d.stats();
        assert_eq!((s.queued, s.failed, s.panicked, s.cancelled), (5, 0, 0, 0));
        assert!(!s.circuit_open);
        assert_eq!(d.take_completed().len(), 5);
        assert!(d.completed_proofs().is_empty());
        d.shutdown();
        d.shutdown();
    }

    #[test]
    fn panicking_backend_is_isolated_and_trips_the_breaker() {
        let (b, calls) = backends(Some(1), None);
        let mut d = EpochProverDaemon::start(&enabled(1), false, Some(b)).unwrap();
        for e in 1..=3 {
            d.enqueue(job(e)).unwrap();
            let want = e;
            wait_for(|| d.stats().panicked == want);
        }
        let s = d.stats();
        assert_eq!((s.panicked, s.failed, s.completed), (3, 3, 0));
        assert!(s.circuit_open);
        // breaker open: later jobs stay pending, the daemon and its worker stay alive
        d.enqueue(job(4)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(d.pending_len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(d.worker_count(), 1);
        d.shutdown();
    }

    #[test]
    fn peer_proof_cancels_pending_and_running_jobs_and_discards_late_completion() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (b, calls) = backends(None, Some(Arc::clone(&gate)));
        let mut d = EpochProverDaemon::start(&enabled(1), false, Some(b)).unwrap();
        d.enqueue(job(7)).unwrap();
        wait_for(|| calls.load(Ordering::SeqCst) == 1);
        d.enqueue(job(8)).unwrap();
        assert!(d.on_peer_proof_accepted(8));
        assert!(d.on_peer_proof_accepted(7));
        assert!(!d.on_peer_proof_accepted(9));
        assert_eq!(d.pending_len(), 0);
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        wait_for(|| d.stats().cancelled == 2 && calls.load(Ordering::SeqCst) >= 1);
        std::thread::sleep(Duration::from_millis(30));
        assert!(d.completed_proofs().is_empty());
        assert_eq!(d.stats().completed, 0);
        assert_eq!(d.enqueue(job(7)), Err(EpochProverError::Duplicate));
        d.shutdown();
    }

    #[test]
    fn bounded_queue_and_clean_shutdown() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (b, calls) = backends(None, Some(Arc::clone(&gate)));
        let mut d = EpochProverDaemon::start(&enabled(1), false, Some(b)).unwrap();
        // one job is taken by the blocked worker; 16 more fit the pending queue
        d.enqueue(job(0)).unwrap();
        wait_for(|| calls.load(Ordering::SeqCst) == 1);
        for e in 1..=16 {
            d.enqueue(job(e))
                .unwrap_or_else(|err| panic!("enqueue {e}: {err}"));
        }
        assert_eq!(d.enqueue(job(100)), Err(EpochProverError::QueueFull));
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        let t = Instant::now();
        d.shutdown();
        assert!(t.elapsed() < Duration::from_secs(10));
        assert_eq!(d.worker_count(), 0);
        assert_eq!(d.enqueue(job(200)), Err(EpochProverError::BackendFailed));
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn builtin_option_b_daemon_starts_and_proves_without_external_registration() {
        let cfg = EpochProverConfig {
            enabled: true,
            threads: 1,
            backend: EpochProverBackendKind::OptionB,
        };
        assert_eq!(
            EpochProverBackendKind::parse("option-b"),
            Some(EpochProverBackendKind::OptionB)
        );
        assert_eq!(EpochProverBackendKind::OptionB.name(), "option-b");
        assert_eq!(
            validate_epoch_prover_startup(&cfg, true, false),
            Err(EpochProverStartError::MasternodeRole)
        );
        assert!(validate_epoch_prover_startup(&cfg, false, false).is_ok());

        use alloy_primitives::Address;
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen, SerDes, Signer};
        use xone_consensus::v2::hybrid::ML_DSA_65;
        use xone_consensus::v2::pq_epoch_prover::{
            compute_headers_root, epoch_attestation_digest, supermajority_quorum,
            EpochQuorumAttestation,
        };
        use xone_consensus::v2::pq_keys_root::{pq_keys_root, prove_inclusion, ActiveKeyLeaf};

        let mut pairs = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = i + 1;
            seed[31] = 0x33;
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            let mut addr = [0u8; 20];
            addr[19] = i + 1;
            pairs.push((
                ActiveKeyLeaf {
                    candidate: Address::from(addr),
                    scheme_id: ML_DSA_65,
                    active_pk: pk.into_bytes().to_vec(),
                },
                sk,
            ));
        }
        let leaves: Vec<ActiveKeyLeaf> = pairs.iter().map(|(l, _)| l.clone()).collect();
        let root = pq_keys_root(&leaves).unwrap();
        let last_block_hash = B256::repeat_byte(0x91);
        let headers_root = compute_headers_root(&[B256::repeat_byte(0x90), last_block_hash]);
        let sidecar_commitment = B256::repeat_byte(0xcd);
        let quorum_threshold = supermajority_quorum(4);
        let digest = epoch_attestation_digest(
            9,
            last_block_hash,
            headers_root,
            root,
            B256::ZERO,
            sidecar_commitment,
            60,
        );
        let mut attestations = Vec::new();
        for (leaf, sk) in pairs.iter().take(usize::from(quorum_threshold)) {
            let (_, key_proof) = prove_inclusion(&leaves, leaf.candidate).unwrap();
            let sig = sk
                .try_sign_with_seed(&[0u8; 32], digest.as_slice(), &[])
                .unwrap()
                .to_vec();
            attestations.push(EpochQuorumAttestation {
                leaf: leaf.clone(),
                key_proof,
                signature: sig,
            });
        }
        let input = EpochProofInput {
            epoch: 9,
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            prev_epoch_proof_hash: B256::ZERO,
            sidecar_commitment,
            quorum_cert_count: 60,
            quorum_threshold,
            attestations,
        };

        let mut d = EpochProverDaemon::start(&cfg, false, None).unwrap();
        d.enqueue(input.clone()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let proof = loop {
            if let Some(p) = d.take_completed().into_iter().next() {
                break p;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for OptionB proof"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(proof.epoch, 9);
        assert!(OptionBEpochProofVerifier.verify(&proof, &input));
        let unannounced = d.take_unannounced();
        assert_eq!(unannounced.len(), 1);
        assert_eq!(unannounced[0].last_block_hash, last_block_hash);
        assert_eq!(unannounced[0].headers_root, headers_root);
        let snap = epoch_prover_metrics_snapshot();
        assert!(snap.completed >= 1);
        assert!(snap.last_proof_bytes > 0);
        d.shutdown();
    }
}
