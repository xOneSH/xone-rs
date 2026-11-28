//! Consensus-client watcher (#2640): under Ethereum rules the node only follows the chain while a
//! consensus client drives it over the Engine API. Without one (not started, wrong JWT secret,
//! wrong `--execution-endpoint`, crashed) the node used to sit still without a word. This
//! watcher writes a WARN line with the cause, as go-ethereum's `eth/catalyst/api.go` `heartbeat`
//! (`7140f258`, lines 80-91 and 1233-1270) and reth's `crates/node/events/src/cl.rs`
//! (`7f5e740c`) do: 30 s after start without any Engine API call, after 120 s without a
//! `forkchoiceUpdated`, repeated at most every 5 min. A grown count of refused JWTs names the
//! secret as the likely cause. `/readyz` reports `no_consensus_client` on the same 120 s rule
//! ([`crate::observe::metrics::Snapshot::no_consensus_client`]).

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::watch;

use super::core::Core;
use crate::lifecycle::{Service, ServiceError};

/// Seconds after start before "no consensus client seen" (geth `beaconUpdateStartupTimeout`).
pub const STARTUP_SECS: u64 = 30;
/// Seconds without a `forkchoiceUpdated` before the client counts as gone (geth
/// `beaconUpdateConsensusTimeout`, reth `NO_FCU_WARNING_THRESHOLD`).
pub const CONSENSUS_SECS: u64 = 120;
/// Least seconds between two warnings (geth `beaconUpdateWarnFrequency`, reth 300 s).
pub const REPEAT_SECS: u64 = 300;
/// How often the watcher looks.
const TICK: Duration = Duration::from_secs(10);

/// What the watcher sees at one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A consensus client drives the node, or it is too early to say.
    Driven,
    /// No Engine API call since start.
    NoClient { secs: u64 },
    /// Engine API calls arrive but no `forkchoiceUpdated` for `secs` (none yet: since start).
    NoUpdates { secs: u64, ever: bool },
}

/// The watcher's state machine, free of clocks and logging so tests drive it.
#[derive(Debug, Clone)]
pub struct Watch {
    started: u64,
    last_warn: Option<u64>,
    refused_at_warn: u64,
    warned: bool,
}

impl Watch {
    pub fn new(started: u64, refused: u64) -> Self {
        Self {
            started,
            last_warn: None,
            refused_at_warn: refused,
            warned: false,
        }
    }

    pub fn verdict(&self, now: u64, last_call: u64, last_fcu: u64) -> Verdict {
        if last_call == 0 {
            let secs = now.saturating_sub(self.started);
            return if secs >= STARTUP_SECS {
                Verdict::NoClient { secs }
            } else {
                Verdict::Driven
            };
        }
        let since = last_fcu.max(self.started);
        let secs = now.saturating_sub(since);
        if secs >= CONSENSUS_SECS {
            Verdict::NoUpdates {
                secs,
                ever: last_fcu != 0,
            }
        } else {
            Verdict::Driven
        }
    }

    /// The line to log at this tick, if any: a warning at most every [`REPEAT_SECS`] while the
    /// node is not driven, and one notice when a client drives it again after a warning.
    pub fn tick(
        &mut self,
        now: u64,
        last_call: u64,
        last_fcu: u64,
        refused: u64,
        endpoint: &str,
    ) -> Option<String> {
        let v = self.verdict(now, last_call, last_fcu);
        if v == Verdict::Driven {
            if self.warned {
                self.warned = false;
                self.last_warn = None;
                self.refused_at_warn = refused;
                return Some(format!(
                    "engine: consensus client on {endpoint} is driving the node again"
                ));
            }
            return None;
        }
        if self
            .last_warn
            .is_some_and(|t| now.saturating_sub(t) < REPEAT_SECS)
        {
            return None;
        }
        let new_refusals = refused.saturating_sub(self.refused_at_warn);
        self.last_warn = Some(now);
        self.refused_at_warn = refused;
        self.warned = true;
        let mut line = match v {
            Verdict::NoClient { secs } => format!(
                "engine: no consensus client seen on {endpoint} for {secs} s; start one (Lighthouse, Prysm, Teku, Nimbus, Lodestar, Grandine) to follow the chain"
            ),
            Verdict::NoUpdates { secs, ever: true } => format!(
                "engine: consensus client on {endpoint} is online but sent no forkchoice update for {secs} s; check its logs"
            ),
            Verdict::NoUpdates { secs, ever: false } => format!(
                "engine: consensus client on {endpoint} is online but sent no forkchoice update in {secs} s since start; check its logs and sync state"
            ),
            Verdict::Driven => return None,
        };
        if new_refusals > 0 {
            line.push_str(&format!(
                "; {new_refusals} requests were refused at JWT authentication: the consensus client's JWT secret must match --authrpc.jwtsecret"
            ));
        }
        Some(line)
    }
}

/// The watcher service: one task on the node runtime, Ethereum rules only.
pub struct ClWatchService {
    core: Arc<Core>,
    rt: Handle,
    endpoint: String,
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ClWatchService {
    /// `endpoint`: the authrpc `host:port` the consensus client should call.
    pub fn new(core: Arc<Core>, rt: Handle, endpoint: String) -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            core,
            rt,
            endpoint,
            stop,
            task: None,
        }
    }
}

impl Service for ClWatchService {
    fn name(&self) -> &str {
        "cl-watch"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        if !self.core.spec.ethereum_rules {
            return Ok(());
        }
        let started = super::core::now();
        let tallies = &self.core.engine_tallies;
        tallies.watched_since.store(started, Relaxed);
        let mut w = Watch::new(started, xone_rpc::policy::engine_auth_refused());
        let core = self.core.clone();
        let endpoint = self.endpoint.clone();
        let mut stop = self.stop.subscribe();
        self.task = Some(self.rt.spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(TICK) => {}
                    _ = stop.changed() => return,
                }
                let t = &core.engine_tallies;
                if let Some(line) = w.tick(
                    super::core::now(),
                    t.last_call.load(Relaxed),
                    t.last_forkchoice.load(Relaxed),
                    xone_rpc::policy::engine_auth_refused(),
                    &endpoint,
                ) {
                    eprintln!("{line}");
                }
            }
        }));
        Ok(())
    }

    fn stop(&mut self) {
        self.core.engine_tallies.watched_since.store(0, Relaxed);
        self.stop.send_replace(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::metrics::{EngineCounts, Snapshot};

    const EP: &str = "127.0.0.1:8551";

    #[test]
    fn no_client_warns_after_30_s_then_every_5_min() {
        let mut w = Watch::new(1000, 0);
        assert_eq!(w.tick(1020, 0, 0, 0, EP), None, "startup grace");
        let first = w.tick(1030, 0, 0, 0, EP).expect("warn at 30 s");
        assert!(first.contains("no consensus client seen on 127.0.0.1:8551 for 30 s"));
        assert!(!first.contains("JWT"));
        assert_eq!(w.tick(1200, 0, 0, 0, EP), None, "quiet within 5 min");
        assert!(w.tick(1330, 0, 0, 0, EP).is_some(), "repeats after 5 min");
    }

    #[test]
    fn refused_jwt_is_named_in_the_warning() {
        let mut w = Watch::new(1000, 0);
        let line = w.tick(1030, 0, 0, 14, EP).unwrap();
        assert!(line.contains("14 requests were refused at JWT authentication"));
        assert!(line.contains("--authrpc.jwtsecret"));
        // only refusals since the last warning count
        let line = w.tick(1330, 0, 0, 14, EP).unwrap();
        assert!(!line.contains("JWT"));
    }

    #[test]
    fn stalled_client_warns_and_recovery_is_reported_once() {
        let mut w = Watch::new(1000, 0);
        // driven: calls and fresh updates
        assert_eq!(w.tick(1100, 1095, 1095, 0, EP), None);
        // updates stop for 120 s
        assert_eq!(w.tick(1214, 1100, 1095, 0, EP), None);
        let line = w.tick(1215, 1100, 1095, 0, EP).unwrap();
        assert!(line.contains("online but sent no forkchoice update for 120 s"));
        let back = w.tick(1230, 1229, 1229, 0, EP).unwrap();
        assert!(back.contains("driving the node again"));
        assert_eq!(w.tick(1240, 1239, 1239, 0, EP), None);
    }

    #[test]
    fn calls_without_any_forkchoice_update() {
        let mut w = Watch::new(1000, 0);
        let line = w.tick(1120, 1110, 0, 0, EP).unwrap();
        assert!(line.contains("no forkchoice update in 120 s since start"));
    }

    #[test]
    fn readiness_reason_follows_the_120_s_rule_and_never_applies_unwatched() {
        let snap = |now, last_fcu, watched_since| Snapshot {
            now,
            head_number: Some(1),
            head_timestamp: now,
            engine: EngineCounts {
                last_forkchoice: last_fcu,
                watched_since,
                ..Default::default()
            },
            ..Default::default()
        };
        // XDC chains and --sync.beacon-light: never watched, never the reason
        assert!(snap(10_000, 0, 0).not_ready_reasons(30).is_empty());
        // watched, within the grace from start
        assert!(snap(1100, 0, 1000).not_ready_reasons(30).is_empty());
        assert_eq!(
            snap(1121, 0, 1000).not_ready_reasons(30),
            vec!["no_consensus_client"]
        );
        // a fresh update clears it; a stale one sets it
        assert!(snap(2000, 1990, 1000).not_ready_reasons(30).is_empty());
        assert_eq!(
            snap(2000, 1870, 1000).not_ready_reasons(30),
            vec!["no_consensus_client"]
        );
    }
}
