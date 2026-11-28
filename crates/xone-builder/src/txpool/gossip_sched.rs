//! Deterministic transaction-gossip scheduler (#828).
//!
//! Wraps [`super::propagate`] behind a controllable clock and a recorded event
//! log. The same seed and schedule always produce the same trace. A failed
//! fetch source is retried through an alternate announcer; admission is bounded
//! by [`super::propagate::Intake`] (Q6). No sockets: the caller applies
//! [`Effect`]s and feeds deliveries back in.

use super::propagate::{
    broadcast, Announced, Delivered, Effect, Fetcher, Intake, PeerState, Wire, Q6_TXS,
};
use super::PoolTx;
use alloy_primitives::B256;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// An input the scheduler is driven with. Times are applied with [`Scheduler::set_clock`]
/// before [`Scheduler::step`].
#[derive(Debug, Clone)]
pub enum Input {
    Tick,
    PeerJoin { peer: u64, wire: Wire },
    PeerLeave { peer: u64 },
    Announce { peer: u64, anns: Vec<Announced> },
    Deliver { peer: u64, txs: Vec<Delivered> },
    NewLocal { txs: Vec<Arc<PoolTx>> },
    AdmitDone { hash: B256 },
    Cancel,
}

/// One recorded step: clock, a label, and the effects emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEvent {
    pub at: u64,
    pub label: String,
    pub effects: Vec<Effect>,
}

pub struct Scheduler {
    seed: u64,
    clock: u64,
    fetcher: Fetcher,
    intake: Intake,
    peers: BTreeMap<u64, PeerState>,
    /// Hashes whose admission finished; a second import is refused.
    imported: BTreeSet<B256>,
    /// In-flight admissions against Q6.
    pending_admit: BTreeSet<B256>,
    cancelled: bool,
    trace: Vec<TraceEvent>,
}

impl Scheduler {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            clock: 0,
            fetcher: Fetcher::new(),
            intake: Intake::default(),
            peers: BTreeMap::new(),
            imported: BTreeSet::new(),
            pending_admit: BTreeSet::new(),
            cancelled: false,
            trace: Vec::new(),
        }
    }

    pub fn clock(&self) -> u64 {
        self.clock
    }

    pub fn set_clock(&mut self, now: u64) {
        self.clock = now;
    }

    pub fn trace(&self) -> &[TraceEvent] {
        &self.trace
    }

    pub fn imported(&self) -> &BTreeSet<B256> {
        &self.imported
    }

    fn key(&self) -> [u8; 16] {
        let mut k = [0u8; 16];
        k[..8].copy_from_slice(&self.seed.to_le_bytes());
        k[8..].copy_from_slice(&self.seed.rotate_left(13).to_le_bytes());
        k
    }

    fn peers_mut(&mut self) -> Vec<PeerState> {
        self.peers.values().cloned().collect()
    }

    fn store_peers(&mut self, peers: Vec<PeerState>) {
        self.peers = peers.into_iter().map(|p| (p.id, p)).collect();
    }

    /// Drive one input at the current clock. Returns the effects the caller must apply.
    pub fn step(&mut self, ev: Input) -> Vec<Effect> {
        if self.cancelled && !matches!(ev, Input::PeerLeave { .. }) {
            let out = Vec::new();
            self.record("cancelled", &out);
            return out;
        }
        let out = match &ev {
            Input::Tick => self.fetcher.tick(self.clock),
            Input::PeerJoin { peer, wire } => {
                self.peers.insert(*peer, PeerState::new(*peer, *wire));
                Vec::new()
            }
            Input::PeerLeave { peer } => {
                self.peers.remove(peer);
                self.fetcher.drop_peer(self.clock, *peer)
            }
            Input::Announce { peer, anns } => {
                let imported = &self.imported;
                self.fetcher
                    .notify(self.clock, *peer, anns, |h| imported.contains(h))
            }
            Input::Deliver { peer, txs } => self.on_deliver(*peer, txs),
            Input::NewLocal { txs } => {
                let mut peers = self.peers_mut();
                let fx = broadcast(&mut peers, txs, &self.key(), 0);
                self.store_peers(peers);
                fx
            }
            Input::AdmitDone { hash } => {
                self.pending_admit.remove(hash);
                self.imported.insert(*hash);
                Vec::new()
            }
            Input::Cancel => {
                self.cancelled = true;
                Vec::new()
            }
        };
        self.record(&label(&ev), &out);
        out
    }

    fn on_deliver(&mut self, peer: u64, txs: &[Delivered]) -> Vec<Effect> {
        let mut accepted = Vec::new();
        for t in txs {
            if self.imported.contains(&t.hash) || self.pending_admit.contains(&t.hash) {
                continue; // no repeated import of a completed or in-flight hash
            }
            if self.pending_admit.len() >= Q6_TXS {
                break; // admission capacity; leftover can be retried via alternates
            }
            if !self.intake.admit(peer, u64::from(t.size)) {
                continue;
            }
            self.pending_admit.insert(t.hash);
            accepted.push(*t);
        }
        let (fx, _violators) = self.fetcher.delivered(self.clock, peer, &accepted, true);
        fx
    }

    fn record(&mut self, label: &str, effects: &[Effect]) {
        self.trace.push(TraceEvent {
            at: self.clock,
            label: label.to_owned(),
            effects: effects.to_vec(),
        });
    }
}

fn label(ev: &Input) -> String {
    match ev {
        Input::Tick => "tick".into(),
        Input::PeerJoin { peer, .. } => format!("join:{peer}"),
        Input::PeerLeave { peer } => format!("leave:{peer}"),
        Input::Announce { peer, .. } => format!("announce:{peer}"),
        Input::Deliver { peer, .. } => format!("deliver:{peer}"),
        Input::NewLocal { .. } => "local".into(),
        Input::AdmitDone { hash } => format!("admit:{hash:#x}"),
        Input::Cancel => "cancel".into(),
    }
}

/// Replay `schedule` (clock, input) with `seed`. The same arguments yield the same trace.
pub fn replay(seed: u64, schedule: &[(u64, Input)]) -> Vec<TraceEvent> {
    let mut s = Scheduler::new(seed);
    for (at, ev) in schedule {
        s.set_clock(*at);
        s.step(ev.clone());
    }
    s.trace
}
