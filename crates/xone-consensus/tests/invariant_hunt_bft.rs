#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! Model test: random votes, timeouts, proposals (QCs), SyncInfo (QC + TC), timer fires and
//! restarts against the V2 BFT step machine. After init the round, the highest QC round and the highest
//! TC round never go down; the one exception is the placeholder QC, which any QC replaces. A restart
//! that gets back the SyncInfo the driver stored is not behind the machine it replaced. At round
//! `u64::MAX` `saturating_add` keeps the round level, which `>=` accepts.

mod bft_common;

use alloy_primitives::B256;
use bft_common::{keys, row, v2, Key, TestChain};
use proptest::prelude::*;
use xone_consensus::v2::{
    bft::{Bft, Config, Effect, Event},
    cert::{timeout_digest, vote_digest},
    safety::SafetyRecord,
};
use xone_primitives::{Durability, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote};

const BLOCKS: usize = 6;

#[derive(Debug, Clone)]
enum Op {
    /// Import the next planned block, then `Synced`.
    Import,
    Proposal(usize),
    Vote(usize, usize),
    /// A timeout of `who` for the current round plus the offset.
    Timeout(usize, u64),
    /// SyncInfo with the QC of block `qc` and a TC of the current round plus `tc` (`None`: blank). With
    /// `valid` false, one signer only: under the threshold.
    SyncInfo {
        qc: usize,
        tc: Option<u64>,
        valid: bool,
    },
    /// The current timer token, or a stale one.
    Timer(bool),
    Restart,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => Just(Op::Import),
        2 => (0..BLOCKS).prop_map(Op::Proposal),
        3 => (0..4usize, 0..BLOCKS).prop_map(|(w, b)| Op::Vote(w, b)),
        3 => (0..4usize, 0..3u64).prop_map(|(w, r)| Op::Timeout(w, r)),
        2 => (0..BLOCKS, proptest::option::of(0..3u64), any::<bool>())
            .prop_map(|(qc, tc, valid)| Op::SyncInfo { qc, tc, valid }),
        2 => any::<bool>().prop_map(Op::Timer),
        1 => Just(Op::Restart),
    ]
}

/// What must not go down: round, highest QC round (and whether it is the placeholder), highest TC round.
fn snap(m: &Bft) -> (u64, u64, bool, u64) {
    let qc = &m.highest_qc().proposed_block_info;
    (m.round(), qc.round, qc.hash.is_zero(), m.highest_tc().round)
}

fn not_behind(prev: (u64, u64, bool, u64), now: (u64, u64, bool, u64), what: &str) {
    assert!(
        now.0 >= prev.0,
        "{what}: round went down {prev:?} -> {now:?}"
    );
    assert!(
        prev.2 || now.1 >= prev.1,
        "{what}: highest QC went down {prev:?} -> {now:?}"
    );
    assert!(
        now.3 >= prev.3,
        "{what}: highest TC went down {prev:?} -> {now:?}"
    );
}

struct World {
    keys: Vec<Key>,
    /// Every planned block, live or not: the source of certificates.
    plan: TestChain,
    order: Vec<B256>,
    /// What the machine sees.
    live: TestChain,
    imported: usize,
    token: u64,
    /// The driver's store: the QC and the TC of the highest round from `Store` effects.
    stored: Option<(QuorumCert, TimeoutCert)>,
}

impl World {
    fn new(base: u64, gaps: &[u64]) -> Self {
        let keys = keys(4);
        let addrs: Vec<_> = keys.iter().map(Key::address).collect();
        let mut plan = TestChain::new(addrs.clone());
        let mut order = vec![plan.add(100, B256::ZERO, 0, None, 0)];
        let mut round = base;
        for (i, g) in gaps.iter().enumerate() {
            round = round.saturating_add(*g);
            let parent = *order.last().unwrap();
            let info = plan.info(parent);
            let who: &[usize] = if info.round == 0 { &[] } else { &[0, 1, 2, 3] };
            let qc = plan.qc(&info, &keys, who);
            order.push(plan.add(101 + i as u64, parent, round, Some(qc), 0));
        }
        let mut live = TestChain::new(addrs);
        live.headers
            .insert(order[0], plan.headers[&order[0]].clone());
        live.head = Some(order[0]);
        Self {
            keys,
            plan,
            order,
            live,
            imported: 1,
            token: 0,
            stored: None,
        }
    }

    fn machine(&self, rec: SafetyRecord) -> Bft {
        let cfg = Config {
            v2: v2(&[(0, row(10, 3, 2))]),
            gap: 450,
            me: Some(self.keys[0].address()),
        };
        Bft::new(cfg, xone_consensus::v2::cert::Secp, rec).unwrap()
    }

    fn step(&mut self, m: &mut Bft, ev: Event) {
        for e in m.step(&self.live, Durability::Durable, ev) {
            match e {
                Effect::SetTimer { token, .. } => self.token = token,
                Effect::Store(si) => {
                    let (q, t) = self.stored.get_or_insert_with(|| {
                        (
                            si.highest_quorum_cert.clone(),
                            si.highest_timeout_cert.clone(),
                        )
                    });
                    if si.highest_quorum_cert.proposed_block_info.round
                        >= q.proposed_block_info.round
                    {
                        *q = si.highest_quorum_cert;
                    }
                    if si.highest_timeout_cert.round >= t.round {
                        *t = si.highest_timeout_cert;
                    }
                }
                _ => {}
            }
        }
    }

    fn block(&self, i: usize) -> B256 {
        self.order[i.min(self.order.len() - 1)]
    }

    fn run(&mut self, m: &mut Bft, op: Op) {
        let me_or = |w: usize| (w != 0).then_some(w as u64);
        match op {
            Op::Import => {
                if self.imported < self.order.len() {
                    let h = self.order[self.imported];
                    self.live.headers.insert(h, self.plan.headers[&h].clone());
                    self.live.head = Some(h);
                    self.imported += 1;
                }
                self.step(m, Event::Synced);
            }
            Op::Proposal(i) => self.step(m, Event::Proposal(self.block(i))),
            Op::Vote(w, i) => {
                let info = self.plan.info(self.block(i));
                let sig = self.keys[w].sign(&vote_digest(&info, 0));
                let v = Vote {
                    proposed_block_info: info,
                    signature: sig,
                    gap_number: 0,
                };
                self.step(m, Event::Vote(v, me_or(w)));
            }
            Op::Timeout(w, off) => {
                let round = m.round().saturating_add(off);
                let t = Timeout {
                    round,
                    signature: self.keys[w].sign(&timeout_digest(round, 0)),
                    gap_number: 0,
                };
                self.step(m, Event::Timeout(t, me_or(w)));
            }
            Op::SyncInfo { qc, tc, valid } => {
                let who: &[usize] = if valid { &[1, 2, 3] } else { &[1] };
                let info = self.plan.info(self.block(qc));
                let who_qc = if info.round == 0 { &[][..] } else { who };
                let tc = match tc {
                    Some(off) => self.plan.tc(m.round().saturating_add(off), &self.keys, who),
                    None => TimeoutCert {
                        round: 0,
                        signatures: vec![],
                        gap_number: 0,
                    },
                };
                let si = SyncInfo {
                    highest_quorum_cert: self.plan.qc(&info, &self.keys, who_qc),
                    highest_timeout_cert: tc,
                };
                self.step(m, Event::SyncInfo(si, Some(1)));
            }
            Op::Timer(stale) => {
                let t = if stale {
                    self.token.wrapping_sub(1)
                } else {
                    self.token
                };
                self.step(m, Event::Timer(t));
            }
            Op::Restart => unreachable!("handled by the caller"),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn invariant_hunt_bft(
        base in prop_oneof![Just(0u64), Just(u64::MAX - 20)],
        gaps in proptest::collection::vec(1u64..=3, BLOCKS - 1),
        ops in proptest::collection::vec(op(), 1..48),
    ) {
        let mut w = World::new(base, &gaps);
        let mut m = w.machine(SafetyRecord::new(w.keys[0].address()));
        for op in ops {
            let prev = m.initialized().then(|| snap(&m));
            if let Op::Restart = op {
                let mut r = w.machine(m.record().clone());
                w.step(&mut r, Event::Synced);
                if let Some((qc, tc)) = w.stored.clone() {
                    let si = SyncInfo { highest_quorum_cert: qc, highest_timeout_cert: tc };
                    w.step(&mut r, Event::SyncInfo(si, None));
                }
                if let Some(prev) = prev {
                    prop_assert!(r.initialized(), "a restart above the switch seeds the machine");
                    not_behind(prev, snap(&r), "restart");
                }
                m = r;
                continue;
            }
            w.run(&mut m, op.clone());
            if let Some(prev) = prev {
                not_behind(prev, snap(&m), &format!("{op:?}"));
            }
        }
    }
}
