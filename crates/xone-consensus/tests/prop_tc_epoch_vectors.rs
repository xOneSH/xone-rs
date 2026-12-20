#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! Property group P1b (TC and epoch-switch slices): one-field mutations of the recorded geth-XDC
//! vectors `conformance/vectors/v2/cert.json` (kind `tc`) and `epoch.json`, each checked against an
//! inline model of the canonical XinFinOrg/XDPoSChain rule (default branch, read 2026-12-05).
//! The recorded verdict of an unmutated case must equal both the model and the engine, so the model
//! is tied to the oracle and not only to the code under test.
//!
//! TC, `verifyTC` (`consensus/XDPoS/engines/engine_v2/timeout.go:158-204`) and
//! `RecoverUniqueSigners` (`engine_v2/utils.go:103`): an empty gap snapshot refuses; every distinct
//! signature must recover, be low-S and come from a listed masternode; then
//! `float64(distinct signers) >= float64(n) * threshold`. The digest binds round and gap number.
//!
//! Epoch switch, `IsEpochSwitch` (`engine_v2/epochSwitch.go:165-194`) and `isEpochSwitchAtRound`
//! (`engine_v2/epochSwitch.go:128-146`): the V2 switch block is a switch; a block whose QC is for the
//! switch block is one; otherwise a block is one when the round of its QC is before the first round
//! of its own epoch (`round - round % epoch`). The at-round form also answers "no" when
//! `round <= parent round`. A block before the switch block is no switch, with epoch number 0.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, Bytes, B256};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use serde::Deserialize;
use xone_chainspec::V2;
use xone_consensus::v2::cert::{self, TcContext};
use xone_consensus::v2::epoch_switch::{is_epoch_switch, is_epoch_switch_at_round};
use xone_primitives::{ecrecover, BlockInfo, ExtraFieldsV2, QuorumCert, TimeoutCert};

fn read<T: for<'de> Deserialize<'de>>(file: &str) -> T {
    let path = format!(
        "{}/../../conformance/vectors/v2/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")))
        .unwrap()
}

fn runner(cases: u32) -> TestRunner {
    TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    })
}

// ------------------------------------------------------------------------------------------ TC

#[derive(Deserialize)]
struct CertOut {
    cases: Vec<CertCase>,
}
#[derive(Deserialize)]
struct CertCase {
    id: String,
    kind: String,
    masternodes: Vec<Address>,
    threshold: f64,
    snapshot_candidates: usize,
    label: String,
    tc: Bytes,
    accept: bool,
}

struct Tc {
    id: String,
    tc: TimeoutCert,
    members: Vec<Address>,
    threshold: f64,
    cands: usize,
    accept: bool,
}

fn tcs() -> Vec<Tc> {
    let o: CertOut = read("cert.json");
    o.cases
        .into_iter()
        .filter(|c| c.kind == "tc")
        .filter_map(|c| {
            Some(Tc {
                tc: cert::decode_tc(&c.tc).ok()?,
                cands: if c.label.starts_with("snapshot_missing") {
                    0
                } else {
                    c.snapshot_candidates
                },
                id: c.id,
                members: c.masternodes,
                threshold: c.threshold,
                accept: c.accept,
            })
        })
        .collect()
}

/// The model's view of one signature: `None` when geth refuses the certificate because of it.
fn model_signer(digest: &B256, sig: &[u8], members: &[Address]) -> Option<Address> {
    let who = ecrecover(digest, sig).ok()?;
    let s = k256::ecdsa::Signature::from_slice(sig.get(..64)?).ok()?;
    if s.normalize_s().is_some() {
        return None; // hasLowS
    }
    members.contains(&who).then_some(who)
}

fn model_tc(tc: &TimeoutCert, members: &[Address], threshold: f64, cands: usize) -> bool {
    if cands == 0 || members.is_empty() {
        return false;
    }
    let digest = cert::timeout_digest(tc.round, tc.gap_number);
    let mut signers = BTreeSet::new();
    for s in &tc.signatures {
        match model_signer(&digest, s, members) {
            Some(a) => {
                signers.insert(a);
            }
            None => return false,
        }
    }
    signers.len() as f64 >= members.len() as f64 * threshold
}

fn engine_tc(tc: &TimeoutCert, members: &[Address], threshold: f64, cands: usize) -> bool {
    let ctx = TcContext {
        snapshot_candidates: cands,
        masternodes: members,
        threshold,
    };
    cert::verify_tc(tc, &ctx).is_ok()
}

#[derive(Debug, Clone, Copy)]
enum Edit {
    Keep,
    HighS,
    FlipByte(usize),
    Cut,
}

fn apply(sig: &Bytes, e: Edit) -> Bytes {
    match e {
        Edit::Keep => sig.clone(),
        Edit::HighS => {
            let s = k256::ecdsa::Signature::from_slice(&sig[..64]).unwrap();
            let (r, s) = s.split_scalars();
            let high = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-s).to_bytes()).unwrap();
            let mut out = high.to_bytes().to_vec();
            out.push(sig[64] ^ 1);
            out.into()
        }
        Edit::FlipByte(i) => {
            let mut b = sig.to_vec();
            b[i % 64] ^= 0x01;
            b.into()
        }
        Edit::Cut => sig[..sig.len() - 1].to_vec().into(),
    }
}

#[test]
fn a_recorded_tc_has_the_recorded_verdict_and_a_mutated_one_that_of_the_geth_rule() {
    let cs = tcs();
    assert!(cs.len() >= 30, "{} TC vectors", cs.len());
    assert!(cs.iter().any(|c| c.accept) && cs.iter().any(|c| !c.accept));
    for c in &cs {
        assert_eq!(
            engine_tc(&c.tc, &c.members, c.threshold, c.cands),
            c.accept,
            "{}: engine",
            c.id
        );
        assert_eq!(
            model_tc(&c.tc, &c.members, c.threshold, c.cands),
            c.accept,
            "{}: model",
            c.id
        );
    }
    let edit = prop_oneof![
        8 => Just(Edit::Keep),
        1 => Just(Edit::HighS),
        1 => (0usize..64).prop_map(Edit::FlipByte),
        1 => Just(Edit::Cut),
    ];
    // (vector, per signature: (keep?, copies, edit), member to drop, round shift, gap shift, no snapshot)
    let strat = (
        0..cs.len(),
        prop::collection::vec((prop::bool::weighted(0.8), 1usize..3, edit), 0..40),
        prop::option::of(0usize..40),
        prop_oneof![8 => Just(0u64), 1 => 1u64..4],
        prop_oneof![8 => Just(0u64), 1 => 1u64..4],
        prop::bool::weighted(0.05),
    );
    runner(2000)
        .run(&strat, |(ci, plan, drop_member, dr, dg, no_snap)| {
            let c = &cs[ci];
            let mut tc = c.tc.clone();
            tc.signatures =
                c.tc.signatures
                    .iter()
                    .zip(plan.iter().cycle())
                    .filter(|(_, (keep, ..))| *keep)
                    .flat_map(|(s, (_, copies, e))| std::iter::repeat_n(apply(s, *e), *copies))
                    .collect();
            tc.round = tc.round.wrapping_add(dr);
            tc.gap_number = tc.gap_number.wrapping_add(dg);
            let mut members = c.members.clone();
            if let Some(i) = drop_member {
                if !members.is_empty() {
                    members.remove(i % members.len());
                }
            }
            let cands = if no_snap { 0 } else { c.cands };
            prop_assert_eq!(
                engine_tc(&tc, &members, c.threshold, cands),
                model_tc(&tc, &members, c.threshold, cands),
                "{} sigs {}",
                c.id,
                tc.signatures.len()
            );
            Ok(())
        })
        .unwrap();
}

// ---------------------------------------------------------------------------- epoch switch

#[derive(Deserialize)]
struct EpochOut {
    cfg: Cfg,
    headers: Vec<Head>,
    at_round: Vec<AtRound>,
}
#[derive(Deserialize)]
struct Cfg {
    epoch: u64,
    switch_block: u64,
    switch_epoch: u64,
}
#[derive(Deserialize, Clone, Copy, Debug)]
struct Head {
    number: u64,
    round: u64,
    qc_round: u64,
    qc_number: u64,
    is_switch: bool,
    epoch_num: u64,
}
#[derive(Deserialize, Clone, Copy, Debug)]
struct AtRound {
    round: u64,
    parent_number: u64,
    parent_round: u64,
    is_switch: bool,
    epoch_num: u64,
}

/// `IsEpochSwitch`: `(is switch, epoch number)`.
fn model_head(c: &Cfg, h: &Head) -> (bool, u64) {
    if h.number == c.switch_block {
        return (true, h.number / c.epoch);
    }
    if h.number < c.switch_block {
        return (false, 0);
    }
    let num = c.switch_epoch + h.round / c.epoch;
    if h.qc_number == c.switch_block {
        return (true, num);
    }
    (h.qc_round < h.round - h.round % c.epoch, num)
}

/// `isEpochSwitchAtRound`.
fn model_at_round(c: &Cfg, a: &AtRound) -> (bool, u64) {
    let num = c.switch_epoch + a.round / c.epoch;
    if a.parent_number == c.switch_block {
        return (true, num);
    }
    if a.round <= a.parent_round {
        return (false, num);
    }
    (a.parent_round < a.round - a.round % c.epoch, num)
}

fn spec(c: &Cfg) -> V2 {
    V2 {
        switch_block: c.switch_block,
        switch_epoch: c.switch_epoch,
        configs: BTreeMap::new(),
        bal_seal_block: None,
    }
}

fn engine_head(c: &Cfg, h: &Head) -> (bool, u64) {
    let f = ExtraFieldsV2 {
        round: h.round,
        quorum_cert: QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B256::ZERO,
                round: h.qc_round,
                number: h.qc_number,
            },
            signatures: vec![],
            gap_number: 0,
        },
    };
    is_epoch_switch(&spec(c), c.epoch, h.number, Some(&f)).unwrap()
}

fn engine_at_round(c: &Cfg, a: &AtRound) -> (bool, u64) {
    is_epoch_switch_at_round(&spec(c), c.epoch, a.round, a.parent_number, a.parent_round).unwrap()
}

/// Nudge one field: unchanged, a small step either way, the epoch start, or the switch block.
fn nudge(v: u64, anchors: [u64; 2]) -> impl Strategy<Value = u64> {
    prop_oneof![
        4 => Just(v),
        3 => (-3i64..=3).prop_map(move |d| v.saturating_add_signed(d)),
        1 => Just(anchors[0]),
        1 => Just(anchors[1]),
    ]
}

#[test]
fn a_recorded_epoch_case_has_the_recorded_verdict_and_a_mutated_one_that_of_the_geth_rule() {
    let o: EpochOut = read("epoch.json");
    for h in &o.headers {
        let want = (h.is_switch, h.epoch_num);
        assert_eq!(engine_head(&o.cfg, h), want, "{h:?}: engine");
        assert_eq!(model_head(&o.cfg, h), want, "{h:?}: model");
    }
    for a in &o.at_round {
        let want = (a.is_switch, a.epoch_num);
        assert_eq!(engine_at_round(&o.cfg, a), want, "{a:?}: engine");
        assert_eq!(model_at_round(&o.cfg, a), want, "{a:?}: model");
    }
    assert!(o.headers.iter().any(|h| h.is_switch) && o.headers.iter().any(|h| !h.is_switch));
    let (sw, ep) = (o.cfg.switch_block, o.cfg.epoch);
    // one recorded case, then each field replaced by a nudge; the epoch start of the case's round
    // and the switch block are the edges
    let strat = (0..o.headers.len(), 0usize..4, any::<prop::sample::Index>()).prop_flat_map(
        |(i, field, _)| {
            let h = o.headers[i];
            let start = h.round - h.round % ep;
            let new = match field {
                0 => nudge(h.number, [sw, sw + 1]).boxed(),
                1 => nudge(h.round, [start, start + ep]).boxed(),
                2 => nudge(h.qc_round, [start, start.saturating_sub(1)]).boxed(),
                _ => nudge(h.qc_number, [sw, sw + 1]).boxed(),
            };
            (Just((h, field)), new)
        },
    );
    let at = (0..o.at_round.len(), 0usize..3).prop_flat_map(|(i, field)| {
        let a = o.at_round[i];
        let start = a.round - a.round % ep;
        let new = match field {
            0 => nudge(a.round, [start, start + ep]).boxed(),
            1 => nudge(a.parent_number, [sw, sw + 1]).boxed(),
            _ => nudge(a.parent_round, [start, start.saturating_sub(1)]).boxed(),
        };
        (Just((a, field)), new)
    });
    runner(2000)
        .run(&strat, |((mut h, field), v)| {
            match field {
                0 => h.number = v,
                1 => h.round = v,
                2 => h.qc_round = v,
                _ => h.qc_number = v,
            }
            // a QC is for an earlier round: geth never sees a QC round at or above the block round
            prop_assume!(h.number < sw || h.qc_round < h.round);
            prop_assert_eq!(engine_head(&o.cfg, &h), model_head(&o.cfg, &h), "{:?}", h);
            Ok(())
        })
        .unwrap();
    runner(2000)
        .run(&at, |((mut a, field), v)| {
            match field {
                0 => a.round = v,
                1 => a.parent_number = v,
                _ => a.parent_round = v,
            }
            prop_assert_eq!(
                engine_at_round(&o.cfg, &a),
                model_at_round(&o.cfg, &a),
                "{:?}",
                a
            );
            Ok(())
        })
        .unwrap();
}
