#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! Property group P1b (QC slice): one-field mutations of the quorum certificates of recorded
//! geth-XDC headers, checked against an inline model of geth `verifyQC`
//! (`consensus/XDPoS/engines/engine_v2/utils.go`, `verifyQC` and `hasLowS`).
//!
//! Each recorded QC passes (the recorded verdict). A case then edits the signature list of one
//! real QC: drops signatures, repeats them, swaps one for its high-S twin, flips a byte of one,
//! cuts one short, and removes a member from the epoch list. The model:
//!
//! - every distinct signature must recover, be low-S and come from a listed masternode, else refuse;
//! - then, for round > 0, accept iff `float64(distinct signers) >= float64(n) * threshold`.
//!
//! The model shares no code with `v2::cert` apart from `ecrecover` and the vote digest.

#[path = "../../../conformance/negative-gen/src/vector.rs"]
mod vector;

use std::collections::BTreeSet;

use alloy_primitives::{Address, Bytes};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use vector::Vector;
use xone_consensus::v2::cert;
use xone_primitives::{ecrecover, QuorumCert};

struct Case {
    id: String,
    qc: QuorumCert,
    masternodes: Vec<Address>,
    threshold: f64,
}

fn cases() -> Vec<Case> {
    {
        let mut out = vec![];
        for net in ["apothem", "net2040"] {
            let all: Vec<Vector> =
                vector::load_file(&vector::vectors_dir().join(format!("valid/{net}.jsonl")));
            for v in all
                .into_iter()
                .filter(|v| ["v2", "v2_epoch", "sign"].contains(&v.class.as_str()))
            {
                let h: xone_primitives::Header = alloy_rlp::decode_exact(&v.header).unwrap();
                let parent: xone_primitives::Header = alloy_rlp::decode_exact(&v.parent).unwrap();
                let spec = vector::spec_of(&v);
                let Some(v2) = spec.xdpos.v2.as_ref() else {
                    continue;
                };
                if h.number <= v2.switch_block + 1 || parent.number <= v2.switch_block {
                    continue;
                }
                let Ok(f) = h.extra_fields_v2() else { continue };
                let qc = f.quorum_cert;
                if qc.proposed_block_info.round == 0 {
                    continue;
                }
                let Some(cfg) = v2.config_at_round(qc.proposed_block_info.round) else {
                    continue;
                };
                out.push(Case {
                    id: v.id.clone(),
                    qc,
                    masternodes: v.context.parent_masternodes.clone(),
                    threshold: cfg.cert_threshold,
                });
            }
        }
        out.truncate(30);
        out
    }
}

/// How one kept signature is edited.
#[derive(Debug, Clone, Copy)]
enum Edit {
    Keep,
    HighS,
    FlipByte(usize),
    Cut,
}

/// The model's view of one signature: `None` if geth refuses the certificate because of it.
fn model_signer(
    digest: &alloy_primitives::B256,
    sig: &[u8],
    members: &[Address],
) -> Option<Address> {
    let who = ecrecover(digest, sig).ok()?;
    let s = k256::ecdsa::Signature::from_slice(sig.get(..64)?).ok()?;
    if s.normalize_s().is_some() {
        return None; // hasLowS
    }
    members.contains(&who).then_some(who)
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

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        8 => Just(Edit::Keep),
        1 => Just(Edit::HighS),
        1 => (0usize..64).prop_map(Edit::FlipByte),
        1 => Just(Edit::Cut),
    ]
}

#[test]
fn a_mutated_real_qc_gets_the_verdict_of_the_geth_rule() {
    let cs = &cases();
    assert!(cs.len() >= 20, "{} QC vectors", cs.len());
    for c in cs {
        cert::verify_qc(&c.qc, &c.masternodes, c.threshold)
            .unwrap_or_else(|e| panic!("{}: recorded QC refused: {e}", c.id));
    }
    // (vector, per signature: (keep?, copies, edit), member to drop from the list)
    let strat = (
        0..cs.len(),
        prop::collection::vec((prop::bool::weighted(0.8), 1usize..3, edit()), 0..40),
        prop::option::of(0usize..40),
    );
    let mut runner = TestRunner::new(Config {
        cases: 1000,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&strat, |(ci, plan, drop_member)| {
            let c = &cs[ci];
            let mut qc = c.qc.clone();
            qc.signatures =
                c.qc.signatures
                    .iter()
                    .zip(plan.iter().cycle())
                    .filter(|(_, (keep, ..))| *keep)
                    .flat_map(|(s, (_, copies, e))| std::iter::repeat_n(apply(s, *e), *copies))
                    .collect();
            let mut members = c.masternodes.clone();
            if let Some(i) = drop_member {
                members.remove(i % members.len());
            }
            let digest = cert::qc_digest(&qc);
            let mut signers = BTreeSet::new();
            let mut refused = false;
            for s in &qc.signatures {
                match model_signer(&digest, s, &members) {
                    Some(a) => {
                        signers.insert(a);
                    }
                    None => refused = true,
                }
            }
            let want = !refused && signers.len() as f64 >= members.len() as f64 * c.threshold;
            let got = cert::verify_qc(&qc, &members, c.threshold).is_ok();
            prop_assert_eq!(got, want, "{} sigs {}", c.id, qc.signatures.len());
            Ok(())
        })
        .unwrap();
}
