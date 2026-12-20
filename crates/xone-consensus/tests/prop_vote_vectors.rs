#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! Property group P1b (vote slice): one-field mutations of the recorded geth-XDC voting-rule
//! cases (`conformance/vectors/v2/bft-rule.json`), checked against an inline model of geth
//! `verifyVotingRule` and `isExtendingFromAncestor` (`engines/engine_v2/vote.go`).
//!
//! The model: no vote when `round <= highestVotedRound`; no vote when the proposal's round is not
//! the current round; vote when there is no lock or the QC round is above the lock round; else
//! vote only if the proposal's ancestor at the lock's number is the lock, found by walking parents
//! `block.number - lock.number` times (a missing header on the walk is an error, not a "no").
//! It reads the headers through a plain map, not through the engine's `Chain` trait.

use std::{collections::HashMap, sync::Arc};

use alloy_primitives::{Address, B256};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use serde::Deserialize;
use xone_consensus::v2::{
    bft::{
        rule::{verify_voting_rule, Verdict, Why},
        Chain, EpochFacts, HeaderFacts,
    },
    safety::BlockRef,
    Error,
};
use xone_primitives::BlockInfo;

#[derive(Deserialize)]
struct Hdr {
    hash: B256,
    number: u64,
    parent: B256,
}

#[derive(Deserialize, Clone)]
struct Ref {
    hash: B256,
    round: u64,
    number: u64,
}

#[derive(Deserialize, Clone)]
struct RuleCase {
    id: String,
    round: u64,
    highest_voted_round: u64,
    lock: Option<Ref>,
    block: Ref,
    qc_round: u64,
    vote: bool,
    err: Option<String>,
}

#[derive(Deserialize)]
struct RuleOut {
    headers: Vec<Hdr>,
    cases: Vec<RuleCase>,
}

struct Headers(HashMap<B256, Arc<HeaderFacts>>);

impl Chain for Headers {
    fn header(&self, hash: &B256) -> Option<Arc<HeaderFacts>> {
        self.0.get(hash).cloned()
    }
    fn head(&self) -> Option<Arc<HeaderFacts>> {
        None
    }
    fn epoch(&self, hash: &B256) -> Result<Arc<EpochFacts>, Error> {
        Err(Error::MissingHeader { hash: *hash })
    }
    fn epoch_of_round(&self, round: u64) -> Result<Arc<EpochFacts>, Error> {
        Err(Error::NoV2Config(round))
    }
    fn candidates(&self, _: u64) -> Option<Arc<[Address]>> {
        None
    }
    fn timeout_gap(&self, round: u64) -> Result<u64, Error> {
        Err(Error::NoV2Config(round))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Model {
    Vote,
    No,
    Err,
}

fn model(parents: &HashMap<B256, B256>, k: &RuleCase) -> Model {
    if k.round <= k.highest_voted_round || k.block.round != k.round {
        return Model::No;
    }
    let Some(lock) = &k.lock else {
        return Model::Vote;
    };
    if k.qc_round > lock.round {
        return Model::Vote;
    }
    let mut at = k.block.hash;
    let mut left = k.block.number.saturating_sub(lock.number);
    while left > 0 {
        match parents.get(&at) {
            Some(p) => at = *p,
            None => return Model::Err,
        }
        left -= 1;
    }
    if at == lock.hash {
        Model::Vote
    } else {
        Model::No
    }
}

fn engine(c: &Headers, k: &RuleCase) -> Result<Verdict, Error> {
    let lock = k.lock.as_ref().map(|l| BlockRef {
        hash: l.hash,
        round: l.round,
        number: l.number,
    });
    let block = BlockInfo {
        hash: k.block.hash,
        round: k.block.round,
        number: k.block.number,
    };
    verify_voting_rule(
        c,
        k.round,
        k.highest_voted_round,
        lock.as_ref(),
        &block,
        k.qc_round,
    )
}

/// Bias a field toward its recorded value, its neighbours and a few jumps.
fn nudge() -> impl Strategy<Value = i64> {
    prop_oneof![3 => Just(0i64), 3 => -2i64..=2, 1 => -40i64..=40]
}

fn bump(v: u64, d: i64) -> u64 {
    v.saturating_add_signed(d)
}

#[test]
fn a_mutated_recorded_voting_case_gets_the_verdict_of_the_geth_rule() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/v2/bft-rule.json"
    );
    let out: RuleOut = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let parents: HashMap<B256, B256> = out.headers.iter().map(|h| (h.hash, h.parent)).collect();
    let c = Headers(
        out.headers
            .iter()
            .map(|h| {
                (
                    h.hash,
                    Arc::new(HeaderFacts {
                        number: h.number,
                        hash: h.hash,
                        parent: h.parent,
                        round: 0,
                        qc: None,
                    }),
                )
            })
            .collect(),
    );
    let hashes: Vec<B256> = out.headers.iter().map(|h| h.hash).collect();
    assert!(
        out.cases.len() >= 1000,
        "{} recorded cases",
        out.cases.len()
    );
    // The recorded verdict holds before any edit, and the model agrees with it.
    for k in &out.cases {
        let m = model(&parents, k);
        let want = if k.err.is_some() {
            Model::Err
        } else if k.vote {
            Model::Vote
        } else {
            Model::No
        };
        assert_eq!(m, want, "{}: model vs recorded", k.id);
    }
    // (case, deltas for round / voted / qc round / lock round / lock number / block number,
    // hash picks for block and lock, drop the lock?, block round follows round?)
    let strat = (
        0..out.cases.len(),
        prop::collection::vec(nudge(), 6),
        prop::option::of(0..hashes.len()),
        prop::option::of(0..hashes.len()),
        prop::bool::weighted(0.1),
        prop::bool::weighted(0.8),
    );
    let mut runner = TestRunner::new(Config {
        cases: 4000,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&strat, |(ci, d, bh, lh, drop_lock, follow)| {
            let mut k = out.cases[ci].clone();
            k.round = bump(k.round, d[0]);
            k.highest_voted_round = bump(k.highest_voted_round, d[1]);
            k.qc_round = bump(k.qc_round, d[2]);
            k.block.number = bump(k.block.number, d[5]);
            if follow {
                k.block.round = k.round;
            }
            if let Some(i) = bh {
                k.block.hash = hashes[i];
            }
            if let Some(l) = k.lock.as_mut() {
                l.round = bump(l.round, d[3]);
                l.number = bump(l.number, d[4]);
                if let Some(i) = lh {
                    l.hash = hashes[i];
                }
            }
            if drop_lock {
                k.lock = None;
            }
            let got = match engine(&c, &k) {
                Ok(Verdict::Vote { .. }) => Model::Vote,
                Ok(Verdict::No(Why::AlreadyVoted | Why::RoundMismatch | Why::NotExtended)) => {
                    Model::No
                }
                Err(_) => Model::Err,
            };
            prop_assert_eq!(got, model(&parents, &k), "{}", k.id);
            Ok(())
        })
        .unwrap();
}
