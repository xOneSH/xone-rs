#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! Property group P1 (TC, epoch switch, comeback slices), each checked against an inline model of
//! the geth-XDC rule, not against the code under test:
//!
//! - `verifyTC` (`engine_v2/timeout.go`, `recoverUniqueSigners`): empty snapshot or empty list
//!   refuses; every distinct signature must recover, be low-S and come from a listed masternode;
//!   then `float64(distinct signers) >= float64(n) * threshold`. There is no round-0 exemption.
//! - `IsEpochSwitch` / `isEpochSwitchAtRound` (`engine.go:1952`, `timeout.go:505`): a block opens an
//!   epoch when the round of its QC is before the start round of its own epoch.
//! - the comeback scan (`hooks.go:243`): a sign transaction counts when the block it signs is a
//!   multiple of 15 at or below the block of the transaction, in the chain being scanned.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use k256::ecdsa::SigningKey;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use xone_chainspec::V2;
use xone_consensus::chain::SignTx;
use xone_consensus::penalty::comeback::{scan, Release, Tally};
use xone_consensus::testkit::MemChain;
use xone_consensus::v2::cert::{self, TcContext};
use xone_consensus::v2::epoch_switch::{is_epoch_switch, is_epoch_switch_at_round};
use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert, TimeoutCert};

fn runner(cases: u32) -> TestRunner {
    TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    })
}

// ------------------------------------------------------------------------------------------ TC

fn key(n: usize) -> SigningKey {
    SigningKey::from_slice(&keccak256([b'p', n as u8])[..]).unwrap()
}
fn who(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}
fn sign(k: &SigningKey, digest: &B256) -> Vec<u8> {
    let (s, r) = k.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut out = s.to_bytes().to_vec();
    out.push(r.to_byte());
    out
}
fn high_s(sig: &[u8]) -> Vec<u8> {
    let s = k256::ecdsa::Signature::from_slice(&sig[..64]).unwrap();
    let (r, s) = s.split_scalars();
    let mut out = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-s).to_bytes())
        .unwrap()
        .to_bytes()
        .to_vec();
    out.push(sig[64] ^ 1);
    out
}

#[derive(Debug, Clone, Copy)]
enum Edit {
    Plain,
    HighS,
    Garbage,
}

#[test]
fn a_tc_gets_the_verdict_of_the_geth_rule() {
    const POOL: usize = 12;
    let keys: Vec<_> = (0..POOL).map(key).collect();
    let addrs: Vec<_> = keys.iter().map(who).collect();
    let edit =
        prop_oneof![8 => Just(Edit::Plain), 1 => Just(Edit::HighS), 1 => Just(Edit::Garbage)];
    // (round, gap, listed members, signatures as (key, copies, edit), threshold, candidates)
    let strat = (
        any::<u64>(),
        any::<u64>(),
        1usize..=POOL,
        prop::collection::vec((0..POOL, 1usize..3, edit), 0..16),
        prop_oneof![Just(0.667), Just(0.0), Just(1.0), 0.0f64..1.0],
        0usize..3,
        any::<bool>(),
    );
    runner(2000)
        .run(&strat, |(round, gap, n, plan, thr, cands, empty)| {
            let members: &[Address] = if empty { &[] } else { &addrs[..n] };
            let digest = cert::timeout_digest(round, gap);
            let mut sigs: Vec<Bytes> = vec![];
            for (k, copies, e) in &plan {
                let s = sign(&keys[*k], &digest);
                let s = match e {
                    Edit::Plain => s,
                    Edit::HighS => high_s(&s),
                    Edit::Garbage => vec![0xab; 65],
                };
                sigs.extend(std::iter::repeat_n(Bytes::from(s), *copies));
            }
            let tc = TimeoutCert {
                round,
                signatures: sigs.clone(),
                gap_number: gap,
            };
            // model
            let mut refused = cands == 0 || members.is_empty();
            let mut signers = BTreeSet::new();
            let mut seen = BTreeSet::new();
            for s in &sigs {
                if !seen.insert(s.clone()) {
                    continue;
                }
                match plan_signer(&digest, s, members) {
                    Some(a) => {
                        signers.insert(a);
                    }
                    None => refused = true,
                }
            }
            let want = !refused && signers.len() as f64 >= members.len() as f64 * thr;
            let ctx = TcContext {
                snapshot_candidates: cands,
                masternodes: members,
                threshold: thr,
            };
            prop_assert_eq!(cert::verify_tc(&tc, &ctx).is_ok(), want);
            Ok(())
        })
        .unwrap();
}

fn plan_signer(digest: &B256, sig: &[u8], members: &[Address]) -> Option<Address> {
    let who = xone_primitives::ecrecover(digest, sig).ok()?;
    let s = k256::ecdsa::Signature::from_slice(sig.get(..64)?).ok()?;
    if s.normalize_s().is_some() {
        return None;
    }
    members.contains(&who).then_some(who)
}

// ---------------------------------------------------------------------------- epoch switch

fn v2(switch_block: u64) -> V2 {
    V2 {
        switch_block,
        switch_epoch: 7,
        configs: BTreeMap::new(),
        bal_seal_block: None,
    }
}
fn qc(number: u64, round: u64) -> QuorumCert {
    QuorumCert {
        proposed_block_info: BlockInfo {
            hash: B256::ZERO,
            round,
            number,
        },
        signatures: vec![],
        gap_number: 0,
    }
}

#[test]
fn epoch_switch_follows_the_round_of_the_qc() {
    // switch block, epoch length (1 = one-block epochs), the block, QC round below the block round
    let strat = (
        0u64..40,
        1u64..40,
        0u64..60,
        0u64..200,
        0u64..200,
        any::<bool>(),
    );
    runner(4000)
        .run(
            &strat,
            |(sw, epoch, number, round, qround, qc_on_switch)| {
                let spec = v2(sw);
                let qround = qround.min(round.saturating_sub(1));
                let qnum = if qc_on_switch {
                    sw
                } else {
                    number.saturating_sub(1)
                };
                let f = ExtraFieldsV2 {
                    round,
                    quorum_cert: qc(qnum, qround),
                };
                let (got, epoch_no) = is_epoch_switch(&spec, epoch, number, Some(&f)).unwrap();
                let want = if number == sw {
                    true
                } else if number < sw {
                    false
                } else if qnum == sw {
                    true
                } else {
                    qround < (round / epoch) * epoch
                };
                if number > sw {
                    prop_assert_eq!(epoch_no, 7 + round / epoch);
                }
                prop_assert_eq!(
                    got,
                    want,
                    "sw {} epoch {} n {} r {} q {}",
                    sw,
                    epoch,
                    number,
                    round,
                    qround
                );
                // the producer's question, asked before the block exists, has the same answer when
                // the QC is the parent (past the V1/V2 switch block)
                if number > sw + 1 && qnum == number - 1 && round > qround {
                    let (pre, _) =
                        is_epoch_switch_at_round(&spec, epoch, round, number - 1, qround).unwrap();
                    prop_assert_eq!(pre, got);
                }
                Ok(())
            },
        )
        .unwrap();
}

// ------------------------------------------------------------------------------- comeback

#[test]
fn comeback_counts_a_signature_only_after_the_signed_block_is_flagged() {
    let hash_of = |i: usize| keccak256([i as u8, 0x77]);
    // per block: txs as (sender 0..4, signed block index 0..70 or 70 = unknown hash)
    let blocks = prop::collection::vec(prop::collection::vec((0u8..4, 0usize..71), 0..4), 1..70);
    runner(2000)
        .run(&(blocks, any::<bool>()), |(blocks, dedup)| {
            let who = |s: u8| Address::repeat_byte(s + 1);
            let chain = MemChain {
                numbered_bodies: blocks
                    .iter()
                    .enumerate()
                    .map(|(i, txs)| {
                        let t = txs
                            .iter()
                            .map(|(s, b)| SignTx {
                                sender: who(*s),
                                signed: if *b < 70 {
                                    hash_of(*b)
                                } else {
                                    B256::repeat_byte(0xee)
                                },
                                ok: true,
                            })
                            .collect();
                        ((i as u64, hash_of(i)), t)
                    })
                    .collect(),
                ..Default::default()
            };
            let list: Vec<_> = (0..blocks.len()).map(|i| (i as u64, hash_of(i))).collect();
            // model: tx in block i signing block j counts iff j <= i, j % 15 == 0, j exists
            let mut counts: BTreeMap<Address, u64> = BTreeMap::new();
            let mut pairs = BTreeSet::new();
            let mut qualifying: Vec<(Address, usize)> = vec![];
            for (i, txs) in blocks.iter().enumerate() {
                for (s, b) in txs {
                    if *b <= i && b % 15 == 0 && (!dedup || pairs.insert((*s, *b))) {
                        *counts.entry(who(*s)).or_default() += 1;
                    }
                    if *b <= i && b % 15 == 0 {
                        qualifying.push((who(*s), *b));
                    }
                }
            }
            let mut tally = Tally::new(dedup);
            scan(&chain, &list, &mut tally).unwrap();
            prop_assert_eq!(tally.counts, counts);
            // Release: each qualifying signature frees the first equal pending entry
            let pending: Vec<_> = (0u8..4).chain(0..2).map(who).collect();
            let mut want = pending.clone();
            for (a, _) in &qualifying {
                if let Some(p) = want.iter().position(|x| x == a) {
                    want.remove(p);
                }
            }
            let mut rel = Release { pending };
            scan(&chain, &list, &mut rel).unwrap();
            prop_assert_eq!(rel.pending, want);
            Ok(())
        })
        .unwrap();
}
