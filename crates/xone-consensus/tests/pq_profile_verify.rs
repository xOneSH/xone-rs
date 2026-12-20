#![cfg(feature = "pq-profiles-lab")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: keys and vectors are generated here and a panic is the failure signal"
)]
//! Verification under a post-quantum signature profile (lab, feature `pq-profiles-lab`): quorum and
//! timeout certificates, single items, size gates and the V2 header (QC and seal), for both pairs.
//! Keys are generated here from fixed seeds; leanXMSS keys cover a few leaves each.

#[path = "../../../conformance/negative-gen/src/vector.rs"]
#[allow(dead_code)]
mod vector;

use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use k256::ecdsa::SigningKey;
use xone_chainspec::{
    ChainSpec, LeafRule as RowRule, MissingInputs, Network, PqKeyRow, PqPair, PqProfile,
    RosterCheck, SwitchCommittee, TimeoutForm,
};
use xone_consensus::v2::{
    cert::{self, min_signers, Scheme, TcContext},
    epoch_switch, masternodes,
    profile::{self, ProfileError, ProfileScheme},
    Error,
};
use xone_consensus::verify::{Context, HeaderError, HeaderVerifier, V2Context};
use xone_pq_profile::{
    keys::{Falcon1024Key, FalconKey, LeanKey, MlDsaKey, PqSigningKey},
    msg::{Intent, Kind},
};
use xone_primitives::{signer_cache, BlockInfo, Header, QuorumCert, TimeoutCert};

const PAIRS: [PqPair; 2] = [PqPair::EcdsaLeanXmss, PqPair::EcdsaMlDsa65];
/// The first round of the leaf rule: the vote of this round is leaf 1.
const ORIGIN: u64 = 1_800;
/// The key's real leaf range (the table declares `ROW`): it holds the leaves of rounds ORIGIN and ORIGIN + 1.
const KEY: (u32, u32) = (0, 8);
const ROW: (u32, u32) = (1, 6);

struct Net {
    profile: PqProfile,
    spec: ChainSpec,
    ec: Vec<SigningKey>,
    who: Vec<Address>,
    pq: Vec<Box<dyn PqSigningKey + Send + Sync>>,
}

fn address_of(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

/// The leaf-0 proof of possession of `key` for `address` on net2040, profile 7.
fn pop_of(key: &dyn PqSigningKey, address: Address) -> alloy_primitives::Bytes {
    let chain_id = Network::Net2040.spec().chain_id;
    xone_pq_profile::pop::sign_pop(key, chain_id, 7, &address.0 .0)
        .unwrap()
        .into()
}

fn build(pair: PqPair, n: usize) -> Net {
    let mut ec = vec![];
    let mut pq: Vec<Box<dyn PqSigningKey + Send + Sync>> = vec![];
    let mut keys = vec![];
    for i in 0..n {
        let k = SigningKey::from_slice(&keccak256([b'e', (i / 256) as u8, (i % 256) as u8])[..])
            .unwrap();
        let seed = keccak256([b'p', (i / 256) as u8, (i % 256) as u8]).0;
        let key: Box<dyn PqSigningKey + Send + Sync> = match pair {
            PqPair::EcdsaLeanXmss => Box::new(LeanKey::pruned(&seed, KEY.0, KEY.1).unwrap()),
            PqPair::EcdsaLeanXmss160 => {
                Box::new(xone_pq_profile::keys::LeanKey160::pruned(&seed, KEY.0, KEY.1).unwrap())
            }
            PqPair::EcdsaMlDsa65 => Box::new(MlDsaKey::from_seed(&seed)),
            PqPair::EcdsaFalcon512 => Box::new(FalconKey::from_seed(&seed)),
            PqPair::EcdsaFalcon1024 => Box::new(Falcon1024Key::from_seed(&seed)),
        };
        let address = address_of(&k);
        keys.push(PqKeyRow {
            address,
            public_key: key.public_key().into(),
            leaves: pair.stateful().then_some(ROW),
            pop: Some(pop_of(key.as_ref(), address)),
        });
        ec.push(k);
        pq.push(key);
    }
    let who = keys.iter().map(|r| r.address).collect();
    let profile = PqProfile {
        profile_id: 7,
        fork_id: 11,
        pair,
        timeout_form: TimeoutForm::WithGap,
        leaf_rule: RowRule::Fixed {
            origin_round: ORIGIN,
            stride: 3,
        },
        switch_committee: SwitchCommittee::HeadView,
        roster: RosterCheck::SetOnly,
        missing_inputs: MissingInputs::PendingNotCounted,
        keyset_version: 1,
        keyset_hash: PqProfile::compute_keyset_hash(&keys),
        keys,
        next_keysets: Vec::new(),
    };
    let mut spec = Network::Net2040.spec();
    spec.pq_profile = Some(profile.clone());
    Net {
        profile,
        spec,
        ec,
        who,
        pq,
    }
}

/// 108 keys of a pair.
fn net(pair: PqPair) -> Net {
    build(pair, 108)
}

const GAP: u64 = 450;

fn info(round: u64) -> BlockInfo {
    BlockInfo {
        hash: B256::repeat_byte(0x42),
        round,
        number: 5_000 + round,
    }
}

fn leaf_of(kind: Kind, round: u64) -> u32 {
    let slot = match kind {
        Kind::Vote => 0,
        Kind::Timeout => 1,
        Kind::Seal => 2,
    };
    u32::try_from(1 + 3 * (round - ORIGIN) + slot).unwrap()
}

fn vote_intent(net: &Net, round: u64) -> Intent {
    let epoch = profile::epoch_number(&net.spec, round).unwrap();
    profile::vote_intent(&net.spec, &info(round), GAP, epoch)
}

/// Node `i`'s item for `intent` signed at `leaf`, under `profile` (the signer's idea of the profile).
fn item_under(net: &Net, profile: &PqProfile, i: usize, intent: &Intent, leaf: u32) -> Bytes {
    let m = ProfileScheme::new(profile, intent).msg36();
    let (s, id) = net.ec[i].sign_prehash_recoverable(&m[..32]).unwrap();
    let mut v = s.to_bytes().to_vec();
    v.push(id.to_byte());
    v.extend(net.pq[i].sign(leaf, &m, intent.kind).unwrap());
    v.into()
}

fn item(net: &Net, i: usize, intent: &Intent) -> Bytes {
    let round = intent.round;
    item_under(net, &net.profile, i, intent, leaf_of(intent.kind, round))
}

fn qc_of(net: &Net, round: u64, signers: impl Iterator<Item = usize>) -> QuorumCert {
    let intent = vote_intent(net, round);
    QuorumCert {
        proposed_block_info: info(round),
        signatures: signers.map(|i| item(net, i, &intent)).collect(),
        gap_number: GAP,
    }
}

fn check_qc(net: &Net, qc: &QuorumCert, committee: usize, threshold: f64) -> Result<(), Error> {
    profile::verify_qc(
        &net.spec,
        &net.profile,
        qc,
        &net.who[..committee],
        threshold,
    )
}

fn prof(e: ProfileError) -> Result<(), Error> {
    Err(Error::Profile(e))
}

/// A certificate check moves the PQ series: items of a verified QC are counted and set the byte
/// gauge, items refused by a size gate are refused, and items of a QC under the threshold are invalid.
/// The counters are process-wide and other tests move them too, so the checks are lower bounds.
#[test]
fn certificate_checks_move_the_pq_series() {
    use xone_consensus::v2::pq_metrics::snapshot;
    let net = &net(PAIRS[0]);
    let before = snapshot();
    let ok = qc_of(net, ORIGIN, 0..73);
    assert_eq!(check_qc(net, &ok, 108, 0.667), Ok(()));
    let after_ok = snapshot();
    assert!(after_ok.votes[0] >= before.votes[0] + 73);
    assert!(after_ok.qc_bytes > 0);
    let short = qc_of(net, ORIGIN, 0..72);
    assert!(check_qc(net, &short, 108, 0.667).is_err());
    assert!(snapshot().votes[2] >= before.votes[2] + 72);
    let want = profile::item_len(&net.profile);
    let many = QuorumCert {
        proposed_block_info: info(ORIGIN),
        signatures: (0..5)
            .map(|n| Bytes::from(vec![n as u8 + 1; want]))
            .collect(),
        gap_number: GAP,
    };
    assert!(check_qc(net, &many, 4, 0.667).is_err());
    assert!(snapshot().votes[1] >= before.votes[1] + 5);
}

#[test]
fn qc_q_minus_1_refused_q_accepted() {
    for pair in PAIRS {
        let net = &net(pair);
        let q = min_signers(108, 0.667).unwrap();
        assert_eq!(q, 73);
        let ok = qc_of(net, ORIGIN, 0..q);
        assert_eq!(check_qc(net, &ok, 108, 0.667), Ok(()), "{pair:?}");
        let short = qc_of(net, ORIGIN, 0..q - 1);
        assert_eq!(
            check_qc(net, &short, 108, 0.667),
            Err(Error::BelowThreshold {
                unique: q - 1,
                required: q,
                masternodes: 108
            }),
            "{pair:?}"
        );
        // the full committee also passes
        let all = qc_of(net, ORIGIN, 0..108);
        assert_eq!(check_qc(net, &all, 108, 0.667), Ok(()), "{pair:?}");
    }
}

#[test]
fn classical_65_byte_item_refused() {
    for pair in PAIRS {
        let net = &net(pair);
        let want = profile::item_len(&net.profile);
        // a QC of plain ECDSA signatures over the classical digest
        let mut qc = qc_of(net, ORIGIN, 0..0);
        let digest = cert::qc_digest(&qc);
        qc.signatures = (0..80)
            .map(|i| {
                let (s, id) = net.ec[i]
                    .sign_prehash_recoverable(digest.as_slice())
                    .unwrap();
                let mut v = s.to_bytes().to_vec();
                v.push(id.to_byte());
                Bytes::from(v)
            })
            .collect();
        assert_eq!(
            check_qc(net, &qc, 108, 0.667),
            prof(ProfileError::ItemLength { got: 65, want }),
            "{pair:?}"
        );
        // the scheme alone, for a single vote or timeout
        let s = ProfileScheme::new(&net.profile, &vote_intent(net, ORIGIN));
        assert_eq!(
            s.recover(&digest, &qc.signatures[0]),
            prof(ProfileError::ItemLength { got: 65, want }).map(|()| net.who[0])
        );
        // and a profile item is not a classical signature: a chain without a row refuses the same QC
        let good = qc_of(net, ORIGIN, 0..80);
        assert_eq!(
            cert::verify_qc(&good, &net.who, 0.667),
            Err(Error::SignatureUnrecoverable),
            "{pair:?}"
        );
    }
}

#[test]
fn half_swap_refused() {
    for pair in PAIRS {
        let net = &net(pair);
        let intent = vote_intent(net, ORIGIN);
        let a = item(net, 0, &intent);
        let b = item(net, 1, &intent);
        // ECDSA of A with the post-quantum half of B
        let swapped: Bytes = [&a[..65], &b[65..]].concat().into();
        let s = ProfileScheme::new(&net.profile, &intent);
        assert_eq!(
            s.recover(&B256::ZERO, &swapped),
            Err(Error::Profile(ProfileError::PqSignature(net.who[0]))),
            "{pair:?}"
        );
        // inside a certificate that would otherwise pass
        let mut qc = qc_of(net, ORIGIN, 1..80);
        qc.signatures.push(swapped);
        assert!(check_qc(net, &qc, 108, 0.667).is_err(), "{pair:?}");
        // and the other way round
        let swapped: Bytes = [&b[..65], &a[65..]].concat().into();
        assert_eq!(
            s.recover(&B256::ZERO, &swapped),
            Err(Error::Profile(ProfileError::PqSignature(net.who[1])))
        );
    }
}

#[test]
fn wrong_profile_or_fork_or_chain_refused() {
    for pair in PAIRS {
        let net = &net(pair);
        let intent = vote_intent(net, ORIGIN);
        let s = ProfileScheme::new(&net.profile, &intent);
        let leaf = leaf_of(Kind::Vote, ORIGIN);
        assert_eq!(
            s.recover(&B256::ZERO, &item(net, 3, &intent)),
            Ok(net.who[3])
        );

        let refused = |other: &PqProfile, intent: &Intent, what: &str| {
            let it = item_under(net, other, 3, intent, leaf);
            let got = s.recover(&B256::ZERO, &it);
            // the ECDSA half recovers some other address, which has no row; or the PQ half fails
            assert!(
                matches!(
                    got,
                    Err(Error::Profile(
                        ProfileError::NoKey(_) | ProfileError::PqSignature(_)
                    ))
                ),
                "{pair:?} {what}: {got:?}"
            );
        };
        let mut other = net.profile.clone();
        other.profile_id += 1;
        refused(&other, &intent, "profile id");
        let mut other = net.profile.clone();
        other.fork_id += 1;
        refused(&other, &intent, "fork id");
        let mut other = net.profile.clone();
        other.keyset_version += 1;
        refused(&other, &intent, "key-set version");
        let mut other = net.profile.clone();
        other.keyset_hash = B256::repeat_byte(1);
        refused(&other, &intent, "key-set hash");
        let wrong_chain = Intent {
            chain_id: intent.chain_id + 1,
            ..intent
        };
        refused(&net.profile, &wrong_chain, "chain id");
        let wrong_genesis = Intent {
            genesis: [9; 32],
            ..intent
        };
        refused(&net.profile, &wrong_genesis, "genesis");
        let wrong_epoch = Intent {
            epoch: intent.epoch + 1,
            ..intent
        };
        refused(&net.profile, &wrong_epoch, "epoch");
        // a vote is not a timeout and not a seal
        let as_timeout = Intent {
            kind: Kind::Timeout,
            ..intent
        };
        refused(&net.profile, &as_timeout, "kind");
    }
}

#[test]
fn leaf_mismatch_refused() {
    let net = &net(PqPair::EcdsaLeanXmss);
    let intent = vote_intent(net, ORIGIN);
    let s = ProfileScheme::new(&net.profile, &intent);
    let right = leaf_of(Kind::Vote, ORIGIN);
    assert_eq!(
        s.recover(
            &B256::ZERO,
            &item_under(net, &net.profile, 2, &intent, right)
        ),
        Ok(net.who[2])
    );
    // a leaf of the key's range that is not the rule's: the next one (the timeout's), and the next round's
    for wrong in [right + 1, right + 3, 0] {
        let it = item_under(net, &net.profile, 2, &intent, wrong);
        assert_eq!(
            s.recover(&B256::ZERO, &it),
            Err(Error::Profile(ProfileError::Leaf {
                who: net.who[2],
                why: "not the leaf of the rule"
            })),
            "leaf {wrong}"
        );
    }
    // the stateless pair carries no leaf, and the leaf argument does not matter to it
    let net = &self::net(PqPair::EcdsaMlDsa65);
    let intent = vote_intent(net, ORIGIN);
    let s = ProfileScheme::new(&net.profile, &intent);
    let it = item_under(net, &net.profile, 0, &intent, 77);
    assert_eq!(s.recover(&B256::ZERO, &it), Ok(net.who[0]));
}

#[test]
fn leanxmss_leaf_zero_or_outside_range_refused() {
    let net = &net(PqPair::EcdsaLeanXmss);
    // leaf 0: no round and no kind maps to it, so a signature at leaf 0 is never the rule's leaf
    let intent = vote_intent(net, ORIGIN);
    let s = ProfileScheme::new(&net.profile, &intent);
    let zero = item_under(net, &net.profile, 0, &intent, 0);
    assert!(matches!(
        s.recover(&B256::ZERO, &zero),
        Err(Error::Profile(ProfileError::Leaf { .. }))
    ));
    // a leaf that is the rule's but outside the row's declared range (the key itself covers it):
    // round ORIGIN + 1 has the vote at leaf 4; the row declares 1..=3
    let mut narrow = net.profile.clone();
    for r in &mut narrow.keys {
        r.leaves = Some((1, 3));
    }
    narrow.keyset_hash = PqProfile::compute_keyset_hash(&narrow.keys);
    let later = vote_intent(net, ORIGIN + 1);
    let s = ProfileScheme::new(&narrow, &later);
    let it = item_under(net, &narrow, 0, &later, leaf_of(Kind::Vote, ORIGIN + 1));
    assert_eq!(
        s.recover(&B256::ZERO, &it),
        Err(Error::Profile(ProfileError::Leaf {
            who: net.who[0],
            why: "outside the key row's range"
        }))
    );
    // the same item under the wide row passes
    let wide = ProfileScheme::new(&net.profile, &later);
    let it = item_under(
        net,
        &net.profile,
        0,
        &later,
        leaf_of(Kind::Vote, ORIGIN + 1),
    );
    assert_eq!(wide.recover(&B256::ZERO, &it), Ok(net.who[0]));
    // a row without a range cannot verify a leanXMSS item
    let mut none = net.profile.clone();
    for r in &mut none.keys {
        r.leaves = None;
    }
    let s = ProfileScheme::new(&none, &intent);
    let it = item_under(net, &none, 0, &intent, leaf_of(Kind::Vote, ORIGIN));
    assert!(matches!(
        s.recover(&B256::ZERO, &it),
        Err(Error::Profile(ProfileError::Leaf { .. }))
    ));
}

#[test]
fn over_cap_refused_before_verify() {
    for pair in PAIRS {
        let net = &net(pair);
        let want = profile::item_len(&net.profile);
        let garbage = |n: usize| Bytes::from(vec![n as u8 + 1; want]);
        let qc = |sigs: Vec<Bytes>| QuorumCert {
            proposed_block_info: info(ORIGIN),
            signatures: sigs,
            gap_number: GAP,
        };
        // more items than the committee: refused by count, though none of them would verify
        let many = qc((0..5).map(garbage).collect());
        assert_eq!(
            check_qc(net, &many, 4, 0.667),
            prof(ProfileError::TooManyItems { items: 5, cap: 4 }),
            "{pair:?}"
        );
        // a short item behind a long garbage one: the length gate runs over all items first
        let mut sigs: Vec<Bytes> = (0..3).map(garbage).collect();
        sigs.push(vec![1u8; want - 1].into());
        assert_eq!(
            check_qc(net, &qc(sigs), 4, 0.667),
            prof(ProfileError::ItemLength {
                got: want - 1,
                want
            })
        );
        // control: within the gates, the same garbage does reach the signature check
        let within = qc((0..4).map(garbage).collect());
        let got = check_qc(net, &within, 4, 0.667);
        assert!(
            matches!(
                got,
                Err(Error::SignatureUnrecoverable | Error::Profile(ProfileError::NoKey(_)))
            ),
            "{got:?}"
        );
        // the same gates for a timeout certificate
        let ctx = TcContext {
            snapshot_candidates: 4,
            masternodes: &net.who[..4],
            threshold: 0.667,
        };
        let tc = TimeoutCert {
            round: ORIGIN,
            signatures: (0..5).map(garbage).collect(),
            gap_number: GAP,
        };
        assert_eq!(
            profile::verify_tc(&net.spec, &net.profile, &tc, &ctx, 1),
            prof(ProfileError::TooManyItems { items: 5, cap: 4 })
        );
    }
}

#[test]
fn same_signer_counts_once() {
    for pair in PAIRS {
        let net = &net(pair);
        let q = min_signers(108, 0.667).unwrap();
        let intent = vote_intent(net, ORIGIN);
        // q - 1 distinct signers, one of them three times (byte-identical items are skipped)
        let mut qc = qc_of(net, ORIGIN, 0..q - 1);
        let again = qc.signatures[0].clone();
        qc.signatures.extend([again.clone(), again]);
        assert_eq!(
            check_qc(net, &qc, 108, 0.667),
            Err(Error::BelowThreshold {
                unique: q - 1,
                required: q,
                masternodes: 108
            }),
            "{pair:?}"
        );
        // a second, different valid item of the same signer (ML-DSA-65 signs hedged) still counts once
        let twin = item(net, 0, &intent);
        if twin != qc.signatures[0] {
            let mut qc = qc_of(net, ORIGIN, 0..q - 1);
            qc.signatures.push(twin);
            assert_eq!(
                check_qc(net, &qc, 108, 0.667),
                Err(Error::BelowThreshold {
                    unique: q - 1,
                    required: q,
                    masternodes: 108
                }),
                "{pair:?} twin"
            );
        } else {
            println!("{pair:?}: signing is deterministic, no second distinct item to test");
        }
    }
}

#[test]
fn duplicate_address_in_the_key_table_cannot_count_twice() {
    for pair in PAIRS {
        let net = &net(pair);
        // the table lists node 0 a second time with node 1's key
        let mut p = net.profile.clone();
        let mut row = p.keys[1].clone();
        row.address = p.keys[0].address;
        p.keys.push(row);
        p.keyset_hash = PqProfile::compute_keyset_hash(&p.keys);
        let intent = vote_intent(net, ORIGIN);
        let s = ProfileScheme::new(&p, &intent);
        // node 0's item matches two rows: it is refused, so it cannot count (or count twice)
        let it = item_under(net, &p, 0, &intent, leaf_of(Kind::Vote, ORIGIN));
        assert_eq!(
            s.recover(&B256::ZERO, &it),
            Err(Error::Profile(ProfileError::AmbiguousKey(net.who[0]))),
            "{pair:?}"
        );
        // another node's item is unaffected
        let it = item_under(net, &p, 5, &intent, leaf_of(Kind::Vote, ORIGIN));
        assert_eq!(s.recover(&B256::ZERO, &it), Ok(net.who[5]));
        // a certificate holding node 0 is refused whole
        let qc = QuorumCert {
            proposed_block_info: info(ORIGIN),
            signatures: (0..80)
                .map(|i| item_under(net, &p, i, &intent, leaf_of(Kind::Vote, ORIGIN)))
                .collect(),
            gap_number: GAP,
        };
        assert_eq!(
            profile::verify_qc(&net.spec, &p, &qc, &net.who, 0.667),
            prof(ProfileError::AmbiguousKey(net.who[0]))
        );
    }
}

#[test]
fn an_item_from_an_address_without_a_key_row_is_not_counted() {
    for pair in PAIRS {
        let net = &net(pair);
        let intent = vote_intent(net, ORIGIN);
        // an outsider with a valid ECDSA half and a valid post-quantum half of its own key
        let stranger = build(pair, 109);
        // signed under this chain's profile, by a key that is not in its table
        let it = item_under(
            &stranger,
            &net.profile,
            108,
            &intent,
            leaf_of(Kind::Vote, ORIGIN),
        );
        let s = ProfileScheme::new(&net.profile, &intent);
        assert_eq!(
            s.recover(&B256::ZERO, &it),
            Err(Error::Profile(ProfileError::NoKey(stranger.who[108]))),
            "{pair:?}"
        );
        // in a certificate the whole certificate is refused; it is not a signer
        let mut qc = qc_of(net, ORIGIN, 0..90);
        qc.signatures.push(it);
        assert_eq!(
            check_qc(net, &qc, 108, 0.667),
            prof(ProfileError::NoKey(stranger.who[108]))
        );
    }
}

#[test]
fn timeout_forms_both_variants() {
    for pair in PAIRS {
        let base = &net(pair);
        for form in [TimeoutForm::WithGap, TimeoutForm::RoundOnly] {
            let mut net = Net {
                profile: base.profile.clone(),
                spec: base.spec.clone(),
                ec: base.ec.clone(),
                who: base.who.clone(),
                pq: vec![],
            };
            net.profile.timeout_form = form;
            let committee = &base.who[..7];
            let q = min_signers(7, 0.667).unwrap();
            let epoch = profile::epoch_number(&net.spec, ORIGIN).unwrap();
            let intent = profile::timeout_intent(&net.spec, ORIGIN, GAP, epoch);
            let m = ProfileScheme::new(&net.profile, &intent).msg36();
            let signatures: Vec<Bytes> = (0..q)
                .map(|i| {
                    let (s, id) = net.ec[i].sign_prehash_recoverable(&m[..32]).unwrap();
                    let mut v = s.to_bytes().to_vec();
                    v.push(id.to_byte());
                    v.extend(
                        base.pq[i]
                            .sign(leaf_of(Kind::Timeout, ORIGIN), &m, Kind::Timeout)
                            .unwrap(),
                    );
                    Bytes::from(v)
                })
                .collect();
            let ctx = TcContext {
                snapshot_candidates: 7,
                masternodes: committee,
                threshold: 0.667,
            };
            let tc = |round, gap| TimeoutCert {
                round,
                signatures: signatures.clone(),
                gap_number: gap,
            };
            let check = |tc: &TimeoutCert, epoch: u64| {
                profile::verify_tc(&net.spec, &net.profile, tc, &ctx, epoch)
            };
            assert_eq!(check(&tc(ORIGIN, GAP), epoch), Ok(()), "{pair:?} {form:?}");
            // another round never verifies
            assert!(
                check(&tc(ORIGIN + 1, GAP), epoch).is_err(),
                "{pair:?} {form:?} round"
            );
            match form {
                TimeoutForm::WithGap => {
                    // the gap and the epoch are signed
                    assert!(
                        check(&tc(ORIGIN, GAP + 900), epoch).is_err(),
                        "{pair:?} gap"
                    );
                    assert!(
                        check(&tc(ORIGIN, GAP), epoch + 1).is_err(),
                        "{pair:?} epoch"
                    );
                }
                TimeoutForm::RoundOnly => {
                    // two head views in one round sign the same bytes
                    assert_eq!(check(&tc(ORIGIN, GAP + 900), epoch), Ok(()), "{pair:?} gap");
                    assert_eq!(check(&tc(ORIGIN, GAP), epoch + 1), Ok(()), "{pair:?} epoch");
                }
            }
            // a round-only chain and a with-gap chain do not accept each other's timeouts
            let mut flip = net.profile.clone();
            flip.timeout_form = match form {
                TimeoutForm::WithGap => TimeoutForm::RoundOnly,
                TimeoutForm::RoundOnly => TimeoutForm::WithGap,
            };
            assert!(
                profile::verify_tc(&net.spec, &flip, &tc(ORIGIN, GAP), &ctx, epoch).is_err(),
                "{pair:?} {form:?} flipped"
            );
        }
    }
}

/// The chain facts a timeout needs, as two views: the head's epoch and the round's epoch.
mod switch {
    use std::sync::Arc;

    use alloy_primitives::{Address, B256};
    use xone_chainspec::ChainSpec;
    use xone_consensus::v2::{
        bft::{Chain, EpochFacts, HeaderFacts},
        Error,
    };

    pub struct View {
        pub spec: ChainSpec,
        pub head: Option<Arc<HeaderFacts>>,
        pub head_epoch: Option<Arc<EpochFacts>>,
        pub round_epoch: Option<Arc<EpochFacts>>,
    }

    impl Chain for View {
        fn header(&self, _: &B256) -> Option<Arc<HeaderFacts>> {
            None
        }
        fn head(&self) -> Option<Arc<HeaderFacts>> {
            self.head.clone()
        }
        fn epoch(&self, _: &B256) -> Result<Arc<EpochFacts>, Error> {
            self.head_epoch.clone().ok_or(Error::Missing {
                what: "epoch",
                number: 0,
            })
        }
        fn epoch_of_round(&self, _: u64) -> Result<Arc<EpochFacts>, Error> {
            self.round_epoch.clone().ok_or(Error::Missing {
                what: "epoch of round",
                number: 0,
            })
        }
        fn candidates(&self, _: u64) -> Option<Arc<[Address]>> {
            None
        }
        fn timeout_gap(&self, _: u64) -> Result<u64, Error> {
            Ok(0)
        }
        fn pq_profile(&self) -> Option<&ChainSpec> {
            Some(&self.spec)
        }
    }
}

/// The committee a switch-round timeout binds is the profile's, and a missing input is pending.
#[test]
fn switch_round_committee_follows_the_profile_and_missing_inputs_are_pending() {
    use std::sync::Arc;
    use xone_consensus::v2::bft::{EpochFacts, HeaderFacts};
    let net = &net(PqPair::EcdsaMlDsa65);
    let facts = |gap, who: &[Address]| {
        Arc::new(EpochFacts {
            masternodes: who.to_vec(),
            gap,
            switch: B256::ZERO,
        })
    };
    // the head is in the previous epoch; the round is the first round of the next one
    let round = ORIGIN + 900 - ORIGIN % 900;
    let head_round = round - 1;
    let view = |p: &PqProfile, head: bool, of_round: bool| {
        let mut spec = net.spec.clone();
        spec.pq_profile = Some(p.clone());
        switch::View {
            spec,
            head: head.then(|| {
                Arc::new(HeaderFacts {
                    number: 1,
                    hash: B256::repeat_byte(1),
                    parent: B256::ZERO,
                    round: head_round,
                    qc: None,
                })
            }),
            head_epoch: head.then(|| facts(1, &net.who[..4])),
            round_epoch: of_round.then(|| facts(2, &net.who[4..9])),
        }
    };
    let mut head_view = net.profile.clone();
    head_view.switch_committee = SwitchCommittee::HeadView;
    let mut from_round = net.profile.clone();
    from_round.switch_committee = SwitchCommittee::FromRound;

    let v = view(&head_view, true, true);
    let c = profile::timeout_committee(&v, &v.spec, &head_view, round).unwrap();
    assert_eq!(c.facts.masternodes, net.who[..4].to_vec());
    assert_eq!(c.epoch, profile::epoch_number(&v.spec, head_round).unwrap());
    let v = view(&from_round, true, true);
    let c = profile::timeout_committee(&v, &v.spec, &from_round, round).unwrap();
    assert_eq!(c.facts.masternodes, net.who[4..9].to_vec());
    assert_eq!(c.epoch, profile::epoch_number(&v.spec, round).unwrap());
    assert_ne!(
        profile::epoch_number(&v.spec, head_round),
        profile::epoch_number(&v.spec, round)
    );

    // the view the profile names is missing: pending, whatever the other view holds
    let v = view(&head_view, false, true);
    assert_eq!(
        profile::timeout_committee(&v, &v.spec, &head_view, round).unwrap_err(),
        ProfileError::Pending("the chain head")
    );
    let v = view(&from_round, true, false);
    assert_eq!(
        profile::timeout_committee(&v, &v.spec, &from_round, round).unwrap_err(),
        ProfileError::Pending("the round's epoch")
    );
    // the scheme builders pass that on, and a chain without a row has none
    assert!(profile::timeout_scheme(&v, round, GAP).is_err());
    let v = view(&head_view, true, true);
    assert!(profile::timeout_scheme(&v, round, GAP).unwrap().is_some());
    assert!(profile::vote_scheme(&v, &info(ORIGIN), GAP)
        .unwrap()
        .is_some());
}

/// The verify time of one 108-signature certificate, printed, not asserted.
#[test]
fn verify_time_of_a_108_signature_certificate() {
    for pair in PAIRS {
        let net = &net(pair);
        let qc = qc_of(net, ORIGIN, 0..108);
        let t = Instant::now();
        let r = check_qc(net, &qc, 108, 0.667);
        let batched = t.elapsed();
        assert_eq!(r, Ok(()));
        let scheme = profile::scheme(&net.spec, &net.profile, &vote_intent(net, ORIGIN));
        let t = Instant::now();
        let r = cert::verify_qc_with(&scheme, &qc, &net.who, 0.667);
        let sequential = t.elapsed();
        assert_eq!(r, Ok(()));
        println!(
            "MEASURED {pair:?}: 108-signature QC verify {batched:?} on worker threads ({} cpus), {sequential:?} on one thread",
            xone_primitives::cpus::cpus()
        );
    }
}

// ------------------------------------------------------------------ header level

fn header_of(b: &Bytes) -> Header {
    alloy_rlp::decode_exact(b).unwrap()
}

/// Stand-in masternodes and one corpus header, re-made with a profile QC and seal.
struct HeaderCase {
    v: vector::Vector,
    parent: Header,
    header: Header,
    net: Net,
    qc_round: u64,
}

/// The corpus header re-made for `n` stand-in masternodes.
fn header_case(pair: PqPair, n: usize) -> HeaderCase {
    let v = ["apothem", "net2040"]
        .into_iter()
        .flat_map(|n| vector::load_file(&vector::vectors_dir().join(format!("valid/{n}.jsonl"))))
        .filter(|v| v.class == "v2")
        .find(|v| {
            let spec = vector::spec(&v.network);
            header_of(&v.parent).number > spec.xdpos.v2.as_ref().unwrap().switch_block
        })
        .unwrap();
    let (header, parent) = (header_of(&v.header), header_of(&v.parent));
    let qc_round = header
        .extra_fields_v2()
        .unwrap()
        .quorum_cert
        .proposed_block_info
        .round;
    let round = header.extra_fields_v2().unwrap().round;
    assert!(qc_round >= 1 && round > qc_round);
    let mut net = build_for_header(pair, qc_round, 3 * (round - qc_round) + 3, n);
    net.spec = vector::spec_of(&v);
    net.spec.pq_profile = Some(net.profile.clone());
    HeaderCase {
        v,
        parent,
        header,
        net,
        qc_round,
    }
}

/// `n` nodes whose leanXMSS keys cover the leaves from the QC round's vote to the header's seal.
fn build_for_header(pair: PqPair, origin: u64, last: u64, n: usize) -> Net {
    let mut ec = vec![];
    let mut pq: Vec<Box<dyn PqSigningKey + Send + Sync>> = vec![];
    let mut keys = vec![];
    for i in 0..n {
        let k = SigningKey::from_slice(&keccak256([b'h', i as u8])[..]).unwrap();
        let seed = keccak256([b'q', i as u8]).0;
        let hi = u32::try_from(last).unwrap();
        let key: Box<dyn PqSigningKey + Send + Sync> = match pair {
            PqPair::EcdsaLeanXmss => Box::new(LeanKey::pruned(&seed, 0, hi).unwrap()),
            PqPair::EcdsaLeanXmss160 => {
                Box::new(xone_pq_profile::keys::LeanKey160::pruned(&seed, 0, hi).unwrap())
            }
            PqPair::EcdsaMlDsa65 => Box::new(MlDsaKey::from_seed(&seed)),
            PqPair::EcdsaFalcon512 => Box::new(FalconKey::from_seed(&seed)),
            PqPair::EcdsaFalcon1024 => Box::new(Falcon1024Key::from_seed(&seed)),
        };
        let address = address_of(&k);
        keys.push(PqKeyRow {
            address,
            public_key: key.public_key().into(),
            leaves: pair.stateful().then_some((1, hi)),
            pop: Some(pop_of(key.as_ref(), address)),
        });
        ec.push(k);
        pq.push(key);
    }
    let who = keys.iter().map(|r| r.address).collect();
    let profile = PqProfile {
        profile_id: 7,
        fork_id: 11,
        pair,
        timeout_form: TimeoutForm::WithGap,
        leaf_rule: RowRule::Fixed {
            origin_round: origin,
            stride: 3,
        },
        switch_committee: SwitchCommittee::HeadView,
        roster: RosterCheck::SetOnly,
        missing_inputs: MissingInputs::PendingNotCounted,
        keyset_version: 1,
        keyset_hash: PqProfile::compute_keyset_hash(&keys),
        keys,
        next_keysets: Vec::new(),
    };
    Net {
        spec: Network::Net2040.spec(),
        profile,
        ec,
        who,
        pq,
    }
}

impl HeaderCase {
    fn ctx(&self) -> V2Context {
        V2Context {
            masternodes: self.net.who.clone(),
            penalties: Vec::new(),
            next_validators: Vec::new(),
            parent_masternodes: Some(self.net.who.clone()),
            parent_epoch_switch: self.v.context.parent_epoch_switch.unwrap(),
            pq_keys: Default::default(),
        }
    }

    fn verify(&self, spec: &ChainSpec, h: &Header) -> Result<(), HeaderError> {
        HeaderVerifier::new(spec).verify(
            h,
            &self.parent,
            self.v.context.now,
            &Context::V2(self.ctx()),
        )
    }

    /// The header with the QC voted by `voters` and the seal of the round's leader. `profile_items`
    /// false makes both classical (65 bytes each).
    fn make(&self, voters: usize, profile_items: bool) -> Header {
        let net = &self.net;
        let spec = &net.spec;
        let mut extra = self.header.extra_fields_v2().unwrap();
        let qc = &mut extra.quorum_cert;
        let vote = {
            let epoch = profile::epoch_number(spec, qc.proposed_block_info.round).unwrap();
            profile::vote_intent(spec, &qc.proposed_block_info, qc.gap_number, epoch)
        };
        let classical = |i: usize, d: &B256| {
            let (s, id) = net.ec[i].sign_prehash_recoverable(d.as_slice()).unwrap();
            let mut v = s.to_bytes().to_vec();
            v.push(id.to_byte());
            v
        };
        let digest = cert::qc_digest(qc);
        qc.signatures = (0..voters)
            .map(|i| {
                if profile_items {
                    item_under(
                        net,
                        &net.profile,
                        i,
                        &vote,
                        leaf_of_origin(&net.profile, &vote),
                    )
                } else {
                    classical(i, &digest).into()
                }
            })
            .collect();
        let leader = masternodes::leader(extra.round, spec.xdpos.epoch, &net.who).unwrap();
        let li = net.who.iter().position(|a| *a == leader).unwrap();
        let mut out = self.header.clone();
        out.extra_data = extra.encode_extra().into();
        out.coinbase = leader;
        let hash = spec.v2_sig_hash(&out);
        out.validator = if profile_items {
            // the seal's epoch number and gap as the verifier derives them
            let x = &spec.xdpos;
            let v2 = x.v2.as_ref().unwrap();
            let switch = match epoch_switch::is_epoch_switch(v2, x.epoch, out.number, Some(&extra))
                .unwrap()
                .0
            {
                true => out.number,
                false => self.ctx().parent_epoch_switch,
            };
            let gap = (switch - switch % x.epoch).saturating_sub(x.gap);
            let epoch = profile::epoch_number(spec, extra.round).unwrap();
            let intent = profile::seal_intent(spec, extra.round, gap, epoch, hash);
            item_under(
                net,
                &net.profile,
                li,
                &intent,
                leaf_of_origin(&net.profile, &intent),
            )
        } else {
            classical(li, &hash).into()
        };
        out
    }
}

fn leaf_of_origin(p: &PqProfile, i: &Intent) -> u32 {
    let RowRule::Fixed { origin_round, .. } = p.leaf_rule else {
        panic!("fixed rule")
    };
    let slot = match i.kind {
        Kind::Vote => 0,
        Kind::Timeout => 1,
        Kind::Seal => 2,
    };
    u32::try_from(1 + 3 * (i.round - origin_round) + slot).unwrap()
}

#[test]
fn header_qc_and_seal_verify_by_the_profile() {
    for pair in PAIRS {
        let c = header_case(pair, 4);
        let spec = &c.net.spec;
        let good = c.make(4, true);
        assert_eq!(c.verify(spec, &good), Ok(()), "{pair:?}");
        // the same header on the same chain without a row: a profile seal is no seal
        let mut off = spec.clone();
        off.pq_profile = None;
        assert_eq!(
            c.verify(&off, &good),
            Err(HeaderError::ValidatorSignatureLength(good.validator.len())),
            "{pair:?}"
        );
        // a classical header (QC and seal of 65 bytes) on the chain with a row
        let classical = c.make(4, false);
        assert_eq!(c.verify(&off, &classical), Ok(()), "{pair:?} control");
        assert_eq!(
            c.verify(spec, &classical),
            Err(HeaderError::ValidatorSignatureLength(65)),
            "{pair:?}"
        );
        // a QC one signer short of the threshold of its round
        let need = min_signers(
            4,
            spec.xdpos
                .v2
                .as_ref()
                .unwrap()
                .config_at_round(c.qc_round)
                .unwrap()
                .cert_threshold,
        )
        .unwrap();
        let short = c.make(need - 1, true);
        assert_eq!(
            c.verify(spec, &short),
            Err(HeaderError::QcBelowThreshold {
                unique: need - 1,
                required: need
            }),
            "{pair:?}"
        );
        assert_eq!(c.verify(spec, &c.make(need, true)), Ok(()), "{pair:?}");
        // a profile QC under a classical seal: the seal length gate refuses first
        let mut mixed = c.make(4, true);
        mixed.validator = classical.validator.clone();
        assert_eq!(
            c.verify(spec, &mixed),
            Err(HeaderError::ValidatorSignatureLength(65)),
            "{pair:?}"
        );
        // the seal is for this header: another coinbase-free change of the header breaks it
        let mut other = good.clone();
        other.gas_used += 1;
        assert!(c.verify(spec, &other).is_err(), "{pair:?}");
    }
}

/// With the feature on and no profile row, the corpus headers and the classical certificate verify
/// as they do without the feature.
#[test]
fn classical_chain_verify_unchanged_with_feature_on() {
    let mut checked = 0;
    for net in ["apothem", "net2040"] {
        for v in vector::load_file(&vector::vectors_dir().join(format!("valid/{net}.jsonl"))) {
            if v.context.consensus != "v2" || !v.class.starts_with("v2") {
                continue;
            }
            let spec = vector::spec_of(&v);
            assert!(spec.pq_profile().is_none(), "{}", v.id);
            let (h, parent) = (header_of(&v.header), header_of(&v.parent));
            let c = &v.context;
            let ctx = V2Context {
                masternodes: c.masternodes.clone(),
                penalties: c.penalties.clone(),
                next_validators: Vec::new(),
                parent_masternodes: (!c.parent_masternodes.is_empty())
                    .then(|| c.parent_masternodes.clone()),
                parent_epoch_switch: c.parent_epoch_switch.unwrap(),
                pq_keys: Default::default(),
            };
            let run = |h: &Header| {
                HeaderVerifier::new(&spec).verify(h, &parent, c.now, &Context::V2(ctx.clone()))
            };
            assert_eq!(run(&h), Ok(()), "{}", v.id);
            // a flipped bit of the seal is refused, as it is without the feature
            let mut bad = h.clone();
            let mut seal = bad.validator.to_vec();
            seal[3] ^= 1;
            bad.validator = seal.into();
            assert!(run(&bad).is_err(), "{}", v.id);
            checked += 1;
        }
    }
    assert!(checked >= 20, "{checked}");

    // a classical certificate: q signers pass, q - 1 do not
    let net = &net(PqPair::EcdsaMlDsa65);
    let q = min_signers(108, 0.667).unwrap();
    let mut qc = qc_of(net, ORIGIN, 0..0);
    let digest = cert::qc_digest(&qc);
    let sign = |i: usize| {
        let (s, id) = net.ec[i]
            .sign_prehash_recoverable(digest.as_slice())
            .unwrap();
        let mut v = s.to_bytes().to_vec();
        v.push(id.to_byte());
        Bytes::from(v)
    };
    qc.signatures = (0..q).map(sign).collect();
    assert_eq!(cert::verify_qc(&qc, &net.who, 0.667), Ok(()));
    qc.signatures.pop();
    assert_eq!(
        cert::verify_qc(&qc, &net.who, 0.667),
        Err(Error::BelowThreshold {
            unique: q - 1,
            required: q,
            masternodes: 108
        })
    );
}

// ------------------------------------------------------------------ one build, two profiles

/// One build reads both pairs, one profile row per chain. Two lab chains with the same validators (so
/// only the row tells them apart), one per pair, and a chain with no row, verify side by side in one
/// process: each refuses the other pair's items, certificates and headers, and after every refusal each
/// chain still takes its own. Verification borrows the chain spec and never writes it, so a refusal
/// cannot change the active configuration.
#[test]
fn a_profile_mismatch_is_refused_and_every_chain_still_takes_its_own() {
    // 21 validators: `qc_q_minus_1_refused_q_accepted` checks the quorum at 108; here only the pair differs
    let nets = PAIRS.map(|pair| build(pair, 21));
    assert_eq!(nets[0].who, nets[1].who);
    let q = min_signers(21, 0.667).unwrap();
    let qcs = nets.each_ref().map(|n| qc_of(n, ORIGIN, 0..q));
    for (a, own) in nets.iter().enumerate() {
        let b = 1 - a;
        let (want, got) = (
            profile::item_len(&own.profile),
            profile::item_len(&nets[b].profile),
        );
        assert_ne!(want, got);
        let pair = own.profile.pair;
        // a whole certificate of the other pair
        assert_eq!(
            check_qc(own, &qcs[b], 21, 0.667),
            prof(ProfileError::ItemLength { got, want }),
            "{pair:?}"
        );
        // one item of the other pair in a certificate that has a quorum without it
        let mut mixed = qc_of(own, ORIGIN, 0..q);
        assert_eq!(check_qc(own, &mixed, 21, 0.667), Ok(()), "{pair:?}");
        mixed.signatures.push(qcs[b].signatures[q - 1].clone());
        assert_eq!(
            check_qc(own, &mixed, 21, 0.667),
            prof(ProfileError::ItemLength { got, want }),
            "{pair:?}"
        );
        // the other pair's item cut or padded to this pair's length is still no item of this chain
        let s = ProfileScheme::new(&own.profile, &vote_intent(own, ORIGIN));
        let mut fitted = qcs[b].signatures[5].to_vec();
        fitted.resize(want, 0);
        let r = s.recover(&B256::ZERO, &fitted);
        assert!(
            matches!(
                r,
                Err(Error::Profile(
                    ProfileError::NoKey(_) | ProfileError::PqSignature(_)
                ))
            ),
            "{pair:?}: {r:?}"
        );
        // after the refusals: its own certificate, and the other chain's on the other chain
        assert_eq!(check_qc(own, &qcs[a], 21, 0.667), Ok(()), "{pair:?}");
        assert_eq!(check_qc(&nets[b], &qcs[b], 21, 0.667), Ok(()), "{pair:?}");
    }
    // the chain without a row takes no profile item and still takes a classical quorum
    let classical = Network::Net2040.spec();
    assert!(classical.pq_profile().is_none());
    for qc in &qcs {
        assert_eq!(
            cert::verify_qc(qc, &nets[0].who, 0.667),
            Err(Error::SignatureUnrecoverable)
        );
    }
    let mut qc = qc_of(&nets[0], ORIGIN, 0..0);
    let digest = cert::qc_digest(&qc);
    qc.signatures = (0..q)
        .map(|i| {
            let (s, id) = nets[0].ec[i]
                .sign_prehash_recoverable(digest.as_slice())
                .unwrap();
            let mut v = s.to_bytes().to_vec();
            v.push(id.to_byte());
            Bytes::from(v)
        })
        .collect();
    assert_eq!(cert::verify_qc(&qc, &nets[0].who, 0.667), Ok(()));

    // header level: a header of one pair on the other pair's chain, then each chain's own header
    let cases = PAIRS.map(|p| header_case(p, 4));
    assert_eq!(cases[0].net.who, cases[1].net.who);
    for (a, c) in cases.iter().enumerate() {
        let other = &cases[1 - a].net.spec;
        let good = c.make(4, true);
        assert_eq!(
            c.verify(other, &good),
            Err(HeaderError::ValidatorSignatureLength(good.validator.len())),
            "{:?}",
            c.net.profile.pair
        );
        assert_eq!(c.verify(&c.net.spec, &good), Ok(()));
        let mut off = c.net.spec.clone();
        off.pq_profile = None;
        assert_eq!(c.verify(&off, &c.make(4, false)), Ok(()));
    }
}

/// Reads a lab record that the public tree leaves out (`ci/public-snapshot-exclude.txt`). Absent and listed there:
/// `None` after a message that says the check was skipped. Absent and not listed there: a failure, so a record that
/// is lost from the full tree is never skipped quietly.
fn lab_record(rel: &str) -> Option<String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    match std::fs::read_to_string(root.join(rel)) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let list = std::fs::read_to_string(root.join("ci/public-snapshot-exclude.txt"))
                .unwrap_or_default();
            let dir = rel.rsplit_once('/').map_or(rel, |(d, _)| d);
            assert!(
                list.lines().any(|l| l.trim().trim_end_matches('/') == dir),
                "{rel} is missing and ci/public-snapshot-exclude.txt does not list {dir}"
            );
            eprintln!(
                "SKIPPED: {rel} is not in this tree (the public tree leaves {dir} out); the check runs in the full tree"
            );
            None
        }
        Err(e) => panic!("{rel}: {e}"),
    }
}

/// `labs/pq/profile-smoke/AVAILABILITY.md` section 2 names one test per protocol check. Every test it
/// names exists in the file it names, and a `both` row runs over both pairs.
#[test]
fn the_availability_record_names_tests_that_exist_and_run_both_pairs() {
    let Some(doc) = lab_record("labs/pq/profile-smoke/AVAILABILITY.md") else {
        return;
    };
    let files = [
        ("verify", include_str!("pq_profile_verify.rs")),
        ("sign", include_str!("pq_profile_sign.rs")),
        (
            "chainspec",
            include_str!("../../xone-chainspec/tests/pq_profile.rs"),
        ),
    ];
    let section = doc
        .split("\n## 2.")
        .nth(1)
        .and_then(|s| s.split("\n## 3.").next())
        .expect("section 2");
    let mut rows = 0;
    for line in section.lines().filter(|l| l.contains("| `")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        assert_eq!(cells.len(), 6, "{line}");
        let (test, file, pairs) = (cells[2].trim_matches('`'), cells[3], cells[4]);
        let src = files
            .iter()
            .find(|(name, _)| *name == file)
            .unwrap_or_else(|| panic!("{test}: no file {file}"))
            .1;
        let at = src
            .find(&format!("\n#[test]\nfn {test}("))
            .unwrap_or_else(|| panic!("{test} is not a test of {file}"));
        let body = src[at + 1..].split("#[test]").nth(1).expect("test body");
        if pairs == "both" {
            assert!(
                body.contains("PAIRS")
                    || (body.contains("EcdsaLeanXmss") && body.contains("EcdsaMlDsa65")),
                "{test}: the record says both pairs, the test does not run both"
            );
        }
        rows += 1;
    }
    assert_eq!(rows, 28);
}

// ------------------------------------------------------------------ timing record

/// Committee sizes of the record: the 4-, 21- and 66-validator lab chains, the quorum of 108 and 108.
const SIZES: [usize; 5] = [4, 21, 66, 73, 108];
const REPS: usize = 5;
const SAMPLES: usize = 21;

/// Median and 95th percentile of `v`, in microseconds.
fn spread(v: &mut [Duration]) -> (f64, f64) {
    v.sort();
    let us = |d: Duration| d.as_secs_f64() * 1e6;
    (us(v[v.len() / 2]), us(v[(v.len() * 95).div_ceil(100) - 1]))
}

/// One timed object: its encoded bytes and a check that must pass on every call.
struct Timed<'a> {
    pair: &'static str,
    n: usize,
    signers: usize,
    what: &'static str,
    bytes: usize,
    run: Box<dyn Fn() -> bool + 'a>,
    all: Vec<Duration>,
    /// The fewest secp256k1 recoveries one timed call did (the cache is emptied before each call).
    recoveries: u64,
    rep_medians: Vec<f64>,
}

type Case = (
    PqPair,
    usize,
    QuorumCert,
    TimeoutCert,
    HeaderCase,
    Header,
    Header,
);

/// Verify time of the QC, the TC and the V2 header (QC + seal) at each committee size, both pairs, and the
/// classical header as the control. Every call must pass (a refusal fails the test). Cold ECDSA: the
/// process-wide signer cache is emptied before each timed call, and the call must do at least one
/// secp256k1 recovery per signer. The row order reverses each repetition. Rows: `MEASURED pair n signers
/// object bytes samples median_us p95_us rep_min_us rep_max_us recoveries`. Run alone, by
/// `labs/pq/profile-smoke/verify-timing.sh`.
#[test]
#[ignore = "timing record, run by hand"]
fn verify_time_by_committee_size() {
    let nets: Vec<(PqPair, Net)> = PAIRS.iter().map(|&p| (p, net(p))).collect();
    // The node sets the caps of its pair at start (`activate_pq_limits`). The value is process-wide, so the
    // larger ML-DSA-65 item is set for both pairs (caps gate sizes, not verify work): run this test alone.
    let ml = &nets
        .iter()
        .find(|(p, _)| *p == PqPair::EcdsaMlDsa65)
        .unwrap()
        .1;
    xone_primitives::pq_limits::activate_profile(profile::item_len(&ml.profile), 108);
    let mut cases: Vec<Case> = vec![];
    for (pair, net) in &nets {
        let q = min_signers(108, 0.667).unwrap();
        let full = qc_of(net, ORIGIN, 0..q);
        let epoch = profile::epoch_number(&net.spec, ORIGIN).unwrap();
        let ti = profile::timeout_intent(&net.spec, ORIGIN, GAP, epoch);
        let m = ProfileScheme::new(&net.profile, &ti).msg36();
        let tsigs: Vec<Bytes> = (0..q)
            .map(|i| {
                let (s, id) = net.ec[i].sign_prehash_recoverable(&m[..32]).unwrap();
                let mut v = s.to_bytes().to_vec();
                v.push(id.to_byte());
                v.extend(
                    net.pq[i]
                        .sign(leaf_of(Kind::Timeout, ORIGIN), &m, Kind::Timeout)
                        .unwrap(),
                );
                Bytes::from(v)
            })
            .collect();
        for n in SIZES {
            let k = min_signers(n, 0.667).unwrap();
            let mut qc = full.clone();
            qc.signatures.truncate(k);
            let tc = TimeoutCert {
                round: ORIGIN,
                signatures: tsigs[..k].to_vec(),
                gap_number: GAP,
            };
            // the header's QC carries the same k votes (at least the corpus round's threshold)
            let c = header_case(*pair, n);
            let (h, classical) = (c.make(k, true), c.make(k, false));
            cases.push((*pair, n, qc, tc, c, h, classical));
        }
    }
    let mut rows: Vec<Timed> = vec![];
    for (pair, n, qc, tc, c, h, classical) in &cases {
        let net = &nets.iter().find(|(p, _)| p == pair).unwrap().1;
        let name = match pair {
            PqPair::EcdsaLeanXmss => "leanxmss",
            PqPair::EcdsaLeanXmss160 => "leanxmss160",
            PqPair::EcdsaMlDsa65 => "mldsa65",
            PqPair::EcdsaFalcon512 => "falcon512",
            PqPair::EcdsaFalcon1024 => "falcon1024",
        };
        let n = *n;
        let who = &net.who[..n];
        let k = qc.signatures.len();
        let hk = h.extra_fields_v2().unwrap().quorum_cert.signatures.len();
        let row = |pair, what, bytes, signers, run| Timed {
            pair,
            n,
            signers,
            what,
            bytes,
            run,
            all: vec![],
            rep_medians: vec![],
            recoveries: u64::MAX,
        };
        let scheme = profile::scheme(&net.spec, &net.profile, &vote_intent(net, ORIGIN));
        let epoch = profile::epoch_number(&net.spec, ORIGIN).unwrap();
        let qc_len = alloy_rlp::encode(qc).len();
        rows.push(row(
            name,
            "qc_batched",
            qc_len,
            k,
            Box::new(move || profile::verify_qc(&net.spec, &net.profile, qc, who, 0.667).is_ok()),
        ));
        rows.push(row(
            name,
            "qc_one_thread",
            qc_len,
            k,
            Box::new(move || cert::verify_qc_with(&scheme, qc, who, 0.667).is_ok()),
        ));
        rows.push(row(
            name,
            "tc",
            alloy_rlp::encode(tc).len(),
            k,
            Box::new(move || {
                let ctx = TcContext {
                    snapshot_candidates: n,
                    masternodes: who,
                    threshold: 0.667,
                };
                profile::verify_tc(&net.spec, &net.profile, tc, &ctx, epoch).is_ok()
            }),
        ));
        rows.push(row(
            name,
            "header",
            alloy_rlp::encode(h).len(),
            hk,
            Box::new(move || c.verify(&c.net.spec, h).is_ok()),
        ));
        if *pair == PqPair::EcdsaLeanXmss {
            let mut off = c.net.spec.clone();
            off.pq_profile = None;
            let len = alloy_rlp::encode(classical).len();
            rows.push(row(
                "ecdsa",
                "header",
                len,
                hk,
                Box::new(move || c.verify(&off, classical).is_ok()),
            ));
        }
    }
    for rep in 0..REPS {
        let mut order: Vec<usize> = (0..rows.len()).collect();
        if rep % 2 == 1 {
            order.reverse();
        }
        for i in order {
            let r = &mut rows[i];
            assert!(
                (r.run)() && (r.run)(),
                "{} {} {} refused",
                r.pair,
                r.n,
                r.what
            );
            let mut v: Vec<Duration> = (0..SAMPLES)
                .map(|_| {
                    signer_cache::clear();
                    let before = signer_cache::stats().0;
                    let t = Instant::now();
                    let ok = std::hint::black_box((r.run)());
                    let d = t.elapsed();
                    let cold = signer_cache::stats().0 - before;
                    assert!(ok, "{} {} {} refused", r.pair, r.n, r.what);
                    // A header also recovers its seal signer.
                    let want = r.signers as u64 + u64::from(r.what == "header");
                    assert!(
                        cold >= want,
                        "{} {} {}: {cold} recoveries, want {want}",
                        r.pair,
                        r.n,
                        r.what
                    );
                    r.recoveries = r.recoveries.min(cold);
                    d
                })
                .collect();
            r.all.extend_from_slice(&v);
            r.rep_medians.push(spread(&mut v).0);
        }
    }
    println!("MEASURED cpus {}", xone_primitives::cpus::cpus());
    for r in &mut rows {
        let (med, p95) = spread(&mut r.all);
        let lo = r.rep_medians.iter().copied().fold(f64::MAX, f64::min);
        let hi = r.rep_medians.iter().copied().fold(0.0, f64::max);
        println!(
            "MEASURED\t{}\t{}\t{}\t{}\t{}\t{}\t{med:.1}\t{p95:.1}\t{lo:.1}\t{hi:.1}\t{}",
            r.pair,
            r.n,
            r.signers,
            r.what,
            r.bytes,
            r.all.len(),
            r.recoveries
        );
    }
}
