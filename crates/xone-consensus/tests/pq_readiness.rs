#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! The PQ readiness gate of the epoch switch in `v2::epoch_switch::lists`: vectors V-R1..V-R4
//! of `labs/pq/tests/readiness_gate.rs` on the consensus code, the standby, revoked-key, penalty,
//! deferral and configured-rule cases, and the built-in networks without the gate. With
//! `pq-devnet`: key maps read from a registry state, and a QC that mixes classical and hybrid votes
//! before and after the gate.

use std::collections::BTreeMap;

use alloy_primitives::{Address, Bytes, B256};
use xone_chainspec::{ChainSpec, PqReadiness};
use xone_consensus::v2::{
    epoch_switch::{self, Expected, SwitchQuery},
    gap_snapshot::SnapshotV2,
    masternodes::calc,
    readiness::{self, Outcome},
    Error,
};

/// The public-key length of ML-DSA-65.
const ML_DSA_65_PK: usize = 1_952;

fn addr(n: u8) -> Address {
    Address::repeat_byte(n)
}

fn pool(n: u8) -> Vec<Address> {
    (1..=n).map(addr).collect()
}

/// A key map: `registered` hold an ML-DSA-65 sized key.
fn keys(registered: &[u8]) -> BTreeMap<Address, Bytes> {
    registered
        .iter()
        .map(|&n| (addr(n), Bytes::from(vec![n; ML_DSA_65_PK])))
        .collect()
}

/// The default rule of the issue, option A: `max(4, ceil(2/3 x previous count))`.
fn option_a(block: u64) -> PqReadiness {
    PqReadiness {
        block,
        min_registered: None,
        floor: PqReadiness::DEFAULT_FLOOR,
        last_start_block: None,
    }
}

/// Apothem with every V2 config cut at `max` masternodes, and the epoch-aligned block of a switch
/// well past the V2 switch block.
fn spec(max: u64) -> (ChainSpec, u64) {
    let mut spec = xone_chainspec::apothem();
    let v2 = spec.xdpos.v2.as_mut().unwrap();
    for c in v2.configs.values_mut() {
        c.max_masternodes = max;
    }
    let base = (v2.switch_block / spec.xdpos.epoch + 10) * spec.xdpos.epoch;
    (spec, base)
}

/// The switch block of the epoch that starts at `base` (a V2 switch is by round, so a few blocks late).
fn query(spec: &ChainSpec, base: u64, prev: usize) -> SwitchQuery {
    let v2 = spec.xdpos.v2.as_ref().unwrap();
    SwitchQuery {
        number: base + 3,
        parent: B256::ZERO,
        round: v2.switch_block + 1,
        parent_round: 0,
        parent_masternodes: pool(u8::try_from(prev).unwrap()),
    }
}

fn lists(
    spec: &ChainSpec,
    q: &SwitchQuery,
    p: &[Address],
    k: Option<&BTreeMap<Address, Bytes>>,
    pen: &[Address],
) -> Result<Expected, Error> {
    let snap = SnapshotV2 {
        number: q.number - 450,
        candidates: p.to_vec(),
    };
    epoch_switch::lists(spec, q, &snap, k, |_| Ok(pen.to_vec()))
}

/// V-R1: every candidate registered: the set and the penalties are today's.
#[test]
fn v_r1_all_registered_keeps_todays_set() {
    let (mut s, base) = spec(5);
    let (p, pen) = (pool(6), vec![addr(3)]);
    let q = query(&s, base, 6);
    let today = lists(&s, &q, &p, None, &pen).unwrap();
    s.pq_readiness = Some(option_a(base));
    let gated = lists(&s, &q, &p, Some(&keys(&[1, 2, 3, 4, 5, 6])), &pen).unwrap();
    assert_eq!(gated, today);
    assert_eq!(gated.validators, calc(&p, &pen, 5));
}

/// V-R2: two unregistered candidates are left out and are not penalised.
#[test]
fn v_r2_unregistered_are_left_out_and_not_penalised() {
    let (mut s, base) = spec(6);
    s.pq_readiness = Some(option_a(base));
    let q = query(&s, base, 6);
    let e = lists(&s, &q, &pool(6), Some(&keys(&[1, 2, 4, 5])), &[]).unwrap();
    assert_eq!(e.validators, vec![addr(1), addr(2), addr(4), addr(5)]);
    assert!(e.penalties.is_empty(), "{:?}", e.penalties);
}

/// V-R3: below the minimum the switch keeps today's set, on every node and at the next switch
/// too; the first switch with enough registered candidates starts the gate.
#[test]
fn v_r3_below_the_minimum_defers_and_the_check_repeats() {
    let (mut s, base) = spec(9);
    s.pq_readiness = Some(option_a(base));
    let (p, pen) = (pool(9), vec![addr(9)]);
    let five = keys(&[1, 2, 3, 4, 5]); // 5 < ceil(2/3 x 9) = 6
    for b in [base, base + s.xdpos.epoch] {
        let e = lists(&s, &query(&s, b, 9), &p, Some(&five), &pen).unwrap();
        assert_eq!(e.validators, calc(&p, &pen, 9), "switch {b}");
        assert_eq!(e.penalties, pen);
        let out = readiness::evaluate(&option_a(base), b, &p, &five, 9, &pen, 9);
        assert!(
            matches!(
                out,
                Outcome::Deferred {
                    registered: 5,
                    required: 6,
                    ..
                }
            ),
            "{out:?}"
        );
    }
    let six = keys(&[1, 2, 3, 4, 5, 6]);
    let b = base + 2 * s.xdpos.epoch;
    let e = lists(&s, &query(&s, b, 9), &p, Some(&six), &pen).unwrap();
    assert_eq!(e.validators, pool(6));
}

/// V-R4: a candidate that registers later rejoins from the next switch.
#[test]
fn v_r4_a_late_registration_rejoins_at_the_next_switch() {
    let (mut s, base) = spec(5);
    s.pq_readiness = Some(option_a(base));
    let p = pool(5);
    let e = lists(&s, &query(&s, base, 5), &p, Some(&keys(&[1, 2, 3, 4])), &[]).unwrap();
    assert_eq!(e.validators, pool(4));
    let next = base + s.xdpos.epoch;
    let all = keys(&[1, 2, 3, 4, 5]);
    let e = lists(&s, &query(&s, next, 4), &p, Some(&all), &[]).unwrap();
    assert_eq!(e.validators, p);
}

/// After the gate a standby candidate without a vote key is never promoted: the next registered
/// candidate in pool order takes the free place.
#[test]
fn an_unregistered_standby_is_not_promoted() {
    let (mut s, base) = spec(4);
    let p = pool(6);
    let q = query(&s, base, 4);
    let k = keys(&[1, 3, 4, 6]);
    assert_eq!(
        lists(&s, &q, &p, Some(&k), &[]).unwrap().validators,
        pool(4)
    );
    s.pq_readiness = Some(option_a(base));
    let e = lists(&s, &q, &p, Some(&k), &[]).unwrap();
    assert_eq!(e.validators, vec![addr(1), addr(3), addr(4), addr(6)]);
    assert!(!e.validators.contains(&addr(5)));
}

/// On an `ecdsa+mldsa87` chain only an ML-DSA-87 sized vote key (2,592 B) counts; the
/// ML-DSA-65 one does not.
#[test]
fn an_mldsa87_chain_counts_only_mldsa87_vote_keys() {
    let mut k = keys(&[1]);
    k.insert(addr(2), Bytes::from(vec![2; 2_592]));
    assert!(readiness::registered_for(0x0003, &k, &addr(2)));
    assert!(!readiness::registered_for(0x0003, &k, &addr(1)));
    assert!(readiness::registered_for(0x0002, &k, &addr(1)));
    assert!(!readiness::registered_for(0x0002, &k, &addr(2)));
}

/// At an epoch switch of an `ecdsa+mldsa87` chain the gate counts only ML-DSA-87 vote keys: with
/// four ML-DSA-87 and two ML-DSA-65 keys the four form the set; with three of each the switch is
/// below the minimum of four and defers. On an `ecdsa+mldsa65` chain the same first map has two
/// counted keys and defers too. Coverage of behaviour the gate already had, not a regression test
/// for a fix.
#[test]
fn an_mldsa87_chain_switch_counts_only_mldsa87_vote_keys() {
    use xone_chainspec::{
        PolicyAccounts, PolicyActivation, PolicyAggregate, PolicyConsensus, PolicyMode, PolicyPair,
        PqPolicy,
    };
    let policy = |pair: PolicyPair| PqPolicy {
        version: 1,
        consensus: PolicyConsensus {
            pair,
            mode: PolicyMode::Hybrid,
            aggregate: PolicyAggregate::None,
        },
        accounts: PolicyAccounts {
            schemes: vec![pair.scheme_id()],
            mode: PolicyMode::Hybrid,
        },
        min_category: 3,
        activation: PolicyActivation {
            registration: 1800,
            hybrid: 3600,
            pq_only: None,
        },
    };
    let map = |k65: &[u8], k87: &[u8]| {
        let mut k = keys(k65);
        for &n in k87 {
            k.insert(addr(n), Bytes::from(vec![n; 2_592]));
        }
        k
    };
    let (mut s, base) = spec(6);
    s.pq_readiness = Some(option_a(base));
    s.pq_policy = Some(policy(PolicyPair::EcdsaMlDsa87));
    assert_eq!(s.pq_consensus_id(), 0x0003);
    let q = query(&s, base, 6);
    let k = map(&[1, 2], &[3, 4, 5, 6]);
    let e = lists(&s, &q, &pool(6), Some(&k), &[]).unwrap();
    assert_eq!(e.validators, vec![addr(3), addr(4), addr(5), addr(6)]);
    let few = map(&[1, 2, 3], &[4, 5, 6]);
    let e = lists(&s, &q, &pool(6), Some(&few), &[]).unwrap();
    assert_eq!(e.validators, pool(6), "deferred: today's set");
    s.pq_policy = Some(policy(PolicyPair::EcdsaMlDsa65));
    let e = lists(&s, &q, &pool(6), Some(&k), &[]).unwrap();
    assert_eq!(e.validators, pool(6), "deferred: today's set");
}

/// On a chain whose pair has no hybrid id (§ecdsa+leanxmss§, set in memory: the loader refuses
/// it) the gate counts no vote key and defers. The pool of 12 holds four keys of each size the gate
/// could count instead: ML-DSA-65, ML-DSA-87 and leanXMSS (the raw policy id). Four of any one size
/// meet the minimum of four, so counting any of them would form a set of four; the ML-DSA-87 policy
/// row shows that.
#[test]
fn a_pair_without_a_hybrid_id_counts_no_vote_key() {
    use xone_chainspec::{
        PolicyAccounts, PolicyActivation, PolicyAggregate, PolicyConsensus, PolicyMode, PolicyPair,
        PqPolicy,
    };
    let policy = |pair: PolicyPair| PqPolicy {
        version: 1,
        consensus: PolicyConsensus {
            pair,
            mode: PolicyMode::Hybrid,
            aggregate: PolicyAggregate::None,
        },
        accounts: PolicyAccounts {
            schemes: vec![2],
            mode: PolicyMode::Hybrid,
        },
        min_category: 3,
        activation: PolicyActivation {
            registration: 1800,
            hybrid: 3600,
            pq_only: None,
        },
    };
    let lean_pk = xone_primitives::pq_sizes(0x0006).unwrap().public_key;
    let mut k = keys(&[1, 2, 3, 4]);
    for n in 5..=8u8 {
        k.insert(addr(n), Bytes::from(vec![n; 2_592]));
    }
    for n in 9..=12u8 {
        k.insert(addr(n), Bytes::from(vec![n; lean_pk]));
    }
    let (mut s, base) = spec(12);
    s.pq_readiness = Some(option_a(base));
    let q = query(&s, base, 6);
    s.pq_policy = Some(policy(PolicyPair::EcdsaMlDsa87));
    let e = lists(&s, &q, &pool(12), Some(&k), &[]).unwrap();
    assert_eq!(e.validators, vec![addr(5), addr(6), addr(7), addr(8)]);
    s.pq_policy = Some(policy(PolicyPair::EcdsaLeanXmss));
    assert_eq!(s.pq_consensus_id(), 0x0006);
    let e = lists(&s, &q, &pool(12), Some(&k), &[]).unwrap();
    assert_eq!(e.validators, pool(12), "no hybrid id: deferred");
}

/// A revoked role (an empty key in the map) and a key that is not ML-DSA-65 count as unregistered.
#[test]
fn a_revoked_or_foreign_key_counts_as_unregistered() {
    let (mut s, base) = spec(6);
    s.pq_readiness = Some(option_a(base));
    let mut k = keys(&[1, 2, 3, 4, 5, 6]);
    k.insert(addr(2), Bytes::new());
    k.insert(addr(5), Bytes::from(vec![5; 2_592]));
    assert!(!readiness::registered(&k, &addr(2)));
    assert!(!readiness::registered(&k, &addr(5)));
    assert!(readiness::registered(&k, &addr(1)));
    let e = lists(&s, &query(&s, base, 6), &pool(6), Some(&k), &[]).unwrap();
    assert_eq!(e.validators, vec![addr(1), addr(3), addr(4), addr(6)]);
}

/// The penalties stay those of the engine over the whole pool: a dropped candidate is not added,
/// and a penalised registered one still counts toward the minimum.
#[test]
fn dropped_candidates_are_not_penalised_and_penalised_ones_still_count() {
    let (mut s, base) = spec(6);
    s.pq_readiness = Some(option_a(base));
    let pen = vec![addr(1)];
    let e = lists(
        &s,
        &query(&s, base, 6),
        &pool(6),
        Some(&keys(&[1, 2, 3, 4])),
        &pen,
    )
    .unwrap();
    assert_eq!(e.penalties, pen);
    assert_eq!(e.validators, vec![addr(2), addr(3), addr(4)]);
}

/// The minimum counts registered pool members before penalties and the max cut (owner decision
/// D-5, as the lab model): 6 registered of a pool of 6 meet a minimum of 6, and with 3 of them
/// penalised the gate starts with a 3-member set. Only an empty set defers.
#[test]
fn the_minimum_counts_registered_members_before_penalties() {
    let (mut s, base) = spec(6);
    let rule = PqReadiness {
        block: base,
        min_registered: Some(6),
        floor: PqReadiness::DEFAULT_FLOOR,
        last_start_block: None,
    };
    s.pq_readiness = Some(rule);
    let (p, pen) = (pool(6), vec![addr(1), addr(2), addr(3)]);
    let all = keys(&[1, 2, 3, 4, 5, 6]);
    let e = lists(&s, &query(&s, base, 6), &p, Some(&all), &pen).unwrap();
    assert_eq!(e.validators, vec![addr(4), addr(5), addr(6)]);
    assert_eq!(e.penalties, pen);
    let out = readiness::evaluate(&rule, base, &p, &all, 6, &pen, 6);
    assert!(
        matches!(&out, Outcome::Active { validators, dropped }
            if validators.len() == 3 && dropped.is_empty()),
        "{out:?}"
    );
}

/// Enough registered, but the penalties leave nobody: the gate defers to today's set rather than
/// an empty one.
#[test]
fn an_empty_filtered_set_defers() {
    let (mut s, base) = spec(5);
    s.pq_readiness = Some(option_a(base));
    let (p, pen) = (pool(5), pool(4));
    let e = lists(
        &s,
        &query(&s, base, 5),
        &p,
        Some(&keys(&[1, 2, 3, 4])),
        &pen,
    )
    .unwrap();
    assert_eq!(e.validators, vec![addr(5)]);
    assert_eq!(e.validators, calc(&p, &pen, 5));
}

/// Before the gate's block nothing changes and no key map is needed; from it a node without the
/// gap block's keys cannot derive the set.
#[test]
fn the_gate_starts_at_its_block_and_needs_the_keys() {
    let (mut s, base) = spec(6);
    s.pq_readiness = Some(option_a(base + s.xdpos.epoch));
    let p = pool(6);
    let before = lists(&s, &query(&s, base, 6), &p, None, &[]).unwrap();
    assert_eq!(before.validators, p);
    let at = base + s.xdpos.epoch;
    let err = lists(&s, &query(&s, at, 6), &p, None, &[]).unwrap_err();
    assert!(
        matches!(err, Error::Missing { number, .. } if number == at - s.xdpos.gap),
        "{err:?}"
    );
}

/// Explicit `minRegistered`, `floor` and `lastStartBlock` (`H_max`): the explicit minimum replaces
/// two thirds; from `H_max` only the floor applies, and never fewer than the floor.
#[test]
fn an_explicit_minimum_floor_and_last_start() {
    let (mut s, base) = spec(6);
    let epoch = s.xdpos.epoch;
    let rule = PqReadiness {
        block: base,
        min_registered: Some(5),
        floor: 4,
        last_start_block: Some(base + 2 * epoch),
    };
    s.pq_readiness = Some(rule);
    let p = pool(6);
    let four = keys(&[1, 2, 3, 4]);
    let three = keys(&[1, 2, 3]);
    // 4 of 5 needed: deferred, at the gate's block and the next switch
    for b in [base, base + epoch] {
        assert_eq!(
            lists(&s, &query(&s, b, 6), &p, Some(&four), &[])
                .unwrap()
                .validators,
            p
        );
    }
    // from H_max the floor of 4 is enough, but 3 is not
    let h = base + 2 * epoch;
    assert_eq!(
        lists(&s, &query(&s, h, 6), &p, Some(&four), &[])
            .unwrap()
            .validators,
        pool(4)
    );
    assert_eq!(
        lists(&s, &query(&s, h, 6), &p, Some(&three), &[])
            .unwrap()
            .validators,
        p
    );
    assert_eq!(rule.required(108, base), 5);
    assert_eq!(rule.required(108, h), 4);
    let mainnet_like = PqReadiness {
        block: base,
        min_registered: Some(88),
        floor: 73,
        last_start_block: None,
    };
    assert_eq!(mainnet_like.required(108, base), 88);
}

/// Option A: `max(4, ceil(2/3 x n))`, the values `xone pq status` prints.
#[test]
fn option_a_is_two_thirds_with_a_floor_of_four() {
    let r = option_a(0);
    let got: Vec<usize> = [0, 3, 6, 7, 9, 21, 108].map(|n| r.required(n, 0)).to_vec();
    assert_eq!(got, vec![4, 4, 4, 5, 6, 14, 72]);
}

/// Mainnet (50), Apothem (51) and QNet (5051) have no readiness gate: their lists ignore any key map.
#[test]
fn named_networks_have_no_readiness_gate() {
    for (spec, id) in [
        (xone_chainspec::mainnet(), 50),
        (xone_chainspec::apothem(), 51),
        (xone_chainspec::qnet(), xone_chainspec::QNET_CHAIN_ID),
    ] {
        assert_eq!(spec.chain_id, id);
        assert_eq!(spec.pq_readiness, None, "chain {id}");
        assert!((0..4).all(|k| spec.pq_readiness_at_gap(k * 1_000_000).is_none()));
    }
    let (s, base) = spec(6);
    let q = query(&s, base, 6);
    let p = pool(6);
    let k = keys(&[1]);
    assert_eq!(
        lists(&s, &q, &p, Some(&k), &[]).unwrap(),
        lists(&s, &q, &p, None, &[]).unwrap()
    );
}

/// Devnet only: the key maps come from the role-key registry, and the gate meets the hybrid QC rule.
#[cfg(feature = "pq-devnet")]
mod devnet {
    use super::*;
    use alloy_primitives::keccak256;
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
    use k256::ecdsa::SigningKey;
    use xone_consensus::v2::{cert, hybrid};
    use xone_primitives::pq_registry::{
        epoch_index, writes, Role, RoleKey, PQ_ROLE_REGISTRY_ADDRESS,
    };
    use xone_primitives::{BlockInfo, Domain, QuorumCert};
    use xone_state::testkit::MemState;

    struct Node {
        ec: SigningKey,
        pq: ml_dsa_65::PrivateKey,
        pk: Bytes,
        who: Address,
    }

    fn node(i: u8) -> Node {
        let ec = SigningKey::from_slice(&keccak256([b'r', i])[..]).unwrap();
        let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[i + 1; 32]);
        let p = ec.verifying_key().to_encoded_point(false);
        Node {
            who: Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]),
            ec,
            pq,
            pk: pk.into_bytes().to_vec().into(),
        }
    }

    fn ecdsa(n: &Node, digest: &B256) -> Bytes {
        let (s, id) = n.ec.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let mut b = s.to_bytes().to_vec();
        b.push(id.to_byte());
        b.into()
    }

    fn hybrid_sig(n: &Node, m: &[u8]) -> Bytes {
        let pq = n.pq.try_sign_with_seed(&[9; 32], m, &[]).unwrap();
        [ecdsa(n, &keccak256(m)).to_vec(), pq.to_vec()]
            .concat()
            .into()
    }

    fn record(
        who: Address,
        key: &Bytes,
        from: u64,
        to: u64,
    ) -> Vec<(B256, alloy_primitives::U256)> {
        writes(
            who,
            Role::Vote,
            0,
            &RoleKey {
                alg_id: hybrid::ML_DSA_65,
                public_key: key.clone(),
                valid_from_epoch: from,
                valid_to_epoch: to,
            },
        )
    }

    /// V-R4 and a revoked key on registry state: node 4 registers for the next epoch, node 3's key
    /// ends at this one. The maps of `registry_keys` drive the gate at both switches.
    #[test]
    fn registry_state_drives_the_gate() {
        let (mut s, base) = spec(6);
        s.pq_consensus_block = xone_chainspec::ForkBlock::At(base);
        s.pq_readiness = Some(PqReadiness {
            floor: 3,
            ..option_a(base)
        });
        let nodes: Vec<Node> = (0..5).map(node).collect();
        let list: Vec<Address> = nodes.iter().map(|n| n.who).collect();
        let (e, next) = (epoch_index(base, s.xdpos.epoch), base + s.xdpos.epoch);
        let mut w = vec![];
        for n in &nodes[..3] {
            w.extend(record(n.who, &n.pk, 0, 0));
        }
        w.extend(record(nodes[3].who, &nodes[3].pk, 0, e)); // revoked from epoch e
        w.extend(record(nodes[4].who, &nodes[4].pk, e + 1, 0)); // valid from e + 1
        let st = MemState::slots(
            w.into_iter()
                .map(|(k, v)| ((PQ_ROLE_REGISTRY_ADDRESS, k), v)),
        );
        let at = |idx| hybrid::registry_keys(&s, &st, &list, Role::Vote, idx).unwrap();
        let (now, later) = (at(e), at(e + 1));
        assert_eq!(
            now.get(&nodes[3].who),
            Some(&Bytes::new()),
            "revoked maps to an empty key"
        );
        assert!(!now.contains_key(&nodes[4].who));
        let snap = |b: u64| SnapshotV2 {
            number: b - s.xdpos.gap,
            candidates: list.clone(),
        };
        let mut q = query(&s, base, 3);
        let set = epoch_switch::lists(&s, &q, &snap(base), Some(&now), |_| Ok(vec![])).unwrap();
        assert_eq!(set.validators, list[..3].to_vec());
        q.number = next + 3;
        let set = epoch_switch::lists(&s, &q, &snap(next), Some(&later), |_| Ok(vec![])).unwrap();
        assert_eq!(set.validators, [&list[..3], &list[4..]].concat());
    }

    /// A QC that mixes classical and hybrid votes: while the gate defers, the unregistered
    /// masternode is in the set and its classical vote counts; once the gate is active it has
    /// left the set, so the same QC is refused and the hybrid votes alone pass.
    #[test]
    fn a_mixed_qc_counts_before_the_gate_and_not_after() {
        let mut s = xone_chainspec::apothem();
        s.chain_id = 5052;
        s.set_pq_devnet(true);
        let nodes: Vec<Node> = (0..5).map(node).collect();
        let pool: Vec<Address> = nodes.iter().map(|n| n.who).collect();
        let keys: BTreeMap<Address, Bytes> =
            nodes[..4].iter().map(|n| (n.who, n.pk.clone())).collect();
        let deferred = PqReadiness {
            min_registered: Some(5),
            ..option_a(0)
        };
        let active = option_a(0);
        let before = readiness::evaluate(&deferred, 0, &pool, &keys, 5, &[], 108);
        let after = readiness::evaluate(&active, 0, &pool, &keys, 5, &[], 108);
        assert!(matches!(before, Outcome::Deferred { .. }), "{before:?}");
        assert!(matches!(after, Outcome::Active { .. }), "{after:?}");
        assert_eq!(before.validators(), &pool[..]);
        assert_eq!(after.validators(), &pool[..4]);

        let mut qc = QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(7),
                round: 42,
                number: 41,
            },
            signatures: vec![],
            gap_number: 450,
        };
        let m = hybrid::message(
            Domain::VoteV2,
            &s,
            &cert::vote_payload(&qc.proposed_block_info, qc.gap_number),
        );
        let hybrid_votes: Vec<Bytes> = nodes[..3].iter().map(|n| hybrid_sig(n, &m)).collect();
        let classical = ecdsa(&nodes[4], &cert::qc_digest(&qc));
        qc.signatures = [hybrid_votes.clone(), vec![classical]].concat();
        let threshold = 0.667;
        hybrid::verify_qc(
            &s,
            hybrid::Family::MlDsa,
            &keys,
            &qc,
            before.validators(),
            threshold,
        )
        .unwrap();
        let err = hybrid::verify_qc(
            &s,
            hybrid::Family::MlDsa,
            &keys,
            &qc,
            after.validators(),
            threshold,
        )
        .unwrap_err();
        assert_eq!(err, Error::SignerNotMasternode(nodes[4].who));
        qc.signatures = hybrid_votes;
        hybrid::verify_qc(
            &s,
            hybrid::Family::MlDsa,
            &keys,
            &qc,
            after.validators(),
            threshold,
        )
        .unwrap();
    }
}
