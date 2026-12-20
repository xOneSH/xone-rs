#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! PQ equivocation evidence of the v0.5 devnet: deterministic verification of vote and seal
//! evidence, the policy-gated penalty record and `PQRegistry` (`0x...009b`) key retirement,
//! and the genesis policy object.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use k256::ecdsa::SigningKey;
use xone_chainspec::{
    ChainSpec, Network, PqEquivocationPenalty, PqEquivocationPolicy, PQ_V05_EQUIVOCATION_POLICY_KEY,
};
use xone_consensus::v2::cert;
use xone_consensus::v2::hybrid;
use xone_consensus::v2::pq_equivocation::*;
use xone_consensus::v2::pq_registry_a1::{
    key_hash, mapping_address_slot, mapping_bytes32_slot, read_candidate_record, struct_field_slot,
};
use xone_primitives::{BlockInfo, Domain, Vote};

type Store = BTreeMap<B256, U256>;

struct Node {
    ec: SigningKey,
    pq: ml_dsa_65::PrivateKey,
    pk: Bytes,
    who: Address,
}

fn node(i: u8) -> Node {
    let ec = SigningKey::from_slice(&keccak256([b'q', i])[..]).unwrap();
    let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[i + 40; 32]);
    let p = ec.verifying_key().to_encoded_point(false);
    Node {
        who: Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]),
        ec,
        pq,
        pk: pk.into_bytes().to_vec().into(),
    }
}

fn spec() -> ChainSpec {
    let mut s = Network::Devnet.spec();
    s.set_pq_devnet(true);
    s.pq_v05_equivocation_policy = PqEquivocationPolicy {
        activation_block: Some(1),
        penalty: PqEquivocationPenalty::Exclude,
        retire_key: true,
    };
    s
}

fn hybrid_sig(spec: &ChainSpec, n: &Node, domain: Domain, payload: &[u8], seed: u8) -> Bytes {
    let m = hybrid::message(domain, spec, payload);
    let (s, id) =
        n.ec.sign_prehash_recoverable(keccak256(&m).as_slice())
            .unwrap();
    let mut ec = s.to_bytes().to_vec();
    ec.push(id.to_byte());
    let pq = n.pq.try_sign_with_seed(&[seed; 32], &m, &[]).unwrap();
    [ec, pq.to_vec()].concat().into()
}

fn vote(spec: &ChainSpec, n: &Node, hash: u8, round: u64, gap: u64, seed: u8) -> Vote {
    let info = BlockInfo {
        hash: B256::repeat_byte(hash),
        round,
        number: round,
    };
    let sig = hybrid_sig(
        spec,
        n,
        Domain::VoteV2,
        &cert::vote_payload(&info, gap),
        seed,
    );
    Vote {
        proposed_block_info: info,
        signature: sig,
        gap_number: gap,
    }
}

fn put_bytes(store: &mut Store, slot: B256, data: &[u8]) {
    if data.len() < 32 {
        let mut w = [0u8; 32];
        w[..data.len()].copy_from_slice(data);
        w[31] = u8::try_from(data.len()).unwrap() << 1;
        store.insert(slot, U256::from_be_bytes(w));
    } else {
        store.insert(slot, U256::from(data.len() * 2 + 1));
        let base = keccak256(slot.as_slice());
        for (i, c) in data.chunks(32).enumerate() {
            let mut w = [0u8; 32];
            w[..c.len()].copy_from_slice(c);
            store.insert(
                struct_field_slot(base, u64::try_from(i).unwrap()),
                U256::from_be_bytes(w),
            );
        }
    }
}

/// Register `n` as a candidate with its ML-DSA-65 key active from epoch 0.
fn register(store: &mut Store, n: &Node) {
    let base = mapping_address_slot(n.who, 3);
    store.insert(base, U256::from(2u64));
    store.insert(
        struct_field_slot(base, 1),
        U256::from_be_bytes(key_hash(2, &n.pk).0),
    );
    put_bytes(store, struct_field_slot(base, 4), &n.pk);
}

fn get<'a>(store: &'a Store) -> impl Fn(B256) -> U256 + 'a {
    move |s| store.get(&s).copied().unwrap_or(U256::ZERO)
}

fn apply(store: &mut Store, writes: &[xone_consensus::v2::pq_keys_root::StorageWrite]) {
    for w in writes {
        store.insert(w.slot, w.value);
    }
}

#[test]
fn valid_vote_evidence_verifies_in_either_order() {
    let s = spec();
    let a = node(1);
    let mut st = Store::new();
    register(&mut st, &a);
    let v1 = vote(&s, &a, 1, 7, 0, 1);
    let v2 = vote(&s, &a, 2, 7, 0, 2);
    let e1 = PqEquivocationEvidence::from_votes(v1.clone(), v2.clone());
    let e2 = PqEquivocationEvidence::from_votes(v2, v1);
    assert_eq!(e1, e2);
    let off = verify(&s, &e1, get(&st), &[]).unwrap();
    assert_eq!(off.signer, a.who);
    assert_eq!(off.round, 7);
    // calldata round trip
    let cd = e1.calldata();
    assert_eq!(&cd[..4], &EVIDENCE_SELECTOR);
    assert_eq!(PqEquivocationEvidence::from_calldata(&cd), Some(Ok(e1)));
    assert_eq!(PqEquivocationEvidence::from_calldata(&[0, 1, 2, 3]), None);
}

#[test]
fn reversed_item_order_is_malformed() {
    let s = spec();
    let a = node(1);
    let v1 = vote(&s, &a, 1, 7, 0, 1);
    let v2 = vote(&s, &a, 2, 7, 0, 2);
    let canon = PqEquivocationEvidence::from_votes(v1.clone(), v2.clone());
    let PqEquivocationEvidence::Votes(p) = canon else {
        panic!("vote evidence expected")
    };
    if p.0 != p.1 {
        let mut body = Vec::new();
        alloy_rlp::Encodable::encode(&ROLE_VOTE, &mut body);
        alloy_rlp::Encodable::encode(&Bytes::from(alloy_rlp::encode(&p.1)), &mut body);
        alloy_rlp::Encodable::encode(&Bytes::from(alloy_rlp::encode(&p.0)), &mut body);
        let mut out = EVIDENCE_SELECTOR.to_vec();
        alloy_rlp::Header {
            list: true,
            payload_length: body.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&body);
        assert_eq!(
            PqEquivocationEvidence::from_calldata(&out),
            Some(Err(EvidenceError::Malformed))
        );
    }
}

#[test]
fn identical_and_same_payload_pairs_are_refused() {
    let s = spec();
    let a = node(1);
    let mut st = Store::new();
    register(&mut st, &a);
    let v1 = vote(&s, &a, 1, 7, 0, 1);
    assert_eq!(
        verify_votes(&s, &v1, &v1, get(&st), &[]),
        Err(EvidenceError::Identical)
    );
    // same payload, a different (hedged) PQ signature: not equivocation
    let v1b = vote(&s, &a, 1, 7, 0, 9);
    assert_ne!(v1.signature, v1b.signature);
    assert_eq!(
        verify_votes(&s, &v1, &v1b, get(&st), &[]),
        Err(EvidenceError::SamePayload)
    );
}

#[test]
fn different_rounds_or_gaps_are_refused() {
    let s = spec();
    let a = node(1);
    let mut st = Store::new();
    register(&mut st, &a);
    let v1 = vote(&s, &a, 1, 7, 0, 1);
    let v2 = vote(&s, &a, 2, 8, 0, 2);
    assert_eq!(
        verify_votes(&s, &v1, &v2, get(&st), &[]),
        Err(EvidenceError::RoundMismatch)
    );
    let v3 = vote(&s, &a, 2, 7, 5, 2);
    assert_eq!(
        verify_votes(&s, &v1, &v3, get(&st), &[]),
        Err(EvidenceError::GapMismatch)
    );
}

#[test]
fn different_signers_and_bad_signatures_are_refused() {
    let s = spec();
    let a = node(1);
    let b = node(2);
    let mut st = Store::new();
    register(&mut st, &a);
    register(&mut st, &b);
    let v1 = vote(&s, &a, 1, 7, 0, 1);
    let vb = vote(&s, &b, 2, 7, 0, 2);
    assert_eq!(
        verify_votes(&s, &v1, &vb, get(&st), &[]),
        Err(EvidenceError::BadSignature)
    );
    // tampered PQ half
    let mut v2 = vote(&s, &a, 2, 7, 0, 2);
    let mut sig = v2.signature.to_vec();
    let last = sig.len() - 1;
    sig[last] ^= 1;
    v2.signature = sig.into();
    assert_eq!(
        verify_votes(&s, &v1, &v2, get(&st), &[]),
        Err(EvidenceError::BadSignature)
    );
    // classical 65-byte signature
    let mut v3 = vote(&s, &a, 2, 7, 0, 2);
    v3.signature = v3.signature[..65].to_vec().into();
    assert_eq!(
        verify_votes(&s, &v1, &v3, get(&st), &[]),
        Err(EvidenceError::BadSignature)
    );
    // unregistered signer
    let empty = Store::new();
    let v2 = vote(&s, &a, 2, 7, 0, 2);
    assert_eq!(
        verify_votes(&s, &v1, &v2, get(&empty), &[]),
        Err(EvidenceError::BadSignature)
    );
    // key of another scheme size: the registered key is replaced by another node's key
    let mut wrong = Store::new();
    let mut other = node(1);
    other.pk = b.pk.clone();
    other.who = a.who;
    register(&mut wrong, &other);
    assert_eq!(
        verify_votes(&s, &v1, &v2, get(&wrong), &[]),
        Err(EvidenceError::BadSignature)
    );
}

#[test]
fn retirement_matches_revoke_candidate_layout() {
    let a = node(1);
    let mut st = Store::new();
    register(&mut st, &a);
    let kh = key_hash(2, &a.pk);
    let w = retire_writes(a.who, 10, get(&st));
    assert!(!w.is_empty());
    apply(&mut st, &w);
    let rec = read_candidate_record(a.who, get(&st));
    assert!(rec.retired);
    assert_eq!(
        st.get(&mapping_bytes32_slot(kh, 6)).copied(),
        Some(U256::from(1u64))
    );
    // idempotent
    assert!(retire_writes(a.who, 11, get(&st)).is_empty());
    // unregistered
    assert!(retire_writes(node(3).who, 11, get(&st)).is_empty());
}

#[test]
fn retirement_activates_a_due_pending_rotation_first() {
    let a = node(1);
    let b = node(2);
    let mut st = Store::new();
    register(&mut st, &a);
    // slot 0: epochLen 10
    st.insert(B256::ZERO, U256::from(10u64) | (U256::from(5u64) << 64));
    let base = mapping_address_slot(a.who, 3);
    let new_kh = key_hash(2, &b.pk);
    // pending header: scheme 2, activation epoch 2
    st.insert(
        struct_field_slot(base, 2),
        U256::from(2u64) | (U256::from(2u64) << 16),
    );
    st.insert(struct_field_slot(base, 3), U256::from_be_bytes(new_kh.0));
    put_bytes(&mut st, struct_field_slot(base, 5), &b.pk);
    // block 25: epoch 2, pending is due
    let w = retire_writes(a.who, 25, get(&st));
    apply(&mut st, &w);
    let rec = read_candidate_record(a.who, get(&st));
    assert!(rec.retired);
    assert!(rec.pending.is_none());
    assert_eq!(rec.active.as_ref().map(|k| k.key_hash), Some(new_kh));
    assert_eq!(
        rec.active.as_ref().map(|k| k.public_key.clone()),
        Some(b.pk.clone())
    );
    for kh in [key_hash(2, &a.pk), new_kh] {
        assert_eq!(
            st.get(&mapping_bytes32_slot(kh, 6)).copied(),
            Some(U256::from(1u64))
        );
    }
}

#[test]
fn policy_gates_penalty_and_retirement() {
    let s = spec();
    let a = node(1);
    let mut st = Store::new();
    register(&mut st, &a);
    let v1 = vote(&s, &a, 1, 7, 0, 1);
    let v2 = vote(&s, &a, 2, 7, 0, 2);
    let off = verify_votes(&s, &v1, &v2, get(&st), &[]).unwrap();
    let p = s.pq_v05_equivocation_policy;

    // disabled: nothing
    assert!(penalty_writes(&PqEquivocationPolicy::DISABLED, &s, 10, &off, get(&st)).is_empty());
    // before activation: nothing
    let later = PqEquivocationPolicy {
        activation_block: Some(20),
        ..p
    };
    assert!(penalty_writes(&later, &s, 19, &off, get(&st)).is_empty());
    assert!(!penalty_writes(&later, &s, 20, &off, get(&st)).is_empty());
    // retire toggle off, mode none: nothing
    let nothing = PqEquivocationPolicy {
        retire_key: false,
        penalty: PqEquivocationPenalty::None,
        ..p
    };
    assert!(penalty_writes(&nothing, &s, 10, &off, get(&st)).is_empty());
    // mode none, retire on: retirement only
    let retire_only = PqEquivocationPolicy {
        penalty: PqEquivocationPenalty::None,
        ..p
    };
    let w = penalty_writes(&retire_only, &s, 10, &off, get(&st));
    assert!(w.iter().all(|w| w.slot != penalty_slot(a.who)));
    assert!(!w.is_empty());
    // exclude + retire
    let w = penalty_writes(&p, &s, 10, &off, get(&st));
    assert_eq!(w[0].slot, penalty_slot(a.who));
    apply(&mut st, &w);
    assert!(is_penalised(a.who, get(&st)));
    assert!(read_candidate_record(a.who, get(&st)).retired);

    // epoch-switch penalties
    let pool = vec![a.who, node(2).who];
    let merged = with_recorded_penalties(&p, &s, 30, &pool, vec![], get(&st));
    assert_eq!(merged, vec![a.who]);
    assert!(with_recorded_penalties(&retire_only, &s, 30, &pool, vec![], get(&st)).is_empty());
    assert!(with_recorded_penalties(&p, &s, 0, &pool, vec![], get(&st)).is_empty());
}

fn genesis(policy: serde_json::Value) -> String {
    let mut g: serde_json::Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    g["config"][PQ_V05_EQUIVOCATION_POLICY_KEY] = policy;
    g.to_string()
}

#[test]
fn genesis_policy_object_is_parsed_and_checked() {
    use serde_json::json;
    let load = |p: serde_json::Value| ChainSpec::from_genesis_json(&genesis(p));
    let s = load(json!({"activationBlock": 5, "penalty": "exclude"})).unwrap();
    assert_eq!(
        s.pq_v05_equivocation_policy,
        PqEquivocationPolicy {
            activation_block: Some(5),
            penalty: PqEquivocationPenalty::Exclude,
            retire_key: true,
        }
    );
    let s = load(json!({"activationBlock": 5, "retireKey": false})).unwrap();
    assert_eq!(
        s.pq_v05_equivocation_policy.penalty,
        PqEquivocationPenalty::None
    );
    assert!(!s.pq_v05_equivocation_policy.retire_key);
    assert_eq!(
        load(serde_json::Value::Null)
            .unwrap()
            .pq_v05_equivocation_policy,
        PqEquivocationPolicy::DISABLED
    );
    for bad in [
        json!({"penalty": "exclude"}),
        json!({"activationBlock": 0}),
        json!({"activationBlock": 5, "slash": 1}),
        json!({"activationBlock": 5, "penalty": "burn"}),
        json!(7),
    ] {
        assert!(load(bad.clone()).is_err(), "{bad}");
    }
    // never on mainnet or Apothem
    for n in [Network::Mainnet, Network::Apothem] {
        let mut g: serde_json::Value = serde_json::from_str(n.genesis_json()).unwrap();
        g["config"][PQ_V05_EQUIVOCATION_POLICY_KEY] = json!({"activationBlock": 5});
        assert!(
            ChainSpec::from_genesis_json(&g.to_string()).is_err(),
            "{n:?}"
        );
    }
}

#[test]
fn built_in_networks_leave_the_policy_disabled() {
    for n in [Network::Mainnet, Network::Apothem, Network::Devnet] {
        assert_eq!(
            n.spec().pq_v05_equivocation_policy,
            PqEquivocationPolicy::DISABLED
        );
    }
}

/// hunt H49: in a v0.5 Stage 4 gap a vote with the PQ signature alone (or with any 65 junk bytes
/// in front) counts in a quorum certificate, but evidence of two such votes is refused, because
/// the signer is taken from the ECDSA half. Asserts the secure rule: the equivocation is provable.
#[test]
fn hunt_h49_stage4_pq_only_vote_equivocation_is_provable() {
    use xone_chainspec::ForkBlock;
    let mut s = spec();
    s.pq_v05_stage1_block = ForkBlock::At(0);
    s.pq_v05_stage2_block = ForkBlock::At(0);
    s.pq_v05_stage3_block = ForkBlock::At(0);
    s.pq_v05_stage4_block = ForkBlock::At(0);
    assert!(s.is_pq_v05_pure_pq_gap(0));
    let nodes: Vec<Node> = (1..5).map(node).collect();
    let a = &nodes[0];
    let mut st = Store::new();
    register(&mut st, a);
    let v1 = vote(&s, a, 1, 7, 0, 1);
    let v2 = vote(&s, a, 2, 7, 0, 2);
    let hybrid_ok = verify_votes(&s, &v1, &v2, get(&st), &[a.who]);
    eprintln!(
        "H49 hybrid evidence: {:?}",
        hybrid_ok.as_ref().map(|o| o.signer)
    );
    assert_eq!(hybrid_ok.unwrap().signer, a.who);

    // the PQ-only vote form counts in a QC of this gap
    let keys: BTreeMap<Address, Bytes> = nodes.iter().map(|n| (n.who, n.pk.clone())).collect();
    let list: Vec<Address> = nodes.iter().map(|n| n.who).collect();
    let info = v1.proposed_block_info.clone();
    let qc = xone_primitives::QuorumCert {
        proposed_block_info: info.clone(),
        signatures: nodes[..3]
            .iter()
            .map(|n| {
                let v = vote(&s, n, 1, 7, 0, 9);
                Bytes::from(v.signature[65..].to_vec())
            })
            .collect(),
        gap_number: 0,
    };
    let qc_ok = hybrid::verify_qc(&s, hybrid::Family::MlDsa, &keys, &qc, &list, 0.667);
    eprintln!("H49 QC of PQ-only votes: {qc_ok:?}");
    assert_eq!(qc_ok, Ok(()));

    let strip = |v: &Vote| Vote {
        signature: Bytes::from(v.signature[65..].to_vec()),
        ..v.clone()
    };
    let junk = |v: &Vote| {
        let mut b = v.signature.to_vec();
        b[..65].fill(0xAB);
        Vote {
            signature: Bytes::from(b),
            ..v.clone()
        }
    };
    let r_strip = verify_votes(&s, &strip(&v1), &strip(&v2), get(&st), &[a.who]);
    let r_junk = verify_votes(&s, &junk(&v1), &junk(&v2), get(&st), &[a.who]);
    eprintln!(
        "H49 pq-only evidence: {:?}  junk-half evidence: {:?}  offender={:#x}",
        r_strip.as_ref().map(|o| o.signer),
        r_junk.as_ref().map(|o| o.signer),
        a.who
    );
    assert_eq!(
        r_strip.map(|o| o.signer),
        Ok(a.who),
        "PQ-only equivocation must be provable"
    );
    assert_eq!(
        r_junk.map(|o| o.signer),
        Ok(a.who),
        "junk-half equivocation must be provable"
    );
}
