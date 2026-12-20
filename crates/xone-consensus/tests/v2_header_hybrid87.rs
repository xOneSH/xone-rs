#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! Devnet only: the V2 header verifier and the block author on a chain whose PQ policy names
//! `ecdsa+mldsa87`. Real ordinary V2 headers of the corpus get a QC and a seal re-made by four
//! stand-in masternodes with ML-DSA-87 keys: the seal-length rule of the header verifier and the
//! author recovery of `xone_evm::fees::block_author` take the 65 + 4,627-byte seal of that pair
//! and refuse the ML-DSA-65 size, and the reverse on an ML-DSA-65 chain. These tests guard
//! behaviour the ML-DSA-87 pair already had: they are coverage, not regression tests for a fix.
//! The author path of a pair with no hybrid id is checked too.

mod hybrid_common;
#[allow(dead_code)]
#[path = "../../../conformance/negative-gen/src/vector.rs"]
mod vector;

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes};
use hybrid_common::{devnet, ecdsa, set, vectors, Case, Node};
use xone_chainspec::{
    ChainSpec, PolicyAccounts, PolicyActivation, PolicyAggregate, PolicyConsensus, PolicyMode,
    PolicyPair, PqPolicy,
};
use xone_consensus::v2::hybrid::{self, seal_signer, PqKey, HYBRID_SIG, HYBRID_SIG_87, ML_DSA_87};
use xone_consensus::v2::{cert, masternodes};
use xone_consensus::verify::HeaderError;
use xone_evm::fees::{block_author, hybrid_message, hybrid_message_for, NO_PQ_ID};
use xone_primitives::{hybrid_signature_len, Domain, Header};

/// `spec` with the `ecdsa+mldsa87` policy row.
fn mldsa87(mut spec: ChainSpec) -> ChainSpec {
    spec.pq_policy = Some(PqPolicy {
        version: 1,
        consensus: PolicyConsensus {
            pair: PolicyPair::EcdsaMlDsa87,
            mode: PolicyMode::Hybrid,
            aggregate: PolicyAggregate::None,
        },
        accounts: PolicyAccounts {
            schemes: vec![3],
            mode: PolicyMode::Hybrid,
        },
        min_category: 5,
        activation: PolicyActivation {
            registration: 1800,
            hybrid: 3600,
            pq_only: None,
        },
    });
    spec
}

/// A stand-in masternode's ECDSA key (from `hybrid_common`) with an ML-DSA-87 key.
fn sig87(n: &(&Node, PqKey), m: &[u8]) -> Bytes {
    [ecdsa(n.0, &keccak256(m)).to_vec(), n.1.sign(m).unwrap()]
        .concat()
        .into()
}

/// The header of `c` with its QC signed hybrid by the first three of `nodes`, sealed hybrid by
/// the round's leader, the leader as coinbase.
fn make87(c: &Case, spec: &ChainSpec, nodes: &[(&Node, PqKey)]) -> Header {
    let mut extra = c.header.extra_fields_v2().unwrap();
    let qc = &mut extra.quorum_cert;
    let m = hybrid::message(
        Domain::VoteV2,
        spec,
        &cert::vote_payload(&qc.proposed_block_info, qc.gap_number),
    );
    qc.signatures = nodes[..3].iter().map(|n| sig87(n, &m)).collect();
    let list: Vec<Address> = nodes.iter().map(|n| n.0.who).collect();
    let leader = masternodes::leader(extra.round, spec.xdpos.epoch, &list).unwrap();
    let proposer = nodes.iter().find(|n| n.0.who == leader).unwrap();
    let mut out = c.header.clone();
    out.extra_data = extra.encode_extra().into();
    out.coinbase = leader;
    let hash = spec.v2_sig_hash(&out);
    out.validator = sig87(
        proposer,
        &hybrid::message(Domain::SealV2, spec, hash.as_slice()),
    );
    out
}

/// On an `ecdsa+mldsa87` chain a header with an ML-DSA-87 QC and seal verifies, and block
/// execution names the seal's signer as the author (the seal-length rule of the fee path). A seal
/// of the ML-DSA-65 size is refused by length. On an ML-DSA-65 chain the ML-DSA-87 seal is refused
/// by length and names no author.
#[test]
fn an_mldsa87_seal_verifies_and_names_the_author() {
    let s = set();
    let v = vectors().remove(0);
    let spec65 = devnet(&v);
    let spec = mldsa87(spec65.clone());
    let c = Case::new(v);
    let nodes: Vec<(&Node, PqKey)> = s
        .old
        .iter()
        .zip(0u8..)
        .map(|(n, i)| (n, PqKey::from_seed_for(ML_DSA_87, &[i + 60; 32]).unwrap()))
        .collect();
    let keys: BTreeMap<Address, Bytes> =
        nodes.iter().map(|n| (n.0.who, n.1.public_key())).collect();
    assert!(keys.values().all(|k| k.len() == 2_592));
    let ctx = || c.ctx(&s, Some(keys.clone()), Some(keys.clone()));
    let good = make87(&c, &spec, &nodes);
    assert_eq!(good.validator.len(), HYBRID_SIG_87);
    assert_eq!(c.verify(&spec, &good, ctx()), Ok(()), "{}", c.v.id);
    let proposer = seal_signer(&spec, &keys, &spec.v2_sig_hash(&good), &good.validator).unwrap();
    assert_eq!(proposer, good.coinbase);
    assert_eq!(block_author(&spec, &good), Ok(proposer));
    // an ML-DSA-65-sized seal on the ML-DSA-87 chain
    let mut short = good.clone();
    short.validator = vec![0u8; HYBRID_SIG].into();
    assert_eq!(
        c.verify(&spec, &short, ctx()),
        Err(HeaderError::ValidatorSignatureLength(HYBRID_SIG))
    );
    assert_ne!(block_author(&spec, &short), Ok(proposer));
    // the ML-DSA-87 seal on an ML-DSA-65 chain
    assert_eq!(
        c.verify(&spec65, &good, ctx()),
        Err(HeaderError::ValidatorSignatureLength(HYBRID_SIG_87))
    );
    assert_ne!(block_author(&spec65, &good), Ok(proposer));
}

/// The block author on a chain whose policy pair has no hybrid id (`ecdsa+leanxmss`, which the
/// loader refuses, so it is set in memory) takes no seal as hybrid. A seal of 65 + the leanXMSS
/// signature length, whose ECDSA half signs `M'` of the header, names no author: the author path
/// reads the id mapping of consensus (`hybrid_pq_id`), not the raw policy id.
#[test]
fn a_pair_without_a_hybrid_id_names_no_hybrid_author() {
    let s = set();
    let v = vectors().remove(0);
    let mut spec = mldsa87(devnet(&v));
    spec.pq_policy.as_mut().unwrap().consensus.pair = PolicyPair::EcdsaLeanXmss;
    assert_eq!(spec.pq_consensus_id(), 0x0006);
    let c = Case::new(v);
    let signer = &s.old[0];
    let mut h = c.header.clone();
    h.coinbase = signer.who;
    let m = xone_evm::fees::hybrid_message(&spec, Domain::SealV2, spec.v2_sig_hash(&h).as_slice());
    let mut seal = ecdsa(signer, &keccak256(&m)).to_vec();
    seal.resize(hybrid_signature_len(0x0006).unwrap(), 0);
    h.validator = seal.into();
    assert_ne!(block_author(&spec, &h), Ok(signer.who));
}

/// `M'` on a chain whose pair has no hybrid id (`ecdsa+leanxmss`, set in memory) carries
/// `NO_PQ_ID`: not the raw policy id, not ML-DSA-65 or ML-DSA-87, so no signature of a real scheme
/// is over it. On the ML-DSA-87 chain `M'` carries `0x0003`.
#[test]
fn a_pair_without_a_hybrid_id_builds_m_prime_with_no_pq_id() {
    let v = vectors().remove(0);
    let s87 = mldsa87(devnet(&v));
    let mut lean = s87.clone();
    lean.pq_policy.as_mut().unwrap().consensus.pair = PolicyPair::EcdsaLeanXmss;
    let p = b"payload";
    let d = Domain::SealV2;
    let m = hybrid_message(&lean, d, p);
    assert_eq!(m, hybrid_message_for(&lean, d, NO_PQ_ID, p));
    for id in [0x0002, 0x0003, 0x0006] {
        assert_ne!(m, hybrid_message_for(&lean, d, id, p), "{id:#06x}");
    }
    assert_eq!(
        hybrid_message(&s87, d, p),
        hybrid_message_for(&s87, d, 0x0003, p)
    );
}
