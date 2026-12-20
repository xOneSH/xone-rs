#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! What a node that does not run the hybrid scheme does with a header of a hybrid epoch (after
//! `pqConsensusBlock`): a build without the `pq-devnet` feature, or a chain spec with no PQ row. It runs
//! in every build; the spec of each vector has no PQ row, so the classical arms of the V2 header verifier
//! decide. `v2_header_hybrid.rs` checks the same refusals with real ML-DSA-65 signatures, in a
//! `pq-devnet` build only.
//!
//! A hybrid signature item is 65 + 3,309 bytes (`v2::hybrid::HYBRID_SIG`, a `pq-devnet` item). Only
//! its length matters here: the classical verifier refuses it before any PQ part is read.
//!
//! - a hybrid-length seal: `ValidatorSignatureLength`, the first V2 check;
//! - a classical seal over a QC of hybrid-length votes: `QcSignatureUnrecoverable`;
//! - a QC whose extra field passes 20 KiB (seven hybrid-length votes): `InvalidV2Extra(TooLong)`, at
//!   decode, before any signature is recovered.

#[path = "../../../conformance/negative-gen/src/vector.rs"]
mod vector;

use alloy_primitives::{keccak256, Address, Bytes, B256};
use k256::ecdsa::SigningKey;
use vector::Vector;
use xone_consensus::v2::cert;
use xone_consensus::verify::{Context, HeaderError, HeaderVerifier, V2Context};
use xone_primitives::{ExtraV2Error, Header};

/// One hybrid ECDSA + ML-DSA-65 signature item: 65 bytes, then the 3,309-byte ML-DSA-65 signature.
const HYBRID_LEN: usize = 65 + 3_309;
/// The classical cap on a V2 extra field (`xone_primitives` `v2::MAX_V2_EXTRA_SIZE`, 20 KiB).
const MAX_V2_EXTRA_SIZE: usize = 20 * 1024;

fn header_of(b: &Bytes) -> Header {
    alloy_rlp::decode_exact(b).unwrap()
}

/// A few ordinary V2 vectors past the switch block, on specs with no PQ row.
fn vectors() -> Vec<Vector> {
    let mut out = vec![];
    for net in ["apothem", "net2040"] {
        out.extend(
            vector::load_file(&vector::vectors_dir().join(format!("valid/{net}.jsonl")))
                .into_iter()
                .filter(|v| v.class == "v2")
                .filter(|v| {
                    let spec = vector::spec_of(v);
                    header_of(&v.parent).number > spec.xdpos.v2.as_ref().unwrap().switch_block + 1
                })
                .take(2),
        );
    }
    assert!(out.len() >= 2, "{} V2 vectors", out.len());
    out
}

fn sign_with(key: &SigningKey, digest: &B256) -> Bytes {
    let (sig, id) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut b = sig.to_bytes().to_vec();
    b.push(id.to_byte());
    b.into()
}

fn address_of(key: &SigningKey) -> Address {
    let point = key.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
}

/// `sig` padded to the hybrid length, as if an ML-DSA-65 part followed it.
fn hybrid_length(sig: &Bytes) -> Bytes {
    let mut b = sig.to_vec();
    b.resize(HYBRID_LEN, 0x5a);
    b.into()
}

/// How the stand-in masternode signs the QC votes of the header.
#[derive(Clone, Copy)]
enum Votes {
    /// One classical vote.
    Classical,
    /// One vote padded to the hybrid length.
    Hybrid,
    /// The vote padded to the hybrid length, seven times (other padding each): an extra over 20 KiB.
    HybridOverCap,
}

/// The vector's header with its QC re-signed by `key` (the only masternode) as `votes` says, sealed
/// classically; `hybrid_seal` pads the seal to the hybrid length.
fn make(v: &Vector, key: &SigningKey, votes: Votes, hybrid_seal: bool) -> Header {
    let spec = vector::spec_of(v);
    let mut h = header_of(&v.header);
    let mut extra = h.extra_fields_v2().unwrap();
    let qc = &mut extra.quorum_cert;
    let vote = sign_with(key, &cert::qc_digest(qc));
    qc.signatures = match votes {
        Votes::Classical => vec![vote],
        Votes::Hybrid => vec![hybrid_length(&vote)],
        Votes::HybridOverCap => (0u8..7)
            .map(|i| {
                let mut b = hybrid_length(&vote).to_vec();
                *b.last_mut().unwrap() = i;
                b.into()
            })
            .collect(),
    };
    h.extra_data = extra.encode_extra().into();
    h.coinbase = address_of(key);
    h.validator = sign_with(key, &spec.v2_sig_hash(&h));
    if hybrid_seal {
        h.validator = hybrid_length(&h.validator);
    }
    h
}

fn verify(v: &Vector, key: &SigningKey, h: &Header) -> Result<(), HeaderError> {
    let spec = vector::spec_of(v);
    assert!(!spec.pq_devnet(), "{}", v.id);
    let me = address_of(key);
    let ctx = V2Context {
        masternodes: vec![me],
        parent_masternodes: Some(vec![me]),
        penalties: v.context.penalties.clone(),
        next_validators: Vec::new(),
        parent_epoch_switch: v.context.parent_epoch_switch.unwrap(),
        pq_keys: Default::default(),
    };
    HeaderVerifier::new(&spec).verify(h, &header_of(&v.parent), v.context.now, &Context::V2(ctx))
}

#[test]
fn a_node_without_the_hybrid_scheme_refuses_a_hybrid_epoch_header() {
    let key = SigningKey::from_slice(&keccak256(b"unupgraded-v2-header")[..]).unwrap();
    for v in &vectors() {
        // the classical twin passes
        assert_eq!(
            verify(v, &key, &make(v, &key, Votes::Classical, false)),
            Ok(()),
            "{}",
            v.id
        );
        // a hybrid seal: refused by its length, the first V2 check, whatever the QC holds
        for votes in [Votes::Classical, Votes::Hybrid] {
            assert_eq!(
                verify(v, &key, &make(v, &key, votes, true)),
                Err(HeaderError::ValidatorSignatureLength(HYBRID_LEN)),
                "{}",
                v.id
            );
        }
        // a classical seal over hybrid-length votes: the vote is not recoverable
        assert_eq!(
            verify(v, &key, &make(v, &key, Votes::Hybrid, false)),
            Err(HeaderError::QcSignatureUnrecoverable),
            "{}",
            v.id
        );
        // a QC past the classical extra cap: refused at decode
        let big = make(v, &key, Votes::HybridOverCap, false);
        assert!(big.extra_data.len() > MAX_V2_EXTRA_SIZE, "{}", v.id);
        assert_eq!(
            verify(v, &key, &big),
            Err(HeaderError::InvalidV2Extra(ExtraV2Error::TooLong(
                big.extra_data.len()
            ))),
            "{}",
            v.id
        );
    }
}
