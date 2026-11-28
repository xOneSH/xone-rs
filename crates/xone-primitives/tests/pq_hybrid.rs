#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! Hybrid signature groundwork (#1956, #1957, #1961): never active in this build, both parts
//! required when a lab rule activates an id, a strict encoding, and the size impact pinned.

use alloy_primitives::{keccak256, Address, Bytes, B256};
use k256::ecdsa::SigningKey;
use xone_primitives::{
    hybrid_signature_len, never_active, pq_sizes, verify_hybrid, AlgorithmId, CryptoError, Domain,
    HybridKey, HybridSignature, PqVerifier, PublicKey, Secp256k1Verifier, Signature, CLASSICAL_SIG,
    HYBRID_FRAMING,
};

const ML_DSA_65: u16 = 0x0002;
const ML_KEM_768: u16 = 0x0005;

/// Lab stand-in for a PQ scheme: the "signature" is keccak(ctx | digest | key) repeated to the
/// FIPS length. Only the plumbing is under test, not a scheme.
struct LabPq(u16);

fn lab_sig(id: u16, ctx: &[u8], digest: &B256, key: &[u8]) -> Vec<u8> {
    let h = keccak256([ctx, digest.as_slice(), key].concat());
    h.iter()
        .copied()
        .cycle()
        .take(pq_sizes(id).unwrap().signature)
        .collect()
}

impl PqVerifier for LabPq {
    fn algorithm(&self) -> u16 {
        self.0
    }
    fn verify(&self, ctx: &[u8], digest: &B256, key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if sig == lab_sig(self.0, ctx, digest, key).as_slice() {
            Ok(())
        } else {
            Err(CryptoError::Mismatch)
        }
    }
}

fn secp_sign(k: &SigningKey, digest: &B256) -> Signature {
    let (sig, id) = k.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(id.to_byte());
    Signature {
        algorithm: AlgorithmId::Secp256k1Keccak,
        bytes: bytes.into(),
    }
}

fn address(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn fixture(domain: Domain) -> (B256, HybridKey, HybridSignature) {
    let k = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let digest = keccak256(b"vote");
    let pq_key = vec![0x42; pq_sizes(ML_DSA_65).unwrap().public_key];
    let key = HybridKey {
        classical: PublicKey {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: Bytes::copy_from_slice(address(&k).as_slice()),
        },
        pq_algorithm: ML_DSA_65,
        pq: pq_key.clone().into(),
    };
    let sig = HybridSignature {
        classical: secp_sign(&k, &digest),
        pq_algorithm: ML_DSA_65,
        pq: lab_sig(ML_DSA_65, domain.tag().as_bytes(), &digest, &pq_key).into(),
    };
    (digest, key, sig)
}

fn lab_active(id: u16) -> bool {
    id == ML_DSA_65
}

#[test]
fn nothing_is_active_in_this_build() {
    let (d, key, sig) = fixture(Domain::VoteV2);
    for (id, _) in AlgorithmId::RESERVED_PQ {
        assert!(!never_active(id));
        assert!(AlgorithmId::from_id(id).is_err());
    }
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &LabPq(ML_DSA_65),
            &never_active,
            Domain::VoteV2,
            &d,
            &key,
            &sig
        ),
        Err(CryptoError::Reserved(ML_DSA_65))
    );
}

#[test]
fn both_parts_must_verify_when_a_lab_rule_activates_the_id() {
    let pq = LabPq(ML_DSA_65);
    let (d, key, sig) = fixture(Domain::VoteV2);
    verify_hybrid(
        &Secp256k1Verifier,
        &pq,
        &lab_active,
        Domain::VoteV2,
        &d,
        &key,
        &sig,
    )
    .unwrap();

    // the classical part alone is not enough
    let mut s = sig.clone();
    let mut b = s.pq.to_vec();
    b[0] ^= 1;
    s.pq = b.into();
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &pq,
            &lab_active,
            Domain::VoteV2,
            &d,
            &key,
            &s
        ),
        Err(CryptoError::Mismatch)
    );
    // nor the PQ part alone
    let mut s = sig.clone();
    s.classical = secp_sign(&SigningKey::from_slice(&[8u8; 32]).unwrap(), &d);
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &pq,
            &lab_active,
            Domain::VoteV2,
            &d,
            &key,
            &s
        ),
        Err(CryptoError::Mismatch)
    );
    // the domain is bound: a vote signature is not a timeout signature
    assert!(verify_hybrid(
        &Secp256k1Verifier,
        &pq,
        &lab_active,
        Domain::TimeoutV2,
        &d,
        &key,
        &sig
    )
    .is_err());
    // the verifier, the key and the signature must name the same id
    assert!(verify_hybrid(
        &Secp256k1Verifier,
        &LabPq(0x0003),
        &|_| true,
        Domain::VoteV2,
        &d,
        &key,
        &sig
    )
    .is_err());
    let mut k = key.clone();
    k.pq = k.pq.slice(1..);
    assert!(verify_hybrid(
        &Secp256k1Verifier,
        &pq,
        &lab_active,
        Domain::VoteV2,
        &d,
        &k,
        &sig
    )
    .is_err());
    // ML-KEM is key establishment: never a signature id, even when "active"
    let mut s = sig.clone();
    s.pq_algorithm = ML_KEM_768;
    assert!(matches!(
        verify_hybrid(
            &Secp256k1Verifier,
            &pq,
            &|_| true,
            Domain::VoteV2,
            &d,
            &key,
            &s
        ),
        Err(CryptoError::HybridEncoding(_))
    ));
}

#[test]
fn the_encoding_is_strict_and_round_trips() {
    let (_, _, sig) = fixture(Domain::SealV2);
    let enc = sig.encode();
    assert_eq!(enc.len(), hybrid_signature_len(ML_DSA_65).unwrap());
    assert_eq!(HybridSignature::decode(&enc).unwrap(), sig);
    // truncated, trailing, unknown version, inactive classical id, wrong pq length or id
    assert!(HybridSignature::decode(&enc[..enc.len() - 1]).is_err());
    assert!(HybridSignature::decode(&[enc.as_slice(), &[0]].concat()).is_err());
    let mut e = enc.clone();
    e[0] = 2;
    assert!(HybridSignature::decode(&e).is_err());
    let mut e = enc.clone();
    e[1..3].copy_from_slice(&ML_DSA_65.to_be_bytes());
    assert_eq!(
        HybridSignature::decode(&e),
        Err(CryptoError::Reserved(ML_DSA_65))
    );
    let at = 1 + 2 + 2 + CLASSICAL_SIG;
    let mut e = enc.clone();
    e[at..at + 2].copy_from_slice(&ML_KEM_768.to_be_bytes());
    assert!(HybridSignature::decode(&e).is_err());
    let mut e = enc.clone();
    e[at + 2..at + 6].copy_from_slice(&3_308u32.to_be_bytes());
    assert!(HybridSignature::decode(&e).is_err());
    for n in 0..enc.len() {
        let _ = HybridSignature::decode(&enc[..n]); // never panics
    }
}

/// The size impact of `docs/pq/hybrid.md`, pinned: bytes per hybrid signature, and what that
/// means for a 108-voter round and a 21-signature parent QC against ECDSA alone.
#[test]
fn size_impact_of_a_hybrid_signature() {
    assert_eq!(HYBRID_FRAMING, 11);
    let rows: Vec<(u16, usize, usize, usize)> = [0x0002u16, 0x0003, 0x0004]
        .iter()
        .map(|id| {
            let one = hybrid_signature_len(*id).unwrap();
            (*id, one, 108 * one, 21 * one)
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (0x0002, 3_385, 365_580, 71_085),
            (0x0003, 4_703, 507_924, 98_763),
            (0x0004, 7_932, 856_656, 166_572),
        ]
    );
    // ECDSA today: 65 B, 7,020 B per 108-voter round, 1,365 B per 21-signature QC
    assert_eq!((108 * CLASSICAL_SIG, 21 * CLASSICAL_SIG), (7_020, 1_365));
    // the hybrid overhead over the PQ signature alone is the classical signature and framing
    for id in [0x0002u16, 0x0003, 0x0004] {
        assert_eq!(
            hybrid_signature_len(id).unwrap() - pq_sizes(id).unwrap().signature,
            76
        );
    }
    assert_eq!(pq_sizes(ML_KEM_768), None);
    assert_eq!(hybrid_signature_len(0x0006), None);
}
