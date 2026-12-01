//! Lab prototype of the hybrid handshake: hybrid session key from secp256k1 ECDH AND ML-KEM-768, and the ML-KEM
//! timings for the PQ benchmarks. Research only, never linked by a shipping crate (`tests/no_ship.rs`).
//!
//! Combiner: the SP 800-56C Rev. 2 one-step KDF (section 4.1, option 1, H = SHA-256) over the
//! concatenated secret `Z = Z_ecdh || K_mlkem`, the hybrid form SP 800-227 section 4.6 and SP
//! 800-56C section 2 allow. `FixedInfo` is the label plus the transcript hash, so a stripped or
//! substituted component changes the key. The key stays secret if either ECDH or ML-KEM holds.

use std::hint::black_box;
use std::time::Instant;

use fips203::ml_kem_768::{self, CipherText, EncapsKey};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

/// Domain label of the hybrid RLPx session key; the version is part of the label.
pub const LABEL: &[u8] = b"xone-rlpx-hybrid-v1";

/// SP 800-56C one-step KDF, one SHA-256 block: `H(counter=1 || Z_ecdh || K_mlkem || LABEL ||
/// transcript)`.
pub fn combine(z_ecdh: &[u8; 32], k_mlkem: &[u8; 32], transcript: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(1u32.to_be_bytes());
    h.update(z_ecdh);
    h.update(k_mlkem);
    h.update(LABEL);
    h.update(transcript);
    h.finalize().into()
}

/// x coordinate of `sk * pk`, the RLPx ECDH output.
pub fn ecdh(sk: &SecretKey, pk: &PublicKey) -> [u8; 32] {
    let p = (pk.to_projective() * *sk.to_nonzero_scalar()).to_affine();
    let e = p.to_encoded_point(false);
    let mut x = [0u8; 32];
    x.copy_from_slice(e.x().expect("not identity"));
    x
}

/// Initiator side, after it has sent its ephemeral secp256k1 key and its ML-KEM encapsulation key
/// and received the responder's ephemeral key and the ciphertext.
pub struct Initiator {
    pub eph: SecretKey,
    pub dk: ml_kem_768::DecapsKey,
    pub ek: [u8; ml_kem_768::EK_LEN],
}

impl Initiator {
    pub fn new(seed: u8) -> Self {
        let (ek, dk) = ml_kem_768::KG::try_keygen().expect("rng");
        Initiator {
            eph: SecretKey::from_slice(&[seed; 32]).expect("valid scalar"),
            dk,
            ek: ek.into_bytes(),
        }
    }

    /// The session key, or `None` when the ciphertext does not parse.
    pub fn finish(&self, peer: &PublicKey, ct: &[u8], transcript: &[u8; 32]) -> Option<[u8; 32]> {
        let ct = CipherText::try_from_bytes(ct.try_into().ok()?).ok()?;
        let k = self.dk.try_decaps(&ct).ok()?.into_bytes();
        Some(combine(&ecdh(&self.eph, peer), &k, transcript))
    }
}

/// Responder side: encapsulates to the initiator's key; returns its session key and the
/// ciphertext it sends back.
pub fn respond(
    eph: &SecretKey,
    initiator: &PublicKey,
    ek: &[u8],
    transcript: &[u8; 32],
) -> Option<([u8; 32], Vec<u8>)> {
    let ek = EncapsKey::try_from_bytes(ek.try_into().ok()?).ok()?;
    let (k, ct) = ek.try_encaps().ok()?;
    let key = combine(&ecdh(eph, initiator), &k.into_bytes(), transcript);
    Some((key, ct.into_bytes().to_vec()))
}

fn pct(v: &[u64], per_mille: usize) -> u64 {
    v[(v.len() * per_mille / 1000).min(v.len() - 1)]
}

/// `--kem N`: N timed rounds of each ML-KEM-768 step, of the combiner, and of one whole hybrid
/// key agreement (both sides: two ECDH, keygen, encaps, decaps, two combines), one JSON line each.
pub fn bench(n: usize) {
    let mut t: [Vec<u64>; 5] = Default::default();
    let responder = SecretKey::from_slice(&[5; 32]).expect("valid scalar");
    let tr = [0x33; 32];
    for _ in 0..n.max(1) {
        let s = Instant::now();
        let (ek, dk) = ml_kem_768::KG::try_keygen().expect("rng");
        t[0].push(ns(s));
        let s = Instant::now();
        let (k, ct) = ek.try_encaps().expect("rng");
        t[1].push(ns(s));
        let s = Instant::now();
        let k2 = dk.try_decaps(&ct).expect("decaps");
        t[2].push(ns(s));
        assert_eq!(k, k2);
        let s = Instant::now();
        black_box(combine(&[0x44; 32], &k.into_bytes(), &tr));
        t[3].push(ns(s));
        let s = Instant::now();
        let i = Initiator::new(3);
        let (kr, ct) = respond(&responder, &i.eph.public_key(), &i.ek, &tr).expect("respond");
        let ki = i.finish(&responder.public_key(), &ct, &tr);
        t[4].push(ns(s));
        assert_eq!(ki, Some(kr));
    }
    for (name, v) in ["keygen", "encaps", "decaps", "combine", "hybrid_handshake"]
        .iter()
        .zip(t.iter_mut())
    {
        v.sort_unstable();
        println!(
            "{{\"scheme\":\"fips203/ML-KEM-768\",\"op\":\"{name}\",\"n\":{},\"min_ns\":{},\"p50_ns\":{},\"p95_ns\":{},\"p99_ns\":{},\"max_ns\":{},\"ek_bytes\":{},\"ct_bytes\":{}}}",
            v.len(), v[0], pct(v, 500), pct(v, 950), pct(v, 990), v[v.len() - 1],
            ml_kem_768::EK_LEN, ml_kem_768::CT_LEN
        );
    }
}

fn ns(s: Instant) -> u64 {
    u64::try_from(s.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (Initiator, SecretKey) {
        (Initiator::new(3), SecretKey::from_slice(&[5; 32]).unwrap())
    }

    #[test]
    fn both_sides_derive_the_same_key() {
        let (i, r) = keys();
        let tr = [9; 32];
        let (kr, ct) = respond(&r, &i.eph.public_key(), &i.ek, &tr).unwrap();
        assert_eq!(i.finish(&r.public_key(), &ct, &tr), Some(kr));
        assert_eq!(
            (i.ek.len(), ct.len()),
            (1_184, 1_088),
            "FIPS 203 Table 3, ML-KEM-768"
        );
    }

    /// Changing any input changes the key, so a downgrade or a substituted component fails the
    /// first MAC instead of yielding a classical-only session.
    #[test]
    fn every_component_and_the_transcript_bind_the_key() {
        let (i, r) = keys();
        let tr = [9; 32];
        let (kr, mut ct) = respond(&r, &i.eph.public_key(), &i.ek, &tr).unwrap();
        assert_ne!(
            i.finish(&r.public_key(), &ct, &[8; 32]),
            Some(kr),
            "transcript"
        );
        let other = SecretKey::from_slice(&[6; 32]).unwrap();
        assert_ne!(
            i.finish(&other.public_key(), &ct, &tr),
            Some(kr),
            "ECDH part"
        );
        ct[0] ^= 1; // ML-KEM implicit rejection: a different, unrelated secret
        assert_ne!(i.finish(&r.public_key(), &ct, &tr), Some(kr), "ML-KEM part");
        assert_eq!(
            i.finish(&r.public_key(), &ct[1..], &tr),
            None,
            "short ciphertext"
        );
        let classical_only = combine(&ecdh(&r, &i.eph.public_key()), &[0; 32], &tr);
        assert_ne!(classical_only, kr);
    }

    #[test]
    fn bench_runs() {
        bench(2);
    }
}
