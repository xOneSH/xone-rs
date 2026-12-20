//! ML-KEM-768 helpers shared by `mlkem_vectors.rs` (Wycheproof) and `acvp_mlkem.rs` (ACVP, private
//! tree): the same checks run on both engines.
//!
//! `fips203` 0.5.0 is the lab's ML-KEM. The shipping TLS path uses aws-lc-rs's ML-KEM through
//! rustls, so every check that has an aws-lc-rs form also runs there (`aws_lc_rs::kem`).

#![allow(dead_code)]

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use fips203::ml_kem_768;
use fips203::ml_kem_768::{CipherText, DecapsKey, EncapsKey, CT_LEN, DK_LEN, EK_LEN};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};

pub fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s).expect("hex")
}

/// What an engine did with a decapsulation key and a ciphertext.
#[derive(Debug, PartialEq, Eq)]
pub enum Dec {
    /// The key or the ciphertext was refused.
    Refused,
    /// The shared secret (an implicit-rejection secret is a value like any other).
    Key(Vec<u8>),
}

/// `fips203`: keyGen from `d || z`.
pub fn keygen(seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let seed: [u8; 64] = seed.try_into().ok()?;
    let d: [u8; 32] = seed[..32].try_into().ok()?;
    let z: [u8; 32] = seed[32..].try_into().ok()?;
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
    Some((ek.into_bytes().to_vec(), dk.into_bytes().to_vec()))
}

/// `fips203`: whether `ek` is accepted (length and the FIPS 203 section 7.2 modulus check).
pub fn ek_accepted(ek: &[u8]) -> bool {
    <[u8; EK_LEN]>::try_from(ek)
        .ok()
        .is_some_and(|b| EncapsKey::try_from_bytes(b).is_ok())
}

/// `fips203`: whether `dk` is accepted (length and the FIPS 203 section 7.3 hash check of `ek`).
pub fn dk_accepted(dk: &[u8]) -> bool {
    <[u8; DK_LEN]>::try_from(dk)
        .ok()
        .is_some_and(|b| DecapsKey::try_from_bytes(b).is_ok())
}

/// `fips203`: encapsulation of the fixed message `m` to `ek`, as `(c, K)`; `None` when `ek` is refused.
pub fn encaps(ek: &[u8], m: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let ek = EncapsKey::try_from_bytes(<[u8; EK_LEN]>::try_from(ek).ok()?).ok()?;
    let (k, c) = ek.encaps_from_seed(&m.try_into().ok()?);
    Some((c.into_bytes().to_vec(), k.into_bytes().to_vec()))
}

/// `fips203`: decapsulation through the checked parse of both inputs.
pub fn decaps(dk: &[u8], c: &[u8]) -> Dec {
    let parsed = <[u8; DK_LEN]>::try_from(dk)
        .ok()
        .and_then(|b| DecapsKey::try_from_bytes(b).ok())
        .zip(
            <[u8; CT_LEN]>::try_from(c)
                .ok()
                .and_then(|b| CipherText::try_from_bytes(b).ok()),
        );
    match parsed.map(|(dk, c)| dk.try_decaps(&c)) {
        Some(Ok(k)) => Dec::Key(k.into_bytes().to_vec()),
        _ => Dec::Refused,
    }
}

/// aws-lc-rs: decapsulation. Its key import checks only the size, so a corrupted `dk` is refused
/// at `decapsulate` or not at all; `None` in the second place means the import itself refused.
pub fn aws_decaps(dk: &[u8], c: &[u8]) -> Dec {
    let Ok(key) = DecapsulationKey::new(&ML_KEM_768, dk) else {
        return Dec::Refused;
    };
    match key.decapsulate(Ciphertext::from(c)) {
        Ok(k) => Dec::Key(k.as_ref().to_vec()),
        Err(_) => Dec::Refused,
    }
}

/// aws-lc-rs: whether `ek` is usable: `EncapsulationKey::new` and then an encapsulation. The check
/// that refuses a coefficient at or above q may sit in either.
pub fn aws_ek_accepted(ek: &[u8]) -> bool {
    EncapsulationKey::new(&ML_KEM_768, ek).is_ok_and(|k| k.encapsulate().is_ok())
}

/// aws-lc-rs encapsulates to `ek` with its own randomness; `fips203` decapsulates with `dk`.
/// Returns whether both get the same secret.
pub fn aws_encaps_then_fips_decaps(ek: &[u8], dk: &[u8]) -> bool {
    let Ok(key) = EncapsulationKey::new(&ML_KEM_768, ek) else {
        return false;
    };
    let Ok((c, k)) = key.encapsulate() else {
        return false;
    };
    decaps(dk, c.as_ref()) == Dec::Key(k.as_ref().to_vec())
}

/// aws-lc-rs: the encapsulation key of a decapsulation key it generates, then `fips203` decaps.
pub fn aws_generated_pair_agrees() -> bool {
    let Ok(dk) = DecapsulationKey::generate(&ML_KEM_768) else {
        return false;
    };
    let (Ok(ek), Ok(dkb)) = (dk.encapsulation_key(), dk.key_bytes()) else {
        return false;
    };
    let Ok(ekb) = ek.key_bytes() else {
        return false;
    };
    aws_encaps_then_fips_decaps(ekb.as_ref(), dkb.as_ref())
}
