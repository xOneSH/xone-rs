//! The signature pair of a profile and the verify side of its post-quantum half. The ECDSA half
//! is not here. Verification takes the 36-byte message and the kind, never sender bytes.

use crate::msg::{trailer_ok, Kind, Msg36};
use fn_dsa::{DomainContext, VerifyingKey as _, VerifyingKey1024, VerifyingKey512, HASH_ID_RAW};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature, PUB_KEY_SIZE, SIG_SIZE};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};

/// ML-DSA-65 sizes, FIPS 204 Table 2: the row of the PQ scheme table.
pub const MLDSA65_PUB_KEY_SIZE: usize = xone_primitives::pq_scheme::ML_DSA_65.public_key;
pub const MLDSA65_SIG_SIZE: usize = xone_primitives::pq_scheme::ML_DSA_65.signature;

/// Falcon-512 sizes: the row `0x0009` of the PQ scheme table (round 3, the 666-byte padded signature).
pub const FALCON512_PUB_KEY_SIZE: usize = xone_primitives::pq_scheme::FALCON_512.public_key;
pub const FALCON512_SIG_SIZE: usize = xone_primitives::pq_scheme::FALCON_512.signature;
/// First byte of a Falcon-512 profile signature (`0x20 | logn`). The profile changes
/// this byte to the pinned `fn-dsa` library's `0x30 | logn` before verifying.
pub(crate) const FALCON_SIG_HEADER: u8 = 0x29;
pub(crate) const FN_DSA_SIG_HEADER: u8 = 0x39;

/// Falcon-1024 sizes: the row `0x000a` of the PQ scheme table (round 3, the 1,280-byte padded signature).
pub const FALCON1024_PUB_KEY_SIZE: usize = xone_primitives::pq_scheme::FALCON_1024.public_key;
pub const FALCON1024_SIG_SIZE: usize = xone_primitives::pq_scheme::FALCON_1024.signature;
/// First byte of a Falcon-1024 signature of the profile (`0x20 | 10`); `fn-dsa` writes `0x30 | 10`.
pub(crate) const FALCON1024_SIG_HEADER: u8 = 0x2a;
pub(crate) const FN_DSA_SIG_HEADER_1024: u8 = 0x3a;

/// Verifies a 666-byte Falcon-512 profile signature using `fn-dsa =0.4.0` with context `ctx`.
/// The key representation and hash-to-point differ from the round-3 EVM verifier.
pub(crate) fn falcon_verify(pk: &[u8], m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if sig.len() != FALCON512_SIG_SIZE || sig[0] != FALCON_SIG_HEADER || ctx.len() > 255 {
        return false;
    }
    let Some(vk) = VerifyingKey512::decode(pk) else {
        return false;
    };
    let mut s = sig.to_vec();
    s[0] = FN_DSA_SIG_HEADER;
    vk.verify(&s, &DomainContext(ctx), &HASH_ID_RAW, m)
}

/// [`falcon_verify`] at degree 1,024: `sig` is 1,280 bytes with the profile header `0x2a`, `pk` is
/// 1,793 bytes. The same message, context and representative as Falcon-512.
pub(crate) fn falcon1024_verify(pk: &[u8], m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if sig.len() != FALCON1024_SIG_SIZE || sig[0] != FALCON1024_SIG_HEADER || ctx.len() > 255 {
        return false;
    }
    let Some(vk) = VerifyingKey1024::decode(pk) else {
        return false;
    };
    let mut s = sig.to_vec();
    s[0] = FN_DSA_SIG_HEADER_1024;
    vk.verify(&s, &DomainContext(ctx), &HASH_ID_RAW, m)
}

/// The 40-byte message the 160-bit leanXMSS signs for a 36-byte profile message: the 36 bytes, then four
/// zero bytes. The profile message keeps its layout (digest and trailer); only the scheme's input is wider.
pub fn msg40(m: &Msg36) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..36].copy_from_slice(m);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqPair {
    EcdsaLeanXmss,
    /// leanXMSS at 160 bits (leanEthereum/leanVM#1182): 40-byte key, 2,264-byte signature, a leaf range per key.
    EcdsaLeanXmss160,
    EcdsaMlDsa65,
    EcdsaFalcon512,
    EcdsaFalcon1024,
}

impl PqPair {
    /// `(public key bytes, signature bytes)` of the post-quantum half.
    pub const fn sizes(self) -> (usize, usize) {
        match self {
            PqPair::EcdsaLeanXmss => (PUB_KEY_SIZE, SIG_SIZE),
            PqPair::EcdsaLeanXmss160 => (lean_xmss_160::PUB_KEY_SIZE, lean_xmss_160::SIG_SIZE),
            PqPair::EcdsaMlDsa65 => (MLDSA65_PUB_KEY_SIZE, MLDSA65_SIG_SIZE),
            PqPair::EcdsaFalcon512 => (FALCON512_PUB_KEY_SIZE, FALCON512_SIG_SIZE),
            PqPair::EcdsaFalcon1024 => (FALCON1024_PUB_KEY_SIZE, FALCON1024_SIG_SIZE),
        }
    }

    /// A stateful scheme carries a leaf index that must equal the leaf rule.
    pub const fn stateful(self) -> bool {
        matches!(self, PqPair::EcdsaLeanXmss | PqPair::EcdsaLeanXmss160)
    }

    /// Verifies `sig` over `m` for `kind`. `None`: refused (a bad length, a trailer that is not
    /// `kind`'s, or a failed signature). `Some(carried)`: it verified; `carried` is the leaf of a
    /// stateful signature and `None` for ML-DSA-65 and Falcon-512. The caller compares the leaf with
    /// the rule. ML-DSA-65 is pure ML-DSA and Falcon-512 is `fn-dsa`, each with the kind's tag as the
    /// context string.
    pub fn verify(self, pk: &[u8], m: &Msg36, kind: Kind, sig: &[u8]) -> Option<Option<u32>> {
        if !trailer_ok(m, kind) {
            return None;
        }
        self.verify_raw(pk, m, kind.tag(), sig)
    }

    /// The signature check alone, with `ctx` as the ML-DSA context string: no trailer check. The
    /// proof of possession of [`crate::pop`] uses it with its own tag; a consensus caller uses
    /// [`PqPair::verify`].
    pub(crate) fn verify_raw(
        self,
        pk: &[u8],
        m: &Msg36,
        ctx: &[u8],
        sig: &[u8],
    ) -> Option<Option<u32>> {
        match self {
            PqPair::EcdsaLeanXmss => {
                let pk = LeanXmssPublicKey::from_bytes(pk.try_into().ok()?);
                let sig = LeanXmssSignature::from_bytes(sig.try_into().ok()?);
                lean_xmss::verify(&pk, m, &sig).then_some(Some(sig.leaf_index()))
            }
            PqPair::EcdsaLeanXmss160 => {
                let pk = lean_xmss_160::LeanXmssPublicKey::from_bytes(pk.try_into().ok()?);
                let sig = lean_xmss_160::LeanXmssSignature::from_bytes(sig.try_into().ok()?);
                lean_xmss_160::verify(&pk, &msg40(m), &sig).then_some(Some(sig.leaf_index()))
            }
            PqPair::EcdsaMlDsa65 => {
                let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(
                    &EncodedVerifyingKey::<MlDsa65>::try_from(pk).ok()?,
                );
                let sig = ml_dsa::Signature::<MlDsa65>::decode(
                    &EncodedSignature::<MlDsa65>::try_from(sig).ok()?,
                )?;
                vk.verify_with_context(m, ctx, &sig).then_some(None)
            }
            PqPair::EcdsaFalcon512 => falcon_verify(pk, m, ctx, sig).then_some(None),
            PqPair::EcdsaFalcon1024 => falcon1024_verify(pk, m, ctx, sig).then_some(None),
        }
    }
}
