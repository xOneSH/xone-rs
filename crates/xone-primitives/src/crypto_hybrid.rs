//! Hybrid (classical + post-quantum) signatures behind the reserved ids.
//! Groundwork only: nothing here is active. [`verify_hybrid`] takes the activation rule as an
//! argument, and the only rule in this crate, [`never_active`], refuses every PQ id with
//! [`CryptoError::Reserved`]. No PQ implementation ships: a [`PqVerifier`] is supplied by the
//! caller (a lab build today, a reviewed crate after the PQ hard fork). No consensus, wire
//! or storage byte of XDC, Apothem or Ethereum changes.
//!
//! Rule: a hybrid signature verifies only when both parts verify (AND), so it is never weaker than
//! the classical signature alone. The PQ part signs [`hybrid_message`] with an empty FIPS 204
//! `ctx` (as EIP-8355 `VERIFY_MLDSA*` does), so the hybrid label, both algorithm ids and the
//! [`Domain`] tag are inside the signed bytes. The secp256k1 part signs `keccak256` of the same
//! bytes, so a cut-out part of either kind is no signature over the bare message or its digest.
//!
//! Encoding (`docs/pq/hybrid.md`): the 65-byte classical `r || s || v`, then the PQ signature,
//! with no framing byte. The PQ id is not on the wire: the caller knows it from context (the
//! transaction `pq_alg` field, the registry entry or the fork row), as with RFC 10073 composite
//! signatures. The PQ part has the exact FIPS size of that id ([`pq_sizes`]); no trailing byte
//! is accepted.

use alloy_primitives::{keccak256, Bytes};

use crate::crypto::{AlgorithmId, CryptoError, Domain, PublicKey, Signature, Verifier};
use crate::seal::is_low_s;

/// The secp256k1 `r || s || v` signature.
pub const CLASSICAL_SIG: usize = 65;

/// Public key and signature sizes of a reserved PQ signature scheme, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqSizes {
    pub public_key: usize,
    pub signature: usize,
}

/// The sizes of reserved signature id `id`, read from [`crate::pq_scheme::SCHEMES`]: FIPS 204
/// Table 2 (ML-DSA), FIPS 205 Table 2 (SLH-DSA-SHA2-128s), NIST round 3 Falcon-512, and the leanXMSS `SIG_SIZE` / `PUB_KEY_SIZE` asserts at leanVM
/// `351f7ae4` (see `docs/pq/algorithm-ids.md`). `None` for ML-KEM-768 (`0x0005`, key
/// establishment, never a signature) and for any id outside [`AlgorithmId::RESERVED_PQ`].
///
/// Id `0x0006` is the older leanXMSS profile (32-byte key, 2,404-byte signature, two layers of
/// height 16). It is not the 144-bit one-tree profile (36-byte key, 1,894-byte signature, leanVM
/// `c61a17c4`), which has no row here. Existing devnet code reads these rows, so they stay
/// as they are.
pub fn pq_sizes(id: u16) -> Option<PqSizes> {
    crate::pq_scheme::scheme(id).map(|s| PqSizes {
        public_key: s.public_key,
        signature: s.signature,
    })
}

/// Bytes of one encoded hybrid signature with PQ id `id`.
pub fn hybrid_signature_len(id: u16) -> Option<usize> {
    pq_sizes(id).map(|s| CLASSICAL_SIG + s.signature)
}

/// The activation rule of this build: no PQ id is active (until the PQ hard fork).
pub fn never_active(_id: u16) -> bool {
    false
}

/// Label of the bytes the PQ part signs.
pub const HYBRID_LABEL: &[u8] = b"xone-hybrid-v1";

/// `M'`, the bytes both parts sign (secp256k1 signs `keccak256(M')`): `HYBRID_LABEL || classical id u16 BE || pq id u16 BE ||
/// len(tag) u8 || tag || msg`. The PQ part is pure ML-DSA over `M'` with an empty `ctx`, so a
/// verifier that checks `msg` alone, or `M'` for another domain or id pair, refuses either part.
pub fn hybrid_message(domain: Domain, classical_id: u16, pq_id: u16, msg: &[u8]) -> Vec<u8> {
    let tag = domain.tag().as_bytes();
    let mut m = Vec::with_capacity(HYBRID_LABEL.len() + 5 + tag.len() + msg.len());
    m.extend_from_slice(HYBRID_LABEL);
    m.extend_from_slice(&classical_id.to_be_bytes());
    m.extend_from_slice(&pq_id.to_be_bytes());
    m.push(u8::try_from(tag.len()).unwrap_or(u8::MAX));
    m.extend_from_slice(tag);
    m.extend_from_slice(msg);
    m
}

/// A PQ signature verifier for one reserved id, supplied by the caller.
pub trait PqVerifier {
    fn algorithm(&self) -> u16;
    /// Check `sig` over the full message `msg` (pure ML-DSA, FIPS 204 Algorithm 3) with context
    /// `ctx` against the encoded public key `key`. `msg` is the preimage, never a digest of it.
    fn verify(&self, ctx: &[u8], msg: &[u8], key: &[u8], sig: &[u8]) -> Result<(), CryptoError>;
}

/// A classical key (as today: the 20-byte address) with the PQ key registered beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridKey {
    pub classical: PublicKey,
    pub pq_algorithm: u16,
    pub pq: Bytes,
}

/// A classical signature over `keccak256(M')` and a PQ signature over `M'` ([`hybrid_message`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    pub classical: Signature,
    pub pq_algorithm: u16,
    pub pq: Bytes,
}

fn bad(why: &'static str) -> CryptoError {
    CryptoError::HybridEncoding(why)
}

impl HybridSignature {
    /// `r || s || v` then the PQ signature. Refuses a classical part that is not
    /// [`CLASSICAL_SIG`] bytes and a PQ part that is not the FIPS size of the id.
    pub fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        if self.classical.bytes.len() != CLASSICAL_SIG {
            return Err(bad("classical signature length"));
        }
        let sizes = pq_sizes(self.pq_algorithm).ok_or(bad("not a reserved PQ signature id"))?;
        if self.pq.len() != sizes.signature {
            return Err(bad("pq signature length"));
        }
        Ok([self.classical.bytes.as_ref(), self.pq.as_ref()].concat())
    }

    /// Strict decode for the PQ signature id `pq_algorithm`: exactly [`CLASSICAL_SIG`] bytes of
    /// secp256k1, then exactly the FIPS size of the id, and nothing after it.
    pub fn decode(pq_algorithm: u16, b: &[u8]) -> Result<Self, CryptoError> {
        let sizes = pq_sizes(pq_algorithm).ok_or(bad("not a reserved PQ signature id"))?;
        if b.len() != CLASSICAL_SIG + sizes.signature {
            return Err(bad("hybrid signature length"));
        }
        let (classical, pq) = b.split_at(CLASSICAL_SIG);
        Ok(Self {
            classical: Signature {
                algorithm: AlgorithmId::Secp256k1Keccak,
                bytes: Bytes::copy_from_slice(classical),
            },
            pq_algorithm,
            pq: Bytes::copy_from_slice(pq),
        })
    }
}

/// Verifies `sig` against `key`: refused unless `active(pq id)`; then a secp256k1 classical part
/// must be low-S with `v` in {0, 1} ([`is_low_s`], [`CryptoError::NotLowS`]); then the classical
/// part recovered with `classical` and compared with the registered address, then the PQ part with
/// `pq` over [`hybrid_message`] and an empty context. Both must pass. `msg` is the preimage: the
/// classical part checks `keccak256(M')`, the PQ part checks `M'` itself, with `M'` =
/// [`hybrid_message`] (`hybrid.md`, decision A and the separability rule).
pub fn verify_hybrid(
    classical: &dyn Verifier,
    pq: &dyn PqVerifier,
    active: &dyn Fn(u16) -> bool,
    domain: Domain,
    msg: &[u8],
    key: &HybridKey,
    sig: &HybridSignature,
) -> Result<(), CryptoError> {
    let id = sig.pq_algorithm;
    let sizes = pq_sizes(id).ok_or(bad("not a reserved PQ signature id"))?;
    if !active(id) {
        return Err(CryptoError::Reserved(id));
    }
    if key.pq_algorithm != id || pq.algorithm() != id {
        return Err(bad("pq algorithm of key, signature and verifier differ"));
    }
    if key.pq.len() != sizes.public_key {
        return Err(bad("pq public key length"));
    }
    if sig.pq.len() != sizes.signature {
        return Err(bad("pq signature length"));
    }
    // `pq-tx-type.md` section 2: the secp256k1 part is low-S with `v` in {0, 1}, as type 2.
    // `ecrecover` alone also accepts the `(r, N - s, v ^ 1)` twin.
    if sig.classical.algorithm == AlgorithmId::Secp256k1Keccak && !is_low_s(&sig.classical.bytes) {
        return Err(CryptoError::NotLowS);
    }
    if key.classical.algorithm != classical.algorithm() {
        return Err(CryptoError::WrongAlgorithm {
            expected: classical.algorithm(),
            got: key.classical.algorithm,
        });
    }
    // The classical key is the 20-byte address; a key of any other length matches nothing.
    let framed = hybrid_message(domain, sig.classical.algorithm.id(), id, msg);
    let got = classical.recover(domain, &keccak256(&framed), &sig.classical)?;
    if got.as_slice() != key.classical.bytes.as_ref() {
        return Err(CryptoError::Mismatch);
    }
    pq.verify(&[], &framed, &key.pq, &sig.pq)
}
