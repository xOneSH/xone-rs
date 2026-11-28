//! Hybrid (classical + post-quantum) signatures behind the reserved ids (#1956, #1957, #1961).
//! Groundwork only: nothing here is active. [`verify_hybrid`] takes the activation rule as an
//! argument, and the only rule in this crate, [`never_active`], refuses every PQ id with
//! [`CryptoError::Reserved`]. No PQ implementation ships: a [`PqVerifier`] is supplied by the
//! caller (a lab build today, a reviewed crate after the hard fork of #1961). No consensus, wire
//! or storage byte of XDC, Apothem or Ethereum changes.
//!
//! Rule: a hybrid signature verifies only when both parts verify (AND), so it is never weaker than
//! the classical signature alone. The PQ part binds the [`Domain`] tag as its context string
//! (FIPS 204 `ctx`, at most 255 bytes).
//!
//! Encoding (`docs/pq/hybrid.md`), all integers big-endian:
//! `0x01 | classical id u16 | classical len u16 | classical | pq id u16 | pq len u32 | pq`.
//! Lengths must be the exact FIPS sizes of the id ([`pq_sizes`]); no trailing byte is accepted.

use alloy_primitives::{Bytes, B256};

use crate::crypto::{AlgorithmId, CryptoError, Domain, PublicKey, Signature, Verifier};

/// Version byte of the hybrid encoding.
pub const HYBRID_VERSION: u8 = 1;
/// Version, two ids and two lengths.
pub const HYBRID_FRAMING: usize = 1 + 2 + 2 + 2 + 4;
/// The secp256k1 `r || s || v` signature.
pub const CLASSICAL_SIG: usize = 65;

/// Public key and signature sizes of a reserved PQ signature scheme, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqSizes {
    pub public_key: usize,
    pub signature: usize,
}

/// The sizes of reserved signature id `id`: FIPS 204 Table 2 (ML-DSA), FIPS 205 Table 2
/// (SLH-DSA). `None` for ML-KEM-768 (`0x0005`, key establishment, never a signature) and for any
/// id outside [`AlgorithmId::RESERVED_PQ`].
pub fn pq_sizes(id: u16) -> Option<PqSizes> {
    let (public_key, signature) = match id {
        0x0002 => (1_952, 3_309),
        0x0003 => (2_592, 4_627),
        0x0004 => (32, 7_856),
        _ => return None,
    };
    Some(PqSizes {
        public_key,
        signature,
    })
}

/// Bytes of one encoded hybrid signature with PQ id `id`.
pub fn hybrid_signature_len(id: u16) -> Option<usize> {
    pq_sizes(id).map(|s| HYBRID_FRAMING + CLASSICAL_SIG + s.signature)
}

/// The activation rule of this build: no PQ id is active (until the hard fork of #1961).
pub fn never_active(_id: u16) -> bool {
    false
}

/// A PQ signature verifier for one reserved id, supplied by the caller.
pub trait PqVerifier {
    fn algorithm(&self) -> u16;
    /// Check `sig` over `digest` with context `ctx` against the encoded public key `key`.
    fn verify(&self, ctx: &[u8], digest: &B256, key: &[u8], sig: &[u8]) -> Result<(), CryptoError>;
}

/// A classical key (as today: the 20-byte address) with the PQ key registered beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridKey {
    pub classical: PublicKey,
    pub pq_algorithm: u16,
    pub pq: Bytes,
}

/// A classical signature and a PQ signature over the same digest.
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
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HYBRID_FRAMING + self.classical.bytes.len() + self.pq.len());
        out.push(HYBRID_VERSION);
        out.extend_from_slice(&self.classical.algorithm.id().to_be_bytes());
        out.extend_from_slice(
            &u16::try_from(self.classical.bytes.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.classical.bytes);
        out.extend_from_slice(&self.pq_algorithm.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(self.pq.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.pq);
        out
    }

    /// Strict decode: the version, an active classical id with its exact size, a reserved PQ
    /// signature id with its exact FIPS size, and nothing after it.
    pub fn decode(b: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader(b);
        if r.take(1)? != [HYBRID_VERSION] {
            return Err(bad("unknown version"));
        }
        let classical_id = AlgorithmId::from_id(r.u16()?)?;
        if usize::from(r.u16()?) != CLASSICAL_SIG {
            return Err(bad("classical signature length"));
        }
        let classical = Bytes::copy_from_slice(r.take(CLASSICAL_SIG)?);
        let pq_algorithm = r.u16()?;
        let sizes = pq_sizes(pq_algorithm).ok_or(bad("not a reserved PQ signature id"))?;
        let len = usize::try_from(r.u32()?).map_err(|_| bad("pq length"))?;
        if len != sizes.signature {
            return Err(bad("pq signature length"));
        }
        let pq = Bytes::copy_from_slice(r.take(len)?);
        if !r.0.is_empty() {
            return Err(bad("trailing bytes"));
        }
        Ok(Self {
            classical: Signature {
                algorithm: classical_id,
                bytes: classical,
            },
            pq_algorithm,
            pq,
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CryptoError> {
        if self.0.len() < n {
            return Err(bad("truncated"));
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }
    fn u16(&mut self) -> Result<u16, CryptoError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, CryptoError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// Verifies `sig` against `key`: refused unless `active(pq id)`; then the classical part with
/// `classical`, then the PQ part with `pq` and the domain tag as its context. Both must pass.
pub fn verify_hybrid(
    classical: &dyn Verifier,
    pq: &dyn PqVerifier,
    active: &dyn Fn(u16) -> bool,
    domain: Domain,
    digest: &B256,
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
    classical.verify(domain, digest, &key.classical, &sig.classical)?;
    pq.verify(domain.tag().as_bytes(), digest, &key.pq, &sig.pq)
}
