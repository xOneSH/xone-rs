//! Lab: the three message rules of the digest category decision record (`docs/pq/hybrid.md`,
//! "Digest category decision record"). **Owner decision; not chosen.** This module builds each
//! option so the lab can check it against outside vectors; it does not pick one, and no shipping
//! crate uses it (`tests/no_ship.rs`).
//!
//! - A: pure ML-DSA over the full preimage (FIPS 204 Algorithm 2), `M' = 0 || len(ctx) || ctx || preimage`.
//! - B: HashML-DSA (FIPS 204 Algorithm 4) with SHA-512 or SHAKE256 at 64 bytes,
//!   `M' = 1 || len(ctx) || ctx || OID || PH(preimage)`.
//! - C: today's shape, pure ML-DSA over the 32-byte Keccak-256 digest, `M' = 0 || len(ctx) || ctx || keccak256(preimage)`.
//!
//! Signing and verification go through `ml-dsa =0.1.2` `sign_internal` / `verify_internal`
//! (FIPS 204 Algorithms 7 and 8) on the `M'` built here, so the `M'` rule is this file's own code.
//! `tests/digest_options.rs` checks it against `fips204 =0.5.0`, the ACVP pure, pre-hash and
//! external-mu samples, and the EIP-8355 lab precompile.

use alloy_primitives::keccak256;
use ml_dsa::{ExpandedSigningKey, MlDsaParams, Signature, VerifyingKey};
use sha2::{Digest, Sha512};
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// The pre-hash of option B. Both give a 512-bit digest, 2*lambda for ML-DSA-87 (FIPS 204 5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreHash {
    Sha512,
    Shake256x64,
}

impl PreHash {
    /// DER-encoded hash OID (FIPS 204 Algorithm 4; 2.16.840.1.101.3.4.2.3 and .12).
    pub fn oid(self) -> [u8; 11] {
        let last = match self {
            Self::Sha512 => 0x03,
            Self::Shake256x64 => 0x0c,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    }

    pub fn digest(self, m: &[u8]) -> [u8; 64] {
        match self {
            Self::Sha512 => Sha512::digest(m).into(),
            Self::Shake256x64 => shake256_64(&[m]),
        }
    }
}

/// One message rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestOption {
    /// Pure ML-DSA over the preimage.
    A,
    /// HashML-DSA with the given pre-hash.
    B(PreHash),
    /// Pure ML-DSA over `keccak256(preimage)` (what `PqVerifier::verify` signed before decision A).
    C,
}

pub const ALL: [DigestOption; 4] = [
    DigestOption::A,
    DigestOption::B(PreHash::Sha512),
    DigestOption::B(PreHash::Shake256x64),
    DigestOption::C,
];

/// FIPS 204 refuses a context longer than 255 bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct ContextTooLong;

impl DigestOption {
    /// The message a pure-ML-DSA verifier (EIP-8355) would be handed, or `None` for B, which a
    /// pure verifier cannot check (its `M'` starts with 1, not 0).
    pub fn pure_message(self, preimage: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::A => Some(preimage.to_vec()),
            Self::B(_) => None,
            Self::C => Some(keccak256(preimage).to_vec()),
        }
    }

    /// The `M'` of FIPS 204 Algorithm 2 line 10 (A, C) or Algorithm 4 line 23 (B).
    pub fn message_prime(self, ctx: &[u8], preimage: &[u8]) -> Result<Vec<u8>, ContextTooLong> {
        let len = u8::try_from(ctx.len()).map_err(|_| ContextTooLong)?;
        let (sep, body) = match self {
            Self::A => (0u8, preimage.to_vec()),
            Self::B(ph) => (1u8, [&ph.oid()[..], &ph.digest(preimage)].concat()),
            Self::C => (0u8, keccak256(preimage).to_vec()),
        };
        Ok([&[sep, len][..], ctx, &body].concat())
    }

    /// Bytes of `M'` after the context: what the signature commits to besides the key and the context.
    pub fn committed_len(self, preimage_len: usize) -> usize {
        match self {
            Self::A => preimage_len,
            Self::B(_) => 11 + 64,
            Self::C => 32,
        }
    }
}

/// `mu = SHAKE256(SHAKE256(pk, 64) || M', 64)` (FIPS 204 Algorithm 7 line 6 with line 6 of
/// Algorithm 6 for `tr`). This is the value an external-mu signer (ACVP `externalMu`) is handed.
pub fn mu(pk: &[u8], m_prime: &[u8]) -> [u8; 64] {
    let tr = shake256_64(&[pk]);
    shake256_64(&[&tr, m_prime])
}

fn shake256_64(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = sha3::Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 64];
    h.finalize_xof().read(&mut out);
    out
}

/// Sign `preimage` under `opt` with randomness `rnd` (all zero is the deterministic variant).
pub fn sign<P: MlDsaParams>(
    sk: &ExpandedSigningKey<P>,
    opt: DigestOption,
    ctx: &[u8],
    preimage: &[u8],
    rnd: &[u8; 32],
) -> Result<Signature<P>, ContextTooLong> {
    let m = opt.message_prime(ctx, preimage)?;
    Ok(sk.sign_internal(&[&m], &(*rnd).into()))
}

/// Verify a signature over `preimage` under `opt`. A context over 255 bytes is `false`.
pub fn verify<P: MlDsaParams>(
    vk: &VerifyingKey<P>,
    opt: DigestOption,
    ctx: &[u8],
    preimage: &[u8],
    sig: &Signature<P>,
) -> bool {
    opt.message_prime(ctx, preimage)
        .is_ok_and(|m| vk.verify_internal(&m, sig))
}

/// EIP-8355 verify gas, `BASE + 6 * ceil(len(msg) / 32)` (arithmetic; `precompile.rs` has the same
/// formula on the assembled input). `None` for B: no pure-ML-DSA address can check it.
pub fn eip8355_gas(base: u64, opt: DigestOption, preimage_len: usize) -> Option<u64> {
    let msg = match opt {
        DigestOption::A => preimage_len,
        DigestOption::B(_) => return None,
        DigestOption::C => 32,
    } as u64;
    Some(base + 6 * msg.div_ceil(32))
}

/// Gas of the `KECCAK256` opcode over `len` bytes, `30 + 6 * words` (Yellow Paper G_keccak256),
/// the in-EVM cost of making option C's digest from a preimage held in memory (arithmetic).
pub fn keccak_opcode_gas(len: usize) -> u64 {
    30 + 6 * (len as u64).div_ceil(32)
}
