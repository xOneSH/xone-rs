// SPDX-License-Identifier: LGPL-3.0-or-later
// Derived from XinFinOrg/XDPoSChain (LGPL-3.0-or-later); see ../NOTICE. A separately licensed component, not under the xOneRS AGPL/commercial terms.
//! 0x1e: linkable ring signature verification, XDPoSChain `core/vm/privacy/ringct.go`
//! (`Deserialize`, `Verify`, `computeSignatureSize`) and `core/vm/contracts.go`
//! (`ringSignatureVerifier.Run`).
//!
//! Layout: `numRing` (u64 BE), `size` (u64 BE), message (32), `C` (32), `S[numRing][size]`
//! (32 each), the ring keys `[numRing][size]` (33-byte compressed), then `numRing` key images
//! (33-byte compressed).

use alloy_primitives::keccak256;
use k256::ProjectivePoint;
use num_bigint::BigUint;

use super::curve::{k256_affine, k256_point, k256_scalar, pad_big, Curve};

/// The precompile body: `Ok` exactly where XDPoSChain's `Run` returns no error.
pub(crate) fn run(input: &[u8]) -> Result<(), &'static str> {
    let c = Curve::new();
    // Run deserializes (which verifies once) and verifies again; both are pure, one suffices.
    let sig = deserialize(&c, input).ok_or("fail to deserialize proof")?;
    if verify(&c, &sig) {
        Ok(())
    } else {
        Err("fail to verify ring signature")
    }
}

struct RingSig {
    num_ring: usize,
    size: usize,
    m: [u8; 32],
    c: BigUint,
    /// `[num_ring][size]`
    s: Vec<Vec<BigUint>>,
    /// `[num_ring][size]`
    ring: Vec<Vec<ProjectivePoint>>,
    images: Vec<ProjectivePoint>,
}

/// `computeSignatureSize` for sizes that do not overflow. Go's version computes in `int` and
/// returns -1 when one count is zero and the other not; a wrapped product that happens to equal
/// the input length makes Go index past the end and panic, which is an error here.
fn signature_size(num_ring: u64, size: u64) -> Option<usize> {
    if (num_ring == 0) != (size == 0) {
        return None;
    }
    let nr = usize::try_from(num_ring).ok()?;
    let rs = usize::try_from(size).ok()?;
    let cells = nr.checked_mul(rs)?;
    80usize
        .checked_add(cells.checked_mul(65)?)?
        .checked_add(nr.checked_mul(33)?)
}

fn deserialize(c: &Curve, r: &[u8]) -> Option<RingSig> {
    if r.len() < 16 {
        return None;
    }
    let num_ring = u64::from_be_bytes(r.get(0..8)?.try_into().ok()?);
    let size = u64::from_be_bytes(r.get(8..16)?.try_into().ok()?);
    if signature_size(num_ring, size)? != r.len() {
        return None;
    }
    let nr = usize::try_from(num_ring).ok()?;
    let rs = usize::try_from(size).ok()?;
    let mut off = 16;
    let mut take = |n: usize| -> Option<&[u8]> {
        let s = r.get(off..off + n)?;
        off += n;
        Some(s)
    };
    let m: [u8; 32] = take(32)?.try_into().ok()?;
    let cv = BigUint::from_bytes_be(take(32)?);
    let mut s = Vec::with_capacity(nr);
    for _ in 0..nr {
        let mut row = Vec::with_capacity(rs);
        for _ in 0..rs {
            row.push(BigUint::from_bytes_be(take(32)?));
        }
        s.push(row);
    }
    // DeserializeCompressed never returns nil here; Verify then rejects any key that is not a
    // canonical point on the curve (IsOnCurve), which is what `k256_point` refuses.
    let point = |b: &[u8]| c.decompress(b).and_then(|p| k256_point(&p));
    let mut ring = Vec::with_capacity(nr);
    for _ in 0..nr {
        let mut row = Vec::with_capacity(rs);
        for _ in 0..rs {
            row.push(point(take(33)?)?);
        }
        ring.push(row);
    }
    let mut images = Vec::with_capacity(nr);
    for _ in 0..nr {
        images.push(point(take(33)?)?);
    }
    let sig = RingSig {
        num_ring: nr,
        size: rs,
        m,
        c: cv,
        s,
        ring,
        images,
    };
    // Deserialize itself fails on an invalid signature.
    if !verify(c, &sig) {
        return None;
    }
    Some(sig)
}

/// geth `HashPoint`: `keccak256(x || y) * G`. libsecp256k1 returns nil for a zero or `>= N`
/// hash, which Go then dereferences (a panic); that is a failure here.
fn hash_point(p: &ProjectivePoint) -> Option<ProjectivePoint> {
    let a = k256_affine(p);
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&pad_big(&a.x));
    buf.extend_from_slice(&pad_big(&a.y));
    let h = BigUint::from_bytes_be(keccak256(&buf).as_slice());
    Some(ProjectivePoint::GENERATOR * k256_scalar(&h)?)
}

fn verify(c: &Curve, sig: &RingSig) -> bool {
    verify_inner(c, sig).unwrap_or(false)
}

fn verify_inner(c: &Curve, sig: &RingSig) -> Option<bool> {
    let valid = |v: &BigUint| *v < c.n;
    let mut cj = sig.c.clone();
    for j in 0..sig.size {
        let mut l = Vec::with_capacity(32 + 128 * sig.num_ring);
        l.extend_from_slice(&sig.m);
        for i in 0..sig.num_ring {
            let s = sig.s.get(i)?.get(j)?;
            if !valid(s) || !valid(&cj) {
                return Some(false);
            }
            let key = sig.ring.get(i)?.get(j)?;
            let image = sig.images.get(i)?;
            // L = s*G + c*P (libsecp256k1 refuses a zero scalar: Go returns false).
            let cs = k256_scalar(&cj)?;
            let ss = k256_scalar(s)?;
            let lp = k256_affine(&(ProjectivePoint::GENERATOR * ss + *key * cs));
            l.extend_from_slice(&pad_big(&lp.x));
            l.extend_from_slice(&pad_big(&lp.y));
            // R = s*H_p(P) + c*I; H_p's coordinates must also be below N.
            let h = hash_point(key)?;
            let ha = k256_affine(&h);
            if !valid(&ha.x) || !valid(&ha.y) {
                return Some(false);
            }
            let rp = k256_affine(&(h * ss + *image * cs));
            l.extend_from_slice(&pad_big(&rp.x));
            l.extend_from_slice(&pad_big(&rp.y));
        }
        cj = BigUint::from_bytes_be(keccak256(&l).as_slice());
    }
    Some(sig.c == cj)
}
