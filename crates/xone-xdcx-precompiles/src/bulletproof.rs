// SPDX-License-Identifier: LGPL-3.0-or-later
// Derived from XinFinOrg/XDPoSChain (LGPL-3.0-or-later); see ../NOTICE. A separately licensed component, not under the xOneRS AGPL/commercial terms.
//! 0x28: aggregated range proof (bulletproof) verification, XDPoSChain
//! `core/vm/privacy/bulletproof.go` (`MultiRangeProof.Deserialize`, `MRPVerify`,
//! `InnerProductVerifyFast`, `genECPrimeGroupKey`) and `core/vm/contracts.go`
//! (`bulletproofVerifier.Run`).
//!
//! Every quirk of the Go code is kept: points are decompressed without an on-curve check and
//! keep their raw coordinates, `ECPoint.Equal` compares only x, the commitment count is not
//! restricted to a power of two, bytes after the proof are ignored, and the prefix byte of a
//! compressed point only contributes its parity. Where XDPoSChain panics (an input that ends
//! inside the trailing challenges, a commitment count of zero, a count whose `33 * n` wraps, a
//! challenge or `y^i` that is zero mod N), the node would crash; here the call fails.

use alloy_primitives::keccak256;
use num_bigint::BigUint;

use super::curve::{pad_big, Curve, Pt};

const BITS_PER_VALUE: usize = 64;

pub(crate) fn run(input: &[u8]) -> Result<(), &'static str> {
    let c = Curve::new();
    let mrp = deserialize(&c, input).ok_or("failed to deserialize bulletproofs")?;
    match verify(&c, &mrp) {
        Some(true) => Ok(()),
        _ => Err("failed to verify bulletproof"),
    }
}

struct Ipp {
    l: Vec<Pt>,
    r: Vec<Pt>,
    a: BigUint,
    b: BigUint,
    challenges: Vec<BigUint>,
}

struct Mrp {
    comms: Vec<Pt>,
    a: Pt,
    s: Pt,
    t1: Pt,
    t2: Pt,
    tau: BigUint,
    th: BigUint,
    mu: BigUint,
    ipp: Ipp,
    cy: BigUint,
    cz: BigUint,
    cx: BigUint,
}

/// `deserializePointArray`: `count == 0` reads a u32 BE count first.
fn points(c: &Curve, input: &[u8], count: u32) -> Option<(Vec<Pt>, usize)> {
    if input.len() <= 4 {
        return None;
    }
    let (mut off, n) = if count == 0 {
        (
            4usize,
            u32::from_be_bytes(input.get(0..4)?.try_into().ok()?),
        )
    } else {
        (0usize, count)
    };
    let n = usize::try_from(n).ok()?;
    if input.len() < off.checked_add(n.checked_mul(33)?)? {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(c.decompress(input.get(off..off + 33)?)?);
        off += 33;
    }
    Some((out, off))
}

fn scalar(b: &[u8], off: usize) -> Option<BigUint> {
    Some(BigUint::from_bytes_be(b.get(off..off + 32)?))
}

/// `InnerProdArg.Deserialize`. XDPoSChain ignores its error, but every path that follows a
/// failed IPP decode either fails verification or panics (empty challenges), so it fails here.
fn ipp(c: &Curve, proof: &[u8], num_challenges: usize) -> Option<Ipp> {
    if proof.len() <= 12 {
        return None;
    }
    let k = u32::try_from(num_challenges.checked_sub(1)?).ok()?;
    let (l, ol) = points(c, proof, k)?;
    let (r, or) = points(c, proof.get(ol..)?, k)?;
    let mut off = ol + or;
    if proof.len() <= off + 64 + 4 {
        return None;
    }
    let a = scalar(proof, off)?;
    let b = scalar(proof, off + 32)?;
    off += 64;
    if proof.len() <= off + 32 * num_challenges {
        return None;
    }
    let mut challenges = Vec::with_capacity(num_challenges);
    for _ in 0..num_challenges {
        challenges.push(scalar(proof, off)?);
        off += 32;
    }
    Some(Ipp {
        l,
        r,
        a,
        b,
        challenges,
    })
}

fn deserialize(c: &Curve, proof: &[u8]) -> Option<Mrp> {
    let (comms, mut off) = points(c, proof, 0)?;
    if proof.len() <= off + 4 + 4 * 33 + 6 * 32 {
        return None;
    }
    let pt = |off: &mut usize| {
        let p = c.decompress(proof.get(*off..*off + 33)?);
        *off += 33;
        p
    };
    let a = pt(&mut off)?;
    let s = pt(&mut off)?;
    let t1 = pt(&mut off)?;
    let t2 = pt(&mut off)?;
    let tau = scalar(proof, off)?;
    let th = scalar(proof, off + 32)?;
    let mu = scalar(proof, off + 64)?;
    off += 96;
    // int(math.Log2(m*64)) + 1; m == 0 makes Go take log2(0) and later panic.
    let v = comms.len().checked_mul(BITS_PER_VALUE)?;
    if v == 0 {
        return None;
    }
    let num_challenges = usize::try_from(v.ilog2()).ok()? + 1;
    let ipp = ipp(c, proof.get(off..)?, num_challenges)?;
    off += ipp.l.len() * 33 + ipp.r.len() * 33 + ipp.challenges.len() * 32 + 64;
    // The EVM input has len == cap, so reading past the end panics in Go.
    let cy = scalar(proof, off)?;
    let cz = scalar(proof, off + 32)?;
    let cx = scalar(proof, off + 64)?;
    Some(Mrp {
        comms,
        a,
        s,
        t1,
        t2,
        tau,
        th,
        mu,
        ipp,
        cy,
        cz,
        cx,
    })
}

/// `CryptoParams` from `genECPrimeGroupKey(n)`. Note the field order there: `G` is the fixed
/// `H` point and `H` is the secp256k1 generator.
struct Params {
    n: BigUint,
    v: usize,
    bpg: Vec<Pt>,
    bph: Vec<Pt>,
    u: Pt,
    g: Pt,
    h: Pt,
}

fn hex_big(s: &[u8; 32]) -> BigUint {
    BigUint::from_bytes_be(s)
}

fn params(c: &Curve, n: usize) -> Params {
    let ch = Pt {
        x: hex_big(&alloy_primitives::hex!(
            "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
        )),
        y: hex_big(&alloy_primitives::hex!(
            "31d3c6863973926e049e637cb1b5f40a36dac28af1766968c30c2313f3a38904"
        )),
    };
    let cg = Pt {
        x: c.gx.clone(),
        y: c.gy.clone(),
    };
    let mut bpg = Vec::with_capacity(n);
    let mut bph = Vec::with_capacity(n);
    for i in 0..n {
        bph.push(mult(c, &ch, &BigUint::from(i * 2 + 1)));
        bpg.push(mult(c, &cg, &BigUint::from(i * 2 + 2)));
    }
    let u = mult(c, &cg, &BigUint::from(n + 3));
    Params {
        n: c.n.clone(),
        v: n,
        bpg,
        bph,
        u,
        g: ch,
        h: cg,
    }
}

/// `ECPoint.Mult`: reduce mod N, then btcec `ScalarMult`.
fn mult(c: &Curve, p: &Pt, s: &BigUint) -> Pt {
    c.scalar_mult(p, &(s % &c.n))
}

/// `ECPoint.Neg`.
fn neg(c: &Curve, p: &Pt) -> Pt {
    Pt {
        x: p.x.clone(),
        y: (&c.p - (&p.y % &c.p)) % &c.p,
    }
}

/// `ECPoint.Equal`, which compares only x (`p2.Y.Cmp(p2.Y)` in the Go source).
fn equal(a: &Pt, b: &Pt) -> bool {
    a.x == b.x
}

fn hash_points(points: &[&Pt]) -> BigUint {
    let mut buf = Vec::with_capacity(64 * points.len());
    for p in points {
        buf.extend_from_slice(&pad_big(&p.x));
        buf.extend_from_slice(&pad_big(&p.y));
    }
    BigUint::from_bytes_be(keccak256(&buf).as_slice())
}

/// `big.Int.ModInverse` mod the prime N; Go returns nil (and later panics) for zero.
fn inv(v: &BigUint, n: &BigUint) -> Option<BigUint> {
    let r = v % n;
    if r == BigUint::ZERO {
        return None;
    }
    Some(r.modpow(&(n - 2u32), n))
}

fn power_vector(l: usize, base: &BigUint, n: &BigUint) -> Vec<BigUint> {
    (0..l).map(|i| base.modpow(&BigUint::from(i), n)).collect()
}

fn sub_mod(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    ((a % n) + n - (b % n)) % n
}

/// `DeltaMRP`.
fn delta_mrp(y: &[BigUint], z: &BigUint, m: usize, p: &Params) -> BigUint {
    let n = &p.n;
    let z2 = (z * z) % n;
    let t1 = sub_mod(z, &z2, n);
    let sum = y.iter().fold(BigUint::ZERO, |acc, v| (acc + v) % n);
    let t2 = (t1 * sum) % n;
    let po2sum = sub_mod(
        &BigUint::from(2u32).modpow(&BigUint::from(p.v / m), n),
        &BigUint::from(1u32),
        n,
    );
    let mut t3 = BigUint::ZERO;
    for j in 0..m {
        let zp = z.modpow(&BigUint::from(3 + j), n);
        t3 = (t3 + (zp * &po2sum) % n) % n;
    }
    sub_mod(&t2, &t3, n)
}

/// `TwoVectorPCommitWithGens`.
fn two_vector_commit(c: &Curve, g: &[Pt], h: &[Pt], a: &[BigUint], b: &[BigUint]) -> Option<Pt> {
    let mut acc = Pt::zero();
    for i in 0..g.len() {
        acc = c.add(&acc, &mult(c, g.get(i)?, a.get(i)?));
        acc = c.add(&acc, &mult(c, h.get(i)?, b.get(i)?));
    }
    Some(acc)
}

/// `InnerProductVerifyFast`.
fn ipp_verify_fast(
    c: &Curve,
    cval: &BigUint,
    p: &Pt,
    u: &Pt,
    g: &[Pt],
    h: &[Pt],
    ipp: &Ipp,
) -> Option<bool> {
    let v = g.len();
    let n = &c.n;
    let chal1 = hash_points(&[p]);
    let ux = mult(c, u, &chal1);
    let last = ipp.challenges.len().checked_sub(1)?;
    if *ipp.challenges.get(last)? != chal1 {
        return Some(false);
    }
    for j in (0..last).rev() {
        let chal2 = hash_points(&[ipp.l.get(j)?, ipp.r.get(j)?]);
        if *ipp.challenges.get(j)? != chal2 {
            return Some(false);
        }
    }
    let pprime = c.add(p, &mult(c, &ux, cval));
    let mut tmp1 = Pt::zero();
    for j in (0..last).rev() {
        let ch = ipp.challenges.get(j)?;
        let x2 = (ch * ch) % n;
        let x2i = inv(&x2, n)?;
        let t = c.add(&mult(c, ipp.l.get(j)?, &x2), &mult(c, ipp.r.get(j)?, &x2i));
        tmp1 = c.add(&t, &tmp1);
    }
    let rhs = c.add(&pprime, &tmp1);
    let mut s_scalars = Vec::with_capacity(v);
    let mut invs = Vec::with_capacity(v);
    let mut chal_inv = Vec::with_capacity(last);
    for j in 0..last {
        chal_inv.push(inv(ipp.challenges.get(j)?, n)?);
    }
    for i in 0..v {
        let mut si = BigUint::from(1u32);
        for j in (0..last).rev() {
            let ch = if (i >> j) & 1 == 0 {
                chal_inv.get(j)?
            } else {
                ipp.challenges.get(j)?
            };
            si = (si * ch) % n;
        }
        invs.push(inv(&si, n)?);
        s_scalars.push(si);
    }
    let a: Vec<BigUint> = s_scalars.iter().map(|s| (s * &ipp.a) % n).collect();
    let b: Vec<BigUint> = invs.iter().map(|s| (s * &ipp.b) % n).collect();
    let ccalc = (&ipp.a * &ipp.b) % n;
    let lhs = c.add(&two_vector_commit(c, g, h, &a, &b)?, &mult(c, &ux, &ccalc));
    Some(equal(&rhs, &lhs))
}

/// `MRPVerify`.
fn verify(c: &Curve, mrp: &Mrp) -> Option<bool> {
    let m = mrp.comms.len();
    let n = &c.n;
    let mut pts: Vec<&Pt> = mrp.comms.iter().collect();
    pts.push(&mrp.a);
    let cy = hash_points(&pts);
    if cy != mrp.cy {
        return Some(false);
    }
    pts.push(&mrp.s);
    let cz = hash_points(&pts);
    if cz != mrp.cz {
        return Some(false);
    }
    pts.push(&mrp.t1);
    pts.push(&mrp.t2);
    let cx = hash_points(&pts);
    if cx != mrp.cx {
        return Some(false);
    }
    let p = params(c, m.checked_mul(BITS_PER_VALUE)?);
    let powers_y = power_vector(p.v, &cy, n);
    let lhs = c.add(&mult(c, &p.g, &mrp.th), &mult(c, &p.h, &mrp.tau));
    let powers_z = power_vector(m, &cz, n);
    let z2 = (&cz * &cz) % n;
    let mut comm_powers = Pt::zero();
    for (j, comm) in mrp.comms.iter().enumerate() {
        comm_powers = c.add(&comm_powers, &mult(c, comm, &(&z2 * powers_z.get(j)?)));
    }
    let mut rhs = mult(c, &p.g, &delta_mrp(&powers_y, &cz, m, &p));
    rhs = c.add(&rhs, &mult(c, &mrp.t1, &cx));
    rhs = c.add(&rhs, &mult(c, &mrp.t2, &(&cx * &cx)));
    rhs = c.add(&rhs, &comm_powers);
    if !equal(&lhs, &rhs) {
        return Some(false);
    }
    let zneg = sub_mod(&BigUint::ZERO, &cz, n);
    let mut tmp1 = Pt::zero();
    for g in &p.bpg {
        tmp1 = c.add(&tmp1, &mult(c, g, &zneg));
    }
    let powers_two = power_vector(BITS_PER_VALUE, &BigUint::from(2u32), n);
    let mut hprime = Vec::with_capacity(p.bph.len());
    for (i, h) in p.bph.iter().enumerate() {
        hprime.push(mult(c, h, &inv(powers_y.get(i)?, n)?));
    }
    let mut tmp2 = Pt::zero();
    for j in 0..m {
        let zp = cz.modpow(&BigUint::from(2 + j), n);
        for (i, two) in powers_two.iter().enumerate() {
            let k = j * BITS_PER_VALUE + i;
            let val1 = &cz * powers_y.get(k)?;
            let val2 = (&zp * two) % n;
            tmp2 = c.add(&tmp2, &mult(c, hprime.get(k)?, &(val1 + val2)));
        }
    }
    let mut pp = c.add(&mrp.a, &mult(c, &mrp.s, &cx));
    pp = c.add(&pp, &tmp1);
    pp = c.add(&pp, &tmp2);
    pp = c.add(&pp, &neg(c, &mult(c, &p.h, &mrp.mu)));
    ipp_verify_fast(c, &mrp.th, &pp, &p.u, &p.bpg, &hprime, &mrp.ipp)
}
