// SPDX-License-Identifier: LGPL-3.0-or-later
// Derived from XinFinOrg/XDPoSChain (LGPL-3.0-or-later); see ../NOTICE. A separately licensed component, not under the xOneRS AGPL/commercial terms.
//! secp256k1 arithmetic with the exact semantics XDPoSChain's privacy code gets from its curves.
//!
//! The bulletproof verifier (`bulletproof.go`) does its point arithmetic through
//! `btcec.S256()`, which is decred `dcrec/secp256k1/v4` v4.0.1 (`ellipticadaptor.go`,
//! `curve.go`). It never checks that a deserialized point is on the curve, and it keeps the raw
//! big-integer coordinates (an x in `[P, 2^256)` or a y equal to `P` survives decompression).
//! decred then compares field values limb for limb, so such raw values are not equal to their
//! reduced form, and its scalar multiplication splits the scalar with the GLV endomorphism,
//! which only computes `k * P` for points on the curve. [`ScalarMult`] and [`add`] reproduce that
//! code step by step for any input; on-curve canonical points take the k256 path, which gives
//! the same result because every decred formula is exact there.
//!
//! The ring-signature verifier (`ringct.go`) only works on validated on-curve points, where
//! geth's `BitCurve.Add` and libsecp256k1's `ecmult_const` are the plain group law, so it uses
//! k256 directly ([`k256_mul`], [`k256_add`]).

use alloy_primitives::hex;
use k256::{
    elliptic_curve::{
        sec1::{FromEncodedPoint, ToEncodedPoint},
        PrimeField,
    },
    AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar,
};
use num_bigint::{BigInt, BigUint, Sign};

/// An affine point as Go's `big.Int` pair: coordinates are raw (not necessarily reduced), and
/// `(0, 0)` stands for the point at infinity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pt {
    pub x: BigUint,
    pub y: BigUint,
}

impl Pt {
    pub(crate) fn zero() -> Self {
        Self {
            x: BigUint::ZERO,
            y: BigUint::ZERO,
        }
    }

    fn is_raw_zero(&self) -> bool {
        self.x == BigUint::ZERO && self.y == BigUint::ZERO
    }
}

/// Curve constants (decred `curve.go:30-83`, geth `crypto/secp256k1/curve.go`).
pub(crate) struct Curve {
    pub p: BigUint,
    pub n: BigUint,
    pub gx: BigUint,
    pub gy: BigUint,
    p_minus_2: BigUint,
    sqrt_exp: BigUint,
    beta: BigUint,
    a1: BigInt,
    b1: BigInt,
    a2: BigInt,
    b2: BigInt,
    n_int: BigInt,
}

fn big(b: &[u8]) -> BigUint {
    BigUint::from_bytes_be(b)
}

impl Curve {
    pub(crate) fn new() -> Self {
        let p = big(&hex!(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
        ));
        let n = big(&hex!(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
        ));
        let p_minus_2 = &p - 2u32;
        let sqrt_exp = (&p + 1u32) >> 2;
        let n_int = BigInt::from(n.clone());
        Self {
            gx: big(&hex!(
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            )),
            gy: big(&hex!(
                "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
            )),
            beta: big(&hex!(
                "7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee"
            )),
            a1: BigInt::from(big(&hex!("3086d221a7d46bcde86c90e49284eb15"))),
            b1: -BigInt::from(big(&hex!("e4437ed6010e88286f547fa90abfe4c3"))),
            a2: BigInt::from(big(&hex!("0114ca50f7a8e2f3f657c1108d9d44cfd8"))),
            b2: BigInt::from(big(&hex!("3086d221a7d46bcde86c90e49284eb15"))),
            p,
            n,
            p_minus_2,
            sqrt_exp,
            n_int,
        }
    }

    // --- field arithmetic mod P (decred FieldVal is exact mod P; outputs are normalized) ---

    fn fadd(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + b) % &self.p
    }

    fn fsub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        ((a % &self.p) + &self.p - (b % &self.p)) % &self.p
    }

    fn fmul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a * b) % &self.p
    }

    fn fsqr(&self, a: &BigUint) -> BigUint {
        self.fmul(a, a)
    }

    /// decred `FieldVal.Inverse`: `a^(P-2)`, so zero maps to zero.
    fn finv(&self, a: &BigUint) -> BigUint {
        a.modpow(&self.p_minus_2, &self.p)
    }

    fn fneg(&self, a: &BigUint) -> BigUint {
        (&self.p - (a % &self.p)) % &self.p
    }

    /// Whether the canonical point `(x, y)` (both `< P`) is on `y^2 = x^3 + 7`.
    pub(crate) fn on_curve(&self, p: &Pt) -> bool {
        if p.x >= self.p || p.y >= self.p {
            return false;
        }
        let x3 = self.fmul(&self.fsqr(&p.x), &p.x);
        self.fsqr(&p.y) == self.fadd(&x3, &BigUint::from(7u32))
    }

    /// geth `privacy.DeserializeCompressed` (`ringct.go`): the y with `y = (x^3+7)^((P+1)/4)`
    /// and the parity of `b[0]`, with no prefix, range or on-curve check. `None` where Go
    /// returns nil.
    pub(crate) fn decompress(&self, b: &[u8]) -> Option<Pt> {
        let prefix = *b.first()?;
        let x = big(b.get(1..33)?);
        let x3 = &x * &x * &x + 7u32;
        let mut y = x3.modpow(&self.sqrt_exp, &self.p);
        let ybit = prefix % 2 == 1;
        if ybit != y.bit(0) {
            y = &self.p - &y;
        }
        if ybit != y.bit(0) {
            return None;
        }
        Some(Pt { x, y })
    }

    // --- decred Jacobian arithmetic (curve.go), literal comparisons on raw values ---

    fn to_affine(&self, j: &Jac) -> Pt {
        let zinv = self.finv(&j.z);
        let zinv2 = self.fsqr(&zinv);
        let zinv3 = self.fmul(&zinv2, &zinv);
        Pt {
            x: self.fmul(&j.x, &zinv2),
            y: self.fmul(&j.y, &zinv3),
        }
    }

    fn double(&self, p: &Jac) -> Jac {
        if p.y == BigUint::ZERO || p.z == BigUint::ZERO {
            return Jac::inf();
        }
        let a = self.fsqr(&p.x);
        let b = self.fsqr(&p.y);
        let c = self.fsqr(&b);
        let xb = self.fsqr(&self.fadd(&p.x, &b));
        let d = self.fmul(&BigUint::from(2u32), &self.fsub(&self.fsub(&xb, &a), &c));
        let e = self.fmul(&BigUint::from(3u32), &a);
        let f = self.fsqr(&e);
        let x3 = self.fsub(&f, &self.fadd(&d, &d));
        let y3 = self.fsub(
            &self.fmul(&e, &self.fsub(&d, &x3)),
            &self.fmul(&BigUint::from(8u32), &c),
        );
        let z3 = if p.z == BigUint::from(1u32) {
            self.fadd(&p.y, &p.y)
        } else {
            let yz = self.fmul(&p.y, &p.z);
            self.fadd(&yz, &yz)
        };
        Jac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// decred `addZ1AndZ2EqualsOne`.
    fn add_z1z2_one(&self, p1: &Jac, p2: &Jac) -> Jac {
        if p1.x == p2.x {
            if p1.y == p2.y {
                return self.double(p1);
            }
            return Jac::inf();
        }
        let h = self.fsub(&p2.x, &p1.x);
        let i = self.fmul(&BigUint::from(4u32), &self.fsqr(&h));
        let j = self.fmul(&h, &i);
        let r = self.fmul(&BigUint::from(2u32), &self.fsub(&p2.y, &p1.y));
        let v = self.fmul(&p1.x, &i);
        let x3 = self.fsub(&self.fsub(&self.fsqr(&r), &j), &self.fadd(&v, &v));
        let y1j = self.fmul(&p1.y, &j);
        let y3 = self.fsub(&self.fmul(&r, &self.fsub(&v, &x3)), &self.fadd(&y1j, &y1j));
        Jac {
            x: x3,
            y: y3,
            z: self.fadd(&h, &h),
        }
    }

    /// decred `addZ1EqualsZ2`.
    fn add_z1_eq_z2(&self, p1: &Jac, p2: &Jac) -> Jac {
        if p1.x == p2.x {
            if p1.y == p2.y {
                return self.double(p1);
            }
            return Jac::inf();
        }
        let a = self.fsub(&p2.x, &p1.x);
        let b = self.fsqr(&a);
        let c = self.fsub(&p2.y, &p1.y);
        let d = self.fsqr(&c);
        let e = self.fmul(&p1.x, &b);
        let f = self.fmul(&p2.x, &b);
        let x3 = self.fsub(&d, &self.fadd(&e, &f));
        let y3 = self.fsub(
            &self.fmul(&c, &self.fsub(&e, &x3)),
            &self.fmul(&p1.y, &self.fsub(&f, &e)),
        );
        Jac {
            x: x3,
            y: y3,
            z: self.fmul(&p1.z, &a),
        }
    }

    /// decred `addZ2EqualsOne`.
    fn add_z2_one(&self, p1: &Jac, p2: &Jac) -> Jac {
        let z1z1 = self.fsqr(&p1.z);
        let u2 = self.fmul(&p2.x, &z1z1);
        let s2 = self.fmul(&self.fmul(&p2.y, &z1z1), &p1.z);
        if p1.x == u2 {
            if p1.y == s2 {
                return self.double(p1);
            }
            return Jac::inf();
        }
        let h = self.fsub(&u2, &p1.x);
        let hh = self.fsqr(&h);
        let i = self.fmul(&BigUint::from(4u32), &hh);
        let j = self.fmul(&h, &i);
        let r = self.fmul(&BigUint::from(2u32), &self.fsub(&s2, &p1.y));
        let v = self.fmul(&p1.x, &i);
        let x3 = self.fsub(&self.fsub(&self.fsqr(&r), &j), &self.fadd(&v, &v));
        let y1j = self.fmul(&p1.y, &j);
        let y3 = self.fsub(&self.fmul(&r, &self.fsub(&v, &x3)), &self.fadd(&y1j, &y1j));
        let z3 = self.fsub(&self.fsqr(&self.fadd(&p1.z, &h)), &self.fadd(&z1z1, &hh));
        Jac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// decred `addGeneric`.
    fn add_generic(&self, p1: &Jac, p2: &Jac) -> Jac {
        let z1z1 = self.fsqr(&p1.z);
        let z2z2 = self.fsqr(&p2.z);
        let u1 = self.fmul(&p1.x, &z2z2);
        let u2 = self.fmul(&p2.x, &z1z1);
        let s1 = self.fmul(&self.fmul(&p1.y, &z2z2), &p2.z);
        let s2 = self.fmul(&self.fmul(&p2.y, &z1z1), &p1.z);
        if u1 == u2 {
            if s1 == s2 {
                return self.double(p1);
            }
            return Jac::inf();
        }
        let h = self.fsub(&u2, &u1);
        let i = self.fsqr(&self.fadd(&h, &h));
        let j = self.fmul(&h, &i);
        let r = self.fmul(&BigUint::from(2u32), &self.fsub(&s2, &s1));
        let v = self.fmul(&u1, &i);
        let x3 = self.fsub(&self.fsub(&self.fsqr(&r), &j), &self.fadd(&v, &v));
        let s1j = self.fmul(&s1, &j);
        let y3 = self.fsub(&self.fmul(&r, &self.fsub(&v, &x3)), &self.fadd(&s1j, &s1j));
        let z3 = self.fmul(
            &self.fsub(
                &self.fsqr(&self.fadd(&p1.z, &p2.z)),
                &self.fadd(&z1z1, &z2z2),
            ),
            &h,
        );
        Jac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// decred `AddNonConst`.
    fn add_jac(&self, p1: &Jac, p2: &Jac) -> Jac {
        if (p1.x == BigUint::ZERO && p1.y == BigUint::ZERO) || p1.z == BigUint::ZERO {
            return p2.clone();
        }
        if (p2.x == BigUint::ZERO && p2.y == BigUint::ZERO) || p2.z == BigUint::ZERO {
            return p1.clone();
        }
        let one = BigUint::from(1u32);
        let z1_one = p1.z == one;
        let z2_one = p2.z == one;
        if z1_one && z2_one {
            self.add_z1z2_one(p1, p2)
        } else if p1.z == p2.z {
            self.add_z1_eq_z2(p1, p2)
        } else if z2_one {
            self.add_z2_one(p1, p2)
        } else {
            self.add_generic(p1, p2)
        }
    }

    /// decred `KoblitzCurve.Add` (`ellipticadaptor.go`), which bulletproof `ECPoint.Add` calls.
    pub(crate) fn add(&self, a: &Pt, b: &Pt) -> Pt {
        if a.is_raw_zero() {
            return b.clone();
        }
        if b.is_raw_zero() {
            return a.clone();
        }
        let r = self.add_jac(&Jac::from_affine(a), &Jac::from_affine(b));
        self.to_affine(&r)
    }

    /// decred `splitK` (`curve.go:607`): `k = k1 + k2*lambda (mod N)`, with Go's Euclidean
    /// division.
    fn split_k(&self, k: &BigUint) -> (BigInt, BigInt) {
        let k = BigInt::from(k.clone());
        let c1 = div_euclid(&(&self.b2 * &k), &self.n_int);
        let c2 = div_euclid(&(&self.b1 * &k), &self.n_int);
        let k1 = &k - &c1 * &self.a1 + &c2 * &self.a2;
        let k2 = &c2 * &self.b2 - &c1 * &self.b1;
        (k1, k2)
    }

    /// decred `KoblitzCurve.ScalarMult` -> `ScalarMultNonConst` (`curve.go:784`), for any raw
    /// point. `k` must already be reduced mod N (Go's `ECPoint.Mult` does that).
    pub(crate) fn scalar_mult(&self, pt: &Pt, k: &BigUint) -> Pt {
        let k = k % &self.n;
        // On-curve canonical points: every decred formula is exact, so the result is k*P.
        if self.on_curve(pt) {
            if let (Some(p), Some(s)) = (k256_point(pt), k256_scalar(&k)) {
                return k256_affine(&(p * s));
            }
            if k == BigUint::ZERO {
                return Pt::zero();
            }
        }
        let (k1, k2) = self.split_k(&k);
        let point = Jac::from_affine(pt);
        let mut p1 = point.clone();
        let mut p1neg = Jac {
            y: self.fneg(&point.y),
            ..point.clone()
        };
        let mut p2 = Jac {
            x: self.fmul(&point.x, &self.beta),
            ..point.clone()
        };
        let mut p2neg = Jac {
            y: self.fneg(&point.y),
            ..p2.clone()
        };
        if k1.sign() == Sign::Minus {
            std::mem::swap(&mut p1, &mut p1neg);
        }
        if k2.sign() == Sign::Minus {
            std::mem::swap(&mut p2, &mut p2neg);
        }
        let (k1pos, k1neg) = naf(&k1.magnitude().to_bytes_be());
        let (k2pos, k2neg) = naf(&k2.magnitude().to_bytes_be());
        let m = k1pos.len().max(k2pos.len());
        let off1 = m - k1pos.len();
        let off2 = m - k2pos.len();
        let mut q = Jac::inf();
        for i in 0..m {
            let (b1p, b1n) = if i >= off1 {
                (k1pos[i - off1], k1neg[i - off1])
            } else {
                (0, 0)
            };
            let (b2p, b2n) = if i >= off2 {
                (k2pos[i - off2], k2neg[i - off2])
            } else {
                (0, 0)
            };
            for bit in (0..8u32).rev() {
                let mask = 1u8 << bit;
                q = self.double(&q);
                if b1p & mask == mask {
                    q = self.add_jac(&q, &p1);
                } else if b1n & mask == mask {
                    q = self.add_jac(&q, &p1neg);
                }
                if b2p & mask == mask {
                    q = self.add_jac(&q, &p2);
                } else if b2n & mask == mask {
                    q = self.add_jac(&q, &p2neg);
                }
            }
        }
        self.to_affine(&q)
    }
}

/// Go `big.Int.Div` (Euclidean) for a positive divisor.
fn div_euclid(a: &BigInt, n: &BigInt) -> BigInt {
    let q = a / n;
    if a.sign() == Sign::Minus && &(&q * n) != a {
        q - 1
    } else {
        q
    }
}

/// decred `naf` (`curve.go:706`): the positive and negative NAF digit bytes.
fn naf(k: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let start = k.iter().position(|b| *b != 0).unwrap_or(k.len());
    let k = &k[start..];
    let len = k.len();
    let mut pos = vec![0u8; len + 1];
    let mut neg = vec![0u8; len + 1];
    let mut carry = 0u16;
    for byte_num in (0..len).rev() {
        let kc = u16::from(k[byte_num]) + carry;
        let next = if byte_num > 0 { k[byte_num - 1] } else { 0 };
        let half = (kc >> 1) | u16::from(next << 7);
        let three_half = kc + half;
        let nz = three_half ^ half;
        pos[byte_num + 1] = (three_half & nz).to_be_bytes()[1];
        neg[byte_num + 1] = (half & nz).to_be_bytes()[1];
        carry = three_half >> 8;
    }
    pos[0] = carry.to_be_bytes()[1];
    let s = if carry == 0 { 1 } else { 0 };
    (pos[s..].to_vec(), neg[s..].to_vec())
}

/// A decred Jacobian point; coordinates may be raw (unreduced) as `bigAffineToJacobian` leaves
/// them, and every comparison is literal, as decred's limb comparisons are.
#[derive(Debug, Clone)]
struct Jac {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl Jac {
    fn inf() -> Self {
        Self {
            x: BigUint::ZERO,
            y: BigUint::ZERO,
            z: BigUint::ZERO,
        }
    }

    fn from_affine(p: &Pt) -> Self {
        Self {
            x: p.x.clone(),
            y: p.y.clone(),
            z: BigUint::from(1u32),
        }
    }
}

/// geth `privacy.PadTo32Bytes`: left-pad to 32 bytes; a longer input keeps its first 32.
pub(crate) fn pad32(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if b.len() >= 32 {
        out.copy_from_slice(&b[..32]);
    } else {
        out[32 - b.len()..].copy_from_slice(b);
    }
    out
}

pub(crate) fn pad_big(v: &BigUint) -> [u8; 32] {
    if *v == BigUint::ZERO {
        return [0u8; 32];
    }
    pad32(&v.to_bytes_be())
}

/// A canonical on-curve point as k256; `None` otherwise.
pub(crate) fn k256_point(p: &Pt) -> Option<ProjectivePoint> {
    let x = FieldBytes::from(pad_big(&p.x));
    let y = FieldBytes::from(pad_big(&p.y));
    let e = EncodedPoint::from_affine_coordinates(&x, &y, false);
    Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&e)).map(ProjectivePoint::from)
}

/// A scalar in `[1, N)` as k256; `None` for zero or `>= N` (libsecp256k1 `ext_scalar_mul`
/// refuses both).
pub(crate) fn k256_scalar(k: &BigUint) -> Option<Scalar> {
    if *k == BigUint::ZERO {
        return None;
    }
    Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(pad_big(k))))
}

/// Affine coordinates, with the identity as `(0, 0)` (what Go's curves return for it).
pub(crate) fn k256_affine(p: &ProjectivePoint) -> Pt {
    let e = p.to_affine().to_encoded_point(false);
    match (e.x(), e.y()) {
        (Some(x), Some(y)) => Pt {
            x: big(x),
            y: big(y),
        },
        _ => Pt::zero(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[derive(serde::Deserialize)]
    struct Cv {
        op: String,
        #[serde(rename = "in")]
        input: String,
        out: String,
    }

    /// Point multiplications and additions computed by btcec v2.2.0 / decred v4.0.1 (the curve
    /// XDPoSChain's bulletproof code uses), over on-curve, off-curve and raw (x >= P, y = P)
    /// points and scalars 0, 1, 2, 3, N-1, N, 2^256-1 and random ones.
    #[test]
    fn decred_curve_vectors() {
        let cvs: Vec<Cv> = serde_json::from_str(include_str!("testdata/curve.json")).unwrap();
        let c = Curve::new();
        assert!(cvs.len() > 300);
        for v in cvs {
            let i = hex::decode(&v.input).unwrap();
            let got = match v.op.as_str() {
                "mult" => {
                    let p = Pt {
                        x: big(&i[0..32]),
                        y: big(&i[32..64]),
                    };
                    c.scalar_mult(&p, &big(&i[64..96]))
                }
                _ => c.add(
                    &Pt {
                        x: big(&i[0..32]),
                        y: big(&i[32..64]),
                    },
                    &Pt {
                        x: big(&i[64..96]),
                        y: big(&i[96..128]),
                    },
                ),
            };
            let mut o = pad_big(&got.x).to_vec();
            o.extend_from_slice(&pad_big(&got.y));
            assert_eq!(hex::encode(o), v.out, "{} {}", v.op, v.input);
        }
    }
}
