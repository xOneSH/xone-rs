//! Falcon verification as NIST round 3 specifies it (feature `pq-devnet`): SHAKE256
//! hash-to-point over `salt || msg`, the compressed encoding of `s2`, and the bound
//! `||(c - s2 * h, s2)||^2 <= floor(beta^2)` in `Z_q[x] / (x^n + 1)`, for the two degrees of the
//! registry: Falcon-512 (`n = 512`, category 1) and Falcon-1024 (`n = 1024`, category 5). One
//! [`Params`] value holds what differs. Key and signature have the exact sizes of
//! `xone_primitives::pq_scheme::FALCON_512` and `FALCON_1024`: a key header `logn` then `n` 14-bit
//! coefficients (897 and 1,793 bytes); a signature header `0x20 | logn`, the 40-byte salt and
//! `s2` zero-padded (625 and 1,239 bytes; 666 and 1,280 bytes in all). The product is computed
//! schoolbook (`n` x `n` multiply-adds), which is simple to check against the specification.
//! shortcut: no NTT; revisit with a measured gas row.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use xone_primitives::pq_scheme::{PqReject, PqSchemeInfo, FALCON_1024, FALCON_512};

const Q: u32 = 12_289;
/// The signature header is this value or-ed with `logn`; the key header is `logn` alone.
const SIG_HEADER: u8 = 0x20;
const SALT_LEN: usize = 40;
/// The largest |s2| coefficient the compressed encoding carries.
const MAX_COEFF: u32 = 2_047;

/// One Falcon degree.
pub(crate) struct Params {
    /// The ring is `Z_q[x] / (x^n + 1)`.
    n: usize,
    /// `log2(n)`: the low bits of both headers.
    logn: u8,
    /// `floor(beta^2)`, Falcon specification Table 3.3; the reference verifier accepts a norm
    /// equal to it.
    l2_bound: u64,
    info: &'static PqSchemeInfo,
}

impl Params {
    /// The norm test of the reference verifier: a norm equal to the bound is accepted.
    fn accepts(&self, norm: u64) -> bool {
        norm <= self.l2_bound
    }
}

pub(crate) static FALCON_512_PARAMS: Params = Params {
    n: 512,
    logn: 9,
    l2_bound: 34_034_726,
    info: &FALCON_512,
};

pub(crate) static FALCON_1024_PARAMS: Params = Params {
    n: 1_024,
    logn: 10,
    l2_bound: 70_265_242,
    info: &FALCON_1024,
};

/// `CheckFn` of Falcon-512 (`0x0009`).
pub(crate) fn verify_512(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), PqReject> {
    verify(&FALCON_512_PARAMS, pk, msg, sig)
}

/// `CheckFn` of Falcon-1024 (`0x000a`).
pub(crate) fn verify_1024(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), PqReject> {
    verify(&FALCON_1024_PARAMS, pk, msg, sig)
}

/// Verifies `sig` over `msg` with `pk`. Lengths and headers first, then the key and the
/// signature decode, then the norm bound.
fn verify(p: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), PqReject> {
    let (Some((&pk_header, coeffs)), Some((&sig_header, body))) =
        (pk.split_first(), sig.split_first())
    else {
        return Err(PqReject::Malformed);
    };
    if pk.len() != p.info.public_key
        || sig.len() != p.info.signature
        || pk_header != p.logn
        || sig_header != SIG_HEADER | p.logn
    {
        return Err(PqReject::Malformed);
    }
    let h = unpack14(coeffs, p.n).ok_or(PqReject::Malformed)?;
    let (salt, s2) = body.split_at(SALT_LEN);
    let s2 = decompress(s2, p.n).ok_or(PqReject::Malformed)?;
    let c = hash_to_point(salt, msg, p.n);
    if p.accepts(norm(&c, &s2, &h)) {
        Ok(())
    } else {
        Err(PqReject::Invalid)
    }
}

/// HashToPoint: SHAKE256 over `salt || msg`, 16-bit big-endian chunks, those below `5q` kept
/// mod `q`; `n` of them.
fn hash_to_point(salt: &[u8], msg: &[u8], n: usize) -> Vec<u32> {
    let mut x = sha3::Shake256::default();
    x.update(salt);
    x.update(msg);
    let mut r = x.finalize_xof();
    let mut c = Vec::with_capacity(n);
    while c.len() < n {
        let mut b = [0u8; 2];
        r.read(&mut b);
        let t = u32::from(u16::from_be_bytes(b));
        if t < 5 * Q {
            c.push(t % Q);
        }
    }
    c
}

/// `n` coefficients of 14 bits, big-endian. `None` for a value of `q` or more, or for a length
/// other than `n * 14 / 8` bytes.
fn unpack14(b: &[u8], n: usize) -> Option<Vec<u32>> {
    if b.len() != n * 14 / 8 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &x in b {
        acc = (acc << 8) | u32::from(x);
        bits += 8;
        if bits >= 14 {
            bits -= 14;
            let v = (acc >> bits) & 0x3fff;
            if v >= Q {
                return None;
            }
            out.push(v);
            acc &= (1u32 << bits) - 1;
        }
    }
    (out.len() == n).then_some(out)
}

/// The compressed encoding of `s2`, `n` coefficients (sign bit, 7 low bits, unary high part).
/// Refuses -0, a coefficient above 2,047, a short buffer, and any non-zero bit or byte after the
/// last coefficient.
fn decompress(b: &[u8], n: usize) -> Option<Vec<i32>> {
    let mut out = Vec::with_capacity(n);
    let (mut acc, mut bits, mut p) = (0u32, 0u32, 0usize);
    for _ in 0..n {
        while bits < 8 {
            acc = (acc << 8) | u32::from(*b.get(p)?);
            p += 1;
            bits += 8;
        }
        let byte = (acc >> (bits - 8)) & 0xff;
        bits -= 8;
        let neg = byte >> 7 == 1;
        let mut m = byte & 0x7f;
        loop {
            if bits == 0 {
                acc = (acc << 8) | u32::from(*b.get(p)?);
                p += 1;
                bits += 8;
            }
            bits -= 1;
            if (acc >> bits) & 1 == 1 {
                break;
            }
            m += 128;
            if m > MAX_COEFF {
                return None;
            }
        }
        if neg && m == 0 {
            return None;
        }
        let m = i32::try_from(m).ok()?;
        out.push(if neg { -m } else { m });
        acc &= (1u32 << bits) - 1;
    }
    if acc != 0 || b.get(p..)?.iter().any(|&x| x != 0) {
        return None;
    }
    Some(out)
}

/// `||(c - s2 * h mod q, s2)||^2` with the first part centred in `(-q/2, q/2]`.
fn norm(c: &[u32], s2: &[i32], h: &[u32]) -> u64 {
    let n = s2.len();
    // s2 * h in Z[x] / (x^n + 1): |s2| <= 2047 and h < q, so each sum stays below 2^35 at n = 1,024.
    let mut t = vec![0i64; n];
    for (i, &a) in s2.iter().enumerate() {
        if a == 0 {
            continue;
        }
        let a = i64::from(a);
        for (j, &b) in h.iter().enumerate() {
            let v = a * i64::from(b);
            match t.get_mut(i + j) {
                Some(slot) => *slot += v,
                None => t[i + j - n] -= v,
            }
        }
    }
    let q = i64::from(Q);
    c.iter()
        .zip(&t)
        .zip(s2)
        .map(|((&ci, &ti), &si)| {
            let mut v = (i64::from(ci) - ti).rem_euclid(q);
            if v > q / 2 {
                v -= q;
            }
            v.unsigned_abs().pow(2) + u64::from(si.unsigned_abs()).pow(2)
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round 3 KAT files, 100 vectors each: `pk` with its header, and `sm` =
    /// `u16 sig_len || nonce(40) || msg || header || compressed s2`.
    const KAT_512: &str = include_str!("../../../labs/pq/testdata/falcon512-KAT.rsp");
    const KAT_1024: &str = include_str!("../../../labs/pq/testdata/falcon1024-KAT.rsp");

    #[test]
    fn falcon512_round3_rejects_fndsa_profile_vector() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../spec/pq/vectors/profile-falcon512.json"
        ))
        .unwrap();
        let bytes =
            |key: &str| alloy_primitives::hex::decode(fixture[key].as_str().unwrap()).unwrap();
        let pk = bytes("pk");
        let sig = bytes("sig");

        // The profile header already matches the round-3 header. Even with the FN-DSA
        // representative as the round-3 message, the EVM verifier refuses this vector.
        assert_eq!(sig[0], 0x29);
        assert!(verify_512(&pk, &bytes("msg36"), &sig).is_err());
        assert!(verify_512(&pk, &bytes("mu"), &sig).is_err());
    }

    type Kat = (Vec<u8>, Vec<u8>, Vec<u8>);

    /// Each degree with its KAT file and the number of its 100 vectors whose signature fits the
    /// padded form. One Falcon-1024 vector (index 82) has a 1,281-byte signature, which the
    /// 1,280-byte padded form cannot hold: a signer retries until it fits.
    fn degrees() -> [(&'static Params, &'static str, usize); 2] {
        [
            (&FALCON_512_PARAMS, KAT_512, 100),
            (&FALCON_1024_PARAMS, KAT_1024, 99),
        ]
    }

    /// (pk, msg, the padded signature) of every vector, `None` where the padded form is too short.
    fn kats(text: &str, p: &Params) -> Vec<Option<Kat>> {
        let (mut mlen, mut pk, mut out) = (0usize, Vec::new(), Vec::new());
        for l in text.lines() {
            if let Some(v) = l.strip_prefix("mlen = ") {
                mlen = v.trim().parse().unwrap();
            } else if let Some(v) = l.strip_prefix("pk = ") {
                pk = alloy_primitives::hex::decode(v.trim()).unwrap();
            } else if let Some(v) = l.strip_prefix("sm = ") {
                let sm = alloy_primitives::hex::decode(v.trim()).unwrap();
                let (nonce, rest) = sm[2..].split_at(SALT_LEN);
                let (msg, rest) = rest.split_at(mlen);
                assert_eq!(rest[0], SIG_HEADER | p.logn);
                let mut sig = vec![rest[0]];
                sig.extend_from_slice(nonce);
                sig.extend_from_slice(&rest[1..]);
                out.push((sig.len() <= p.info.signature).then(|| {
                    sig.resize(p.info.signature, 0);
                    (pk.clone(), msg.to_vec(), sig)
                }));
            }
        }
        out
    }

    fn fitting(text: &str, p: &Params) -> Vec<Kat> {
        kats(text, p).into_iter().flatten().collect()
    }

    fn s2_len(p: &Params) -> usize {
        p.info.signature - 1 - SALT_LEN
    }

    #[test]
    fn the_params_are_the_specification_and_the_table() {
        assert_eq!(
            (
                FALCON_512_PARAMS.n,
                FALCON_512_PARAMS.logn,
                FALCON_512_PARAMS.l2_bound
            ),
            (512, 9, 34_034_726)
        );
        assert_eq!(
            (
                FALCON_1024_PARAMS.n,
                FALCON_1024_PARAMS.logn,
                FALCON_1024_PARAMS.l2_bound
            ),
            (1_024, 10, 70_265_242)
        );
        for (p, _, _) in degrees() {
            assert_eq!(1usize << p.logn, p.n);
            assert_eq!(p.info.public_key, 1 + p.n * 14 / 8);
        }
        assert_eq!(
            (s2_len(&FALCON_512_PARAMS), s2_len(&FALCON_1024_PARAMS)),
            (625, 1_239)
        );
    }

    #[test]
    fn every_nist_kat_verifies_and_a_changed_message_does_not() {
        for (p, text, fit) in degrees() {
            let all = kats(text, p);
            assert_eq!(all.len(), 100);
            let ok: Vec<Kat> = all.into_iter().flatten().collect();
            assert_eq!(ok.len(), fit, "n = {}", p.n);
            for (i, (pk, msg, sig)) in ok.iter().enumerate() {
                assert_eq!(verify(p, pk, msg, sig), Ok(()), "n = {} kat {i}", p.n);
                let mut m2 = msg.clone();
                m2[0] ^= 1;
                assert_eq!(
                    verify(p, pk, &m2, sig),
                    Err(PqReject::Invalid),
                    "n = {} kat {i}",
                    p.n
                );
            }
            // another vector's key
            assert_eq!(
                verify(p, &ok[1].0, &ok[0].1, &ok[0].2),
                Err(PqReject::Invalid)
            );
        }
    }

    #[test]
    fn malformed_keys_and_signatures_are_refused() {
        for (p, text, _) in degrees() {
            let (pk, msg, sig) = fitting(text, p).remove(0);
            let bad = |pk: &[u8], sig: &[u8]| verify(p, pk, &msg, sig);
            let (kl, sl) = (pk.len(), sig.len());
            assert_eq!(bad(&pk[..kl - 1], &sig), Err(PqReject::Malformed));
            assert_eq!(bad(&pk, &sig[..sl - 1]), Err(PqReject::Malformed));
            assert_eq!(
                bad(&[pk.clone(), vec![0]].concat(), &sig),
                Err(PqReject::Malformed)
            );
            assert_eq!(
                bad(&pk, &[sig.clone(), vec![0]].concat()),
                Err(PqReject::Malformed)
            );
            assert_eq!(bad(&[], &[]), Err(PqReject::Malformed));
            // the header of the other degree, and one that is neither
            let other = if p.logn == 9 { 10 } else { 9 };
            for header in [other, 0x00, 0x0f] {
                let mut k = pk.clone();
                k[0] = header;
                assert_eq!(
                    bad(&k, &sig),
                    Err(PqReject::Malformed),
                    "key header {header:#04x}"
                );
            }
            for header in [SIG_HEADER | other, SIG_HEADER, 0x39, p.logn] {
                let mut s = sig.clone();
                s[0] = header;
                assert_eq!(
                    bad(&pk, &s),
                    Err(PqReject::Malformed),
                    "signature header {header:#04x}"
                );
            }
            // a coefficient of q: the first 14 bits all set (0x3fff >= q)
            let mut k = pk.clone();
            k[1] = 0xff;
            k[2] |= 0xfc;
            assert_eq!(bad(&k, &sig), Err(PqReject::Malformed), "coefficient >= q");
            // a non-zero byte in the padding
            assert_eq!(sig[sl - 1], 0, "the vector has padding");
            let mut s = sig.clone();
            s[sl - 1] = 1;
            assert_eq!(bad(&pk, &s), Err(PqReject::Malformed), "padding");
        }
        // a key or signature of the other degree has the wrong length
        let (pk5, msg5, sig5) = fitting(KAT_512, &FALCON_512_PARAMS).remove(0);
        let (pk10, _, sig10) = fitting(KAT_1024, &FALCON_1024_PARAMS).remove(0);
        assert_eq!(
            verify(&FALCON_1024_PARAMS, &pk5, &msg5, &sig5),
            Err(PqReject::Malformed)
        );
        assert_eq!(
            verify(&FALCON_512_PARAMS, &pk10, &msg5, &sig10),
            Err(PqReject::Malformed)
        );
    }

    #[test]
    fn unpack14_needs_exactly_n_coefficients() {
        for (p, _, _) in degrees() {
            let len = p.n * 14 / 8;
            assert_eq!(unpack14(&vec![0u8; len], p.n), Some(vec![0; p.n]));
            assert!(unpack14(&vec![0u8; len - 1], p.n).is_none());
            assert!(unpack14(&vec![0u8; len + 1], p.n).is_none());
        }
    }

    /// The compressed encoding of `coeffs`, written here bit by bit apart from the decoder: sign,
    /// the 7 low bits, `|c| >> 7` zeros, a stop bit; zero-padded to `total` bytes.
    fn compress(coeffs: &[i32], total: usize) -> Vec<u8> {
        let mut bits = Vec::new();
        for &c in coeffs {
            let m = c.unsigned_abs();
            bits.push(c < 0);
            bits.extend((0..7).rev().map(|i| (m >> i) & 1 == 1));
            bits.extend(std::iter::repeat_n(false, usize::try_from(m >> 7).unwrap()));
            bits.push(true);
        }
        let mut out = vec![0u8; total];
        for (i, &bit) in bits.iter().enumerate() {
            if bit {
                out[i / 8] |= 0x80 >> (i % 8);
            }
        }
        out
    }

    #[test]
    fn decompress_refuses_minus_zero() {
        for (p, _, _) in degrees() {
            // n coefficients of +0, 9 bits each: 9n / 8 bytes exactly, then zero padding
            let zeros = compress(&vec![0; p.n], s2_len(p));
            let used = p.n * 9 / 8;
            assert_eq!(
                (zeros[0], zeros[1], zeros[used - 1], zeros[used]),
                (0x00, 0x80, 0x01, 0x00)
            );
            assert_eq!(decompress(&zeros, p.n), Some(vec![0; p.n]), "n = {}", p.n);
            // the sign bit of coefficient 0: -0, a second encoding of 0
            let mut minus_zero = zeros.clone();
            minus_zero[0] |= 0x80;
            assert_eq!(decompress(&minus_zero, p.n), None, "n = {}", p.n);
        }
    }

    #[test]
    fn decompress_refuses_a_set_unused_bit() {
        for (p, _, _) in degrees() {
            // one coefficient of 128 takes 10 bits: 9n + 1 bits, so byte 9n / 8 holds 1 used and
            // 7 unused bits (4,609 bits at n = 512, 9,217 at n = 1,024)
            let mut s2 = vec![0; p.n];
            s2[0] = 128;
            let b = compress(&s2, s2_len(p));
            let at = p.n * 9 / 8;
            assert_eq!(b[at], 0x80);
            assert_eq!(decompress(&b, p.n), Some(s2), "n = {}", p.n);
            for bit in 0..7 {
                let mut bad = b.clone();
                bad[at] |= 1 << bit;
                assert_eq!(decompress(&bad, p.n), None, "n = {} unused bit {bit}", p.n);
            }
        }
    }

    #[test]
    fn decompress_refuses_a_non_zero_padding_byte_and_a_short_buffer() {
        for (p, _, _) in degrees() {
            let b = compress(&vec![0; p.n], s2_len(p));
            for at in [p.n * 9 / 8, s2_len(p) - 1] {
                let mut bad = b.clone();
                bad[at] = 1;
                assert_eq!(decompress(&bad, p.n), None, "n = {} padding byte {at}", p.n);
            }
            assert_eq!(decompress(&b[..p.n * 9 / 8 - 1], p.n), None);
        }
    }

    #[test]
    fn decompress_refuses_a_high_part_above_2047() {
        for (p, _, _) in degrees() {
            // 16 zero bits of unary: the high part passes 2047
            let mut big = vec![0x00, 0x00, 0x00];
            big.resize(s2_len(p), 0);
            assert!(decompress(&big, p.n).is_none());
            let mut top = vec![0; p.n];
            top[0] = -2_047;
            top[1] = 2_047;
            assert_eq!(
                decompress(&compress(&top, s2_len(p)), p.n),
                Some(top.clone())
            );
            top[1] = 2_048;
            assert_eq!(decompress(&compress(&top, s2_len(p)), p.n), None);
        }
    }

    /// `n` coefficients whose squares add up to `target`: as many 2,047 as fit, then the largest
    /// square that still fits, down to 1.
    fn with_norm(n: usize, target: u64) -> Vec<i32> {
        let mut out = vec![0i32; n];
        let mut rest = target;
        for slot in &mut out {
            if rest == 0 {
                break;
            }
            let c = (0..=2_047u64).rev().find(|c| c * c <= rest).unwrap();
            *slot = i32::try_from(c).unwrap();
            rest -= c * c;
        }
        assert_eq!(rest, 0, "target {target} does not fit in {n} coefficients");
        out
    }

    #[test]
    fn the_norm_bound_is_floor_beta_squared_and_inclusive() {
        for (p, _, _) in degrees() {
            // h = 0 and c = 0, so the norm is the sum of s2^2
            let zero = vec![0u32; p.n];
            let at = with_norm(p.n, p.l2_bound);
            assert_eq!(norm(&zero, &at, &zero), p.l2_bound);
            assert!(p.accepts(p.l2_bound));
            let over = with_norm(p.n, p.l2_bound + 1);
            assert_eq!(norm(&zero, &over, &zero), p.l2_bound + 1);
            assert!(!p.accepts(p.l2_bound + 1));
        }
        assert_eq!(FALCON_512_PARAMS.l2_bound, 34_034_726);
        assert_eq!(FALCON_1024_PARAMS.l2_bound, 70_265_242);
    }

    /// A key and signature that pass the public verification equation for `msg` with no signer:
    /// `s2 = 1`, the key `h = c - s1 mod q`, so `c - s2 * h = s1` and the norm is `|s1|^2 + 1`.
    /// Only the public equation is exercised; the key has no trapdoor.
    fn constructed(p: &Params, msg: &[u8], s1: &[i32]) -> (Vec<u8>, Vec<u8>) {
        let salt = [7u8; SALT_LEN];
        let c = hash_to_point(&salt, msg, p.n);
        let q = i64::from(Q);
        let h: Vec<u32> = c
            .iter()
            .zip(s1)
            .map(|(&c, &s)| u32::try_from((i64::from(c) - i64::from(s)).rem_euclid(q)).unwrap())
            .collect();
        let mut bits = Vec::new();
        for v in h {
            bits.extend((0..14).rev().map(|i| (v >> i) & 1 == 1));
        }
        let mut pk = vec![p.logn];
        pk.extend(
            bits.chunks(8)
                .map(|ch| ch.iter().fold(0u8, |a, &b| (a << 1) | u8::from(b)) << (8 - ch.len())),
        );
        let mut s2 = vec![0; p.n];
        s2[0] = 1;
        let mut sig = vec![SIG_HEADER | p.logn];
        sig.extend_from_slice(&salt);
        sig.extend_from_slice(&compress(&s2, s2_len(p)));
        (pk, sig)
    }

    /// The same edge through `verify`: a norm of exactly `floor(beta^2)` verifies, one more does not.
    #[test]
    fn the_acceptance_edge_is_exact_through_verify() {
        for (p, _, _) in degrees() {
            let msg = b"the edge of the norm bound";
            let (pk, sig) = constructed(p, msg, &with_norm(p.n, p.l2_bound - 1));
            assert_eq!((pk.len(), sig.len()), (p.info.public_key, p.info.signature));
            assert_eq!(
                verify(p, &pk, msg, &sig),
                Ok(()),
                "n = {} at the bound",
                p.n
            );
            let (pk, sig) = constructed(p, msg, &with_norm(p.n, p.l2_bound));
            assert_eq!(
                verify(p, &pk, msg, &sig),
                Err(PqReject::Invalid),
                "n = {} one over the bound",
                p.n
            );
        }
    }
}
