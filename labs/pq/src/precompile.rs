//! Lab-only PQ signature-verify precompiles. Nothing here ships: `tests/no_ship.rs`
//! keeps this crate and its libraries out of `bin/xone`. Two drafts are modelled exactly as written:
//!
//! - EIP-8355 `VERIFY_MLDSA44/65/87` (0x12-0x14): input `pk ++ sig ++ msg`, empty FIPS 204 context,
//!   always 32 bytes out (1 valid, 0 otherwise), gas `BASE + 6 * ceil(msg_len / 32)`.
//! - EIP-8052 Falcon-512 split into `FALCON_HASH_TO_POINT_SHAKE256`, `FALCON_HASH_TO_POINT_KECCAKPRNG`
//!   (1000 gas each) and `FALCON_CORE` (2000 gas). Addresses are TBD in the EIP; the lab uses none.
//!
//! - BSC BEP-736 (merged Draft, 3 Dec 2026) `MLDSA44VERIFY` (0x101) and `SLHDSASHA2128SVERIFY`
//!   (0x102): input `pk ++ msg(32) ++ sig`, exact length, pure mode, empty context, 1 or 0 out,
//!   fixed gas 10,000 and 60,000. Modelled for comparison with EIP-8355; see `docs/pq/precompile-lab.md`
//!   section 6.
//! - BEP-736 for Hooke as bnb-chain/BEPs#743 and bnb-chain/bsc#3927 have it (both open,
//!   UNVERIFIED-upstream): `MLDSA65VERIFY` (0x71, fixed 9,000) and `SLHDSASHA2128SVERIFY` (0x72, fixed
//!   30,000), same input and output rules. Devnet profile rows `BEP743_*`; see
//!   `docs/pq/bsc-bep736-hooke.md`.
//!
//! Interpretation choices where EIP-8052 is open are listed in `docs/pq/precompile-lab.md` section 3.

use alloy_primitives::keccak256;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use sha3::digest::{ExtendableOutput, Update, XofReader};

pub const ONE: [u8; 32] = {
    let mut w = [0u8; 32];
    w[31] = 1;
    w
};

// ---------------------------------------------------------------- EIP-8355 ML-DSA

/// One EIP-8355 precompile: address, parameter set sizes and base gas.
#[derive(Clone, Copy, Debug)]
pub struct MlDsaPc {
    pub name: &'static str,
    pub address: u8,
    pub pk_len: usize,
    pub sig_len: usize,
    pub base_gas: u64,
}

pub const MLDSA44: MlDsaPc = MlDsaPc {
    name: "VERIFY_MLDSA44",
    address: 0x12,
    pk_len: 1312,
    sig_len: 2420,
    base_gas: 6500,
};
pub const MLDSA65: MlDsaPc = MlDsaPc {
    name: "VERIFY_MLDSA65",
    address: 0x13,
    pk_len: 1952,
    sig_len: 3309,
    base_gas: 9000,
};
pub const MLDSA87: MlDsaPc = MlDsaPc {
    name: "VERIFY_MLDSA87",
    address: 0x14,
    pk_len: 2592,
    sig_len: 4627,
    base_gas: 13500,
};
#[cfg_attr(not(test), allow(dead_code))]
pub const MLDSA_ALL: [MlDsaPc; 3] = [MLDSA44, MLDSA65, MLDSA87];

impl MlDsaPc {
    /// `BASE + 6 * ceil(max(0, L - PK_LEN - SIG_LEN) / 32)`.
    pub fn gas(&self, input_len: usize) -> u64 {
        let m = input_len.saturating_sub(self.pk_len + self.sig_len) as u64;
        self.base_gas + 6 * m.div_ceil(32)
    }

    /// Output word. Never fails apart from gas (charged by the caller first).
    pub fn run(&self, input: &[u8]) -> [u8; 32] {
        let ok = match self.address {
            0x12 => verify_mldsa::<MlDsa44>(input, self.pk_len, self.sig_len),
            0x13 => verify_mldsa::<MlDsa65>(input, self.pk_len, self.sig_len),
            _ => verify_mldsa::<MlDsa87>(input, self.pk_len, self.sig_len),
        };
        if ok {
            ONE
        } else {
            [0; 32]
        }
    }
}

fn verify_mldsa<P: MlDsaParams>(input: &[u8], pk_len: usize, sig_len: usize) -> bool {
    if input.len() < pk_len + sig_len {
        return false;
    }
    let (pk, rest) = input.split_at(pk_len);
    let (sig, msg) = rest.split_at(sig_len);
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<P>::try_from(pk),
        EncodedSignature::<P>::try_from(sig),
    ) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&pk);
    ml_dsa::Signature::<P>::decode(&sig).is_some_and(|s| vk.verify_with_context(msg, &[], &s))
}

// ---------------------------------------------------------------- BSC BEP-736
// Used by tests/bep736.rs; the timing loop already covers ML-DSA-44 through the EIP-8355 row.

/// Which FIPS scheme a BEP-736 precompile verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Bep736Scheme {
    MlDsa44,
    /// The Hooke rows of bnb-chain/BEPs#743 only.
    MlDsa65,
    SlhDsaSha2_128s,
}

/// One BEP-736 precompile (bnb-chain/BEPs `BEP-736.md` at `22dab0ff`, sections 4.1-4.4).
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub struct Bep736Pc {
    pub name: &'static str,
    pub address: u16,
    pub scheme: Bep736Scheme,
    pub pk_len: usize,
    pub sig_len: usize,
    pub gas: u64,
}

/// BEP-736 signs exactly 32 bytes; the length is part of the input check.
#[allow(dead_code)]
pub const BEP736_MSG_LEN: usize = 32;

#[allow(dead_code)]
pub const BEP736_MLDSA44: Bep736Pc = Bep736Pc {
    name: "MLDSA44VERIFY",
    address: 0x101,
    scheme: Bep736Scheme::MlDsa44,
    pk_len: 1312,
    sig_len: 2420,
    gas: 10_000,
};
#[allow(dead_code)]
pub const BEP736_SLHDSA128S: Bep736Pc = Bep736Pc {
    name: "SLHDSASHA2128SVERIFY",
    address: 0x102,
    scheme: Bep736Scheme::SlhDsaSha2_128s,
    pk_len: 32,
    sig_len: 7856,
    gas: 60_000,
};

// BEP-736 as bnb-chain/BEPs#743 (head `d8c0b847`, open, updated 15 Dec 2026) and bnb-chain/bsc#3927
// (head `4d45611b`, open) change it for the Hooke fork: ML-DSA-65 at 0x71 for a fixed 9,000 gas and
// SLH-DSA-SHA2-128s at 0x72 for a fixed 30,000 gas, exact-length `pk ++ msg(32) ++ sig`, pure ML-DSA and
// SLH-DSA with an empty context, a 32-byte 1 or 0 and never a revert. UNVERIFIED-upstream: neither PR
// is merged. Lab rows for a devnet profile only; the 22dab0ff rows above stay (the 0x0101 devnet
// verifier, the fuzz target and the verify cache use them).

/// BEPs#743 `MLDSA65VERIFY` (Hooke).
#[allow(dead_code)]
pub const BEP743_MLDSA65: Bep736Pc = Bep736Pc {
    name: "MLDSA65VERIFY",
    address: 0x71,
    scheme: Bep736Scheme::MlDsa65,
    pk_len: 1952,
    sig_len: 3309,
    gas: 9_000,
};
/// BEPs#743 `SLHDSASHA2128SVERIFY` (Hooke).
#[allow(dead_code)]
pub const BEP743_SLHDSA128S: Bep736Pc = Bep736Pc {
    name: "SLHDSASHA2128SVERIFY",
    address: 0x72,
    scheme: Bep736Scheme::SlhDsaSha2_128s,
    pk_len: 32,
    sig_len: 7856,
    gas: 30_000,
};

#[allow(dead_code)]
impl Bep736Pc {
    pub fn input_len(&self) -> usize {
        self.pk_len + BEP736_MSG_LEN + self.sig_len
    }

    /// `pk ++ msg ++ sig`; any other length, or an encoding the standard rejects, is 0. Never reverts.
    pub fn run(&self, input: &[u8]) -> [u8; 32] {
        if input.len() != self.input_len() {
            return [0; 32];
        }
        let (pk, rest) = input.split_at(self.pk_len);
        let (msg, sig) = rest.split_at(BEP736_MSG_LEN);
        let ok = match self.scheme {
            Bep736Scheme::MlDsa44 => {
                let (Ok(pk), Ok(sig)) = (
                    EncodedVerifyingKey::<MlDsa44>::try_from(pk),
                    EncodedSignature::<MlDsa44>::try_from(sig),
                ) else {
                    return [0; 32];
                };
                let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(&pk);
                ml_dsa::Signature::<MlDsa44>::decode(&sig)
                    .is_some_and(|s| vk.verify_with_context(msg, &[], &s))
            }
            Bep736Scheme::MlDsa65 => {
                let (Ok(pk), Ok(sig)) = (
                    EncodedVerifyingKey::<MlDsa65>::try_from(pk),
                    EncodedSignature::<MlDsa65>::try_from(sig),
                ) else {
                    return [0; 32];
                };
                let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk);
                ml_dsa::Signature::<MlDsa65>::decode(&sig)
                    .is_some_and(|s| vk.verify_with_context(msg, &[], &s))
            }
            Bep736Scheme::SlhDsaSha2_128s => {
                use fips205::slh_dsa_sha2_128s as slh;
                use fips205::traits::{SerDes as _, Verifier as _};
                let sig: [u8; slh::SIG_LEN] = sig.try_into().expect("length checked");
                <[u8; slh::PK_LEN]>::try_from(pk)
                    .ok()
                    .and_then(|pk| slh::PublicKey::try_from_bytes(pk).ok())
                    .is_some_and(|pk| pk.verify(msg, &sig, &[]))
            }
        };
        if ok {
            ONE
        } else {
            [0; 32]
        }
    }
}

// ---------------------------------------------------------------- EIP-8052 Falcon-512

pub const N: usize = 512;
pub const Q: u32 = 12289;
pub const SALT_LEN: usize = 40;
pub const SIG_LEN: usize = 666; // salt ++ compressed s2 zero-padded to 626 bytes
pub const PK_LEN: usize = 896; // 512 x 14-bit coefficients, no header byte
pub const C_LEN: usize = 896;
/// Falcon-512 floor(beta^2). The NIST reference accepts `norm <= bound`; EIP-8052 writes `<`.
pub const L2_BOUND: u64 = 34_034_726;
pub const H2P_GAS: u64 = 1000;
pub const CORE_GAS: u64 = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Xof {
    Shake256,
    KeccakPrng,
}

/// HashToPoint over `salt ++ msg`, rejection below 5q = 61445 on 16-bit big-endian chunks.
pub fn hash_to_point(xof: Xof, salt: &[u8], msg: &[u8]) -> [u16; N] {
    let mut c = [0u16; N];
    let mut i = 0;
    fn take(t: u16, c: &mut [u16; N], i: &mut usize) {
        if t < 61445 && *i < N {
            c[*i] = (t as u32 % Q) as u16;
            *i += 1;
        }
    }
    match xof {
        Xof::Shake256 => {
            let mut h = sha3::Shake256::default();
            h.update(salt);
            h.update(msg);
            let mut r = h.finalize_xof();
            while i < N {
                let mut b = [0u8; 2];
                r.read(&mut b);
                take(u16::from_be_bytes(b), &mut c, &mut i);
            }
        }
        Xof::KeccakPrng => {
            // ZKNOX Keccak-CTR: state = keccak256(salt ++ msg); block_k = keccak256(state ++ u64_be(k)).
            let mut buf = Vec::with_capacity(salt.len() + msg.len());
            buf.extend_from_slice(salt);
            buf.extend_from_slice(msg);
            let state = keccak256(&buf);
            let mut k = 0u64;
            while i < N {
                let mut b = [0u8; 40];
                b[..32].copy_from_slice(state.as_slice());
                b[32..].copy_from_slice(&k.to_be_bytes());
                let blk = keccak256(b);
                for ch in blk.as_chunks::<2>().0 {
                    take(u16::from_be_bytes([ch[0], ch[1]]), &mut c, &mut i);
                }
                k += 1;
            }
        }
    }
    c
}

/// 14-bit big-endian packing of 512 coefficients (896 bytes). `None` on a value >= q.
pub fn unpack14(b: &[u8]) -> Option<[u16; N]> {
    if b.len() != 896 {
        return None;
    }
    let mut out = [0u16; N];
    let (mut acc, mut bits, mut j) = (0u32, 0u32, 0usize);
    for &x in b {
        acc = (acc << 8) | x as u32;
        bits += 8;
        if bits >= 14 {
            bits -= 14;
            let v = (acc >> bits) & 0x3fff;
            if v >= Q {
                return None;
            }
            out[j] = v as u16;
            j += 1;
        }
    }
    Some(out)
}

pub fn pack14(c: &[u16; N]) -> [u8; 896] {
    let mut out = [0u8; 896];
    let (mut acc, mut bits, mut j) = (0u32, 0u32, 0usize);
    for &v in c {
        acc = (acc << 14) | v as u32;
        bits += 14;
        while bits >= 8 {
            bits -= 8;
            out[j] = (acc >> bits) as u8;
            j += 1;
        }
    }
    out
}

/// Falcon compressed-signature decoding (spec 3.11.2): sign bit, 7 low bits, unary high part.
/// Rejects -0, |s| > 2047, a short buffer, and nonzero trailing bits.
pub fn decompress(b: &[u8]) -> Option<[i16; N]> {
    let mut out = [0i16; N];
    let (mut acc, mut bits, mut p) = (0u32, 0u32, 0usize);
    let mut next = |acc: &mut u32, bits: &mut u32| -> Option<()> {
        let x = *b.get(p)?;
        p += 1;
        *acc = (*acc << 8) | x as u32;
        *bits += 8;
        Some(())
    };
    for o in out.iter_mut() {
        while bits < 8 {
            next(&mut acc, &mut bits)?;
        }
        let byte = (acc >> (bits - 8)) & 0xff;
        bits -= 8;
        let neg = byte >> 7;
        let mut m = byte & 0x7f;
        loop {
            if bits == 0 {
                next(&mut acc, &mut bits)?;
            }
            bits -= 1;
            if (acc >> bits) & 1 != 0 {
                break;
            }
            m += 128;
            if m > 2047 {
                return None;
            }
        }
        if neg == 1 && m == 0 {
            return None;
        }
        *o = if neg == 1 { -(m as i16) } else { m as i16 };
        acc &= (1u32 << bits).wrapping_sub(1);
    }
    if acc & ((1u32 << bits).wrapping_sub(1)) != 0 || b[p..].iter().any(|&x| x != 0) {
        return None;
    }
    Some(out)
}

// Negacyclic NTT over Z_12289[x]/(x^512+1), tables built once.
struct Ntt {
    psi: [u32; N],     // psi^i
    psi_inv: [u32; N], // psi^-i
    w: Vec<u32>,       // omega^k, omega = psi^2
    w_inv: Vec<u32>,
    n_inv: u32,
}

fn pw(mut b: u32, mut e: u32) -> u32 {
    let mut r = 1u64;
    let mut b64 = b as u64 % Q as u64;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b64 % Q as u64;
        }
        b64 = b64 * b64 % Q as u64;
        e >>= 1;
    }
    b = r as u32;
    b
}

fn ntt_tables() -> &'static Ntt {
    static T: std::sync::OnceLock<Ntt> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        // 11 generates Z_12289^*; psi has order 1024.
        let g = (2..Q)
            .find(|&g| pw(g, (Q - 1) / 2) != 1 && pw(g, (Q - 1) / 3) != 1)
            .unwrap();
        let psi = pw(g, (Q - 1) / 1024);
        let pinv = pw(psi, Q - 2);
        let (mut a, mut b) = ([0u32; N], [0u32; N]);
        for i in 0..N {
            a[i] = pw(psi, i as u32);
            b[i] = pw(pinv, i as u32);
        }
        let om = pw(psi, 2);
        let oinv = pw(om, Q - 2);
        Ntt {
            psi: a,
            psi_inv: b,
            w: (0..N as u32).map(|k| pw(om, k)).collect(),
            w_inv: (0..N as u32).map(|k| pw(oinv, k)).collect(),
            n_inv: pw(N as u32, Q - 2),
        }
    })
}

fn cyclic(a: &mut [u32; N], w: &[u32]) {
    // iterative radix-2 Cooley-Tukey, bit-reversed input
    let mut j = 0;
    for i in 1..N {
        let mut bit = N >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= N {
        let step = N / len;
        for s in (0..N).step_by(len) {
            for k in 0..len / 2 {
                let t = a[s + k + len / 2] * w[k * step] % Q;
                let u = a[s + k];
                a[s + k] = (u + t) % Q;
                a[s + k + len / 2] = (u + Q - t) % Q;
            }
        }
        len <<= 1;
    }
}

/// a * b in Z_q[x]/(x^512+1).
pub fn polymul(a: &[u32; N], b: &[u32; N]) -> [u32; N] {
    let t = ntt_tables();
    let (mut x, mut y) = ([0u32; N], [0u32; N]);
    for i in 0..N {
        x[i] = a[i] * t.psi[i] % Q;
        y[i] = b[i] * t.psi[i] % Q;
    }
    cyclic(&mut x, &t.w);
    cyclic(&mut y, &t.w);
    for i in 0..N {
        x[i] = x[i] * y[i] % Q;
    }
    cyclic(&mut x, &t.w_inv);
    for (v, p) in x.iter_mut().zip(t.psi_inv.iter()) {
        *v = *v * t.n_inv % Q * p % Q;
    }
    x
}

/// `FALCON_HASH_TO_POINT_*`: input `msg(32) ++ salt(40) ++ s2(626)`; out: packed c (896 bytes).
/// `None` is the EIP's error case (all gas burned).
pub fn h2p_precompile(xof: Xof, input: &[u8]) -> Option<[u8; 896]> {
    if input.len() != 32 + SIG_LEN {
        return None;
    }
    let (m, sig) = input.split_at(32);
    decompress(&sig[SALT_LEN..])?; // well-formedness of s2, as the EIP's step 2 asks
    Some(pack14(&hash_to_point(xof, &sig[..SALT_LEN], m)))
}

/// Squared norm of (c - s2*h, s2), centred.
fn norm(c: &[u16; N], s2: &[i16; N], h: &[u16; N]) -> u64 {
    let s2q: [u32; N] = std::array::from_fn(|i| (s2[i] as i32).rem_euclid(Q as i32) as u32);
    let hq: [u32; N] = std::array::from_fn(|i| h[i] as u32);
    let p = polymul(&s2q, &hq);
    let mut n = 0u64;
    for i in 0..N {
        let mut v = (c[i] as i64 - p[i] as i64).rem_euclid(Q as i64);
        if v > (Q / 2) as i64 {
            v -= Q as i64;
        }
        n += (v * v) as u64 + (s2[i] as i64 * s2[i] as i64) as u64;
    }
    n
}

/// Falcon core check with the NIST bound (`<=`).
pub fn core(sig: &[u8], h: &[u16; N], c: &[u16; N]) -> Option<bool> {
    let s2 = decompress(&sig[SALT_LEN..])?;
    Some(norm(c, &s2, h) <= L2_BOUND)
}

/// `FALCON_CORE`: input `sig(666) ++ pk(896, coefficient domain) ++ c(896)`.
/// Out: `Some(ONE)` valid, `Some(empty)` well-formed but invalid, `None` error (gas burned).
pub fn core_precompile(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() != SIG_LEN + PK_LEN + C_LEN {
        return None;
    }
    let h = unpack14(&input[SIG_LEN..SIG_LEN + PK_LEN])?;
    let c = unpack14(&input[SIG_LEN + PK_LEN..])?;
    Some(if core(&input[..SIG_LEN], &h, &c)? {
        ONE.to_vec()
    } else {
        Vec::new()
    })
}

#[cfg_attr(not(test), allow(dead_code))]
/// Full verify of a NIST-format KAT signature (`nonce`, `msg`, compressed s2 of any length <= 625).
pub fn falcon_verify(xof: Xof, pk_with_header: &[u8], salt: &[u8], msg: &[u8], s2c: &[u8]) -> bool {
    if pk_with_header.len() != 897 || pk_with_header[0] != 0x09 || s2c.len() > 626 {
        return false;
    }
    let Some(h) = unpack14(&pk_with_header[1..]) else {
        return false;
    };
    let mut sig = [0u8; SIG_LEN];
    sig[..SALT_LEN].copy_from_slice(salt);
    sig[SALT_LEN..SALT_LEN + s2c.len()].copy_from_slice(s2c);
    let c = hash_to_point(xof, salt, msg);
    core(&sig, &h, &c) == Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        alloy_primitives::hex::decode(s.trim()).unwrap()
    }

    /// The precompile lengths are a second copy of the shipping size table.
    #[test]
    fn precompile_lengths_match_the_shipping_pq_sizes() {
        for (pc, id) in [(MLDSA65, 0x0002), (MLDSA87, 0x0003)] {
            let s = xone_primitives::pq_sizes(id).unwrap();
            assert_eq!(
                (pc.pk_len, pc.sig_len),
                (s.public_key, s.signature),
                "{}",
                pc.name
            );
        }
    }

    #[test]
    fn polymul_matches_schoolbook() {
        let a: [u32; N] = std::array::from_fn(|i| (i as u32 * 7919 + 3) % Q);
        let b: [u32; N] = std::array::from_fn(|i| (i as u32 * 104729 + 11) % Q);
        let mut s = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let v = a[i] as i64 * b[j] as i64;
                if i + j < N {
                    s[i + j] += v
                } else {
                    s[i + j - N] -= v
                }
            }
        }
        let want: [u32; N] = std::array::from_fn(|i| s[i].rem_euclid(Q as i64) as u32);
        assert_eq!(polymul(&a, &b), want);
    }

    #[test]
    fn pack14_round_trips_and_rejects_q() {
        let c: [u16; N] = std::array::from_fn(|i| (i as u32 * 31 % Q) as u16);
        assert_eq!(unpack14(&pack14(&c)).unwrap(), c);
        let mut bad = c;
        bad[5] = Q as u16;
        assert!(unpack14(&pack14(&bad)).is_none());
    }

    /// NIST `sm` (round 3): sig_len(2) ++ nonce(40) ++ msg ++ 0x29 ++ compressed s2.
    /// (pk with header, nonce, msg, compressed s2)
    type Kat = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    fn kats(file: &str) -> Vec<Kat> {
        let text =
            std::fs::read_to_string(format!("{}/testdata/{file}", env!("CARGO_MANIFEST_DIR")))
                .unwrap();
        let mut out = Vec::new();
        let (mut mlen, mut pk) = (0usize, Vec::new());
        for l in text.lines() {
            if let Some(v) = l.strip_prefix("mlen = ") {
                mlen = v.trim().parse().unwrap()
            }
            if let Some(v) = l.strip_prefix("pk = ") {
                pk = hex(v)
            }
            if let Some(v) = l.strip_prefix("sm = ") {
                let sm = hex(v);
                let sl = u16::from_be_bytes([sm[0], sm[1]]) as usize;
                let nonce = sm[2..42].to_vec();
                let msg = sm[42..42 + mlen].to_vec();
                let s = &sm[42 + mlen..];
                assert_eq!(s.len(), sl);
                assert_eq!(s[0], 0x29);
                out.push((pk.clone(), nonce, msg, s[1..].to_vec()));
            }
        }
        out
    }

    fn run_kats(file: &str, xof: Xof, other: Xof) {
        let v = kats(file);
        assert_eq!(v.len(), 100);
        for (pk, nonce, msg, s2) in &v {
            assert!(falcon_verify(xof, pk, nonce, msg, s2), "{file} valid");
            assert!(
                !falcon_verify(other, pk, nonce, msg, s2),
                "{file} other XOF must fail"
            );
            let mut m2 = msg.clone();
            m2[0] ^= 1;
            assert!(
                !falcon_verify(xof, pk, nonce, &m2, s2),
                "{file} flipped message must fail"
            );
        }
    }

    #[test]
    fn falcon_verify_rejects_malformed_inputs() {
        let (pk, nonce, msg, s2) = kats("falcon512-KAT.rsp").remove(0);
        let ok = |pk: &[u8], s2: &[u8]| falcon_verify(Xof::Shake256, pk, &nonce, &msg, s2);
        assert!(ok(&pk, &s2));
        let mut bad = pk.clone();
        bad[0] = 0x0a; // wrong header byte
        assert!(!ok(&bad, &s2));
        assert!(!ok(&pk[..896], &s2));
        let mut long = pk.clone();
        long.push(0);
        assert!(!ok(&long, &s2));
        // Zero padding up to 626 bytes is the same signature; one more byte is refused.
        let mut padded = s2.clone();
        padded.resize(626, 0);
        assert!(ok(&pk, &padded));
        padded.push(0);
        assert!(!ok(&pk, &padded));
        padded.push(0);
        assert!(!ok(&pk, &padded));
    }

    #[test]
    fn norm_centres_residues_at_the_half_modulus() {
        let (zero_s, zero_h) = ([0i16; N], [0u16; N]);
        let mut c = [0u16; N];
        // q/2 = 6144 stays positive; 6145 and 7000 wrap to -(q - c).
        for (v, want) in [(6144u32, 6144u64), (6145, 6144), (7000, 5289), (12288, 1)] {
            c[0] = v as u16;
            assert_eq!(norm(&c, &zero_s, &zero_h), want * want, "c = {v}");
        }
        // The s2 term counts too.
        let mut s = [0i16; N];
        s[3] = -5;
        assert_eq!(norm(&[0; N], &s, &zero_h), 25);
    }

    #[test]
    fn falcon512_nist_kats() {
        run_kats("falcon512-KAT.rsp", Xof::Shake256, Xof::KeccakPrng);
    }

    #[test]
    fn ethfalcon512_kats() {
        run_kats("ethfalcon512-KAT.rsp", Xof::KeccakPrng, Xof::Shake256);
    }

    #[test]
    fn falcon_precompile_split_matches_full_verify() {
        // Build an EIP-shaped call from a KAT: a 32-byte message is the precompile shape, so hash
        // the KAT through the split API with its own message bytes via the internal path, and check
        // the precompile I/O shapes and error cases.
        let (pk, nonce, msg, s2) = kats("falcon512-KAT.rsp").remove(0);
        let mut sig = [0u8; SIG_LEN];
        sig[..40].copy_from_slice(&nonce);
        sig[40..40 + s2.len()].copy_from_slice(&s2);
        let c = pack14(&hash_to_point(Xof::Shake256, &nonce, &msg));
        let mut input = sig.to_vec();
        input.extend_from_slice(&pk[1..]);
        input.extend_from_slice(&c);
        assert_eq!(core_precompile(&input), Some(ONE.to_vec()));
        // a different challenge is well-formed but invalid: empty output
        let c2 = pack14(&hash_to_point(Xof::Shake256, &nonce, b"other"));
        input[SIG_LEN + PK_LEN..].copy_from_slice(&c2);
        assert_eq!(core_precompile(&input), Some(Vec::new()));
        // wrong length and a coefficient >= q are errors
        assert_eq!(core_precompile(&input[1..]), None);
        let mut bad = input.clone();
        bad[SIG_LEN] = 0xff;
        bad[SIG_LEN + 1] = 0xff;
        assert_eq!(core_precompile(&bad), None);
        // h2p I/O: 32 + 666 in, 896 out; a bad s2 encoding is an error
        let mut h = vec![0x11u8; 32];
        h.extend_from_slice(&sig);
        assert_eq!(
            h2p_precompile(Xof::Shake256, &h).map(|c| c.len()),
            Some(896)
        );
        assert_eq!(h2p_precompile(Xof::KeccakPrng, &h[1..]), None);
        h[32 + 40..].fill(0); // all-zero s2 cannot decode (unary terminator missing)
        assert_eq!(h2p_precompile(Xof::Shake256, &h), None);
    }

    /// Falcon compressed encoding (spec 3.11.1) of `v`, as bits, then zero padding to `total` bytes.
    fn compress(v: &[i16; N], total: usize) -> (Vec<u8>, usize) {
        let mut bits = Vec::new();
        for &x in v {
            bits.push(x < 0);
            let m = x.unsigned_abs();
            bits.extend((0..7).rev().map(|i| (m >> i) & 1 == 1));
            bits.extend(std::iter::repeat_n(false, usize::from(m >> 7)));
            bits.push(true);
        }
        let pad = bits.len().div_ceil(8) * 8 - bits.len();
        bits.extend(std::iter::repeat_n(false, pad));
        let mut out: Vec<u8> = bits
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | u8::from(b)))
            .collect();
        out.resize(total, 0);
        (out, pad)
    }

    #[test]
    fn decompress_round_trips_and_checks_bounds() {
        let v: [i16; N] = std::array::from_fn(|i| match i % 6 {
            0 => (i as i16 * 37) % 2048,
            1 => -((i as i16 * 53) % 2047) - 1,
            2 => 0,
            3 => 127,
            4 => -128,
            _ => 128 + (i as i16 % 5) * 300,
        });
        let (b, _) = compress(&v, 1000);
        assert_eq!(decompress(&b), Some(v));
        // The bound is |s| <= 2047: accepted at 2047 and -2047, refused at 2048.
        for (x, ok) in [(2047, true), (-2047, true), (2048, false), (-2048, false)] {
            let mut w = [0i16; N];
            w[0] = x;
            let (b, _) = compress(&w, 626);
            assert_eq!(decompress(&b).is_some(), ok, "coefficient {x}");
        }
        // A buffer that ends before 512 coefficients are read is refused.
        let (b, _) = compress(&v, 1000);
        let stream = b.iter().rposition(|&x| x != 0).unwrap() + 1;
        assert!(decompress(&b[..stream]).is_some());
        assert!(decompress(&b[..stream - 1]).is_none());
    }

    #[test]
    fn decompress_rejects_nonzero_padding_bits_and_trailing_bytes() {
        let mut w = [0i16; N];
        w[0] = 128; // 10 bits for this coefficient: the stream ends 7 bits into a byte
        let (b, pad) = compress(&w, 626);
        assert_eq!(pad, 7);
        assert!(decompress(&b).is_some());
        let end = (512usize * 9 + 1).div_ceil(8) - 1;
        // Any one of the padding bits set, and nothing else wrong.
        for k in 0..pad {
            let mut x = b.clone();
            x[end] |= 1 << k;
            assert!(decompress(&x).is_none(), "padding bit {k}");
        }
        // A nonzero byte after the stream, padding bits clean.
        let mut x = b.clone();
        x[end + 1] = 1;
        assert!(decompress(&x).is_none());
        let mut x = b;
        *x.last_mut().unwrap() = 1;
        assert!(decompress(&x).is_none());
    }

    #[test]
    fn mldsa_empty_message_and_exact_lengths() {
        use ml_dsa::{Keypair, SigningKey};
        fn go<P: MlDsaParams>(pc: &MlDsaPc) {
            let sk = SigningKey::<P>::from_seed(&[3u8; 32].into());
            let pk = sk.verifying_key().encode().to_vec();
            for msg in [&b""[..], b"x", &[0xa5; 64]] {
                let sig = sk.expanded_key().sign_deterministic(msg, &[]).unwrap();
                let input = [&pk[..], &sig.encode()[..], msg].concat();
                assert_eq!(input.len(), pc.pk_len + pc.sig_len + msg.len());
                assert_eq!(pc.run(&input), ONE, "{} msg_len {}", pc.name, msg.len());
                assert_eq!(pc.run(&input[..input.len() - 1]), [0; 32]);
                let mut bad = input.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert_eq!(pc.run(&bad), [0; 32]);
            }
            assert_eq!(pc.gas(0), pc.base_gas);
            assert_eq!(pc.gas(pc.pk_len + pc.sig_len), pc.base_gas);
            assert_eq!(pc.gas(pc.pk_len + pc.sig_len + 1), pc.base_gas + 6);
            assert_eq!(pc.gas(pc.pk_len + pc.sig_len + 32), pc.base_gas + 6);
            assert_eq!(pc.gas(pc.pk_len + pc.sig_len + 33), pc.base_gas + 12);
        }
        go::<MlDsa44>(&MLDSA44);
        go::<MlDsa65>(&MLDSA65);
        go::<MlDsa87>(&MLDSA87);
    }

    #[test]
    fn decompress_rejects_minus_zero_and_trailing_bits() {
        // first coefficient: sign 1, low 0000000, terminator 1 -> -0
        let mut b = vec![0u8; 626];
        b[0] = 0x80;
        b[1] = 0x80;
        assert!(decompress(&b).is_none());
    }

    /// Wycheproof `testvectors_v1/mldsa_{44,65,87}_verify_test.json`, empty-context cases only
    /// (the precompile has no context field). The committed `testdata/mldsa_wycheproof.tsv` is a
    /// subset; `PQ_LAB_WYCHEPROOF_TSV=<file from testdata/wycheproof-tsv.py>` runs every case.
    #[test]
    fn mldsa_wycheproof_vectors() {
        let path = std::env::var("PQ_LAB_WYCHEPROOF_TSV").unwrap_or_else(|_| {
            format!(
                "{}/testdata/mldsa_wycheproof.tsv",
                env!("CARGO_MANIFEST_DIR")
            )
        });
        let text = std::fs::read_to_string(path).unwrap();
        let (mut n, mut valid) = (0, 0);
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(move || {
                for l in text.lines().filter(|l| !l.starts_with('#')) {
                    let f: Vec<&str> = l.split('\t').collect();
                    let pc = MLDSA_ALL.iter().find(|p| p.name.ends_with(f[0])).unwrap();
                    let mut input = hex(f[2]); // pk ++ sig ++ msg
                    input.extend(hex(f[4]));
                    input.extend(hex(f[3]));
                    let want = f[5] == "valid";
                    let got = pc.run(&input) == ONE;
                    assert_eq!(got, want, "{} tcId {}", pc.name, f[1]);
                    n += 1;
                    valid += want as usize;
                }
                assert!(n >= 30 && valid >= 3, "{n} cases, {valid} valid");
                println!("wycheproof: {n} cases, {valid} valid");
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// EIP-8355 test cases 1-3: SHA-256 of the assembled inputs, outputs and gas.
    #[test]
    fn eip8355_cases() {
        use sha2::{Digest, Sha256};
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(move || {
                let text = std::fs::read_to_string(format!(
                    "{}/testdata/mldsa_wycheproof.tsv",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .unwrap();
                let row = |id: &str| -> Vec<u8> {
                    let f: Vec<&str> = text
                        .lines()
                        .find(|l| l.starts_with(&format!("44\t{id}\t")))
                        .unwrap()
                        .split('\t')
                        .collect();
                    [hex(f[2]), hex(f[4]), hex(f[3])].concat() // pk ++ sig ++ msg
                };
                let (c1, c2) = (row("1"), row("8"));
                assert_eq!(
                    alloy_primitives::hex::encode(Sha256::digest(&c1)),
                    "872ee5f073e71700e7f355e5e086cf380127390a6b5d0cc3e5912f42db4f25ae"
                );
                assert_eq!(
                    alloy_primitives::hex::encode(Sha256::digest(&c2)),
                    "56d2be7f5895ade316de20f76b4fa7138f8e232fd59fda6ba5faf879ed63b0cd"
                );
                assert_eq!((MLDSA44.run(&c1), MLDSA44.gas(c1.len())), (ONE, 6506));
                assert_eq!((MLDSA44.run(&c2), MLDSA44.gas(c2.len())), ([0; 32], 6506));
                let c3 = b"This is invalid input";
                assert_eq!((MLDSA44.run(c3), MLDSA44.gas(c3.len())), ([0; 32], 6500));
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
