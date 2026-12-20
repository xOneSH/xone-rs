//! Verify-only timing of the post-quantum signature schemes against ECRECOVER, the input of the
//! verify gas proposal in docs/pq/verify-gas-bench-2026-12-15.md. Not a gate and not run by CI.
//!
//! Each case times the verify call alone, on a key and signature made once before the loop:
//! ML-DSA-65, SLH-DSA-SHA2-128s, leanSPHINCS 144 and 160 (the frame verifier of `xone-evm`),
//! Falcon-1024 and leanXMSS 144 and 160 (the profile verifiers of this crate). One JSON line per
//! case: p50 and p99 ns of a valid verify, p50 ns of a refused one (one signature byte flipped), and
//! the paired ratio to ECRECOVER (libsecp256k1, the backend of the shipping 0x01): each round times
//! one verify, then eight ECRECOVER calls, so load that changes between rounds cancels out.
//!
//! "gas_ecrecover_rate" is ratio x 3,000 (the BSC#3927 comparison with ECDSA verify);
//! "gas_1_per_ns" is 3,000 + p50 ns (the Tempo#9866 rule: about 1 gas per ns of verify above the
//! ecrecover baseline).
//!
//! `cargo bench -p xone-pq-profile --bench verify_gas -- [rounds]` (default 2000)

#![allow(clippy::unwrap_used, clippy::as_conversions)] // timing code: a panic is the failure signal; ns counts to f64

use std::hint::black_box;
use std::time::Instant;

use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, SecretKey};
use xone_evm::frame_sphincs::{Params, LEAN_SPHINCS_144, LEAN_SPHINCS_160};
use xone_pq_profile::keys::{Falcon1024Key, LeanKey, LeanKey160, MlDsaKey, PqSigningKey};
use xone_pq_profile::msg::{trailer_ok, Kind, Msg36, TRAILER_MAGIC};
use xone_pq_profile::pair::PqPair;

const ECRECOVER_GAS: f64 = 3000.0;

fn sorted(mut v: Vec<f64>) -> Vec<f64> {
    v.sort_by(f64::total_cmp);
    v
}

fn times(n: usize, f: &dyn Fn() -> bool) -> Vec<f64> {
    for _ in 0..n.min(20) {
        black_box(f());
    }
    sorted(
        (0..n)
            .map(|_| {
                let t = Instant::now();
                black_box(f());
                t.elapsed().as_nanos() as f64
            })
            .collect(),
    )
}

fn p(v: &[f64], q: usize) -> f64 {
    v[(v.len() * q / 100).min(v.len() - 1)]
}

struct Case {
    name: &'static str,
    pk: usize,
    sig: usize,
    ok: Box<dyn Fn() -> bool>,
    bad: Box<dyn Fn() -> bool>,
}

fn run(n: usize, c: &Case, ec: &dyn Fn() -> bool) {
    assert!((c.ok)(), "{}: the valid signature must verify", c.name);
    assert!(
        !(c.bad)(),
        "{}: the flipped signature must not verify",
        c.name
    );
    let ok = times(n, &*c.ok);
    let bad = times(n, &*c.bad);
    let ratio = sorted(
        (0..n)
            .map(|_| {
                let t = Instant::now();
                black_box((c.ok)());
                let a = t.elapsed().as_nanos() as f64;
                let t = Instant::now();
                for _ in 0..8 {
                    black_box(ec());
                }
                a / (t.elapsed().as_nanos() as f64 / 8.0)
            })
            .collect(),
    );
    let (p50, r) = (p(&ok, 50), p(&ratio, 50));
    println!(
        "{{\"scheme\":\"{}\",\"pk_bytes\":{},\"sig_bytes\":{},\"rounds\":{n},\"p50_ns\":{p50:.0},\"p99_ns\":{:.0},\"invalid_p50_ns\":{:.0},\"ratio_p50\":{r:.2},\"gas_ecrecover_rate\":{:.0},\"gas_1_per_ns\":{:.0}}}",
        c.name,
        c.pk,
        c.sig,
        p(&ok, 99),
        p(&bad, 50),
        r * ECRECOVER_GAS,
        ECRECOVER_GAS + p50
    );
}

fn flip(sig: &[u8]) -> Vec<u8> {
    let mut b = sig.to_vec();
    let at = b.len() / 2;
    b[at] ^= 1;
    b
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// A seal message: 32 bytes, the magic, the kind code.
fn seal() -> Msg36 {
    let mut m = [0x5au8; 36];
    m[32..35].copy_from_slice(&TRAILER_MAGIC);
    m[35] = Kind::Seal.code();
    assert!(trailer_ok(&m, Kind::Seal));
    m
}

fn profile_case(name: &'static str, pair: PqPair, key: &dyn PqSigningKey, leaf: u32) -> Case {
    let m = seal();
    let pk = key.public_key();
    let sig = key.sign(leaf, &m, Kind::Seal).unwrap();
    let bad = flip(&sig);
    let (pk2, s) = (pk.clone(), sig.clone());
    Case {
        name,
        pk: pk.len(),
        sig: sig.len(),
        ok: Box::new(move || {
            pair.verify(black_box(&pk2), &m, Kind::Seal, black_box(&s))
                .is_some()
        }),
        bad: Box::new(move || {
            pair.verify(black_box(&pk), &m, Kind::Seal, black_box(&bad))
                .is_some()
        }),
    }
}

fn sphincs_case(
    name: &'static str,
    p: &'static Params,
    pk: Vec<u8>,
    m: Vec<u8>,
    sig: Vec<u8>,
) -> Case {
    let bad = flip(&sig);
    let (pk2, m2, s) = (pk.clone(), m.clone(), sig.clone());
    Case {
        name,
        pk: pk.len(),
        sig: sig.len(),
        ok: Box::new(move || p.verify(black_box(&pk2), &m2, black_box(&s))),
        bad: Box::new(move || p.verify(black_box(&pk), &m, black_box(&bad))),
    }
}

fn slh_case() -> Case {
    use fips205::slh_dsa_sha2_128s as slh;
    use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
    let (pk, sk) = slh::KG::keygen_from_seed(&[3u8; slh::N], &[4u8; slh::N], &[5u8; slh::N]);
    let pk = pk.into_bytes();
    let msg = [0x5au8; 32];
    let sig = sk.try_sign(&msg, &[], false).unwrap();
    let mut bad = sig;
    bad[slh::SIG_LEN / 2] ^= 1;
    let verify = move |s: &[u8; slh::SIG_LEN]| {
        slh::PublicKey::try_from_bytes(black_box(pk))
            .is_ok_and(|k| k.verify(&msg, black_box(s), &[]))
    };
    Case {
        name: "SLH-DSA-SHA2-128s (fips205, pure, empty context)",
        pk: slh::PK_LEN,
        sig: slh::SIG_LEN,
        ok: Box::new(move || verify(&sig)),
        bad: Box::new(move || verify(&bad)),
    }
}

fn main() {
    let n: usize = std::env::args()
        .skip(1)
        .find_map(|a| a.parse().ok())
        .unwrap_or(2000);

    let sk = SecretKey::from_secret_bytes([7u8; 32]).unwrap();
    let m = Message::from_digest([0x11u8; 32]);
    let (rid, bytes) = RecoverableSignature::sign_ecdsa_recoverable(m, &sk).serialize_compact();
    let ec = move || {
        RecoverableSignature::from_compact(
            &bytes,
            RecoveryId::try_from(i32::from(u8::from(rid))).unwrap(),
        )
        .and_then(|s| s.recover_ecdsa(black_box(m)))
        .is_ok()
    };
    let e = times(n, &ec);
    println!(
        "{{\"scheme\":\"ECRECOVER (libsecp256k1)\",\"rounds\":{n},\"p50_ns\":{:.0},\"p99_ns\":{:.0},\"gas\":3000}}",
        p(&e, 50),
        p(&e, 99)
    );

    let mut l = include_str!("../../xone-evm/testdata/lean_sphincs_known_answer.hex")
        .lines()
        .map(unhex);
    let (pk144, sig144) = (l.next().unwrap(), l.next().unwrap());
    let m144 = (0..LEAN_SPHINCS_144.message_len)
        .map(|i| u8::try_from(7 * i + 3).unwrap_or(0))
        .collect();
    let row: Vec<&str> = include_str!("../../xone-evm/testdata/lean_sphincs_160_vectors.tsv")
        .lines()
        .map(|r| r.split('\t').collect::<Vec<_>>())
        .find(|r| r.len() == 5 && r[1] == "1")
        .unwrap();

    let cases = [
        profile_case(
            "ML-DSA-65 (ml-dsa, profile verify)",
            PqPair::EcdsaMlDsa65,
            &MlDsaKey::from_seed(&[9; 32]),
            0,
        ),
        slh_case(),
        sphincs_case(
            "leanSPHINCS-144 (frame verifier)",
            &LEAN_SPHINCS_144,
            pk144,
            m144,
            sig144,
        ),
        sphincs_case(
            "leanSPHINCS-160 (frame verifier)",
            &LEAN_SPHINCS_160,
            unhex(row[2]),
            unhex(row[3]),
            unhex(row[4]),
        ),
        profile_case(
            "Falcon-1024 (fn-dsa, profile verify)",
            PqPair::EcdsaFalcon1024,
            &Falcon1024Key::from_seed(&[9; 32]),
            0,
        ),
        profile_case(
            "leanXMSS-144 (lean_xmss, profile verify)",
            PqPair::EcdsaLeanXmss,
            &LeanKey::pruned(&[3; 32], 0, 1023).unwrap(),
            1,
        ),
        profile_case(
            "leanXMSS-160 (leanEthereum/leanVM#1182, profile verify)",
            PqPair::EcdsaLeanXmss160,
            &LeanKey160::pruned(&[3; 32], 0, 1023).unwrap(),
            1,
        ),
    ];
    for c in &cases {
        run(n, c, &ec);
    }
}
