//! Lab prototype of the hybrid RLPx handshake and the ML-KEM timings for the PQ benchmarks.
//! Research only, never linked by a shipping crate (`tests/no_ship.rs`).
//!
//! Since 6 Dec 2026 the lab follows BSC's draft BEP-708 RLPx v5 (`rlpx_v5.rs`, design in
//! `docs/pq/hybrid-kem.md`): secp256k1 ECDH `Z_c`, X25519 `Z_x` and ML-KEM-768 `Z_pq` go into
//! HKDF-SHA256, and the key is bound to `keccak256(auth || ack)`, which carries both ephemeral
//! keys, `ek`, `ct`, the versions and the group. No caller passes a transcript: `handshake` builds
//! it from the messages it exchanges. The earlier one-step combiner
//! (`xone-rlpx-hybrid-v1`, caller-supplied transcript) is gone.

use std::hint::black_box;
use std::time::Instant;

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};

use crate::rlpx_v5::{self as v5, AckBody, AuthBody, Kem, Secrets};

/// x coordinate of `sk * pk`, the RLPx ECDH output (`Z_c`).
pub fn ecdh(sk: &SecretKey, pk: &PublicKey) -> [u8; 32] {
    let p = (pk.to_projective() * *sk.to_nonzero_scalar()).to_affine();
    let e = p.to_encoded_point(false);
    let mut x = [0u8; 32];
    x.copy_from_slice(e.x().expect("not identity"));
    x
}

fn pubk(sk: &SecretKey) -> [u8; 64] {
    sk.public_key().to_encoded_point(false).as_bytes()[1..]
        .try_into()
        .unwrap()
}

/// Both sides of one v5 handshake in one process: auth and ack bodies with the v5 tail, the
/// sized messages, and each side's secrets. `sig` is a stand-in (the lab does not model the v4
/// signature or ECIES), so the initiator's ephemeral key is passed directly.
pub fn handshake(
    init_eph: &SecretKey,
    resp_eph: &SecretKey,
    kem: &v5::InitiatorKem,
    nonces: ([u8; 32], [u8; 32]),
    resp_seeds: Option<([u8; 32], [u8; 32])>,
) -> Result<(Secrets, Secrets, Vec<u8>, Vec<u8>), v5::Abort> {
    let auth = AuthBody {
        sig: [0x5a; 65],
        initiator_pubk: pubk(init_eph),
        nonce: nonces.0,
        vsn: v5::VSN_V5,
        kem: Some(Kem {
            group: v5::X25519MLKEM768,
            share: kem.share(),
        }),
    };
    let auth_wire = v5::sized(&auth.encode());
    // Recipient: decode, (verify sig: not modelled), then and only then the PQ work (section 5).
    let got = AuthBody::decode(&auth_wire[2..])?;
    assert_eq!(v5::recipient_reply(v5::Mode::On, &got)?, v5::Reply::V5);
    let resp = v5::respond(&got.kem.as_ref().unwrap().share, resp_seeds)?;
    let ack = AckBody {
        ephemeral_pubk: pubk(resp_eph),
        nonce: nonces.1,
        vsn: v5::VSN_V5,
        kem: Some(Kem {
            group: v5::X25519MLKEM768,
            share: resp.share,
        }),
    };
    let ack_wire = v5::sized(&ack.encode());
    let r_c = ecdh(resp_eph, &init_eph.public_key());
    let tr = v5::transcript(&auth_wire, &ack_wire);
    let r = v5::derive(&resp.z_pq, &resp.z_x, &r_c, &got.nonce, &ack.nonce, &tr);
    // Initiator.
    let got_ack = AckBody::decode(&ack_wire[2..])?;
    assert!(v5::initiator_outcome(v5::Mode::On, true, &got_ack)?);
    let (i_pq, i_x) = kem.finish(&got_ack.kem.as_ref().unwrap().share)?;
    let i_c = ecdh(init_eph, &resp_eph.public_key());
    let tr = v5::transcript(&auth_wire, &ack_wire);
    let i = v5::derive(&i_pq, &i_x, &i_c, &auth.nonce, &got_ack.nonce, &tr);
    Ok((i, r, auth_wire, ack_wire))
}

fn pct(v: &[u64], per_mille: usize) -> u64 {
    v[(v.len() * per_mille / 1000).min(v.len() - 1)]
}

/// `--kem N`: N timed rounds of each ML-KEM-768 step, of the v5 key schedule, and of one whole v5
/// hybrid handshake (both sides: two secp256k1 ECDH, two X25519, keygen, encaps, decaps, RLP
/// encode/decode, two transcripts, two HKDF schedules), one JSON line each.
pub fn bench(n: usize) {
    let mut t: [Vec<u64>; 5] = Default::default();
    let init_eph = SecretKey::from_slice(&[3; 32]).expect("valid scalar");
    let resp_eph = SecretKey::from_slice(&[5; 32]).expect("valid scalar");
    let tr = [0x33; 32];
    for _ in 0..n.max(1) {
        let s = Instant::now();
        let (ek, dk) = ml_kem_768::KG::try_keygen().expect("rng");
        t[0].push(ns(s));
        let s = Instant::now();
        let (k, ct) = ek.try_encaps().expect("rng");
        t[1].push(ns(s));
        let s = Instant::now();
        let k2 = dk.try_decaps(&ct).expect("decaps");
        t[2].push(ns(s));
        assert_eq!(k, k2);
        let s = Instant::now();
        black_box(v5::derive(
            &k.into_bytes(),
            &[0x44; 32],
            &[0x55; 32],
            &[1; 32],
            &[2; 32],
            &tr,
        ));
        t[3].push(ns(s));
        let s = Instant::now();
        let kem = v5::InitiatorKem::generate();
        let (i, r, _, _) =
            handshake(&init_eph, &resp_eph, &kem, ([1; 32], [2; 32]), None).expect("handshake");
        t[4].push(ns(s));
        assert_eq!(i, r);
    }
    for (name, v) in [
        "keygen",
        "encaps",
        "decaps",
        "v5_key_schedule",
        "v5_hybrid_handshake",
    ]
    .iter()
    .zip(t.iter_mut())
    {
        v.sort_unstable();
        println!(
            "{{\"scheme\":\"fips203/ML-KEM-768\",\"op\":\"{name}\",\"n\":{},\"min_ns\":{},\"p50_ns\":{},\"p95_ns\":{},\"p99_ns\":{},\"max_ns\":{},\"ek_bytes\":{},\"ct_bytes\":{}}}",
            v.len(), v[0], pct(v, 500), pct(v, 950), pct(v, 990), v[v.len() - 1],
            ml_kem_768::EK_LEN, ml_kem_768::CT_LEN
        );
    }
}

fn ns(s: Instant) -> u64 {
    u64::try_from(s.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eph() -> (SecretKey, SecretKey) {
        (
            SecretKey::from_slice(&[3; 32]).unwrap(),
            SecretKey::from_slice(&[5; 32]).unwrap(),
        )
    }

    #[test]
    fn both_sides_derive_the_same_secrets() {
        let (a, b) = eph();
        let kem = v5::InitiatorKem::generate();
        let (i, r, auth, ack) = handshake(&a, &b, &kem, ([1; 32], [2; 32]), None).unwrap();
        assert_eq!(i, r);
        assert_ne!(i.aes, i.mac);
        // BEP-708 section 3.3 adds 1,223 B to auth and 1,127 B to ack (RLP overhead included).
        let v4_auth = AuthBody {
            kem: None,
            vsn: v5::VSN_V4,
            ..AuthBody::decode(&auth[2..]).unwrap()
        };
        let v4_ack = AckBody {
            kem: None,
            vsn: v5::VSN_V4,
            ..AckBody::decode(&ack[2..]).unwrap()
        };
        assert_eq!(auth.len() - 2 - v4_auth.encode().len(), 1_223);
        assert_eq!(ack.len() - 2 - v4_ack.encode().len(), 1_127);
    }

    #[test]
    fn bench_runs() {
        bench(2);
    }
}
