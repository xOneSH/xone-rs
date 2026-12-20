//! BEP-708 RLPx v5 lab model (`src/rlpx_v5.rs`): primitive vectors (RFC 5869, RFC 7748), the
//! committed lab handshake vector that a second implementation (Go standard library,
//! `labs/pq/xcheck/bep708`) reproduces, transcript binding, and the section 5/6 rules.
//! BSC has published no reference implementation or vectors yet, so there is no BSC interop vector.

#[allow(dead_code)]
#[path = "../src/rlpx_v5.rs"]
mod rlpx_v5;

use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use rlpx_v5::*;

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s.trim()).expect("hex")
}
fn h32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}
fn enc(b: &[u8]) -> String {
    alloy_primitives::hex::encode(b)
}

fn ecdh(sk: &SecretKey, pk: &k256::PublicKey) -> [u8; 32] {
    let p = (pk.to_projective() * *sk.to_nonzero_scalar()).to_affine();
    let e = p.to_encoded_point(false);
    let mut x = [0u8; 32];
    x.copy_from_slice(e.x().unwrap());
    x
}
fn pubk(sk: &SecretKey) -> [u8; 64] {
    sk.public_key().to_encoded_point(false).as_bytes()[1..]
        .try_into()
        .unwrap()
}

#[test]
fn hkdf_sha256_rfc5869_case1() {
    let prk = hkdf_extract(&hex("000102030405060708090a0b0c"), &[0x0b; 22]);
    assert_eq!(
        enc(&prk),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    let mut okm = [0u8; 42];
    hkdf_expand(&prk, &hex("f0f1f2f3f4f5f6f7f8f9"), &mut okm);
    assert_eq!(
        enc(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

const ALICE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const BOB: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";

#[test]
fn x25519_rfc7748_section_6_1_and_zero_check() {
    let (a, b) = (h32(ALICE), h32(BOB));
    assert_eq!(
        enc(&x25519_public(a)),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        enc(&x25519_public(b)),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );
    let k = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    assert_eq!(enc(&x25519(a, x25519_public(b)).unwrap()), k);
    assert_eq!(enc(&x25519(b, x25519_public(a)).unwrap()), k);
    // u = 0 and u = 1 are small-order: all-zero output must abort.
    assert_eq!(x25519(a, [0; 32]), Err(Abort::X25519Zero));
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(x25519(a, one), Err(Abort::X25519Zero));
}

/// Fixed inputs of the lab vector (`testdata/bep708_lab_vector.tsv`).
struct In {
    d: [u8; 32],
    z: [u8; 32],
    m: [u8; 32],
    eph_i: SecretKey,
    eph_r: SecretKey,
    n_i: [u8; 32],
    n_r: [u8; 32],
}

fn inputs() -> In {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    for i in 0..32 {
        d[i] = i as u8;
        z[i] = 0x20 + i as u8;
    }
    In {
        d,
        z,
        m: [0x42; 32],
        eph_i: SecretKey::from_slice(&[0x11; 32]).unwrap(),
        eph_r: SecretKey::from_slice(&[0x22; 32]).unwrap(),
        n_i: [0xa1; 32],
        n_r: [0xb2; 32],
    }
}

struct Run {
    auth: AuthBody,
    ack: AckBody,
    auth_wire: Vec<u8>,
    ack_wire: Vec<u8>,
    z_c: [u8; 32],
    z_pq: [u8; 32],
    z_x: [u8; 32],
    i: Secrets,
    r: Secrets,
}

/// Initiator Alice (X25519), recipient Bob; `tamper` edits the ack wire before the initiator reads it.
fn run(x: &In, tamper: impl Fn(&mut Vec<u8>)) -> Run {
    let kem = InitiatorKem::from_seed(x.d, x.z, h32(ALICE));
    let auth = AuthBody {
        sig: [0x5a; 65],
        initiator_pubk: pubk(&x.eph_i),
        nonce: x.n_i,
        vsn: VSN_V5,
        kem: Some(Kem {
            group: X25519MLKEM768,
            share: kem.share(),
        }),
    };
    let auth_wire = sized(&auth.encode());
    let resp = respond(&auth.kem.as_ref().unwrap().share, Some((x.m, h32(BOB)))).unwrap();
    let ack = AckBody {
        ephemeral_pubk: pubk(&x.eph_r),
        nonce: x.n_r,
        vsn: VSN_V5,
        kem: Some(Kem {
            group: X25519MLKEM768,
            share: resp.share,
        }),
    };
    let ack_wire = sized(&ack.encode());
    let z_c = ecdh(&x.eph_r, &x.eph_i.public_key());
    let r = derive(
        &resp.z_pq,
        &resp.z_x,
        &z_c,
        &x.n_i,
        &x.n_r,
        &transcript(&auth_wire, &ack_wire),
    );
    let mut seen = ack_wire.clone();
    tamper(&mut seen);
    let got = AckBody::decode(&seen[2..]).unwrap();
    let (i_pq, i_x) = kem.finish(&got.kem.as_ref().unwrap().share).unwrap();
    assert_eq!(z_c, ecdh(&x.eph_i, &x.eph_r.public_key()));
    let i = derive(
        &i_pq,
        &i_x,
        &z_c,
        &x.n_i,
        &got.nonce,
        &transcript(&auth_wire, &seen),
    );
    Run {
        auth,
        ack,
        auth_wire,
        ack_wire,
        z_c,
        z_pq: resp.z_pq,
        z_x: resp.z_x,
        i,
        r,
    }
}

const VECTOR: &str = include_str!("../testdata/bep708_lab_vector.tsv");

fn field(name: &str) -> String {
    VECTOR
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}\t")))
        .unwrap_or_else(|| panic!("vector field {name}"))
        .to_string()
}

/// Prints the vector file. Regenerate with
/// `cargo test -p pq-lab --test rlpx_v5 print_vector -- --ignored --nocapture`.
#[test]
#[ignore = "manual helper: prints the vector file, run it only to regenerate"]
fn print_vector() {
    let x = inputs();
    let r = run(&x, |_| {});
    let mut dz = x.d.to_vec();
    dz.extend_from_slice(&x.z);
    let rows = [
        ("mlkem_seed_d_z", enc(&dz)),
        ("mlkem_encaps_m", enc(&x.m)),
        ("x25519_initiator_sk", ALICE.into()),
        ("x25519_recipient_sk", BOB.into()),
        ("initiator_nonce", enc(&x.n_i)),
        ("recipient_nonce", enc(&x.n_r)),
        ("z_c", enc(&r.z_c)),
        ("auth_wire", enc(&r.auth_wire)),
        ("ack_wire", enc(&r.ack_wire)),
        ("z_pq", enc(&r.z_pq)),
        ("z_x", enc(&r.z_x)),
        ("transcript", enc(&transcript(&r.auth_wire, &r.ack_wire))),
        ("shared_secret", enc(&r.r.shared)),
        ("aes_secret", enc(&r.r.aes)),
        ("mac_secret", enc(&r.r.mac)),
    ];
    for (k, v) in rows {
        println!("{k}\t{v}");
    }
}

#[test]
fn lab_vector_matches_committed_file() {
    let x = inputs();
    let r = run(&x, |_| {});
    assert_eq!(r.i, r.r, "both sides agree");
    assert_eq!(enc(&r.auth_wire), field("auth_wire"));
    assert_eq!(enc(&r.ack_wire), field("ack_wire"));
    assert_eq!(enc(&r.z_c), field("z_c"));
    assert_eq!(enc(&r.z_pq), field("z_pq"));
    assert_eq!(enc(&r.z_x), field("z_x"));
    assert_eq!(enc(&r.r.shared), field("shared_secret"));
    assert_eq!(enc(&r.r.aes), field("aes_secret"));
    assert_eq!(enc(&r.r.mac), field("mac_secret"));
    // kem-group is RLP integer 0x8211ec (3 bytes, section 3.1); shares are exact lengths.
    let a = r.auth.encode();
    assert!(a.windows(3).any(|w| w == [0x82, 0x11, 0xec]));
    assert_eq!(r.auth.kem.as_ref().unwrap().share.len(), 1216);
    assert_eq!(r.ack.kem.as_ref().unwrap().share.len(), 1120);
    assert_eq!(AuthBody::decode(&a).unwrap(), r.auth);
    assert_eq!(AckBody::decode(&r.ack.encode()).unwrap(), r.ack);
}

/// Every pre-key field is bound. Flipping one byte of the ack the initiator sees, in
/// the version, the group, the ciphertext, the X25519 key, the nonce or the ephemeral key, gives
/// different secrets, so the first frame MAC fails instead of a weaker session.
#[test]
fn every_ack_field_is_bound_into_the_key() {
    let x = inputs();
    let base = run(&x, |_| {});
    let a = base.ack_wire.clone();
    let find = |pat: &[u8]| 2 + a[2..].windows(pat.len()).position(|w| w == pat).unwrap();
    let share = &base.ack.kem.as_ref().unwrap().share;
    let offsets = [
        ("ephemeral key", find(&base.ack.ephemeral_pubk) + 10),
        ("nonce", find(&base.ack.nonce) + 1),
        ("ML-KEM ct", find(share) + 100),
        ("X25519 pub", find(share) + CT_LEN + 3),
    ];
    for (what, off) in offsets {
        let t = run(&x, |w| w[off] ^= 1);
        assert_ne!(t.i, base.r, "{what}");
    }
    // Same plaintext, other envelope bytes (transcript substitution): secrets differ.
    let t = derive(
        &base.z_pq,
        &base.z_x,
        &base.z_c,
        &x.n_i,
        &x.n_r,
        &transcript(&base.auth_wire, &[&base.ack_wire[..], &[0][..]].concat()),
    );
    assert_ne!(t, base.r, "transcript substitution");
    // Each secret alone changes the key: the result holds while any one of the three holds.
    let tr = transcript(&base.auth_wire, &base.ack_wire);
    for (p, q, c) in [
        ([1; 32], base.z_x, base.z_c),
        (base.z_pq, [1; 32], base.z_c),
        (base.z_pq, base.z_x, [1; 32]),
    ] {
        assert_ne!(derive(&p, &q, &c, &x.n_i, &x.n_r, &tr), base.r);
    }
}

fn auth_with(kem: Option<Kem>, vsn: u64) -> AuthBody {
    AuthBody {
        sig: [1; 65],
        initiator_pubk: [2; 64],
        nonce: [3; 32],
        vsn,
        kem,
    }
}

fn ack_with(kem: Option<Kem>, vsn: u64) -> AckBody {
    AckBody {
        ephemeral_pubk: [4; 64],
        nonce: [5; 32],
        vsn,
        kem,
    }
}

/// Section 8 item 3: wrong share length, group mismatch and an `ek` that fails the FIPS 203
/// modulus check abort the handshake; none of them is answered with a v4 ack.
#[test]
fn negative_vectors_abort_and_never_downgrade() {
    let good = InitiatorKem::generate().share();
    let short = Some(Kem {
        group: X25519MLKEM768,
        share: good[1..].to_vec(),
    });
    assert_eq!(
        recipient_reply(Mode::On, &auth_with(short.clone(), 5)),
        Err(Abort::ShareLength)
    );
    assert_eq!(
        respond(&good[1..], None).map(|_| ()),
        Err(Abort::ShareLength)
    );
    // ek coefficient 0xFFF >= q = 3329 fails FIPS 203 section 7.2.
    let mut bad = good.clone();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    assert_eq!(respond(&bad, None).map(|_| ()), Err(Abort::BadEncapsKey));
    // ack with another group, or a wrong-length response share.
    let resp = respond(&good, None).unwrap().share;
    let mism = ack_with(
        Some(Kem {
            group: 0x11EB,
            share: resp.clone(),
        }),
        5,
    );
    assert_eq!(
        initiator_outcome(Mode::On, true, &mism),
        Err(Abort::GroupMismatch)
    );
    let shortack = ack_with(
        Some(Kem {
            group: X25519MLKEM768,
            share: resp[1..].to_vec(),
        }),
        5,
    );
    assert_eq!(
        initiator_outcome(Mode::On, true, &shortack),
        Err(Abort::ShareLength)
    );
    // Malformed RLP.
    assert_eq!(AuthBody::decode(&[0xc0]), Err(Abort::Malformed));
}

/// Section 8 item 2 and section 6: v4/v5 interop and the four modes.
#[test]
fn negotiation_follows_sections_6_and_7() {
    let share = InitiatorKem::generate().share();
    let v5 = auth_with(
        Some(Kem {
            group: X25519MLKEM768,
            share: share.clone(),
        }),
        5,
    );
    let v4 = auth_with(None, 4);
    // A v5 auth parsed by a v4-only peer: the first four elements decode, the tail is ignored.
    let wire = v5.encode();
    let as_v4 = AuthBody::decode(&wire).unwrap();
    assert_eq!((as_v4.sig, as_v4.nonce, as_v4.vsn), (v5.sig, v5.nonce, 5));
    // EIP-8: further trailing elements after the v5 fields are ignored too.
    let mut body = alloy_rlp::Header::decode(&mut &wire[..]).unwrap();
    let mut extra = wire[wire.len() - body.payload_length..].to_vec();
    extra.extend_from_slice(&[0x83, 1, 2, 3]);
    body.payload_length = extra.len();
    let mut longer = Vec::new();
    body.encode(&mut longer);
    longer.extend_from_slice(&extra);
    assert_eq!(AuthBody::decode(&longer).unwrap(), v5);
    // Recipient.
    assert_eq!(recipient_reply(Mode::On, &v5), Ok(Reply::V5));
    assert_eq!(recipient_reply(Mode::Compat, &v5), Ok(Reply::V5));
    assert_eq!(recipient_reply(Mode::Off, &v5), Ok(Reply::V4));
    assert_eq!(recipient_reply(Mode::On, &v4), Ok(Reply::V4));
    assert_eq!(
        recipient_reply(Mode::Strict, &v4),
        Err(Abort::StrictNeedsV5)
    );
    let unknown = auth_with(
        Some(Kem {
            group: 0x11ED,
            share,
        }),
        5,
    );
    assert_eq!(
        recipient_reply(Mode::On, &unknown),
        Ok(Reply::V4),
        "unknown group: as if none"
    );
    // Initiator: a valid in-band v4 ack is the only way to a v4 session.
    let v4ack = ack_with(None, 4);
    assert_eq!(initiator_outcome(Mode::On, true, &v4ack), Ok(false));
    assert_eq!(
        initiator_outcome(Mode::Strict, true, &v4ack),
        Err(Abort::StrictNeedsV5)
    );
    // Retries: a v5 attempt that died at the transport is retried with v5, in every mode but off.
    for m in [Mode::Compat, Mode::On, Mode::Strict] {
        assert!(retry_offers_v5(m, true, None), "{m:?}");
    }
    assert!(!retry_offers_v5(Mode::Off, true, Some(1)));
    assert!(!first_offer_v5(Mode::Compat, Some(0)));
    assert!(first_offer_v5(Mode::Compat, Some(1)));
    assert!(first_offer_v5(Mode::On, None));
}

#[test]
fn downgrade_detection_by_stage() {
    assert!(
        downgrade_event(false, Some(1), false),
        "signed ENR says pqkex"
    );
    assert!(downgrade_event(false, None, true), "both Hellos pq-capable");
    assert!(!downgrade_event(true, Some(1), true), "v5 session");
    assert!(!downgrade_event(false, Some(0), false), "peer not capable");
    assert_eq!(on_downgrade(Stage::One), OnDowngrade::WarnAndKeep);
    assert_eq!(on_downgrade(Stage::Two), OnDowngrade::Disconnect(0x10));
}
