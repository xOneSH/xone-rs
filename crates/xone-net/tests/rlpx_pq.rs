#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! BEP-708 RLPx v5 behind the `rlpx-pq` feature: the vendored ecies copy against unmodified
//! `reth-ecies` in both directions, v5 to v5, v5 against v4, and the section 8 negative cases.
#![cfg(feature = "rlpx-pq")]

use alloy_primitives::bytes::Bytes;
use aws_lc_rs::agreement;
use futures::{SinkExt, StreamExt};
use reth_ecies::stream::ECIESStream as Reth;
use secp256k1::SecretKey;
use xone_net::ecies_pq::kem::{self, Abort, AckBody, AuthBody, Kem, Mode, PqOpts, Reply};
use xone_net::ecies_pq::stream::ECIESStream as Ours;
use xone_net::rlpx::{peer_id, validate_pq, Cap, Conn, LocalHello, PqMode};

fn key(n: u8) -> SecretKey {
    SecretKey::from_secret_bytes([n; 32]).unwrap()
}

fn opts(mode: Mode) -> PqOpts {
    PqOpts::new(mode)
}

macro_rules! echo {
    ($a:expr, $b:expr) => {{
        $a.send(Bytes::from_static(b"ping")).await.unwrap();
        assert_eq!($b.next().await.unwrap().unwrap().as_ref(), b"ping");
        $b.send(Bytes::from_static(b"pong")).await.unwrap();
        assert_eq!($a.next().await.unwrap().unwrap().as_ref(), b"pong");
    }};
}

// ------------------------------------------------ flag off: interoperates with reth-ecies

#[tokio::test]
async fn off_ours_client_reth_server() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let (c, s) = tokio::join!(
        Ours::connect(a, key(1), peer_id(&key(2)), opts(Mode::Off)),
        Reth::incoming(b, key(2)),
    );
    let (mut c, mut s) = (c.unwrap(), s.unwrap());
    assert!(!c.is_pq());
    echo!(c, s);
}

#[tokio::test]
async fn off_reth_client_ours_server() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let (c, s) = tokio::join!(
        Reth::connect(a, key(1), peer_id(&key(2))),
        Ours::incoming(b, key(2), opts(Mode::Off)),
    );
    let (mut c, mut s) = (c.unwrap(), s.unwrap());
    assert!(!s.is_pq());
    echo!(c, s);
}

// ------------------------------------------------ v5

#[tokio::test]
async fn v5_to_v5_is_a_hybrid_session() {
    for (cm, sm) in [
        (Mode::On, Mode::On),
        (Mode::On, Mode::Compat),
        (Mode::Strict, Mode::Strict),
    ] {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (c, s) = tokio::join!(
            Ours::connect(a, key(1), peer_id(&key(2)), opts(cm)),
            Ours::incoming(b, key(2), opts(sm)),
        );
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        assert!(c.is_pq() && s.is_pq(), "{cm:?} to {sm:?}");
        echo!(c, s);
    }
}

#[tokio::test]
async fn compat_dials_v5_only_when_the_enr_says_pqkex() {
    for (enr, want) in [(None, false), (Some(0), false), (Some(1), true)] {
        let (a, b) = tokio::io::duplex(1 << 16);
        let o = PqOpts {
            enr_pqkex: enr,
            ..opts(Mode::Compat)
        };
        let (c, s) = tokio::join!(
            Ours::connect(a, key(1), peer_id(&key(2)), o),
            Ours::incoming(b, key(2), opts(Mode::On)),
        );
        assert_eq!(c.unwrap().is_pq(), want, "enr {enr:?}");
        assert_eq!(s.unwrap().is_pq(), want);
    }
}

#[tokio::test]
async fn v5_initiator_against_a_v4_responder_gets_v4() {
    // unmodified reth-ecies ignores the EIP-8 tail and answers a v4 ack
    let (a, b) = tokio::io::duplex(1 << 16);
    let (c, s) = tokio::join!(
        Ours::connect(a, key(1), peer_id(&key(2)), opts(Mode::On)),
        Reth::incoming(b, key(2)),
    );
    let (mut c, mut s) = (c.unwrap(), s.unwrap());
    assert!(!c.is_pq());
    echo!(c, s);
    // our own responder with the flag off does the same
    let (a, b) = tokio::io::duplex(1 << 16);
    let (c, s) = tokio::join!(
        Ours::connect(a, key(1), peer_id(&key(2)), opts(Mode::On)),
        Ours::incoming(b, key(2), opts(Mode::Off)),
    );
    let (mut c, mut s) = (c.unwrap(), s.unwrap());
    assert!(!c.is_pq() && !s.is_pq());
    echo!(c, s);
}

#[tokio::test]
async fn strict_refuses_anything_that_is_not_v5() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let (c, _s) = tokio::join!(
        Ours::connect(a, key(1), peer_id(&key(2)), opts(Mode::Strict)),
        Reth::incoming(b, key(2)),
    );
    assert!(c.is_err(), "strict initiator against a v4 responder");
    let (a, b) = tokio::io::duplex(1 << 16);
    let (_c, s) = tokio::join!(
        Reth::connect(a, key(1), peer_id(&key(2))),
        Ours::incoming(b, key(2), opts(Mode::Strict)),
    );
    assert!(s.is_err(), "strict responder against a v4 initiator");
}

// ------------------------------------------------ Conn: Hello, pq flag, downgrade event

fn hello() -> LocalHello {
    LocalHello {
        name: "t".into(),
        caps: vec![Cap::eth(101)],
    }
}

#[tokio::test]
async fn conn_reports_the_session_and_counts_a_downgrade() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let (h1, h2) = (hello(), hello());
    let (c, s) = tokio::join!(
        Conn::connect_pq(a, key(1), peer_id(&key(2)), &h1, opts(Mode::On)),
        Conn::accept_pq(b, key(2), &h2, opts(Mode::On)),
    );
    let (c, s) = (c.unwrap(), s.unwrap());
    assert!(c.pq && s.pq);

    // v4 session, the peer's ENR says pqkex 1: a downgrade event, counted, not dropped (stage 0)
    let before = kem::counters::downgrade();
    let (a, b) = tokio::io::duplex(1 << 16);
    let o = PqOpts {
        enr_pqkex: Some(1),
        ..opts(Mode::Compat)
    };
    let (c, s) = tokio::join!(
        Conn::connect_pq(a, key(1), peer_id(&key(2)), &h1, o),
        Conn::accept_pq(b, key(2), &h2, opts(Mode::Off)),
    );
    let (c, _s) = (c.unwrap(), s.unwrap());
    assert!(!c.pq);
    assert!(kem::counters::downgrade() > before);
}

// ------------------------------------------------ rules and BEP-708 section 8 negative cases

fn auth(vsn: u64, group: u16, share_len: usize) -> AuthBody {
    AuthBody {
        vsn,
        kem: Some(Kem {
            group,
            share: vec![7; share_len],
        }),
    }
}

#[test]
fn recipient_and_initiator_rules() {
    let ok = auth(5, kem::X25519MLKEM768, kem::INIT_SHARE_LEN);
    assert_eq!(kem::recipient_reply(Mode::On, &ok), Ok(Reply::V5));
    assert_eq!(kem::recipient_reply(Mode::Off, &ok), Ok(Reply::V4));
    // wrong share length aborts, it is not answered with a v4 ack
    let short = auth(5, kem::X25519MLKEM768, kem::INIT_SHARE_LEN - 1);
    assert_eq!(
        kem::recipient_reply(Mode::On, &short),
        Err(Abort::ShareLength)
    );
    // unknown group or a v4 version: as if nothing was offered
    assert_eq!(
        kem::recipient_reply(Mode::On, &auth(5, 0x11EB, 3)),
        Ok(Reply::V4)
    );
    assert_eq!(
        kem::recipient_reply(Mode::On, &auth(4, kem::X25519MLKEM768, 3)),
        Ok(Reply::V4)
    );
    assert_eq!(
        kem::recipient_reply(Mode::Strict, &auth(4, 0x11EB, 3)),
        Err(Abort::StrictNeedsV5)
    );

    let ack = |g, n| AckBody {
        vsn: 5,
        kem: Some(Kem {
            group: g,
            share: vec![7; n],
        }),
    };
    assert_eq!(
        kem::initiator_outcome(
            Mode::On,
            true,
            &ack(kem::X25519MLKEM768, kem::RESP_SHARE_LEN)
        ),
        Ok(true)
    );
    assert_eq!(
        kem::initiator_outcome(Mode::On, true, &ack(0x11EB, kem::RESP_SHARE_LEN)),
        Err(Abort::GroupMismatch)
    );
    assert_eq!(
        kem::initiator_outcome(Mode::On, true, &ack(kem::X25519MLKEM768, 9)),
        Err(Abort::ShareLength)
    );
    let v4 = AckBody { vsn: 4, kem: None };
    assert_eq!(kem::initiator_outcome(Mode::On, true, &v4), Ok(false));
    assert_eq!(
        kem::initiator_outcome(Mode::Strict, true, &v4),
        Err(Abort::StrictNeedsV5)
    );
}

#[test]
fn a_failed_v5_attempt_is_never_retried_as_v4() {
    // reset, timeout or abort of a v5 attempt: the next attempt is v5 in every mode but off
    for m in [Mode::Compat, Mode::On, Mode::Strict] {
        assert!(kem::retry_offers_v5(m, true, None), "{m:?}");
    }
    assert!(!kem::retry_offers_v5(Mode::Off, true, None));
    assert!(!kem::retry_offers_v5(Mode::Compat, false, None));
    assert!(kem::downgrade_event(false, Some(1), false));
    assert!(kem::downgrade_event(false, None, true));
    assert!(!kem::downgrade_event(true, Some(1), true));
}

#[test]
fn malformed_bodies_and_shares_abort() {
    assert_eq!(AuthBody::decode(&[0xc0]), Err(Abort::Malformed)); // no fixed fields
    assert_eq!(
        AuthBody::decode(&[0xc4, 0x80, 0x80, 0x80, 0x04]),
        Ok(AuthBody { vsn: 4, kem: None })
    );
    assert_eq!(AuthBody::decode(&[0x80]), Err(Abort::Malformed)); // a string, not a list
    assert_eq!(AuthBody::decode(&[0xc5, 0x80, 0x80]), Err(Abort::Malformed)); // truncated
    let i = kem::InitiatorKem::generate();
    let share = i.share();
    assert_eq!(share.len(), kem::INIT_SHARE_LEN);
    assert!(matches!(kem::respond(&share[1..]), Err(Abort::ShareLength)));
    // ek with a coefficient >= q fails the FIPS 203 modulus check
    let mut bad = share.clone();
    bad[0] = 0xff;
    bad[1] = 0xff;
    assert_eq!(kem::respond(&bad).err(), Some(Abort::BadEncapsKey));
    // small-order X25519 key (all zero) gives the all-zero output: abort
    let mut zero = share.clone();
    zero[kem::EK_LEN..].fill(0);
    assert_eq!(kem::respond(&zero).err(), Some(Abort::X25519Zero));
    // a round trip agrees
    let r = kem::respond(&share).unwrap();
    assert_eq!(r.share.len(), kem::RESP_SHARE_LEN);
    assert_eq!(i.finish(&r.share).unwrap(), (r.z_pq, r.z_x));
    assert_eq!(i.finish(&r.share[1..]).err(), Some(Abort::ShareLength));
}

// ------------------------------------------------ lab vector: the key schedule

fn vector(name: &str) -> Vec<u8> {
    const V: &str = include_str!("../../../labs/pq/testdata/bep708_lab_vector.tsv");
    let l = V
        .lines()
        .find(|l| l.split('\t').next() == Some(name))
        .unwrap();
    alloy_primitives::hex::decode(l.split('\t').nth(1).unwrap()).unwrap()
}

fn arr(name: &str) -> [u8; 32] {
    vector(name).try_into().unwrap()
}

/// `labs/pq/testdata/bep708_lab_vector.tsv` through the shipping schedule (aws-lc-rs HKDF, keccak)
/// and the shipping X25519. ML-KEM keys and encapsulation are random in aws-lc-rs, so `Z_pq`
/// enters as data here.
#[test]
fn lab_vector_key_schedule() {
    let tr = kem::transcript(&vector("auth_wire"), &vector("ack_wire"));
    assert_eq!(tr, arr("transcript"));
    let s = kem::derive(
        &arr("z_pq"),
        &arr("z_x"),
        &arr("z_c"),
        &arr("initiator_nonce"),
        &arr("recipient_nonce"),
        &tr,
    );
    assert_eq!(s.aes, arr("aes_secret"));
    assert_eq!(s.mac, arr("mac_secret"));

    let sk = |n| agreement::PrivateKey::from_private_key(&agreement::X25519, &arr(n)).unwrap();
    let (i, r) = (sk("x25519_initiator_sk"), sk("x25519_recipient_sk"));
    let z = |a: &agreement::PrivateKey, b: &agreement::PrivateKey| {
        let p =
            agreement::UnparsedPublicKey::new(&agreement::X25519, b.compute_public_key().unwrap());
        agreement::agree(a, p, (), |k| Ok::<_, ()>(k.to_vec())).unwrap()
    };
    assert_eq!(z(&i, &r), arr("z_x"));
    assert_eq!(z(&r, &i), arr("z_x"));
}

// ------------------------------------------------ flags

#[test]
fn pq_flag_is_refused_on_50_and_51() {
    assert_eq!(validate_pq(PqMode::Off, 50), Ok(()));
    assert_eq!(validate_pq(PqMode::Off, 51), Ok(()));
    for m in [PqMode::Compat, PqMode::On, PqMode::Strict] {
        assert!(validate_pq(m, 50).is_err());
        assert!(validate_pq(m, 51).is_err());
        assert_eq!(validate_pq(m, 551), Ok(()));
    }
}
