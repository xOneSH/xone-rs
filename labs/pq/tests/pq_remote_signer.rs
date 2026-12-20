#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! The proposed PQ remote-signer envelope (`docs/pq/keystore.md`), lab client against the lab
//! custody stub (software ML-DSA-65). A signature over `M'` that comes back through the envelope
//! verifies through the lab `verify_hybrid` path and the lab EIP-8355 precompile (empty ctx).
//! The stub refuses a wrong domain, a non-empty ctx, a malformed or tampered message and a stale
//! fence; vote and timeout `M'` sizes are pinned. Shipping `xone-custody` logic still refuses
//! any algorithm other than 1. Lab only: no PQ id is active and nothing here is a shipping surface.

#[allow(dead_code)]
#[path = "../src/pq_signer.rs"]
mod pq_signer;
#[allow(dead_code)]
#[path = "../src/precompile.rs"]
mod precompile;

use alloy_primitives::{keccak256, Address, Bytes, B256};
use alloy_rlp::RlpEncodable;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Verifier as _};
use k256::ecdsa::SigningKey;
use pq_signer::{
    request, sign, Event, LabCustody, Refusal, ALG_ML_DSA_65, MAX_MESSAGE, MAX_REQUEST,
};
use precompile::{MLDSA65, ONE};
use xone_primitives::{
    hybrid_message, never_active, verify_hybrid, AlgorithmId, CryptoError, Domain, HybridKey,
    HybridSignature, PqVerifier, PublicKey, Secp256k1Verifier, Signature,
};
use xone_signer::custody::{Custody, KeyBackend};

struct Fips204MlDsa65;

impl PqVerifier for Fips204MlDsa65 {
    fn algorithm(&self) -> u16 {
        ALG_ML_DSA_65
    }
    fn verify(&self, ctx: &[u8], msg: &[u8], key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let key: [u8; ml_dsa_65::PK_LEN] = key.try_into().map_err(|_| CryptoError::Mismatch)?;
        let sig: &[u8; ml_dsa_65::SIG_LEN] = sig.try_into().map_err(|_| CryptoError::Mismatch)?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(key).map_err(|_| CryptoError::Mismatch)?;
        pk.verify(msg, sig, ctx)
            .then_some(())
            .ok_or(CryptoError::Mismatch)
    }
}

#[derive(RlpEncodable)]
struct BlockInfo {
    hash: B256,
    round: u64,
    number: u64,
}
/// geth `VoteForSign`: the RLP the vote digest is taken over.
#[derive(RlpEncodable)]
struct VoteForSign {
    info: BlockInfo,
    gap_number: u64,
}
/// geth `TimeoutForSign`.
#[derive(RlpEncodable)]
struct TimeoutForSign {
    round: u64,
    gap_number: u64,
}

fn vote_msg(round: u64, number: u64, gap: u64) -> Vec<u8> {
    alloy_rlp::encode(VoteForSign {
        info: BlockInfo {
            hash: B256::repeat_byte(0xab),
            round,
            number,
        },
        gap_number: gap,
    })
}

fn framed(domain: Domain, msg: &[u8]) -> Vec<u8> {
    hybrid_message(
        domain,
        AlgorithmId::Secp256k1Keccak.id(),
        ALG_ML_DSA_65,
        msg,
    )
}

fn custody() -> LabCustody {
    LabCustody::new(&[0x22; 32])
}

/// In-memory transport straight to the stub.
fn direct(c: &LabCustody) -> impl FnMut(&str, &str, &[u8]) -> (u16, String) + '_ {
    |m, p, b| c.handle(m, p, b)
}

fn lab_active(id: u16) -> bool {
    id == ALG_ML_DSA_65
}

/// Round trip: key from `/v1/publicKeys`, signature over `M'` through the envelope, then the lab
/// `verify_hybrid` path (with a secp256k1 half signed locally) and the lab precompile.
#[test]
fn round_trip_verifies_through_verify_hybrid_and_the_precompile() {
    let c = custody();
    let mut t = direct(&c);
    let pk = pq_signer::public_key(&mut t).unwrap();
    assert_eq!(pk, c.public_key());
    for (domain, msg) in [
        (Domain::VoteV2, vote_msg(7, 100, 450)),
        (
            Domain::TimeoutV2,
            alloy_rlp::encode(TimeoutForSign {
                round: 9,
                gap_number: 450,
            }),
        ),
    ] {
        let m = framed(domain, &msg);
        let sig = sign(&mut t, &pk, domain, &m, 1).unwrap();

        // precompile: pk ++ sig ++ M', empty ctx
        let mut input = pk.clone();
        input.extend_from_slice(&sig);
        input.extend_from_slice(&m);
        assert_eq!(MLDSA65.run(&input), ONE, "{domain:?}");
        let mut other = input.clone();
        *other.last_mut().unwrap() ^= 1;
        assert_eq!(MLDSA65.run(&other), [0; 32], "{domain:?} tampered");

        // verify_hybrid: classical half over keccak256(M'), PQ half from the signer
        let ec = SigningKey::from_slice(&[0x11; 32]).unwrap();
        let p = ec.verifying_key().to_encoded_point(false);
        let addr = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
        let (cs, rec) = ec
            .sign_prehash_recoverable(keccak256(&m).as_slice())
            .unwrap();
        let mut classical = cs.to_bytes().to_vec();
        classical.push(rec.to_byte());
        let key = HybridKey {
            classical: PublicKey {
                algorithm: AlgorithmId::Secp256k1Keccak,
                bytes: Bytes::copy_from_slice(addr.as_slice()),
            },
            pq_algorithm: ALG_ML_DSA_65,
            pq: pk.clone().into(),
        };
        let hs = HybridSignature {
            classical: Signature {
                algorithm: AlgorithmId::Secp256k1Keccak,
                bytes: classical.into(),
            },
            pq_algorithm: ALG_ML_DSA_65,
            pq: sig.into(),
        };
        let v = |active: &dyn Fn(u16) -> bool, msg: &[u8]| {
            verify_hybrid(
                &Secp256k1Verifier,
                &Fips204MlDsa65,
                active,
                domain,
                msg,
                &key,
                &hs,
            )
        };
        assert_eq!(v(&lab_active, &msg), Ok(()), "{domain:?}");
        assert_eq!(
            v(&never_active, &msg),
            Err(CryptoError::Reserved(ALG_ML_DSA_65))
        );
        let mut bad = msg.clone();
        bad[0] ^= 1;
        assert!(v(&lab_active, &bad).is_err(), "{domain:?} other message");
    }
}

/// The PQ key listed beside an algorithm 1 entry is found; two PQ entries, none, or a 409 that
/// is not a stale fence are refused.
#[test]
fn discovery_and_conflicts_are_read_strictly() {
    let c = custody();
    let pq = serde_json::from_str::<serde_json::Value>(&c.handle("GET", "/v1/publicKeys", b"").1)
        .unwrap()[0]
        .clone();
    let classical =
        serde_json::json!({"algorithm": 1, "address": format!("0x{}", "42".repeat(20))});
    let list = |v: Vec<serde_json::Value>| {
        move |_: &str, _: &str, _: &[u8]| (200, serde_json::Value::from(v.clone()).to_string())
    };
    let got = pq_signer::public_key(&mut list(vec![classical.clone(), pq.clone()])).unwrap();
    assert_eq!(got, c.public_key());
    assert!(pq_signer::public_key(&mut list(vec![classical.clone()])).is_err());
    assert!(pq_signer::public_key(&mut list(vec![pq.clone(), pq])).is_err());

    let pk = c.public_key().to_vec();
    let m = framed(Domain::VoteV2, &vote_msg(1, 2, 3));
    for body in [
        "{}",
        r#"{"error":"other","presented":1,"current":2}"#,
        r#"{"error":"stale_fence"}"#,
    ] {
        let mut t = |_: &str, _: &str, _: &[u8]| (409, body.to_string());
        assert_eq!(
            sign(&mut t, &pk, Domain::VoteV2, &m, 1),
            Err(Refusal::Protocol("409 is not a stale_fence")),
            "{body}"
        );
    }
}

fn post(c: &LabCustody, body: &str) -> (u16, String) {
    c.handle("POST", "/v1/sign", body.as_bytes())
}

fn code(r: &(u16, String)) -> String {
    serde_json::from_str::<serde_json::Value>(&r.1).unwrap()["error"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn wrong_domain_is_refused() {
    let c = custody();
    let m = framed(Domain::VoteV2, &vote_msg(1, 2, 3));
    // envelope domain differs from the tag inside M'
    let r = post(&c, &request(Domain::TimeoutV2, &m, 1));
    assert_eq!((r.0, code(&r).as_str()), (400, "domain_mismatch"));
    // a domain the stub never signs, and an unknown one
    let r = post(
        &c,
        &request(Domain::SignTx, &framed(Domain::SignTx, b"x"), 1),
    );
    assert_eq!((r.0, code(&r).as_str()), (403, "domain_not_allowed"));
    let body = request(Domain::VoteV2, &m, 1).replace("xone/vote-v2", "xone/nope");
    assert_eq!(code(&post(&c, &body)), "unknown_domain");
    // a framing for another id pair is not this signer's M'
    let other = hybrid_message(Domain::VoteV2, 1, 0x0003, b"payload");
    assert_eq!(
        code(&post(&c, &request(Domain::VoteV2, &other, 1))),
        "domain_mismatch"
    );
    // a bare message (no frame) is refused
    assert_eq!(
        code(&post(&c, &request(Domain::VoteV2, b"payload", 1))),
        "not_a_framed_message"
    );
    assert!(c.events().is_empty(), "nothing was signed or persisted");
}

#[test]
fn non_empty_ctx_is_refused() {
    let c = custody();
    let m = framed(Domain::VoteV2, &vote_msg(1, 2, 3));
    let base = request(Domain::VoteV2, &m, 1);
    for ctx in ["\"xone/vote-v2\"", "\"0x00\"", "7", "null"] {
        let body = base.replacen('{', &format!("{{\"ctx\":{ctx},"), 1);
        assert_eq!(code(&post(&c, &body)), "ctx_not_empty", "{ctx}");
    }
    // an unknown field is refused too; an empty ctx is the same request as none
    let body = base.replacen('{', "{\"extra\":1,", 1);
    assert_eq!(code(&post(&c, &body)), "bad_envelope");
    let body = base.replacen('{', "{\"ctx\":\"0x\",", 1);
    assert_eq!(post(&c, &body).0, 200);
}

#[test]
fn tampered_message_is_refused() {
    let c = custody();
    let mut honest = direct(&c);
    let pk = pq_signer::public_key(&mut honest).unwrap();
    let m = framed(Domain::VoteV2, &vote_msg(1, 2, 3));

    // request tampered in flight: the frame header is damaged, the stub refuses
    let mut flip_header = |meth: &str, p: &str, b: &[u8]| {
        let mut t: serde_json::Value = serde_json::from_slice(b).unwrap_or_default();
        if let Some(s) = t.get("message").and_then(|s| s.as_str()) {
            let mut raw = alloy_primitives::hex::decode(s).unwrap();
            raw[0] ^= 1;
            t["message"] = alloy_primitives::hex::encode_prefixed(raw).into();
            return c.handle(meth, p, t.to_string().as_bytes());
        }
        c.handle(meth, p, b)
    };
    match sign(&mut flip_header, &pk, Domain::VoteV2, &m, 1) {
        Err(Refusal::Http(400, b)) => assert!(b.contains("not_a_framed_message"), "{b}"),
        other => panic!("{other:?}"),
    }

    // request payload tampered: the stub signs what it was sent, the client sees another echo
    let mut flip_payload = |meth: &str, p: &str, b: &[u8]| {
        let mut t: serde_json::Value = serde_json::from_slice(b).unwrap_or_default();
        if let Some(s) = t.get("message").and_then(|s| s.as_str()) {
            let mut raw = alloy_primitives::hex::decode(s).unwrap();
            *raw.last_mut().unwrap() ^= 1;
            t["message"] = alloy_primitives::hex::encode_prefixed(raw).into();
            return c.handle(meth, p, t.to_string().as_bytes());
        }
        c.handle(meth, p, b)
    };
    assert_eq!(
        sign(&mut flip_payload, &pk, Domain::VoteV2, &m, 2),
        Err(Refusal::Protocol("echo of message"))
    );

    // reply tampered: the echoed message, then the signature, then the domain
    for field in ["message", "signature", "domain"] {
        let mut tamper = |meth: &str, p: &str, b: &[u8]| {
            let (st, body) = c.handle(meth, p, b);
            if p != "/v1/sign" || st != 200 {
                return (st, body);
            }
            let mut v: serde_json::Value = serde_json::from_str(&body).unwrap();
            if field == "domain" {
                v[field] = "xone/timeout-v2".into();
            } else {
                let mut raw = alloy_primitives::hex::decode(v[field].as_str().unwrap()).unwrap();
                *raw.last_mut().unwrap() ^= 1;
                v[field] = alloy_primitives::hex::encode_prefixed(raw).into();
            }
            (st, v.to_string())
        };
        assert!(
            matches!(
                sign(&mut tamper, &pk, Domain::VoteV2, &m, 3),
                Err(Refusal::Protocol(_))
            ),
            "{field}"
        );
    }

    // the honest path on the same stub still works afterwards
    assert!(sign(&mut honest, &pk, Domain::VoteV2, &m, 4).is_ok());
}

#[test]
fn stale_fence_is_refused_and_the_fence_is_recorded_before_the_key_is_used() {
    let c = custody();
    let mut t = direct(&c);
    let pk = pq_signer::public_key(&mut t).unwrap();
    let m = framed(Domain::VoteV2, &vote_msg(5, 50, 450));
    assert!(sign(&mut t, &pk, Domain::VoteV2, &m, 10).is_ok());
    assert_eq!(
        sign(&mut t, &pk, Domain::VoteV2, &m, 9),
        Err(Refusal::StaleFence {
            presented: 9,
            current: 10
        })
    );
    // the same fence again is accepted (v1 rule: only a lower token is stale)
    assert!(sign(&mut t, &pk, Domain::VoteV2, &m, 10).is_ok());
    assert!(sign(&mut t, &pk, Domain::VoteV2, &m, 11).is_ok());
    assert_eq!(
        c.events(),
        [
            Event::Persist(10),
            Event::Sign,
            Event::Sign,
            Event::Persist(11),
            Event::Sign
        ]
    );
}

#[test]
fn oversized_requests_are_refused() {
    let c = custody();
    let big = framed(Domain::VoteV2, &vec![0u8; MAX_MESSAGE]);
    assert_eq!(
        code(&post(&c, &request(Domain::VoteV2, &big, 1))),
        "message_too_large"
    );
    let r = c.handle("POST", "/v1/sign", &vec![b' '; MAX_REQUEST + 1]);
    assert_eq!(r.0, 413);
}

/// `M'` for a vote and a timeout, worst case (every integer at `u64::MAX`), against the AWS KMS
/// RAW limit (4 KB, vendor statement, not verified by us) and the custody request cap (16 KiB).
#[test]
fn vote_and_timeout_message_sizes_are_pinned() {
    let vote = framed(Domain::VoteV2, &vote_msg(u64::MAX, u64::MAX, u64::MAX));
    let timeout = framed(
        Domain::TimeoutV2,
        &alloy_rlp::encode(TimeoutForSign {
            round: u64::MAX,
            gap_number: u64::MAX,
        }),
    );
    // arithmetic: 14 (label) + 2 + 2 + 1 + tag, plus the RLP of the signed fields
    // vote: inner list (hash 33 + 2 u64 at 9 = 51, 1-byte header) 52, plus gap 9 = 61, so the
    // outer list needs a 2-byte header: 63
    assert_eq!(vote.len(), 14 + 5 + "xone/vote-v2".len() + 63);
    // timeout: list(2 u64 at 9 each = 18) + 1-byte header = 19
    assert_eq!(timeout.len(), 14 + 5 + "xone/timeout-v2".len() + 19);
    for m in [&vote, &timeout] {
        assert!(m.len() < 4096);
        assert!(request(Domain::VoteV2, m, u64::MAX).len() < 16 * 1024);
        assert!(m.len() <= MAX_MESSAGE);
    }
}

struct NoKey;
impl KeyBackend for NoKey {
    fn address(&self) -> Address {
        Address::repeat_byte(0x42)
    }
    fn sign_rs(&self, _: &B256) -> Result<[u8; 64], CryptoError> {
        Err(CryptoError::Sign)
    }
}

/// The shipping custody service (`xone_signer::custody`) is unchanged: algorithm 1 and `digest`
/// only. The PQ envelope is refused by it, and it lists no PQ key.
#[test]
fn shipping_custody_still_refuses_any_algorithm_but_1() {
    let dir = tempfile::tempdir().unwrap();
    let c = Custody::open(NoKey, dir.path()).unwrap();
    let digest = format!("0x{}", "11".repeat(32));
    for alg in [0u16, 2, 3, 4, 5, 255] {
        let body = format!(
            r#"{{"version":1,"algorithm":{alg},"domain":"xone/vote-v2","digest":"{digest}","fence":1}}"#
        );
        let (st, b) = c.handle("POST", "/v1/sign", body.as_bytes());
        assert_eq!(st, 400, "algorithm {alg}");
        assert!(b.contains("unsupported_version_or_algorithm"), "{b}");
    }
    // the PQ request shape (message, no digest) is not an algorithm 1 envelope either
    let m = framed(Domain::VoteV2, &vote_msg(1, 2, 3));
    let (st, _) = c.handle(
        "POST",
        "/v1/sign",
        request(Domain::VoteV2, &m, 1).as_bytes(),
    );
    assert_eq!(st, 400);
    let (st, keys) = c.handle("GET", "/v1/publicKeys", b"");
    assert_eq!(st, 200);
    let v: serde_json::Value = serde_json::from_str(&keys).unwrap();
    assert!(v
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["algorithm"] == 1 && e.get("publicKey").is_none()));
}
