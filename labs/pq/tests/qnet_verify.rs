//! `qnet-verify` offline, on a QNet block captured with `qnet-verify --capture` (read-only RPC):
//! the captured block passes, and one flipped bit in the ML-DSA-65 half of the seal or of a QC
//! signature fails with a message that names that half.

#[allow(dead_code)]
#[path = "../qnet-verify/verify.rs"]
mod verify;

use serde_json::Value;
use verify::Fixture;

const FIXTURE: &str = include_str!("../testdata/qnet-verify/block.json");

fn fixture() -> Fixture {
    let v: Value = serde_json::from_str(FIXTURE).unwrap();
    Fixture::from_json(&v).unwrap()
}

fn set_hex(f: &mut Fixture, key: &str, bytes: &[u8]) {
    f.block[key] = Value::String(format!("0x{}", alloy_primitives::hex::encode(bytes)));
}

fn hex_field(f: &Fixture, key: &str) -> Vec<u8> {
    verify::hex_bytes(f.block[key].as_str().unwrap()).unwrap()
}

#[test]
fn captured_block_passes() {
    let r = fixture().verify().unwrap();
    print!("{}", r.render());
    assert!(r.passed(), "{}", r.render());
    assert!(r.pq_total >= 3, "a seal and at least two QC signatures");
    assert_eq!(r.pq_ok, r.pq_total);
}

#[test]
fn flipped_bit_in_seal_mldsa_half_fails() {
    let mut f = fixture();
    let mut seal = hex_field(&f, "validator");
    assert_eq!(seal.len(), 3_374);
    seal[65 + 1_000] ^= 0x01; // inside the ML-DSA-65 half
    set_hex(&mut f, "validator", &seal);
    let r = f.verify().unwrap();
    print!("{}", r.render());
    assert!(!r.passed());
    let c = r
        .checks
        .iter()
        .find(|c| c.name == "seal ML-DSA-65 half")
        .unwrap();
    assert!(!c.ok, "{}", r.render());
    assert!(c.detail.contains("does NOT verify"), "{}", c.detail);
    // the ECDSA half is untouched and still names the miner
    assert!(r.checks.iter().any(|c| c.name == "seal signer" && c.ok));
    assert!(r.render().contains("RESULT: FAIL"));
}

#[test]
fn flipped_bit_in_qc_mldsa_half_fails() {
    let mut f = fixture();
    let mut extra = hex_field(&f, "extraData");
    let (_, qc) = verify::decode_extra(&extra).unwrap();
    let sig = &qc.signatures[0];
    let at = extra
        .windows(sig.len())
        .position(|w| w == sig.as_slice())
        .unwrap();
    extra[at + 65 + 2_000] ^= 0x80; // inside the ML-DSA-65 half of QC signature 1
    set_hex(&mut f, "extraData", &extra);
    let r = f.verify().unwrap();
    print!("{}", r.render());
    assert!(!r.passed());
    let c = r
        .checks
        .iter()
        .find(|c| c.name.starts_with("QC signature 1/"))
        .unwrap();
    assert!(!c.ok, "{}", r.render());
    assert!(c.detail.contains("does NOT verify"), "{}", c.detail);
    // the other QC signatures are untouched; the seal fails too, since extraData is in the seal hash
    assert!(r
        .checks
        .iter()
        .any(|c| c.name.starts_with("QC signature 2/") && c.ok));
    assert!(r.checks.iter().any(|c| c.name == "header hash" && !c.ok));
}

/// The signed bytes written from the spec equal the node's `hybrid_message` framing, for both
/// domains this tool checks.
#[test]
fn signed_message_matches_the_node_framing() {
    use alloy_primitives::B256;
    use xone_primitives::{hybrid_message, Domain};
    let g = verify::GENESIS_HASH;
    for (tag, domain) in [
        (verify::TAG_SEAL, Domain::SealV2),
        (verify::TAG_VOTE, Domain::VoteV2),
    ] {
        assert_eq!(tag, domain.tag().as_bytes());
        let payload = B256::repeat_byte(0x42);
        let mut pre = vec![u8::try_from(tag.len()).unwrap()];
        pre.extend_from_slice(tag);
        pre.extend_from_slice(&verify::CHAIN_ID.to_be_bytes());
        pre.extend_from_slice(g.as_slice());
        pre.extend_from_slice(payload.as_slice());
        assert_eq!(
            verify::signed_message(tag, verify::CHAIN_ID, &g, payload.as_slice()),
            hybrid_message(domain, 0x0001, 0x0002, &pre)
        );
    }
}

/// Byte example of the vote payload from the spec (section 3): block hash of 32 bytes `03`,
/// round 8, number 100, gap 0 is 38 bytes starting `e5 e3 a0`.
#[test]
fn vote_payload_matches_the_spec_example() {
    let qc = verify::Qc {
        hash: alloy_primitives::B256::repeat_byte(3),
        round: 8,
        number: 100,
        signatures: vec![],
        gap_number: 0,
    };
    let p = qc.vote_payload();
    assert_eq!(p.len(), 38);
    assert_eq!(&p[..3], &[0xe5, 0xe3, 0xa0]);
}

/// Strict decode: a trailing byte after the extra data is refused.
#[test]
fn extra_data_trailing_byte_is_refused() {
    let f = fixture();
    let mut extra = hex_field(&f, "extraData");
    assert!(verify::decode_extra(&extra).is_ok());
    extra.push(0);
    assert!(verify::decode_extra(&extra)
        .unwrap_err()
        .contains("trailing"));
}
