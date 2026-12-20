#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The PQ devnet eth version carries 0xe5..=0xe8 as raw items under their size caps; every other
//! version, and the PQ version for other unknown codes, keeps refusing them. The PQ version is not
//! offered by default and shifts the next capability past 0xe8.

use alloy_primitives::Bytes;
use xone_net::eth::{self, codes, sender_announce, v100, v101, Framing, Message, Raw, WireError};
use xone_net::rlpx::{shared_subs, Cap, Sub};

fn sidecar() -> Vec<u8> {
    // [1, epoch, hash, scheme, 0, 1, payload]
    use xone_net::pq_sidecar::SidecarChunk;
    SidecarChunk {
        epoch: 3,
        block_hash: alloy_primitives::B256::repeat_byte(1),
        scheme_id: 6,
        chunk_index: 0,
        chunk_count: 1,
        payload: Bytes::from(vec![9; 1000]),
    }
    .encode()
    .unwrap()
}

fn announce() -> Vec<u8> {
    // [epoch, proof hash, size]: a well-formed 0xe6 body, one RLP list
    use xone_net::pq_epoch_proof::{EpochProofMessage, NewEpochProof};
    EpochProofMessage::New(NewEpochProof {
        epoch: 7,
        proof_hash: alloy_primitives::B256::repeat_byte(0x55),
        size: 0x04_93e0,
    })
    .encode()
}

#[test]
fn the_pq_version_is_local_above_the_xdc_versions_and_not_default() {
    let v = codes::PQ_WIRE_VERSION;
    assert!(v > v101::VERSION);
    assert!(v > v100::VERSION);
    assert!(!eth::default_versions().contains(&v));
    assert!(!eth::PUBLIC_VERSIONS.contains(&v));
    assert_ne!(v, sender_announce::VERSION);
    let offered = eth::with_pq_wire(eth::default_versions());
    assert_eq!(offered[0], v);
    assert_eq!(eth::with_pq_wire(offered.clone()), offered);
    assert_eq!(codes::message_count(v), 233);
    assert!(eth::carries_pq_wire(v));
}

#[test]
fn pq_messages_decode_only_on_the_pq_version() {
    let v = codes::PQ_WIRE_VERSION;
    let s = sidecar();
    for f in [Framing::Bare, Framing::RequestId] {
        assert_eq!(
            eth::decode_for(f, v, 0xe5, &s).unwrap(),
            Message::Opaque {
                code: 0xe5,
                item: Raw(Bytes::from(s.clone()))
            }
        );
        let a = announce();
        for c in 0xe6..=0xe8 {
            assert!(matches!(
                eth::decode_for(f, v, c, &a),
                Ok(Message::Opaque { code, .. }) if code == c
            ));
        }
        for other in [
            v101::VERSION,
            v100::VERSION,
            72,
            73,
            sender_announce::VERSION,
        ] {
            assert_eq!(
                eth::decode_for(f, other, 0xe5, &s),
                Err(WireError::UnknownCode(0xe5))
            );
            assert_eq!(
                eth::decode_for(f, other, 0xe6, &a),
                Err(WireError::UnknownCode(0xe6))
            );
        }
        // other messages still decode on the PQ version as on eth/101
        let vote = xone_net::eth::decode_for(f, v101::VERSION, 0x01, &[0xc0]);
        assert_eq!(xone_net::eth::decode_for(f, v, 0x01, &[0xc0]), vote);
    }
}

#[test]
fn size_caps_apply_on_the_pq_version_only() {
    let v = codes::PQ_WIRE_VERSION;
    assert_eq!(codes::max_size_for(v, 0xe5), 128 * 1024 + 128);
    for c in 0xe6..=0xe8 {
        assert_eq!(codes::max_size_for(v, c), 512 * 1024);
    }
    for other in [v101::VERSION, v100::VERSION, 72] {
        for c in 0xe5..=0xe8 {
            assert_eq!(codes::max_size_for(other, c), codes::max_size(c));
        }
    }
    let over_sidecar = vec![0u8; 128 * 1024 + 129];
    assert!(matches!(
        eth::decode_for(Framing::RequestId, v, 0xe5, &over_sidecar),
        Err(WireError::TooLarge { code: 0xe5, .. })
    ));
    let over_proof = vec![0u8; 512 * 1024 + 1];
    for c in 0xe6..=0xe8 {
        assert!(matches!(
            eth::decode_for(Framing::RequestId, v, c, &over_proof),
            Err(WireError::TooLarge { .. })
        ));
    }
    // encode refuses to send PQ messages on other versions and oversized ones on the PQ version
    let m = Message::Opaque {
        code: 0xe8,
        item: Raw(Bytes::from(announce())),
    };
    assert!(eth::encode_for(Framing::RequestId, v, &m).is_ok());
    assert_eq!(
        eth::encode_for(Framing::RequestId, v101::VERSION, &m),
        Err(WireError::UnknownCode(0xe8))
    );
    let big = Message::Opaque {
        code: 0xe8,
        item: Raw(Bytes::from(over_proof)),
    };
    assert!(matches!(
        eth::encode_for(Framing::RequestId, v, &big),
        Err(WireError::TooLarge { .. })
    ));
}

#[test]
fn snap_starts_after_the_pq_codes_on_the_pq_version() {
    let v = codes::PQ_WIRE_VERSION;
    let caps = [Cap::eth(v), Sub::Snap.cap()];
    assert_eq!(shared_subs(&caps, &caps), vec![(Sub::Snap, 233)]);
    let old = [Cap::eth(101), Sub::Snap.cap()];
    assert_eq!(shared_subs(&old, &old), vec![(Sub::Snap, 229)]);
}
