#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! EIP-8077 transaction announcements with source and nonce (ethereum/EIPs `EIPS/eip-8077.md` at
//! `1db69122ac55228c6c88995b260fded00ea6b90b`) on the local devnet eth version, and the 0x08
//! layout of every version shipped before it, byte for byte. The EIP ships no test vectors; the
//! byte strings below are derived by hand from its `NewPooledTransactionHashes` layout.

use alloy_primitives::{hex, Address, Bytes, B256};
use proptest::prelude::*;
use xone_net::eth::{
    self, codes, sender_announce::VERSION, Framing, Message, NewPooledHashes, CUSTODY_BITMAP_ALL,
};

fn ann(mask: bool, sources: bool) -> NewPooledHashes {
    NewPooledHashes {
        types: Bytes::from_static(&[0x02]),
        sizes: vec![100],
        hashes: vec![B256::repeat_byte(0x11)],
        mask: mask.then_some(CUSTODY_BITMAP_ALL),
        sources: sources.then(|| vec![Address::repeat_byte(0xaa)]),
        nonces: sources.then(|| vec![7]),
    }
}

/// `[0x02, [100], [0x11*32]]` then, when given, the source list `[0xaa*20]`, the nonce list
/// `[7]` and the 16-byte mask.
fn vector(sources: bool, mask: bool) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0x02); // types: one byte below 0x80 is its own encoding
    p.extend(hex::decode("c164").unwrap()); // sizes [100]
    p.extend(hex::decode("e1a0").unwrap()); // hashes, one 32-byte string
    p.extend([0x11u8; 32]);
    if sources {
        p.extend(hex::decode("d594").unwrap()); // sources, one 20-byte string
        p.extend([0xaau8; 20]);
        p.extend(hex::decode("c107").unwrap()); // nonces [7]
    }
    if mask {
        p.push(0x90);
        p.extend([0xffu8; 16]);
    }
    let mut out = Vec::new();
    if p.len() < 56 {
        out.push(0xc0 + u8::try_from(p.len()).unwrap());
    } else {
        out.push(0xf8);
        out.push(u8::try_from(p.len()).unwrap());
    }
    out.extend(p);
    out
}

fn encode(version: u64, a: &NewPooledHashes) -> Vec<u8> {
    let (code, body) = eth::encode_for(
        Framing::RequestId,
        version,
        &Message::NewPooledHashes(a.clone()),
    )
    .unwrap();
    assert_eq!(code, codes::NEW_POOLED_TX_HASHES);
    body
}

fn decode(version: u64, body: &[u8]) -> Result<Message, eth::WireError> {
    eth::decode_for(
        Framing::RequestId,
        version,
        codes::NEW_POOLED_TX_HASHES,
        body,
    )
}

/// eth/68-71 (no mask) and eth/72-73 (mask) keep their 0x08 bytes: the same with or without
/// source and nonce lists in the value, and they decode back without them.
#[test]
fn shipped_versions_keep_their_announcement_bytes() {
    for v in 68..=73u64 {
        let mask = v >= 72;
        let want = vector(false, mask);
        assert_eq!(encode(v, &ann(mask, false)), want, "eth/{v}");
        assert_eq!(encode(v, &ann(mask, true)), want, "eth/{v} with sources");
        assert_eq!(
            decode(v, &want).unwrap(),
            Message::NewPooledHashes(ann(mask, false)),
            "eth/{v}"
        );
    }
    assert_eq!(
        hex::encode(vector(false, false)),
        format!("e502c164e1a0{}", "11".repeat(32))
    );
}

/// The devnet version puts the source and nonce lists after the hashes and the eth/72 mask last,
/// and decodes it back; the mask may be left out as on eth/72.
#[test]
fn the_sender_announce_version_round_trips_the_eip_layout() {
    for mask in [true, false] {
        let a = ann(mask, true);
        let body = encode(VERSION, &a);
        assert_eq!(body, vector(true, mask), "mask {mask}");
        assert_eq!(decode(VERSION, &body).unwrap(), Message::NewPooledHashes(a));
    }
    assert_eq!(&vector(true, true)[..2], &hex::decode("f84e").unwrap()[..]);
}

/// A shipped version refuses the longer layout, and the devnet version refuses the short one.
#[test]
fn each_version_refuses_the_other_layout() {
    for v in 68..=73u64 {
        assert!(decode(v, &vector(true, v >= 72)).is_err(), "eth/{v}");
    }
    assert!(decode(VERSION, &vector(false, true)).is_err());
    assert!(decode(VERSION, &vector(false, false)).is_err());
    // the encoder will not send it without the lists
    assert!(eth::encode_for(
        Framing::RequestId,
        VERSION,
        &Message::NewPooledHashes(ann(true, false))
    )
    .is_err());
}

/// Source and nonce lists of another length than the hashes, or over the 4096 cap, are a decode
/// error.
#[test]
fn source_and_nonce_lengths_must_match_the_hashes() {
    let mut two_sources = ann(true, true);
    two_sources.sources = Some(vec![Address::ZERO, Address::ZERO]);
    let mut no_nonces = ann(true, true);
    no_nonces.nonces = Some(vec![]);
    for bad in [two_sources, no_nonces] {
        assert!(
            NewPooledHashes::decode_with_sources(&raw_body(&bad)).is_err(),
            "{bad:?}"
        );
        assert!(
            eth::encode_for(Framing::RequestId, VERSION, &Message::NewPooledHashes(bad)).is_err()
        );
    }
    let n = eth::MAX_POOLED_HASH_ITEMS + 1;
    let over = NewPooledHashes {
        types: Bytes::from(vec![2u8; n]),
        sizes: vec![1; n],
        hashes: vec![B256::ZERO; n],
        mask: None,
        sources: Some(vec![Address::ZERO; n]),
        nonces: Some(vec![0; n]),
    };
    assert!(matches!(
        NewPooledHashes::decode_with_sources(&raw_body(&over)),
        Err(eth::WireError::TooManyItems { .. })
    ));
}

/// The EIP layout written field by field, whatever the lengths.
fn raw_body(a: &NewPooledHashes) -> Vec<u8> {
    use alloy_rlp::Encodable;
    let mut p = Vec::new();
    a.types.encode(&mut p);
    a.sizes.encode(&mut p);
    a.hashes.encode(&mut p);
    match &a.sources {
        Some(s) => s.encode(&mut p),
        None => Vec::<Address>::new().encode(&mut p),
    }
    match &a.nonces {
        Some(n) => n.encode(&mut p),
        None => Vec::<u64>::new().encode(&mut p),
    }
    if let Some(m) = &a.mask {
        Bytes::copy_from_slice(m).encode(&mut p);
    }
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: p.len(),
    }
    .encode(&mut out);
    out.extend(p);
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The devnet layout decodes only when the five lists have one length, and then it
    /// round-trips through the version-aware encoder.
    #[test]
    fn sender_announce_decodes_only_equal_lengths(
        n in 0..=64usize,
        skew in prop_oneof![3 => Just((0usize, 0usize)), 1 => (0..3usize, 0..3usize)],
        nonce in any::<u64>(),
        with_mask in any::<bool>(),
    ) {
        let (ds, dn) = skew;
        let a = NewPooledHashes {
            types: Bytes::from(vec![2u8; n]),
            sizes: vec![nonce; n],
            hashes: vec![B256::repeat_byte(0x33); n],
            mask: with_mask.then_some(CUSTODY_BITMAP_ALL),
            sources: Some(vec![Address::repeat_byte(0x44); n + ds]),
            nonces: Some(vec![nonce; n + dn]),
        };
        let got = NewPooledHashes::decode_with_sources(&raw_body(&a));
        if ds == 0 && dn == 0 {
            prop_assert_eq!(got.as_ref().ok(), Some(&a));
            prop_assert_eq!(a.encode_for_version(VERSION).unwrap(), raw_body(&a));
        } else {
            prop_assert!(got.is_err());
        }
    }
}
