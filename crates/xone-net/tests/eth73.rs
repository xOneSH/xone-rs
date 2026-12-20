#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! eth/73 indexed cell requests (EIP-8408, ethereum/EIPs `EIPS/eip-8408.md` at
//! `13cf588471edc93dd7a6b88cbac937843535eb4c`). The EIP ships no test vectors; the byte strings
//! below are derived by hand from its "GetCells" and "Cells" RLP layouts.

use alloy_primitives::{hex, Bytes, B256};
use xone_net::eth::{self, codes, indexed, Framing, Message, Raw};

fn mask(b0: u8) -> [u8; 16] {
    let mut m = [0u8; 16];
    m[0] = b0;
    m
}

/// `[7, [0x11*32, 0x22*32], [0x01 00*15, 0x02 00*15], 0x0001]`
fn get_vector() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(hex::decode("f86b").unwrap()); // list, 107 bytes
    v.push(0x07); // request id
    v.extend(hex::decode("f842").unwrap()); // hash list, 66 bytes
    for b in [0x11u8, 0x22] {
        v.push(0xa0);
        v.extend([b; 32]);
    }
    v.push(0xe2); // mask list, 34 bytes
    for b in [0x01u8, 0x02] {
        v.push(0x90);
        v.extend(mask(b));
    }
    v.extend(hex::decode("820001").unwrap()); // mask_ids
    v
}

#[test]
fn indexed_get_cells_matches_the_hand_derived_bytes_and_round_trips() {
    let msg = Message::GetCellsIndexed {
        id: Some(7),
        hashes: vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)],
        masks: vec![mask(1), mask(2)],
        mask_ids: vec![0, 1],
    };
    let (code, body) = eth::encode_for(Framing::RequestId, 73, &msg).unwrap();
    assert_eq!(code, codes::GET_CELLS);
    assert_eq!(hex::encode(&body), hex::encode(get_vector()));
    assert_eq!(
        eth::decode_for(Framing::RequestId, 73, code, &body).unwrap(),
        msg
    );
}

#[test]
fn indexed_cells_and_the_empty_answer_round_trip() {
    let cells = Raw(alloy_rlp::encode(vec![
        vec![Bytes::from(vec![5u8; 2048])],
        vec![Bytes::from(vec![6u8; 2048]), Bytes::from(vec![7u8; 2048])],
    ])
    .into());
    let msg = Message::CellsIndexed {
        id: Some(9),
        hashes: vec![B256::repeat_byte(1), B256::repeat_byte(2)],
        cells,
        masks: vec![mask(1), mask(3)],
        mask_ids: vec![0, 1],
    };
    let (code, body) = eth::encode_for(Framing::RequestId, 73, &msg).unwrap();
    assert_eq!(code, codes::CELLS);
    assert_eq!(
        eth::decode_for(Framing::RequestId, 73, code, &body).unwrap(),
        msg
    );
    // EIP-8408: an empty indexed answer is `[request_id, [], [], [], ""]`
    let empty = Message::CellsIndexed {
        id: Some(3),
        hashes: vec![],
        cells: Raw(Bytes::from_static(&[0xc0])),
        masks: vec![],
        mask_ids: vec![],
    };
    let (_, body) = eth::encode_for(Framing::RequestId, 73, &empty).unwrap();
    assert_eq!(hex::encode(&body), "c503c0c0c080");
    assert_eq!(
        eth::decode_for(Framing::RequestId, 73, code, &body).unwrap(),
        empty
    );
}

#[test]
fn the_shared_form_still_decodes_on_eth73() {
    let msg = Message::GetCells {
        id: Some(1),
        hashes: vec![B256::repeat_byte(4)],
        mask: [0xff; 16],
    };
    let (code, body) = eth::encode_for(Framing::RequestId, 73, &msg).unwrap();
    assert_eq!(
        eth::decode_for(Framing::RequestId, 73, code, &body).unwrap(),
        msg
    );
}

#[test]
fn indexed_forms_exist_only_on_eth73() {
    let msg = Message::GetCellsIndexed {
        id: Some(7),
        hashes: vec![B256::repeat_byte(0x11)],
        masks: vec![mask(1)],
        mask_ids: vec![0],
    };
    // never encoded for an eth/72 session, so never sent there
    assert!(eth::encode_for(Framing::RequestId, 72, &msg).is_err());
    // the indexed bytes are not an eth/72 message
    assert!(eth::decode_for(Framing::RequestId, 72, codes::GET_CELLS, &get_vector()).is_err());
}

#[test]
fn an_invalid_mask_table_is_refused_at_decode() {
    // masks out of first-reference order: ids [1, 0]
    let mut bad = get_vector();
    let n = bad.len();
    bad[n - 2..].copy_from_slice(&[0x01, 0x00]);
    assert!(eth::decode_for(Framing::RequestId, 73, codes::GET_CELLS, &bad).is_err());
    // an empty indexed request
    let empty = Message::GetCellsIndexed {
        id: Some(1),
        hashes: vec![],
        masks: vec![],
        mask_ids: vec![],
    };
    let (code, body) = eth::encode_for(Framing::RequestId, 73, &empty).unwrap();
    assert!(eth::decode_for(Framing::RequestId, 73, code, &body).is_err());
    // 65 hashes: refused on the count
    let many = Message::GetCellsIndexed {
        id: Some(1),
        hashes: (0..65u8).map(B256::repeat_byte).collect(),
        masks: vec![mask(1)],
        mask_ids: vec![0; 65],
    };
    let (code, body) = eth::encode_for(Framing::RequestId, 73, &many).unwrap();
    assert!(eth::decode_for(Framing::RequestId, 73, code, &body).is_err());
}

#[test]
fn eth73_is_offered_only_when_asked_for() {
    assert!(!eth::PUBLIC_VERSIONS.contains(&indexed::VERSION));
    assert!(!eth::default_versions().contains(&indexed::VERSION));
    assert_eq!(
        eth::with_eth73(eth::PUBLIC_VERSIONS.to_vec()),
        [73, 72, 71, 70, 69, 68, 67, 66]
    );
    assert_eq!(
        eth::with_eth73(eth::default_versions()),
        [101, 100, 73, 72, 71, 70, 69, 68, 67, 66]
    );
    assert_eq!(codes::message_count(73), codes::message_count(72));
}
