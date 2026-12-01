#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Round-trip of the XDPoSChain `main` (XDC164-166 / XDC100) wire inputs that xOne implements, from
//! `conformance/vectors/net/xdpos-main/vectors.json` (re-derived, see its README). Request-id
//! frames are the XDC166 shape and the same as xOne eth/101; bare frames are eth/100.

use xone_net::eth::{self, codes, Framing, Message, Origin};

const VECTORS: &str = include_str!("../../../conformance/vectors/net/xdpos-main/vectors.json");

fn vec_bytes(name: &str) -> Vec<u8> {
    let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    alloy_primitives::hex::decode(v[name].as_str().unwrap()).unwrap()
}

#[test]
fn xdpos_main_wire_inputs_round_trip() {
    let cases = [
        (
            "get_headers_hash_rid",
            Framing::RequestId,
            codes::GET_BLOCK_HEADERS,
        ),
        (
            "get_headers_hash_bare",
            Framing::Bare,
            codes::GET_BLOCK_HEADERS,
        ),
        (
            "get_bodies_rid",
            Framing::RequestId,
            codes::GET_BLOCK_BODIES,
        ),
        ("get_bodies_bare", Framing::Bare, codes::GET_BLOCK_BODIES),
        ("get_pooled_rid", Framing::RequestId, codes::GET_POOLED_TXS),
        ("get_pooled_bare", Framing::Bare, codes::GET_POOLED_TXS),
        (
            "block_bodies_empty_rid",
            Framing::RequestId,
            codes::BLOCK_BODIES,
        ),
        (
            "block_bodies_empty_bare",
            Framing::Bare,
            codes::BLOCK_BODIES,
        ),
        ("new_block_hashes", Framing::Bare, codes::NEW_BLOCK_HASHES),
    ];
    for (name, f, code) in cases {
        let want = vec_bytes(name);
        let msg = eth::decode(f, code, &want).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(msg.code(), code, "{name}");
        assert_eq!(eth::encode(f, &msg).unwrap(), (code, want), "{name}");
    }
}

#[test]
fn xdpos_main_get_headers_fields() {
    let m = eth::decode(
        Framing::RequestId,
        codes::GET_BLOCK_HEADERS,
        &vec_bytes("get_headers_hash_rid"),
    )
    .unwrap();
    let Message::GetBlockHeaders { id, query } = m else {
        panic!("not GetBlockHeaders")
    };
    assert_eq!(
        (id, query.amount, query.skip, query.reverse),
        (Some(3), 2, 1, false)
    );
    assert!(matches!(query.origin, Origin::Hash(h) if h[30..] == [0x12, 0x34]));
}
