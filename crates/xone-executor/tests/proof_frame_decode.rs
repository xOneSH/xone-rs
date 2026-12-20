//! EIP-8141 frame transactions at the node's transaction decoder: every type-6 decode reads the
//! hegota-devnet-0 payload ([`Profile::Hegota0`]), so mode 3 is PROOF. The bogota/2 payload and
//! the payload of the retired proof profile decode under no profile; their hash stays
//! keccak of the encoding.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Encodable;
use xone_evm::frame::{Frame, FrameTx, Mode, Profile};
use xone_executor::tx;

const CHAIN: u64 = 1;

fn frame(mode: Mode) -> Frame {
    Frame {
        mode,
        flags: 0,
        to: Some(Address::repeat_byte(2)),
        execution_gas: 80_000,
        state_gas: 0,
        value: U256::ZERO,
        data: if mode == Mode::Proof {
            // key, msg, then the proof bytes
            let mut d = vec![0u8; 64];
            d[31] = 1;
            d.extend_from_slice(&[7; 8]);
            Bytes::from(d)
        } else {
            Bytes::new()
        },
    }
}

/// A hegota-devnet-0 payload: seven fields with empty `nonce_keys`, no signature list, PROOF is
/// mode 3 and there is no ASSERT mode.
fn hegota0_tx(frames: Vec<Frame>) -> Vec<u8> {
    FrameTx {
        chain_id: CHAIN,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 1,
        sender: Address::repeat_byte(1),
        frames,
        max_fee: Bytes::from_static(&[1]),
        max_priority_fee: Bytes::new(),
        blob_hashes: vec![],
    }
    .encode()
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: items.iter().map(Vec::len).sum(),
    }
    .encode(&mut out);
    items.iter().for_each(|i| out.extend_from_slice(i));
    out
}

fn enc(x: &dyn Encodable) -> Vec<u8> {
    let mut v = Vec::new();
    x.encode(&mut v);
    v
}

/// The two retired payloads of a frame transaction with one DEFAULT frame, as type-6 bytes:
/// bogota/2 (eight fields, with a signature list) and the proof profile of EIP-8141 at
/// `7188434f` (six fields, one `nonce`).
fn retired_payloads() -> [Vec<u8>; 2] {
    let one = list(&[
        enc(&0u8),
        enc(&0u8),
        enc(&Address::repeat_byte(2)),
        list(&[enc(&1_000u64), enc(&0u64)]),
        enc(&U256::ZERO),
        enc(&Bytes::new()),
    ]);
    let frames = list(&[one]);
    let fees = list(&[enc(&Bytes::from_static(&[1])), enc(&Bytes::new())]);
    let chain = enc(&CHAIN);
    let sender = enc(&Address::repeat_byte(1));
    let bogota2 = list(&[
        chain.clone(),
        list(&[]),
        enc(&0u64),
        sender.clone(),
        frames.clone(),
        list(&[]),
        fees.clone(),
        list(&[]),
    ]);
    let proof = list(&[chain, enc(&1u64), sender, frames, fees, list(&[])]);
    [bogota2, proof].map(|p| [&[6u8][..], &p].concat())
}

#[test]
fn a_proof_frame_decodes_under_the_one_profile() {
    let raw = hegota0_tx(vec![frame(Mode::Proof), frame(Mode::Default)]);
    for t in [
        tx::decode(&raw, CHAIN).unwrap(),
        tx::decode_at(&raw, CHAIN, None, true).unwrap(),
        tx::decode_in(&raw, CHAIN, None, true, Profile::Hegota0).unwrap(),
    ] {
        let f = t.frame.expect("frame transaction");
        assert_eq!(f.profile, Profile::Hegota0);
        assert_eq!(f.frames[0].mode, Mode::Proof);
    }
}

/// The revert check: before the old profiles went, `tx::decode` read a type-6 payload as
/// bogota/2, so the eight-field payload decoded. Now it is an error on every route.
#[test]
fn the_retired_payloads_decode_on_no_route() {
    for raw in retired_payloads() {
        assert!(tx::decode(&raw, CHAIN).is_err());
        assert!(tx::decode_at(&raw, CHAIN, None, true).is_err());
        assert!(tx::decode_in(&raw, CHAIN, None, true, Profile::Hegota0).is_err());
        assert!(tx::decode_stored(&raw, CHAIN, None).is_err());
    }
}

#[test]
fn payload_blob_hashes_are_read_from_the_hegota0_payload() {
    // a PROOF transaction that names a blob
    let mut h = B256::repeat_byte(0x42);
    h[0] = 1;
    let mut f = FrameTx::decode_with(&hegota0_tx(vec![frame(Mode::Proof)])[1..], Profile::Hegota0)
        .expect("proof tx");
    f.blob_hashes = vec![h];
    let raw = f.encode();
    assert_eq!(
        tx::payload_blob_hashes_in(&[&raw], CHAIN, Profile::Hegota0),
        vec![h]
    );
    assert_eq!(tx::payload_blob_hashes(&[&raw], CHAIN), vec![h]);
    // a peer's delivery of a retired payload is refused as undecodable
    for old in retired_payloads() {
        assert!(tx::check_blob_delivery_in(&old, 71, Profile::Hegota0).is_err());
        assert!(tx::payload_blob_hashes(&[&old], CHAIN).is_empty());
    }
}

/// Read paths (RPC, history scans, sender hints) decode a stored hegota-devnet-0 transaction; the
/// retired payloads decode under no profile.
#[test]
fn decode_stored_reads_the_hegota0_payload_only() {
    let h = hegota0_tx(vec![frame(Mode::Proof), frame(Mode::Default)]);
    let t = tx::decode_stored(&h, CHAIN, None).expect("hegota-devnet-0 payload");
    let f = t.frame.expect("frame transaction");
    assert_eq!(f.profile, Profile::Hegota0);
    assert_eq!(f.frames[0].mode, Mode::Proof);

    for old in retired_payloads() {
        assert!(tx::decode_stored(&old, CHAIN, None).is_err());
    }

    // trailing bytes: the decode error, as before
    let mut bad = h.clone();
    bad.push(0);
    let e = tx::decode_stored(&bad, CHAIN, None).unwrap_err();
    assert_eq!(
        e.to_string(),
        tx::decode(&bad, CHAIN).unwrap_err().to_string()
    );
    // the wrong chain is refused
    assert!(tx::decode_stored(&h, CHAIN + 1, None).is_err());
}

/// The pool, the transaction index and JSON-RPC name a hegota-devnet-0 frame transaction by
/// EIP-8141's identifying hash, as the pinned fixture gives it. Every other transaction, a
/// bogota/2 frame transaction and a payload of the retired proof profile included, keeps keccak
/// of its bytes.
#[test]
fn tx_hash_is_the_identifying_hash_only_on_the_hegota0_payload() {
    // `tests-hegota-devnet@v0.1.0` `transaction_hash_vectors[name_empty-proof]`
    let raw = alloy_primitives::hex::decode(
        "06f8bd01c007941111111111111111111111111111111111111111f893f85f0380942222222222222222222222222222222222222222c4821f408080b84000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00c0",
    )
    .unwrap();
    let want =
        alloy_primitives::b256!("0a120eec750116dcba2c8c001d20ea388199c761339319ae48f17847923ed974");
    assert_eq!(tx::tx_hash(&raw), want);
    assert_ne!(want, keccak256(&raw));

    for old in retired_payloads() {
        assert_eq!(tx::tx_hash(&old), keccak256(&old));
    }
    for other in [&[6u8, 0xc0][..], &[2, 0xc0], &[0xc0]] {
        assert_eq!(tx::tx_hash(other), keccak256(other));
    }
}
