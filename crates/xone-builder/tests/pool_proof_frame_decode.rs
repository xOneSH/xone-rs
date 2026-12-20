//! EIP-8141 PROOF frames at pool ingress: a hegota-devnet-0 payload decodes and then meets the
//! pool's own rules: a lone PROOF frame approves nothing, so it is not a recognized validation
//! prefix (the admitted shapes are tested in `txpool::frame`). The retired bogota/2 payload and
//! the payload of the retired proof profile are no transaction.

use alloy_primitives::{Address, Bytes, U256};
use xone_builder::txpool::PoolTx;
use xone_evm::frame::{Frame, FrameTx, Mode, Profile};

fn raw() -> Vec<u8> {
    let mut data = vec![0u8; 64];
    data[31] = 1;
    data.extend_from_slice(&[7; 8]);
    FrameTx {
        chain_id: 1,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 1,
        sender: Address::repeat_byte(1),
        frames: vec![Frame {
            mode: Mode::Proof,
            flags: 0,
            to: Some(Address::repeat_byte(2)),
            execution_gas: 80_000,
            state_gas: 0,
            value: U256::ZERO,
            data: Bytes::from(data),
        }],
        max_fee: Bytes::from_static(&[1]),
        max_priority_fee: Bytes::new(),
        blob_hashes: vec![],
    }
    .encode()
}

/// `raw` with its second payload field (the empty `nonce_keys` list) removed.
fn without_nonce_keys(raw: &[u8]) -> Vec<u8> {
    let mut body = &raw[1..];
    let Ok(h) = alloy_rlp::Header::decode(&mut body) else {
        panic!("payload list")
    };
    assert!(h.list && h.payload_length == body.len());
    let mut items = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let before = rest;
        let Ok(f) = alloy_rlp::Header::decode(&mut rest) else {
            panic!("field")
        };
        rest = &rest[f.payload_length..];
        items.push(&before[..before.len() - rest.len()]);
    }
    assert_eq!(items.len(), 7);
    assert_eq!(items[1], &[0xc0]);
    items.remove(1);
    let payload: Vec<u8> = items.concat();
    let mut out = vec![raw[0]];
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

#[test]
fn the_pool_decodes_a_proof_transaction_and_applies_its_prefix_rule() {
    let raw = raw();
    // proofs with no VERIFY frame after them are no prefix, whichever route decodes them
    for new in [
        PoolTx::decode(&raw, 1).expect_err("proofs alone approve nothing"),
        PoolTx::decode_in(&raw, 1, Profile::Hegota0).expect_err("proofs alone approve nothing"),
    ] {
        assert!(
            new.to_string().contains("validation prefix not recognized"),
            "{new}"
        );
    }
    // the six-field payload of the retired proof profile (no nonce_keys list) is no frame
    let six = without_nonce_keys(&raw);
    let e = PoolTx::decode(&six, 1).expect_err("not a transaction");
    // refused at decode, whichever layer names it (frame format or the RLP reader)
    let m = e.to_string();
    assert!(
        m.contains("decode") || m.contains("invalid frame format"),
        "{e}"
    );
}
