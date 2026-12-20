#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! P6: the transaction decoder and the network-wrapper test agree on every input.
//!
//! A blob transaction is generated in consensus form and in EIP-4844 network-wrapper form
//! (`type || rlp([payload, sidecar...])`), then optionally damaged. Whatever `tx::decode`
//! accepts must unwrap to at most its own bytes, decode to the same transaction there, and be
//! flagged by `is_network_wrapper` exactly when unwrapping changed it, because a block body
//! must refuse the wrapper form (geth `UnmarshalBinary`). With `is_network_wrapper` always false
//! (the state before the fix) the wrapper cases fail.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, U256};
use alloy_rlp::Encodable;
use k256::ecdsa::SigningKey;
use proptest::prelude::*;
use xone_executor::tx::{consensus_encoding, decode, is_network_wrapper};

fn rlp_list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out
}

/// A signed type-3 transaction for chain 1 with one blob hash.
fn blob_tx(nonce: u64) -> Vec<u8> {
    let fields = |p: &mut Vec<u8>| {
        1u64.encode(p);
        nonce.encode(p);
        U256::from(1).encode(p);
        U256::from(10_000_000_000u64).encode(p);
        21_000u64.encode(p);
        TxKind::Call(Address::repeat_byte(0x42)).encode(p);
        U256::ZERO.encode(p);
        Bytes::new().encode(p);
        p.push(alloy_rlp::EMPTY_LIST_CODE);
        U256::from(1_000_000_000u64).encode(p);
        vec![xone_evm::kzg::versioned_hash(&zero_point())].encode(p);
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    let mut pre = vec![3u8];
    pre.extend(rlp_list(&unsigned));
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let (sig, id) = key
        .sign_prehash_recoverable(keccak256(&pre).as_slice())
        .unwrap();
    let b = sig.to_bytes();
    let mut signed = Vec::new();
    fields(&mut signed);
    id.to_byte().encode(&mut signed);
    U256::from_be_slice(&b[..32]).encode(&mut signed);
    U256::from_be_slice(&b[32..]).encode(&mut signed);
    let mut cons = vec![3u8];
    cons.extend(rlp_list(&signed));
    cons
}

/// The compressed G1 point at infinity: the commitment and the proof of the zero blob.
fn zero_point() -> Vec<u8> {
    let mut p = vec![0u8; 48];
    p[0] = 0xc0;
    p
}

/// `type || rlp([payload, blobs, commitments, proofs])` for the zero blob.
fn wrap(cons: &[u8]) -> Vec<u8> {
    let item = |b: &[u8]| {
        let mut o = Vec::new();
        b.encode(&mut o);
        rlp_list(&o)
    };
    let mut inner = cons[1..].to_vec();
    inner.extend(item(&vec![0u8; 131_072]));
    inner.extend(item(&zero_point()));
    inner.extend(item(&zero_point()));
    let mut out = vec![cons[0]];
    out.extend(rlp_list(&inner));
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn decoded_blob_transactions_unwrap_and_flag_consistently(
        nonce in any::<u64>(),
        wrapped in any::<bool>(),
        damage in any::<bool>(), at in any::<usize>(), x in 1..=255u8, cut in 0..3usize,
    ) {
        let cons = blob_tx(nonce);
        let mut b = if wrapped { wrap(&cons) } else { cons.clone() };
        if damage {
            let i = at % b.len();
            b[i] ^= x;
            b.truncate(b.len() - cut);
        }
        if let Ok(tx) = decode(&b, 1) {
            let c = consensus_encoding(&b).unwrap();
            prop_assert!(c.len() <= b.len());
            let u = decode(&c, 1).unwrap();
            prop_assert_eq!((u.from, u.nonce, u.blob_hashes), (tx.from, tx.nonce, tx.blob_hashes));
            prop_assert_eq!(is_network_wrapper(&b), c != b, "wrapper flag disagrees with unwrapping");
            prop_assert!(!is_network_wrapper(&c));
        }
    }
}

/// The wrapper case really decodes (the property above is not vacuous).
#[test]
fn a_wrapped_blob_transaction_decodes_and_is_flagged() {
    let cons = blob_tx(0);
    let w = wrap(&cons);
    decode(&w, 1).unwrap();
    assert!(is_network_wrapper(&w));
    assert!(!is_network_wrapper(&cons));
}
