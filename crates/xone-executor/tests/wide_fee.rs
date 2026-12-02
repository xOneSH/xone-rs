#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! A fee field wider than 128 bits decodes for every target and keeps its exact 256-bit value
//! (canonical XDPoSChain keeps the fee as a `big.Int`; a TRC21 token call never pays with it).

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, Header, RlpEncodable};
use k256::ecdsa::SigningKey;
use xone_executor::tx::{decode, decode_at};

fn key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

fn address_of(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn sign(hash: B256) -> (u8, U256, U256) {
    let (sig, id) = key().sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    (
        id.to_byte(),
        U256::from_be_slice(&b[..32]),
        U256::from_be_slice(&b[32..]),
    )
}

fn list(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

/// A signed type-2 transaction for chain 51 with the given tip and fee cap.
pub fn dynamic(to: Address, tip: U256, cap: U256) -> Vec<u8> {
    let fields = |p: &mut Vec<u8>| {
        51u64.encode(p);
        0u64.encode(p);
        tip.encode(p);
        cap.encode(p);
        100_000u64.encode(p);
        TxKind::Call(to).encode(p);
        U256::ZERO.encode(p);
        Bytes::new().encode(p);
        p.push(alloy_rlp::EMPTY_LIST_CODE);
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    let mut pre = vec![2u8];
    pre.extend(list(unsigned));
    let (y, r, s) = sign(keccak256(&pre));
    let mut signed = Vec::new();
    fields(&mut signed);
    y.encode(&mut signed);
    r.encode(&mut signed);
    s.encode(&mut signed);
    let mut raw = vec![2u8];
    raw.extend(list(signed));
    raw
}

/// A signed type-1 transaction for chain 51 with the given gas price.
fn access_list_tx(to: Address, price: U256) -> Vec<u8> {
    let fields = |p: &mut Vec<u8>| {
        51u64.encode(p);
        0u64.encode(p);
        price.encode(p);
        100_000u64.encode(p);
        TxKind::Call(to).encode(p);
        U256::ZERO.encode(p);
        Bytes::new().encode(p);
        p.push(alloy_rlp::EMPTY_LIST_CODE);
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    let mut pre = vec![1u8];
    pre.extend(list(unsigned));
    let (y, r, s) = sign(keccak256(&pre));
    let mut signed = Vec::new();
    fields(&mut signed);
    y.encode(&mut signed);
    r.encode(&mut signed);
    s.encode(&mut signed);
    let mut raw = vec![1u8];
    raw.extend(list(signed));
    raw
}

/// A signed EIP-155 legacy transaction for chain 51 with the given gas price.
fn legacy(to: Address, gas_price: U256) -> Vec<u8> {
    #[derive(RlpEncodable)]
    struct Unsigned {
        nonce: u64,
        gas_price: U256,
        gas: u64,
        to: TxKind,
        value: U256,
        data: Bytes,
        chain: u64,
        r: u8,
        s: u8,
    }
    #[derive(RlpEncodable)]
    struct Signed {
        nonce: u64,
        gas_price: U256,
        gas: u64,
        to: TxKind,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let u = Unsigned {
        nonce: 0,
        gas_price,
        gas: 21000,
        to: TxKind::Call(to),
        value: U256::ZERO,
        data: Bytes::new(),
        chain: 51,
        r: 0,
        s: 0,
    };
    let (y, r, s) = sign(keccak256(alloy_rlp::encode(&u)));
    alloy_rlp::encode(&Signed {
        nonce: 0,
        gas_price,
        gas: 21000,
        to: u.to,
        value: U256::ZERO,
        data: Bytes::new(),
        v: U256::from(35 + 2 * 51 + u64::from(y)),
        r,
        s,
    })
}

const TOKEN: Address = Address::repeat_byte(0x42);

/// The fee values at and around the old 128-bit gate.
fn boundaries() -> [U256; 5] {
    [
        U256::from(u128::MAX),
        U256::from(1) << 128,
        U256::from(1) << 130,
        U256::from(1) << 255,
        U256::MAX,
    ]
}

#[test]
fn a_wide_fee_cap_to_a_token_decodes() {
    let cap = U256::from(1) << 130;
    let t = decode(&dynamic(TOKEN, U256::ZERO, cap), 51)
        .expect("a wide fee cap decodes as on canonical");
    assert_eq!(t.from, address_of(&key()));
    assert_eq!((t.gas_price, t.priority_fee), (cap, Some(U256::ZERO)));
}

/// Every fee field keeps its exact value at and around the old 128-bit gate, the EVM view
/// saturates, and the unsigned encoding carries the full value back.
#[test]
fn every_fee_width_decodes_at_the_boundaries() {
    for v in boundaries() {
        let sat = u128::try_from(v).unwrap_or(u128::MAX);
        for (name, raw, tip) in [
            ("legacy", legacy(TOKEN, v), None),
            ("type 1", access_list_tx(TOKEN, v), None),
            ("type 2", dynamic(TOKEN, v, v), Some(v)),
        ] {
            let t = decode(&raw, 51).unwrap_or_else(|e| panic!("{name} {v:#x}: {e:?}"));
            assert_eq!(t.from, address_of(&key()), "{name} {v:#x}");
            assert_eq!(t.gas_price, v, "{name} {v:#x}");
            assert_eq!(t.priority_fee, tip, "{name} {v:#x}");
            assert_eq!(t.gas_price_u128(), sat, "{name} {v:#x}");
            assert_eq!(t.priority_fee_u128(), tip.map(|_| sat), "{name} {v:#x}");
            let back = decode_at(&t.unsigned_raw(), 51, Some(t.from), true)
                .unwrap_or_else(|e| panic!("{name} {v:#x} re-encoded: {e:?}"));
            assert_eq!(
                (back.gas_price, back.priority_fee),
                (v, tip),
                "{name} {v:#x} re-encoded"
            );
        }
    }
}

/// geth `preCheck` / `ValidateTransaction` compare the tip with the fee cap as big integers. A tip
/// of 2^130 over a fee cap of 2^128 decodes (as in geth) but is above the cap, though both
/// saturate to `u128::MAX` for the EVM; equal wide values are not.
#[test]
fn a_wide_tip_above_a_wide_fee_cap_is_seen_at_full_width() {
    let (two128, two130) = (U256::from(1) << 128, U256::from(1) << 130);
    let t = decode(&dynamic(TOKEN, two130, two128), 51).expect("decodes as in geth");
    assert_eq!(
        (t.gas_price_u128(), t.priority_fee_u128()),
        (u128::MAX, Some(u128::MAX))
    );
    assert!(t.tip_above_fee_cap());
    for v in [two130, U256::MAX] {
        let t = decode(&dynamic(TOKEN, v, v), 51).unwrap();
        assert!(!t.tip_above_fee_cap(), "equal {v:#x}");
    }
    let t = decode(&dynamic(TOKEN, two128, two130), 51).unwrap();
    assert!(!t.tip_above_fee_cap(), "tip below cap");
}
