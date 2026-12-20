#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! A type-4 (EIP-7702 set-code) transaction with a fee cap or tip wider than 128 bits decodes and
//! keeps its exact value, as canonical XDPoSChain does (`SetCodeTx` holds both as `uint256`; a
//! TRC21 token call is priced at the token price and never pays with the fee cap). Before, the
//! 128-bit type-4 fields refused it with an RLP error, so a block that carried one was refused.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, Header};
use k256::ecdsa::SigningKey;
use xone_executor::tx::decode;

const CHAIN: u64 = 51;

fn key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

fn address_of(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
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

/// A signed type-4 transaction for chain 51 to `to` with the given tip and fee cap, 4 data bytes
/// and one authorization tuple.
fn set_code(to: Address, tip: U256, cap: U256) -> Vec<u8> {
    let auth = {
        let mut a = Vec::new();
        CHAIN.encode(&mut a);
        Address::repeat_byte(0xaa).encode(&mut a);
        0u64.encode(&mut a);
        0u8.encode(&mut a);
        U256::from(1).encode(&mut a);
        U256::from(1).encode(&mut a);
        list(list(a))
    };
    let fields = |p: &mut Vec<u8>| {
        CHAIN.encode(p);
        0u64.encode(p);
        tip.encode(p);
        cap.encode(p);
        120_000u64.encode(p);
        TxKind::Call(to).encode(p);
        U256::ZERO.encode(p);
        Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb]).encode(p);
        p.push(alloy_rlp::EMPTY_LIST_CODE);
        p.extend_from_slice(&auth);
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    let mut pre = vec![4u8];
    pre.extend(list(unsigned));
    let hash: B256 = keccak256(&pre);
    let (sig, id) = key().sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    let mut signed = Vec::new();
    fields(&mut signed);
    id.to_byte().encode(&mut signed);
    U256::from_be_slice(&b[..32]).encode(&mut signed);
    U256::from_be_slice(&b[32..]).encode(&mut signed);
    let mut raw = vec![4u8];
    raw.extend(list(signed));
    raw
}

#[test]
fn a_set_code_tx_with_a_fee_cap_wider_than_128_bits_decodes() {
    let token = Address::repeat_byte(0x7e);
    let narrow = U256::from(1_000_000_000u64);
    for wide in [U256::from(1) << 128, U256::from(1) << 130, U256::MAX] {
        for (tip, cap) in [(U256::ZERO, wide), (wide, wide), (wide, narrow)] {
            let t = decode(&set_code(token, tip, cap), CHAIN)
                .unwrap_or_else(|e| panic!("tip {tip}, cap {cap}: {e}"));
            assert_eq!(t.ty, 4);
            assert_eq!(
                t.from,
                address_of(&key()),
                "the signature covers the wide fee"
            );
            assert_eq!(U256::from(t.gas_price), cap, "the fee cap is kept whole");
            assert_eq!(
                t.priority_fee.map(U256::from),
                Some(tip),
                "the tip is kept whole"
            );
            assert_eq!(t.authorizations.len(), 1);
        }
    }
}

#[test]
fn a_set_code_tx_with_a_narrow_fee_still_decodes() {
    let t = decode(
        &set_code(Address::repeat_byte(0x7e), U256::from(1), U256::from(2)),
        CHAIN,
    )
    .unwrap();
    assert_eq!(U256::from(t.gas_price), U256::from(2));
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]
    /// Any tip and fee cap, narrow or wider than 128 bits, decodes and is kept whole.
    #[test]
    fn a_set_code_tx_keeps_any_generated_tip_and_fee_cap(
        tip in proptest::prelude::any::<[u8; 32]>(),
        cap in proptest::prelude::any::<[u8; 32]>(),
        wide_tip in proptest::prelude::any::<bool>(),
    ) {
        let cap = U256::from_be_bytes(cap) | (U256::from(1) << 128);
        let tip = U256::from_be_bytes(tip) | if wide_tip { U256::from(1) << 128 } else { U256::ZERO };
        let t = decode(&set_code(Address::repeat_byte(0x7e), tip, cap), CHAIN).unwrap();
        proptest::prop_assert_eq!(U256::from(t.gas_price), cap);
        proptest::prop_assert_eq!(t.priority_fee.map(U256::from), Some(tip));
    }
}
