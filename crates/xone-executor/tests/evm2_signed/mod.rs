#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test support: a panic is the failure signal"
)]
//! A signed legacy transfer and the accounts it needs, for the two `evm2_*` block tests that send them.

use alloy_primitives::{keccak256, Address, Bytes, U256};
use k256::ecdsa::SigningKey;
use xone_primitives::WideBalance;
use xone_state::Account;

pub fn key(b: u8) -> SigningKey {
    SigningKey::from_slice(&[b; 32]).unwrap()
}

pub fn address_of(k: &SigningKey) -> Address {
    let pk = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

/// A signed EIP-155 legacy transfer, gas price 1.
pub fn transfer(k: &SigningKey, nonce: u64, to: Address, value: U256, chain_id: u64) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sign {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        chain_id: u64,
        r: u8,
        s: u8,
    }
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sent {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let hash = keccak256(alloy_rlp::encode(&Sign {
        nonce,
        gas_price: 1,
        gas: 21_000,
        to,
        value,
        data: Bytes::new(),
        chain_id,
        r: 0,
        s: 0,
    }));
    let (sig, rec) = k.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    Bytes::from(alloy_rlp::encode(&Sent {
        nonce,
        gas_price: 1,
        gas: 21_000,
        to,
        value,
        data: Bytes::new(),
        v: U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2),
        r: U256::from_be_slice(&b[..32]),
        s: U256::from_be_slice(&b[32..]),
    }))
}

pub fn holder(balance: WideBalance) -> Account {
    Account {
        balance,
        ..Account::default()
    }
}
