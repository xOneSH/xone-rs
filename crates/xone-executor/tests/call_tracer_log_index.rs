#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! callTracer `withLog` numbers a log like the receipt: the sign and XDCx empty transactions of
//! the block each own one receipt log, so the log of a later transaction follows them.

mod support;

use alloy_primitives::{keccak256, Address, Bytes, U256};
use k256::ecdsa::SigningKey;
use support::World;
use xone_consensus::verify::Body;
use xone_executor::{
    trace::{TraceKind, TxTrace},
    trace_unsealed,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

fn key() -> SigningKey {
    SigningKey::from_slice(&[1u8; 32]).unwrap()
}

fn sender() -> Address {
    let pk = key().verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

fn signed(to: Address, nonce: u64, chain_id: u64) -> Bytes {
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
        gas: 100_000,
        to,
        value: U256::ZERO,
        data: Bytes::new(),
        chain_id,
        r: 0,
        s: 0,
    }));
    let (sig, rec) = key().sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    Bytes::from(alloy_rlp::encode(&Sent {
        nonce,
        gas_price: 1,
        gas: 100_000,
        to,
        value: U256::ZERO,
        data: Bytes::new(),
        v: U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2),
        r: U256::from_be_slice(&b[..32]),
        s: U256::from_be_slice(&b[32..]),
    }))
}

/// Block: a sign tx, an XDCx empty tx, then a call that emits one log. The call's log is the
/// block's third receipt log, so its index is 2.
#[test]
fn log_index_follows_sign_and_empty_transactions() {
    let spec = xone_chainspec::devnet();
    let logger = Address::repeat_byte(0x11);
    // PUSH1 0 PUSH1 0 LOG0 STOP
    let code = Bytes::from_static(&[0x60, 0, 0x60, 0, 0xa0, 0x00]);
    let mut w = World::default();
    w.accounts.insert(
        sender(),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(18))),
            ..Account::default()
        },
    );
    w.accounts.insert(
        logger,
        Account {
            nonce: 1,
            code_hash: keccak256(&code),
            ..Account::default()
        },
    );
    w.codes.insert(keccak256(&code), code);
    let author = Address::repeat_byte(0x42);
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        coinbase: author,
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 1,
        ..Header::default()
    };
    let body = Body {
        transactions: vec![
            signed(Address::with_last_byte(0x89), 0, spec.chain_id),
            signed(Address::with_last_byte(0x91), 1, spec.chain_id),
            signed(logger, 1, spec.chain_id),
        ],
        uncles: vec![],
        withdrawals: None,
    };
    let kind = TraceKind::Call {
        only_top_call: false,
        with_log: true,
    };
    let out = trace_unsealed(&spec, &w, &header, author, &body, &parent, &w, kind).unwrap();
    let Some(TxTrace::Call(f)) = out.last() else {
        panic!("no call trace")
    };
    assert_eq!(f.logs.len(), 1, "{f:?}");
    assert_eq!(f.logs[0].index, 2);
}
