#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Type `0x50` transactions (about 3.5 KB in mode 1, 5.5 KB in mode 0) on the eth wire.
//! `Transactions`, `PooledTransactions` and `NewPooledTransactionHashes` carry them byte for byte,
//! and a 2 MiB pooled answer of them stays inside every message and item cap.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::Encodable;
use xone_net::eth::{self, codes, Framing, Message, NewPooledHashes, Raw};
use xone_primitives::pq_tx::{PqTx, MODE_HYBRID, MODE_REGISTER, PQ_TX_TYPE};

/// The ML-DSA-65 sizes: a 1,952-byte key, and `auth` of 65 + 3,309 bytes. The bytes need not
/// verify: the wire does not look inside a transaction.
fn pq_tx(nonce: u64, mode: u8) -> Vec<u8> {
    PqTx {
        chain_id: 5051,
        nonce,
        max_priority_fee: U256::from(1),
        max_fee: U256::from(12_500_000_000u64),
        gas: 500_000,
        to: TxKind::Call(Address::with_last_byte(0x99)),
        value: U256::from(1),
        data: Bytes::new(),
        access_list: vec![],
        mode,
        pq_alg: 0x0002,
        pq_public_key: if mode == MODE_REGISTER {
            vec![7; 1_952].into()
        } else {
            Bytes::new()
        },
        auth: vec![9; 65 + 3_309].into(),
    }
    .encode()
}

/// A typed transaction on the wire: an RLP string around `type || payload`.
fn wire(tx: &[u8]) -> Raw {
    let mut b = Vec::new();
    Bytes::copy_from_slice(tx).encode(&mut b);
    Raw(b.into())
}

#[test]
fn pq_transactions_cross_the_wire_unchanged() {
    let m1 = pq_tx(0, MODE_HYBRID);
    let m0 = pq_tx(1, MODE_REGISTER);
    assert_eq!(m1[0], PQ_TX_TYPE);
    assert!((3_400..4_096).contains(&m1.len()), "{}", m1.len());
    assert!((5_300..6_000).contains(&m0.len()), "{}", m0.len());
    let txs = vec![wire(&m1), wire(&m0)];

    let (code, body) = eth::encode(Framing::Bare, &Message::Transactions(txs.clone())).unwrap();
    assert_eq!(code, codes::TRANSACTIONS);
    match eth::decode(Framing::Bare, code, &body).unwrap() {
        Message::Transactions(v) => assert_eq!(v, txs),
        other => panic!("{other:?}"),
    }

    let pooled = Message::PooledTransactions {
        id: Some(7),
        txs: txs.clone(),
    };
    let (code, body) = eth::encode(Framing::RequestId, &pooled).unwrap();
    assert_eq!(code, codes::POOLED_TXS);
    assert_eq!(
        eth::decode(Framing::RequestId, code, &body).unwrap(),
        pooled
    );

    let ann = NewPooledHashes {
        types: vec![PQ_TX_TYPE, PQ_TX_TYPE].into(),
        sizes: vec![
            u64::try_from(m1.len()).unwrap(),
            u64::try_from(m0.len()).unwrap(),
        ],
        hashes: vec![keccak256(&m1), keccak256(&m0)],
        mask: None,
        sources: None,
        nonces: None,
    };
    assert_eq!(NewPooledHashes::decode(&ann.encode()).unwrap(), ann);
}

/// A pooled answer is cut near 2 MiB (the node's `SOFT_LIMIT`): about 620 mode 1 transactions,
/// well under the 10 MiB message cap and the item cap.
#[test]
fn a_two_mib_answer_of_pq_transactions_decodes() {
    let txs: Vec<Raw> = (0..620).map(|n| wire(&pq_tx(n, MODE_HYBRID))).collect();
    let pooled = Message::PooledTransactions {
        id: Some(1),
        txs: txs.clone(),
    };
    let (code, body) = eth::encode(Framing::RequestId, &pooled).unwrap();
    assert!(body.len() > 2 * 1024 * 1024 && body.len() < codes::MAX_MESSAGE);
    assert!(txs.len() < eth::MAX_TX_ITEMS);
    match eth::decode(Framing::RequestId, code, &body).unwrap() {
        Message::PooledTransactions { txs: back, .. } => {
            assert_eq!(back.len(), 620);
            assert_eq!(
                back.iter().map(|r| keccak256(&r.0)).collect::<Vec<B256>>(),
                txs.iter().map(|r| keccak256(&r.0)).collect::<Vec<B256>>()
            );
        }
        other => panic!("{other:?}"),
    }
}
