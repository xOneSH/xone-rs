#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "integration test: a panic is the failure report"
)]
//! One hegota-devnet-0 frame transaction (type `0x06`) has one hash on every node path. The block
//! executor decodes it under the frame profile of the block's rules and names it by EIP-8141's
//! identifying hash. The pool decode, the sender service, the stored `TxLookup` row with the
//! stored bytes, and the RPC JSON of those bytes give the same hash and the same transaction, and
//! none of them names it by keccak of its encoding.

mod common;

use alloy_primitives::{hex, keccak256, Address, Bytes, B256};
use common::{parts, vectors};
use serde_json::json;
use xone_chainspec::Network;
use xone_node::services::{core::Core, senders::Senders};
use xone_sync::store::{Block, Record, Store};

/// `tests-hegota-devnet@v0.1.0` `transaction_hash_vectors[name_empty-proof]`, chain 1.
const RAW: &str = "06f8bd01c007941111111111111111111111111111111111111111f893f85f0380942222222222222222222222222222222222222222c4821f408080b84000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00c0";
/// The fixture's identifying hash.
const ID: &str = "0x0a120eec750116dcba2c8c001d20ea388199c761339319ae48f17847923ed974";
const SENDER: Address = Address::repeat_byte(0x11);
const CHAIN: u64 = 1;

#[test]
fn a_hegota0_frame_transaction_has_one_hash_on_every_node_path() {
    let raw = hex::decode(RAW).unwrap();
    let id: B256 = ID.parse().unwrap();
    assert_ne!(id, keccak256(&raw));

    // block executor: the decode of a block transaction under the block's frame profile
    let net = Network::Apothem;
    let spec = net.spec();
    let profile = xone_evm::spec::frame_profile(&spec, 1, 0);
    let exec = xone_executor::tx::decode_in(&raw, CHAIN, None, true, profile).unwrap();
    assert_eq!(exec.ty, 6);
    assert_eq!(exec.from, SENDER);
    assert_eq!(exec.frame.as_deref().unwrap().identifying_hash(), id);
    assert_eq!(xone_executor::tx::tx_hash(&raw), id);

    // transaction pool
    let pooled = xone_builder::txpool::PoolTx::decode(&raw, CHAIN).unwrap();
    assert_eq!(pooled.hash, id);
    assert_eq!(pooled.tx.from, SENDER);

    // sender recovery service, inline and on worker threads
    let raws = vec![Bytes::from(raw.clone())];
    for threads in [0, 1, 4] {
        let mut got = Vec::new();
        Senders::with_threads(CHAIN, threads)
            .stream(&raws, true, profile, false)
            .fill(&mut got, 0)
            .unwrap();
        assert_eq!(got, vec![exec.clone()], "threads={threads}");
    }

    // stored encoding: block 1 of the replay with the frame transaction appended
    let dir = tempfile::tempdir().unwrap();
    let core = Core::open(spec, &net.genesis().unwrap(), &dir.path().join("xone"), 0).unwrap();
    let (header, mut body) = parts(&vectors(1)[1]);
    body.transactions.push(Bytes::from(raw.clone()));
    let index = u32::try_from(body.transactions.len() - 1).unwrap();
    let block = Block::new(header, body);
    let hash = block.hash();
    let rec = Record {
        block,
        receipts: vec![],
        diff: Default::default(),
        aux: Bytes::new(),
    };
    core.chain
        .with_store_mut(|s| s.commit_block(&rec, None))
        .unwrap();
    let reader = core.chain.with_store(|s| s.reader());
    assert_eq!(reader.tx(id).unwrap(), Some((1, index)));
    assert_eq!(reader.tx(keccak256(&raw)).unwrap(), None);
    let stored = reader.body(1, hash).unwrap().unwrap().transactions[index as usize].clone();
    assert_eq!(stored.as_ref(), raw.as_slice());
    assert_eq!(
        xone_executor::tx::decode_stored(&stored, CHAIN, None).unwrap(),
        exec
    );

    // RPC JSON of the stored bytes
    let j = xone_rpc::json::tx_json(&stored, CHAIN, None).unwrap();
    assert_eq!(j["hash"], json!(ID));
    assert_eq!(j["type"], json!("0x6"));
}
