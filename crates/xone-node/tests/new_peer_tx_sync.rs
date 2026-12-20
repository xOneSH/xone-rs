#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! geth `syncTransactions`: a peer that connects is sent the pending pool. This drives
//! `PoolShared::sync_new_peer`, the call the chain service makes on `Event::Connected`, with a real pool
//! (Apothem sign transactions), a real peer set and a fake peer on an in-memory link, and reads the
//! `Transactions` message the fake peer receives.

mod common;

use std::{sync::Arc, time::Duration};

use alloy_primitives::{keccak256, Bytes};
use common::{parts, scratch, vectors};
use tokio::runtime::Runtime;
use xone_builder::txpool::special::Authority;
use xone_chainspec::Network;
use xone_net::{
    eth::Message,
    peers::{Config as PeersConfig, Event, Peers},
};
use xone_node::services::{
    core::{now, Core},
    pool::PoolShared,
    txgossip::TxGossip,
};

#[test]
fn a_new_peer_receives_the_pending_pool_whole() {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch("new-peer-tx-sync");
    let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
    for b in &vectors(17)[1..=17] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let pool = PoolShared::new(core.clone()).unwrap();
    let dropped = core.unwind_to(15).unwrap();
    pool.set_authority(Authority::candidates(
        dropped
            .iter()
            .flat_map(|s| s.signs.iter().map(|t| t.sender)),
    ));
    let txs: Vec<Bytes> = dropped
        .iter()
        .flat_map(|s| s.body.transactions.iter().cloned())
        .collect();
    assert!(txs.len() >= 2);
    for t in &txs {
        assert!(pool.add_raws(&[t])[0].is_ok());
    }

    let rt = Runtime::new().unwrap();
    let _in_rt = rt.enter();
    let pc = PeersConfig::new("ours", 51, core.genesis);
    let (ours, _ev) = Peers::new(
        pc,
        secp256k1::SecretKey::from_secret_bytes([8u8; 32]).unwrap(),
    );
    let pc = PeersConfig::new("fake", 51, core.genesis);
    let (fake, mut rx) = Peers::new(
        pc,
        secp256k1::SecretKey::from_secret_bytes([9u8; 32]).unwrap(),
    );
    let (a, b) = tokio::io::duplex(1 << 20);
    let (r1, r2) =
        rt.block_on(async { tokio::join!(ours.attach(a, None), fake.attach(b, Some(ours.id()))) });
    let fake_id = r1.unwrap();
    r2.unwrap();
    pool.set_gossip(Arc::new(TxGossip::new(ours.clone(), ours.id())));

    pool.sync_new_peer(&fake_id, 100);

    let got = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(Event::Message {
                    msg: Message::Transactions(t),
                    ..
                }) = rx.recv().await
                {
                    return t;
                }
            }
        })
        .await
    });
    let got = got.expect("no Transactions message reached the new peer");
    let mut hashes: Vec<_> = got.iter().map(|r| keccak256(&r.0)).collect();
    let mut want: Vec<_> = txs.iter().map(keccak256).collect();
    hashes.sort();
    want.sort();
    assert_eq!(hashes, want, "the whole pending pool, in one pack");
}
