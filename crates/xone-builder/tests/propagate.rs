#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! Announce, broadcast and fetch as pure functions: constants and behaviour of geth's `BroadcastTransactions`,
//! `syncTransactions` and `TxFetcher`, driven by a fixed clock.
use alloy_primitives::{Address, Bytes, B256, U256};
use std::sync::Arc;
use xone_builder::txpool::{
    propagate::{
        broadcast, sync_new_peer, Announced, Delivered, Effect, Fetcher, PeerState, Wire,
        MAX_ANNOUNCE_HASHES, MAX_QUEUED_TXS, MAX_TX_ANNOUNCES, MAX_TX_BROADCAST_SIZE,
        MAX_TX_RETRIEVALS, MAX_TX_RETRIEVAL_SIZE, TX_ARRIVE_TIMEOUT_MS, TX_FETCH_TIMEOUT_MS,
    },
    PoolTx,
};
use xone_executor::tx::Tx;

fn h(n: u64) -> B256 {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    B256::from(b)
}

fn tx(n: u64, size: u64) -> Arc<PoolTx> {
    typed(n, size, 0)
}

fn typed(n: u64, size: u64, ty: u8) -> Arc<PoolTx> {
    Arc::new(PoolTx {
        hash: h(n),
        size,
        tx: Tx {
            ty,
            chain_id: None,
            nonce: n,
            gas_price: U256::from(1),
            priority_fee: None,
            gas: 21_000,
            to: None,
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            from: Address::repeat_byte(1),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        },
    })
}

fn peers(n: u64, wire: Wire) -> Vec<PeerState> {
    (1..=n).map(|i| PeerState::new(i, wire)).collect()
}

const KEY: [u8; 16] = [3; 16];

fn whole(fx: &[Effect]) -> usize {
    fx.iter()
        .filter(|e| matches!(e, Effect::Transactions { .. }))
        .count()
}

#[test]
fn a_new_tx_goes_whole_to_ceil_sqrt_of_the_peers_and_by_hash_to_the_rest() {
    let mut ps = peers(10, Wire::Announce);
    let fx = broadcast(&mut ps, &[tx(1, 200)], &KEY, 99);
    assert_eq!(whole(&fx), 4, "ceil(sqrt(10))");
    let ann: usize = fx
        .iter()
        .filter(|e| matches!(e, Effect::Announce { .. }))
        .count();
    assert_eq!(ann, 6);
    // Everyone now knows it: nothing is sent twice.
    assert!(broadcast(&mut ps, &[tx(1, 200)], &KEY, 99).is_empty());
    // The same sender's next transaction goes to the same peers (the score depends on the sender).
    let who = |fx: &[Effect]| -> Vec<u64> {
        fx.iter()
            .filter_map(|e| {
                if let Effect::Transactions { peer, .. } = e {
                    Some(*peer)
                } else {
                    None
                }
            })
            .collect()
    };
    let again = broadcast(&mut ps, &[tx(2, 200)], &KEY, 99);
    let first = who(&fx);
    let mut a = who(&again);
    let mut b = first;
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b);
}

/// eth/100 and eth/101 have no announcement, so canonical `txBroadcastLoop` sends every
/// transaction whole to every peer without it (`eth/handler.go:1131-1138`), whatever its size. A 6000-byte
/// contract creation must reach all 9 XDC peers, not none of them.
#[test]
fn xdc_wire_peers_get_every_tx_whole_of_any_size() {
    let mut ps = peers(9, Wire::Full);
    let fx = broadcast(&mut ps, &[tx(1, 200)], &KEY, 1);
    assert_eq!(fx.len(), 9, "every eth/100 peer gets it whole");
    assert!(fx.iter().all(|e| matches!(e, Effect::Transactions { .. })));
    assert!(ps.iter().all(|p| p.known.contains(&h(1))));
    let mut ps = peers(9, Wire::Full);
    let fx = broadcast(&mut ps, &[tx(5, 6000)], &KEY, 1);
    assert_eq!(whole(&fx), 9, "a large tx goes whole to every eth/100 peer");
    assert!(
        broadcast(&mut ps, &[tx(5, 6000)], &KEY, 1).is_empty(),
        "once"
    );
    // a blob transaction has no XDC wire form: known, nothing sent
    let mut ps = peers(9, Wire::Full);
    assert!(broadcast(&mut ps, &[typed(6, 200, 3)], &KEY, 1).is_empty());
    // eth/68+ keeps the geth rule: a large tx is only announced
    let mut ps = peers(9, Wire::Announce);
    let fx = broadcast(&mut ps, &[tx(2, MAX_TX_BROADCAST_SIZE + 1)], &KEY, 1);
    assert_eq!(whole(&fx), 0);
    assert_eq!(fx.len(), 9, "announced to everyone");
    // exactly at the limit still goes whole
    assert_eq!(
        whole(&broadcast(
            &mut peers(9, Wire::Announce),
            &[tx(3, MAX_TX_BROADCAST_SIZE)],
            &KEY,
            1
        )),
        3
    );
}

#[test]
fn queues_and_packets_are_bounded() {
    let mut ps = peers(1, Wire::Announce);
    let many: Vec<_> = (0..(MAX_QUEUED_TXS as u64 + 500))
        .map(|i| tx(i, 100))
        .collect();
    let fx = broadcast(&mut ps, &many, &KEY, 1);
    let sent: usize = fx
        .iter()
        .map(|e| {
            if let Effect::Transactions { hashes, .. } = e {
                hashes.len()
            } else {
                0
            }
        })
        .sum();
    assert_eq!(
        sent, MAX_QUEUED_TXS,
        "older broadcasts are dropped past the queue cap"
    );
    // packets of at least 100 KiB
    let mut ps = peers(1, Wire::Announce);
    let big: Vec<_> = (0..10).map(|i| tx(i, 4000)).collect();
    let fx = broadcast(&mut ps, &big, &KEY, 1);
    let sizes: Vec<usize> = fx
        .iter()
        .map(|e| {
            if let Effect::Transactions { hashes, .. } = e {
                hashes.len()
            } else {
                0
            }
        })
        .collect();
    assert_eq!(sizes, vec![10], "40 kB is one packet");
    let mut ps = peers(1, Wire::Announce);
    let anns: Vec<_> = (0..(MAX_ANNOUNCE_HASHES as u64 + 10))
        .map(|i| tx(i, MAX_TX_BROADCAST_SIZE + 1))
        .collect();
    let fx = broadcast(&mut ps, &anns, &KEY, 1);
    assert_eq!(
        fx.len(),
        2,
        "an announcement holds at most {MAX_ANNOUNCE_HASHES} hashes"
    );
}

#[test]
fn a_new_peer_is_sent_the_pending_pool() {
    let pending: Vec<_> = (0..5).map(|i| tx(i, 300)).collect();
    let mut xdc = PeerState::new(1, Wire::Full);
    let fx = sync_new_peer(&mut xdc, &pending);
    assert_eq!(
        fx,
        vec![Effect::Transactions {
            peer: 1,
            hashes: pending.iter().map(|t| t.hash).collect()
        }],
        "an XDC peer gets them whole (the pin sends it nothing)"
    );
    assert!(sync_new_peer(&mut xdc, &pending).is_empty(), "once");
    let mut modern = PeerState::new(2, Wire::Announce);
    assert!(
        matches!(&sync_new_peer(&mut modern, &pending)[..], [Effect::Announce { hashes, .. }] if hashes.len() == 5)
    );
}

fn ann(n: u64, size: u32) -> Announced {
    Announced {
        hash: h(n),
        kind: 0,
        size,
    }
}

#[test]
fn an_announced_hash_waits_for_the_broadcast_then_is_fetched_from_one_peer() {
    let mut f = Fetcher::new();
    assert!(f
        .notify(0, 1, &[ann(1, 100), ann(2, 100)], |_| false)
        .is_empty());
    assert!(
        f.tick(TX_ARRIVE_TIMEOUT_MS - 101).is_empty(),
        "still inside the arrival window"
    );
    // hash 2 arrives by broadcast meanwhile
    let (more, bad) = f.delivered(
        300,
        7,
        &[Delivered {
            hash: h(2),
            kind: 0,
            size: 100,
        }],
        false,
    );
    assert!(more.is_empty() && bad.is_empty());
    let fx = f.tick(TX_ARRIVE_TIMEOUT_MS);
    assert_eq!(
        fx,
        vec![Effect::Fetch {
            peer: 1,
            hashes: vec![h(1)]
        }]
    );
    // one request per peer: a second announcement from the same peer waits
    assert!(f
        .notify(TX_ARRIVE_TIMEOUT_MS, 1, &[ann(3, 100)], |_| false)
        .is_empty());
    assert!(
        f.tick(2 * TX_ARRIVE_TIMEOUT_MS + 1).is_empty(),
        "peer 1 has a request out"
    );
    // a known hash is not tracked at all
    let mut g = Fetcher::new();
    g.notify(0, 1, &[ann(9, 1)], |hh| *hh == h(9));
    assert_eq!(g.tracked(), 0);
}

#[test]
fn a_request_holds_at_most_256_hashes_and_128_kib_of_announced_bytes() {
    let mut f = Fetcher::new();
    let all: Vec<_> = (0..1000).map(|i| ann(i, 10)).collect();
    f.notify(0, 1, &all, |_| false);
    let Effect::Fetch { hashes, .. } = &f.tick(TX_ARRIVE_TIMEOUT_MS)[0] else {
        panic!()
    };
    assert_eq!(hashes.len(), MAX_TX_RETRIEVALS);
    assert_eq!(hashes[0], h(0), "in the order announced");
    let mut f = Fetcher::new();
    let fat: Vec<_> = (0..10).map(|i| ann(i, 60_000)).collect();
    f.notify(0, 1, &fat, |_| false);
    let Effect::Fetch { hashes, .. } = &f.tick(TX_ARRIVE_TIMEOUT_MS)[0] else {
        panic!()
    };
    assert_eq!(
        hashes.len(),
        3,
        "the third announced tx takes the total past {MAX_TX_RETRIEVAL_SIZE} bytes"
    );
}

#[test]
fn one_peer_cannot_have_more_than_4096_hashes_outstanding() {
    let mut f = Fetcher::new();
    let all: Vec<_> = (0..(MAX_TX_ANNOUNCES as u64 + 100))
        .map(|i| ann(i, 1))
        .collect();
    f.notify(0, 1, &all, |_| false);
    assert_eq!(f.tracked(), MAX_TX_ANNOUNCES);
    f.notify(0, 1, &[ann(99_999, 1)], |_| false);
    assert_eq!(f.tracked(), MAX_TX_ANNOUNCES, "over the cap: dropped");
}

#[test]
fn an_unanswered_request_moves_to_the_other_announcer_after_five_seconds() {
    let mut f = Fetcher::new();
    f.notify(0, 1, &[ann(1, 100)], |_| false);
    f.notify(10, 2, &[ann(1, 100)], |_| false);
    let fx = f.tick(TX_ARRIVE_TIMEOUT_MS);
    assert_eq!(fx.len(), 1);
    let Effect::Fetch { peer: first, .. } = fx[0].clone() else {
        panic!()
    };
    assert!(f
        .tick(TX_ARRIVE_TIMEOUT_MS + TX_FETCH_TIMEOUT_MS - 200)
        .is_empty());
    let fx = f.tick(TX_ARRIVE_TIMEOUT_MS + TX_FETCH_TIMEOUT_MS);
    let [Effect::Fetch {
        peer: second,
        hashes,
    }] = &fx[..]
    else {
        panic!("{fx:?}")
    };
    assert_ne!(*second, first);
    assert_eq!(hashes, &vec![h(1)]);
    assert!(f.next_deadline().is_some());
}

#[test]
fn a_delivery_that_contradicts_its_announcement_names_the_peer() {
    let mut f = Fetcher::new();
    f.notify(0, 1, &[ann(1, 100)], |_| false);
    f.tick(TX_ARRIVE_TIMEOUT_MS);
    let (_, bad) = f.delivered(
        600,
        1,
        &[Delivered {
            hash: h(1),
            kind: 0,
            size: 109,
        }],
        true,
    );
    assert_eq!(bad, vec![1], "9 bytes off");
    let mut f = Fetcher::new();
    f.notify(0, 1, &[ann(1, 100)], |_| false);
    f.tick(TX_ARRIVE_TIMEOUT_MS);
    let (_, bad) = f.delivered(
        600,
        1,
        &[Delivered {
            hash: h(1),
            kind: 0,
            size: 108,
        }],
        true,
    );
    assert!(bad.is_empty(), "8 bytes off is allowed");
    let mut f = Fetcher::new();
    f.notify(0, 1, &[ann(1, 100)], |_| false);
    f.tick(TX_ARRIVE_TIMEOUT_MS);
    let (_, bad) = f.delivered(
        600,
        1,
        &[Delivered {
            hash: h(1),
            kind: 2,
            size: 100,
        }],
        true,
    );
    assert_eq!(bad, vec![1], "wrong type");
}

#[test]
fn dropping_a_peer_gives_its_hashes_to_the_others() {
    let mut f = Fetcher::new();
    f.notify(0, 1, &[ann(1, 100)], |_| false);
    f.notify(5, 2, &[ann(1, 100)], |_| false);
    let fx = f.tick(TX_ARRIVE_TIMEOUT_MS);
    let Effect::Fetch { peer, .. } = fx[0].clone() else {
        panic!()
    };
    let fx = f.drop_peer(TX_ARRIVE_TIMEOUT_MS + 1, peer);
    assert!(matches!(&fx[..], [Effect::Fetch { peer: p, .. }] if *p != peer));
}

/// a blob transaction is announced to every peer and never pushed whole, also to a new
/// peer; fails on main (its consensus size is small, so ceil(sqrt(n)) peers got it whole). An XDC
/// (legacy) transaction of the same size still goes whole.
#[test]
fn a_blob_tx_is_only_announced() {
    let mut ps = peers(9, Wire::Announce);
    let fx = broadcast(&mut ps, &[typed(1, 200, 3)], &KEY, 1);
    assert_eq!(whole(&fx), 0);
    assert_eq!(fx.len(), 9, "announced to everyone");
    assert_eq!(
        whole(&broadcast(
            &mut peers(9, Wire::Announce),
            &[tx(2, 200)],
            &KEY,
            1
        )),
        3
    );
    let mut full = PeerState::new(1, Wire::Full);
    assert!(sync_new_peer(&mut full, &[typed(3, 200, 3)]).is_empty());
    assert_eq!(whole(&sync_new_peer(&mut full, &[tx(4, 200)])), 1);
}

/// CertiK XDC-32: the cap on the hashes one peer has announced and not delivered holds through request
/// expiry. The count is the length of the peer's two maps, so an expiry cannot take it down twice: over 40
/// rounds of 4,300 fresh hashes and a tick past the fetch timeout, the fetcher never tracks more than 4,096
/// of one peer's hashes, and a peer that has a dangling request keeps its other hashes counted.
#[test]
fn audit_xdc32_expiry_cycles_keep_one_peer_within_its_cap() {
    let mut f = Fetcher::new();
    let mut now = 0u64;
    let mut next = 0u64;
    for round in 0..40 {
        let wave: Vec<_> = (next..next + 4300).map(|i| ann(i, 1)).collect();
        next += 4300;
        f.notify(now, 1, &wave, |_| false);
        assert!(
            f.tracked() <= MAX_TX_ANNOUNCES,
            "round {round}: {}",
            f.tracked()
        );
        now += TX_ARRIVE_TIMEOUT_MS;
        f.tick(now);
        assert!(
            f.tracked() <= MAX_TX_ANNOUNCES,
            "round {round}: {}",
            f.tracked()
        );
        now += TX_FETCH_TIMEOUT_MS;
        f.tick(now);
        assert!(
            f.tracked() <= MAX_TX_ANNOUNCES,
            "round {round}: {}",
            f.tracked()
        );
    }
    // the peer never answered: it still holds a full table, and one more hash is refused
    f.notify(now, 1, &[ann(u64::MAX, 1)], |_| false);
    assert!(f.tracked() <= MAX_TX_ANNOUNCES);
}
