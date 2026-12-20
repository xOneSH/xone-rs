#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Property P7 (peer input, per-peer work bound): a scripted mix of honest and hostile peers
//! drives the BFT gossip state. Whatever the script, memory stays within the configured caps,
//! an unregistered or malformed sender changes nothing, an oversized body is refused before
//! decode, and a delivery never goes to a peer that left. (The sender is also skipped by `receive`
//! marking it as knowing the hash, so that check alone does not prove the `except` filter.) Each
//! peer's known set stays within the per-peer cap.

use alloy_primitives::{B256, B512};
use proptest::prelude::*;
use xone_net::bft_gossip::{BftMessage, Gossip, Receive};
use xone_net::eth::codes;
use xone_primitives::limits::Offence;
use xone_primitives::{BlockInfo, Vote};

const GLOBAL: usize = 16;
const PER_PEER: usize = 4;

fn peer(i: u8) -> B512 {
    B512::repeat_byte(i + 1)
}

fn vote_body(round: u64) -> Vec<u8> {
    BftMessage::Vote(Vote {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(1),
            round,
            number: 10,
        },
        signature: vec![7; 65].into(),
        gap_number: 450,
    })
    .encode_body()
}

#[derive(Debug, Clone)]
enum Op {
    Add(u8),
    Remove(u8),
    Valid(u8, u64),
    Junk(u8, Vec<u8>),
    Oversized(u8),
    NotBft(u8),
}

fn op() -> impl Strategy<Value = Op> {
    // peers 0..6; rounds 0..64 so duplicates and evictions both happen
    prop_oneof![
        (0u8..6).prop_map(Op::Add),
        (0u8..6).prop_map(Op::Remove),
        (0u8..6, 0u64..64).prop_map(|(p, r)| Op::Valid(p, r)),
        (0u8..6, prop::collection::vec(any::<u8>(), 0..64)).prop_map(|(p, b)| Op::Junk(p, b)),
        (0u8..6).prop_map(Op::Oversized),
        (0u8..6).prop_map(Op::NotBft),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn hostile_script_cannot_grow_gossip_state(ops in prop::collection::vec(op(), 0..200)) {
        let mut g = Gossip::new(GLOBAL, PER_PEER);
        let mut live = std::collections::BTreeSet::new();
        for op in ops {
            let before = g.global_len();
            match op {
                Op::Add(p) => { g.add_peer(peer(p)); live.insert(p); }
                Op::Remove(p) => { g.remove_peer(&peer(p)); live.remove(&p); }
                Op::Valid(p, r) => {
                    let body = vote_body(r);
                    match g.receive(&peer(p), codes::VOTE, &body) {
                        Receive::UnknownPeer => {
                            prop_assert!(!live.contains(&p));
                            prop_assert_eq!(g.global_len(), before);
                        }
                        Receive::Accepted { hash, .. } => {
                            prop_assert!(live.contains(&p));
                            for t in g.targets(&hash, Some(&peer(p))) {
                                prop_assert!(t != peer(p));
                                prop_assert!((0..6).any(|i| peer(i) == t && live.contains(&i)));
                            }
                        }
                        Receive::Duplicate | Receive::Repeat { .. } => prop_assert!(live.contains(&p)),
                        Receive::Reject(o) => prop_assert!(false, "valid vote rejected: {o:?}"),
                    }
                }
                Op::Junk(p, b) => {
                    if let Receive::Reject(_) | Receive::UnknownPeer = g.receive(&peer(p), codes::VOTE, &b) {
                        prop_assert_eq!(g.global_len(), before);
                    }
                }
                Op::Oversized(p) => {
                    let body = vec![0u8; codes::max_size(codes::VOTE) + 1];
                    let got = g.receive(&peer(p), codes::VOTE, &body);
                    if live.contains(&p) {
                        prop_assert_eq!(got, Receive::Reject(Offence::Oversized));
                    }
                    prop_assert_eq!(g.global_len(), before);
                }
                Op::NotBft(p) => {
                    let got = g.receive(&peer(p), codes::TRANSACTIONS, &[0xc0]);
                    if live.contains(&p) {
                        prop_assert_eq!(got, Receive::Reject(Offence::Malformed));
                    }
                    prop_assert_eq!(g.global_len(), before);
                }
            }
            prop_assert!(g.global_len() <= GLOBAL);
            for i in 0..6 {
                match g.peer_known_len(&peer(i)) {
                    Some(n) => { prop_assert!(live.contains(&i)); prop_assert!(n <= PER_PEER); }
                    None => prop_assert!(!live.contains(&i)),
                }
            }
            prop_assert_eq!(g.peer_count(), live.len());
        }
    }
}
