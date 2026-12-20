#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Codes 0xe5 (sidecar) and 0xe6 to 0xe8 (epoch proofs) stay free for the XDPoS PQ consensus design paper
//! (v0.5, section 5.8): no message of ours takes them, every eth decode refuses them as unknown on
//! every version and framing, and on every version they lie past the eth code range, so the sender
//! drops them and a session reads them as the next capability's codes.

use xone_net::eth::{self, codes, sender_announce, v100, v101, BftMessage, Framing, WireError};
use xone_net::rlpx::{shared_subs, Cap, Sub};

/// Every eth version a session can negotiate.
fn versions() -> Vec<u64> {
    let mut v = vec![v101::VERSION, v100::VERSION, 73, sender_announce::VERSION];
    v.extend_from_slice(eth::PUBLIC_VERSIONS);
    v
}

/// Bodies a peer could send: empty, an empty list, a short list, a request-id frame, and a
/// list the size of an epoch-proof announcement.
fn bodies() -> Vec<Vec<u8>> {
    // [7, 32-byte hash, 300000]
    let announce = [
        &[0xe6, 0x07, 0xa0][..],
        &[0x55; 32],
        &[0x83, 0x04, 0x93, 0xe0],
    ]
    .concat();
    vec![
        vec![],
        vec![0xc0],
        vec![0xc2, 0x01, 0x80],
        vec![0xc3, 0x01, 0xc1, 0x80],
        announce,
    ]
}

#[test]
fn the_reserved_range_is_the_paper_codes() {
    assert_eq!(codes::SIDECAR_RESERVED, 0xe5);
    assert_eq!(codes::SIDECAR_RESERVED, codes::MESSAGE_COUNT);
    assert_eq!(
        codes::EPOCH_PROOF_RESERVED.collect::<Vec<_>>(),
        vec![0xe6, 0xe7, 0xe8]
    );
    assert_eq!(
        codes::PQ_WIRE_RESERVED.collect::<Vec<_>>(),
        vec![0xe5, 0xe6, 0xe7, 0xe8]
    );
}

/// No eth code of ours, BFT ones included, falls in the reserved range.
#[test]
fn no_message_code_of_ours_is_reserved() {
    use codes::*;
    let ours = [
        STATUS,
        NEW_BLOCK_HASHES,
        TRANSACTIONS,
        GET_BLOCK_HEADERS,
        BLOCK_HEADERS,
        GET_BLOCK_BODIES,
        BLOCK_BODIES,
        NEW_BLOCK,
        NEW_POOLED_TX_HASHES,
        GET_POOLED_TXS,
        POOLED_TXS,
        GET_NODE_DATA,
        NODE_DATA,
        GET_RECEIPTS,
        RECEIPTS,
        BLOCK_RANGE_UPDATE,
        GET_BLOCK_ACCESS_LISTS,
        BLOCK_ACCESS_LISTS,
        GET_CELLS,
        CELLS,
        VOTE,
        TIMEOUT,
        SYNC_INFO,
    ];
    for c in ours {
        assert!(!PQ_WIRE_RESERVED.contains(&c), "code {c:#x}");
    }
    for c in PQ_WIRE_RESERVED {
        assert!(!is_bft(c), "code {c:#x}");
    }
}

/// Every version, framing and header layout refuses each reserved code as unknown, whatever the
/// body; so does the BFT decode, with and without PQ limits.
#[test]
fn every_decode_refuses_the_reserved_codes() {
    use xone_primitives::pq_limits::{limits, HYBRID_MLDSA65, OVERHEADS};
    let pq = limits(HYBRID_MLDSA65, 108, OVERHEADS);
    let mut checked = 0;
    for code in codes::PQ_WIRE_RESERVED {
        for body in bodies() {
            for v in versions() {
                for f in [Framing::Bare, Framing::RequestId] {
                    for subnet in [false, true] {
                        let got = eth::decode_for_layout(f, v, code, &body, subnet);
                        assert_eq!(
                            got,
                            Err(WireError::UnknownCode(code)),
                            "eth/{v} {f:?} subnet={subnet} code {code:#x}"
                        );
                        checked += 1;
                    }
                }
            }
            for lim in [None, Some(&pq)] {
                assert_eq!(
                    BftMessage::decode_body_with(code, &body, lim),
                    Err(WireError::UnknownCode(code))
                );
            }
        }
    }
    assert_eq!(checked, 4 * bodies().len() * versions().len() * 4);
}

/// Today every version ends below 0xe6, so these codes are never an eth message: on an eth/100 or
/// eth/101 session with snap they are snap's codes 1 to 3. A version that carries the epoch-proof
/// messages has to grow its code range past 0xe8 first.
#[test]
fn reserved_codes_are_past_the_eth_range_of_every_version() {
    for v in versions() {
        assert!(
            codes::message_count(v) <= *codes::PQ_WIRE_RESERVED.start(),
            "eth/{v} has {} codes",
            codes::message_count(v)
        );
    }
    for v in [v100::VERSION, v101::VERSION] {
        let caps = [Cap::eth(v), Sub::Snap.cap()];
        let subs = shared_subs(&caps, &caps);
        assert_eq!(subs.first(), Some(&(Sub::Snap, codes::MESSAGE_COUNT)));
        let snap = codes::MESSAGE_COUNT..codes::MESSAGE_COUNT + Sub::Snap.codes();
        for c in codes::PQ_WIRE_RESERVED {
            assert!(snap.contains(&c), "eth/{v}: code {c:#x}");
        }
    }
}
