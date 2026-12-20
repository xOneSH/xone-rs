#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! What a node with the classical wire limits (a build without `pq-devnet`, or a chain spec with no PQ row:
//! `pq_limits::activate` never ran) does with the BFT messages of a hybrid epoch. A hybrid signature item is
//! 65 + 3,309 bytes (`v2::hybrid::HYBRID_SIG` in a `pq-devnet` build); only its length matters here.
//!
//! The session reads the declared size of a frame against `codes::max_size` before the body
//! (`rlpx::Conn::recv`, `rlpx::decode_frame`). A vote or a timeout with one hybrid signature is over the
//! 1 KiB cap whatever the masternode count, so the frame is `TooLarge`; the peer manager then counts an
//! `Oversized` offence and ends the session (`peers::mod`, `NetError::TooLarge` arm). A SyncInfo is
//! refused only once its two certificates pass 32 KiB: three hybrid signatures each (a four-masternode
//! devnet) still fit, ten each do not.

use alloy_primitives::Bytes;
use xone_net::eth::{codes, BftMessage};
use xone_net::rlpx::{decode_frame, BASE_LEN, BASE_MAX};
use xone_net::NetError;
use xone_primitives::{BlockInfo, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote};

const CLASSICAL: usize = 65;
const HYBRID: usize = 65 + 3_309;

fn info() -> BlockInfo {
    BlockInfo {
        hash: [7; 32].into(),
        round: 2_701,
        number: 2_701,
    }
}

fn sig(len: usize, i: u8) -> Bytes {
    let mut b = vec![1; len];
    b[0] = i;
    b.into()
}

fn vote(len: usize) -> BftMessage {
    BftMessage::Vote(Vote {
        proposed_block_info: info(),
        signature: sig(len, 0),
        gap_number: 2_250,
    })
}

fn timeout(len: usize) -> BftMessage {
    BftMessage::Timeout(Timeout {
        round: 2_702,
        signature: sig(len, 0),
        gap_number: 2_250,
    })
}

fn sync_info(len: usize, signers: u8) -> BftMessage {
    let sigs = (0..signers).map(|i| sig(len, i)).collect::<Vec<_>>();
    BftMessage::SyncInfo(SyncInfo {
        highest_quorum_cert: QuorumCert {
            proposed_block_info: info(),
            signatures: sigs.clone(),
            gap_number: 2_250,
        },
        highest_timeout_cert: TimeoutCert {
            round: 2_702,
            signatures: sigs,
            gap_number: 2_250,
        },
    })
}

/// The frame of `m` as a session reads it (snappy off), against the caps of this process.
fn read(m: &BftMessage) -> Result<(u64, Vec<u8>), NetError> {
    let mut raw = alloy_rlp::encode(BASE_LEN + m.code());
    raw.extend(m.encode_body());
    decode_frame(&raw, false, |c| match c.checked_sub(BASE_LEN) {
        Some(eth_code) => codes::max_size(eth_code),
        None => BASE_MAX,
    })
}

#[test]
fn classical_limits_refuse_hybrid_votes_and_timeouts_at_the_frame() {
    for m in [
        vote(CLASSICAL),
        timeout(CLASSICAL),
        sync_info(CLASSICAL, 108),
        sync_info(HYBRID, 3),
    ] {
        assert!(read(&m).is_ok(), "{m:?}");
    }
    for m in [vote(HYBRID), timeout(HYBRID), sync_info(HYBRID, 10)] {
        assert!(
            matches!(read(&m), Err(NetError::TooLarge { .. })),
            "code {:#x}",
            m.code()
        );
    }
}
