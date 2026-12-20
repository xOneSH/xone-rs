//! Message codes of eth/100 and eth/101 (geth-XDC `eth/protocols/eth/protocol.go:97-128`) and the
//! size caps of ADR-007 section 5. Codes are eth-relative (the RLPx offset 16 is added by
//! [`crate::rlpx::Conn`]).

pub const STATUS: u64 = 0x00;
pub const NEW_BLOCK_HASHES: u64 = 0x01;
pub const TRANSACTIONS: u64 = 0x02;
pub const GET_BLOCK_HEADERS: u64 = 0x03;
pub const BLOCK_HEADERS: u64 = 0x04;
pub const GET_BLOCK_BODIES: u64 = 0x05;
pub const BLOCK_BODIES: u64 = 0x06;
pub const NEW_BLOCK: u64 = 0x07;
/// `OrderTxMsg` on legacy XDC peers; drained without decoding (`handler.go:238-246`).
pub const NEW_POOLED_TX_HASHES: u64 = 0x08;
/// `GetPooledTransactions` on eth/100 and eth/101. Legacy XDC used this code for `LendingTxMsg`.
pub const GET_POOLED_TXS: u64 = 0x09;
pub const POOLED_TXS: u64 = 0x0a;
pub const GET_NODE_DATA: u64 = 0x0d;
pub const NODE_DATA: u64 = 0x0e;
pub const GET_RECEIPTS: u64 = 0x0f;
pub const RECEIPTS: u64 = 0x10;
pub const BLOCK_RANGE_UPDATE: u64 = 0x11;
/// eth/71 `GetBlockAccessLists` (EIP-7928 / EIP-8159).
pub const GET_BLOCK_ACCESS_LISTS: u64 = 0x12;
/// eth/71 `BlockAccessLists`. An unavailable BAL is the RLP empty string, not an empty list.
pub const BLOCK_ACCESS_LISTS: u64 = 0x13;
/// eth/72 cell requests (EIP-7642 / PeerDAS).
pub const GET_CELLS: u64 = 0x14;
pub const CELLS: u64 = 0x15;
pub const VOTE: u64 = 0xe0;
pub const TIMEOUT: u64 = 0xe1;
pub const SYNC_INFO: u64 = 0xe2;
/// Reserved, decoded by no version here: the epoch-proof messages of the XDPoS PQ consensus design
/// paper (v0.5, section 5.8), 0xe6 `NewEpochProofMsg`, 0xe7 `GetEpochProofMsg` and 0xe8
/// `EpochProofMsg`, which the paper makes valid only on the eth version its PQ fork enables. Every
/// version here has fewer codes than 0xe9 ([`message_count`]), so on today's sessions these codes lie
/// past the eth range and belong to the next capability; the eth decode refuses them as unknown and
/// the sender never sends them. A version that adds the messages must raise its [`message_count`]
/// above 0xe8, and no other message of ours may take these codes (`tests/epoch_proof_reserved.rs`).
pub const EPOCH_PROOF_RESERVED: core::ops::RangeInclusive<u64> = 0xe6..=0xe8;
/// Reserved, decoded by no version here: the consensus sidecar message code of the XDPoS PQ
/// consensus design paper (v0.5, section 5.7). On eth/100 and eth/101 today [`MESSAGE_COUNT`] is
/// 229 (0x00..=0xe4), so 0xe5 is the first code past the eth range (snap code 0 on a session with
/// snap). Any PQ eth version that adds sidecar and epoch-proof messages must raise its
/// [`message_count`] above 0xe8 (at least 233).
pub const SIDECAR_RESERVED: u64 = 0xe5;
/// Local devnet eth version that carries the PQ consensus messages 0xe5..=0xe8 (design paper
/// v0.5, sections 5.7 and 5.8). The paper leaves the version number open, so this number is local,
/// like the EIP-8077 devnet version: it is above the XDC versions (100, 101), so two nodes that both
/// offer it negotiate it over 101, and a peer that does not offer it stays on its own version. It is
/// offered only by a `pq-devnet` build on a `pq_devnet` chain spec.
pub const PQ_WIRE_VERSION: u64 = 110;
/// Message-code length of [`PQ_WIRE_VERSION`]: 0x00..=0xe8, so the next capability starts at 233.
pub const PQ_WIRE_MESSAGE_COUNT: u64 = 0xe9;
/// Cap of an epoch-proof message body (0xe6..=0xe8): 512 KiB (design paper v0.5, section 5.8).
pub const MAX_EPOCH_PROOF_MESSAGE: usize = 512 * 1024;

/// Full reserved PQ wire range of the XDPoS PQ consensus design paper (v0.5): 0xe5 (sidecar) and
/// 0xe6..=0xe8 (epoch proofs).
pub const PQ_WIRE_RESERVED: core::ops::RangeInclusive<u64> = 0xe5..=0xe8;

/// Number of message codes of versions 100 and 101 (`protocol.go:89`); a code at or above this is
/// invalid.
pub const MESSAGE_COUNT: u64 = 229;

/// Message-code length of the negotiated eth version, used as the starting
/// offset of snap/xpre (geth `protocolLengths`, `p2p` cap offset).
pub fn message_count(version: u64) -> u64 {
    match version {
        // eth/73 (EIP-8408) and the EIP-8077 devnet version add no message code to eth/72
        72 | 73 | super::sender_announce::VERSION => 22,
        PQ_WIRE_VERSION => PQ_WIRE_MESSAGE_COUNT,
        71 => 20,
        69 | 70 => 18,
        66..=68 => 17,
        _ => MESSAGE_COUNT, // 100, 101 and anything else XDC
    }
}
/// geth `maxMessageSize` (`protocol.go:92`): every other message.
pub const MAX_MESSAGE: usize = 10 * 1024 * 1024;
/// ADR-007 section 5. A round has at most 108 signers of 65 bytes in each certificate.
pub const MAX_VOTE: usize = 1024;
pub const MAX_TIMEOUT: usize = 1024;
pub const MAX_SYNC_INFO: usize = 32 * 1024;
pub const MAX_STATUS: usize = 4 * 1024;

/// Cap on the decompressed body of `code`, checked before the body is read. Classical unless a
/// `pq-devnet` build activated PQ limits for a `pq_devnet` chain spec.
pub fn max_size(code: u64) -> usize {
    max_size_with(code, xone_primitives::pq_limits::active().as_ref())
}

/// [`max_size`] under `pq` limits: VOTE, TIMEOUT and SYNC_INFO take theirs, never below today's.
pub fn max_size_with(code: u64, pq: Option<&xone_primitives::pq_limits::Limits>) -> usize {
    match (code, pq) {
        (VOTE, Some(l)) => l.vote,
        (TIMEOUT, Some(l)) => l.timeout,
        (SYNC_INFO, Some(l)) => l.sync_info,
        (VOTE, None) => MAX_VOTE,
        (TIMEOUT, None) => MAX_TIMEOUT,
        (SYNC_INFO, None) => MAX_SYNC_INFO,
        (STATUS, _) => MAX_STATUS,
        _ => MAX_MESSAGE,
    }
}

/// [`max_size`] for a session of eth `version`: on [`PQ_WIRE_VERSION`] the sidecar code 0xe5 is
/// capped at one sidecar frame (128 KiB chunk plus framing) and 0xe6..=0xe8 at 512 KiB. On every
/// other version these codes belong to the next capability (snap) and keep [`MAX_MESSAGE`].
pub fn max_size_for(version: u64, code: u64) -> usize {
    if version == PQ_WIRE_VERSION {
        match code {
            SIDECAR_RESERVED => return MAX_SIDECAR_FRAME_BYTES,
            c if EPOCH_PROOF_RESERVED.contains(&c) => return MAX_EPOCH_PROOF_MESSAGE,
            _ => {}
        }
    }
    max_size(code)
}

/// One sidecar frame: a 128 KiB chunk plus RLP framing headroom.
const MAX_SIDECAR_FRAME_BYTES: usize = 128 * 1024 + 128;

pub fn is_bft(code: u64) -> bool {
    matches!(code, VOTE | TIMEOUT | SYNC_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PQ-sized limits must come from a devnet fork row, never by editing these. The
    /// classical (mainnet, Apothem) wire limits stay byte-identical to geth-XDC.
    #[test]
    fn classical_limits_are_pinned() {
        for (code, want) in [
            (VOTE, 1024),
            (TIMEOUT, 1024),
            (SYNC_INFO, 32 * 1024),
            (STATUS, 4 * 1024),
            (BLOCK_HEADERS, 10 * 1024 * 1024),
            (NEW_BLOCK, 10 * 1024 * 1024),
        ] {
            assert_eq!(max_size(code), want, "code {code:#x}");
        }
    }

    /// Under the hybrid ML-DSA-65 limits for 108 masternodes, a full-size vote, timeout
    /// and SyncInfo (108-signer QC and TC) pass the size cap and the strict decode; today's caps
    /// refuse them; a 109-signer SyncInfo is refused at decode, before any signature check.
    #[test]
    fn hybrid_bft_messages_fit_the_active_limits() {
        use crate::eth::BftMessage;
        use alloy_primitives::Bytes;
        use xone_primitives::pq_limits::{limits, HYBRID_MLDSA65, OVERHEADS};
        use xone_primitives::{BlockInfo, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote};

        let l = limits(HYBRID_MLDSA65, 108, OVERHEADS);
        let sig = Bytes::from(vec![1; HYBRID_MLDSA65.sig_len]);
        let info = BlockInfo {
            hash: [7; 32].into(),
            round: u64::MAX,
            number: u64::MAX,
        };
        let sync = |n: usize, t: usize| SyncInfo {
            highest_quorum_cert: QuorumCert {
                proposed_block_info: info.clone(),
                signatures: vec![sig.clone(); n],
                gap_number: u64::MAX,
            },
            highest_timeout_cert: TimeoutCert {
                round: u64::MAX,
                signatures: vec![sig.clone(); t],
                gap_number: u64::MAX,
            },
        };
        let vote = Vote {
            proposed_block_info: info.clone(),
            signature: sig.clone(),
            gap_number: u64::MAX,
        };
        let timeout = Timeout {
            round: u64::MAX,
            signature: sig.clone(),
            gap_number: u64::MAX,
        };
        for m in [
            BftMessage::Vote(vote),
            BftMessage::Timeout(timeout),
            BftMessage::SyncInfo(sync(108, 108)),
        ] {
            let (code, body) = (m.code(), m.encode_body());
            assert!(
                body.len() <= max_size_with(code, Some(&l)),
                "code {code:#x}"
            );
            assert!(body.len() > max_size_with(code, None), "code {code:#x}");
            assert_eq!(BftMessage::decode_body_with(code, &body, Some(&l)), Ok(m));
        }
        // inside the byte cap, but a QC of 109 signers
        let over = BftMessage::SyncInfo(sync(109, 107)).encode_body();
        assert!(over.len() <= max_size_with(SYNC_INFO, Some(&l)));
        assert!(BftMessage::decode_body_with(SYNC_INFO, &over, Some(&l)).is_err());
        // the other caps are unchanged under the hybrid limits
        for code in [STATUS, BLOCK_HEADERS, NEW_BLOCK] {
            assert_eq!(max_size_with(code, Some(&l)), max_size_with(code, None));
        }
    }
}
