//! XDC peer-to-peer layer: discv4 with the XDC ping, RLPx over `reth-ecies`, the `eth`
//! protocol in its XDC versions 100 (bare framing) and 101 (request-id framing) without ForkID,
//! BFT message gossip, peer scoring and trusted peers. Spec pages: `spec/net/`.
//!
//! Everything that can be pure is pure (codecs, discovery, gossip, admission, scoring); among
//! those parts the only tasks are the per-peer sessions in [`peers`], and every clock reading is
//! passed in or taken from the owning value. Two parts are not pure: [`nat::probe`] and the
//! [`enrtree`] DNS resolver do blocking network I/O with their own deadlines, so call them off
//! the async runtime; `enrtree` also keeps one process-wide counter for DNS transaction ids.
#![forbid(unsafe_code)]

pub mod asmap;
pub mod bft_gossip;
pub mod disc_meter;
pub mod discv4;
#[cfg(feature = "rlpx-pq")]
pub mod ecies_pq;
pub mod enr_client;
pub mod enrtree;
pub mod eth;
pub mod nat;
pub mod netrestrict;
pub mod peers;
/// Devnet-only epoch proof messages (0xe6..=0xe8) and their relay rules.
#[cfg(feature = "pq-devnet")]
pub mod pq_epoch_proof;
/// Devnet-only peer-session handling of the PQ consensus messages.
#[cfg(feature = "pq-devnet")]
pub mod pq_gossip;
/// Devnet-only consensus sidecar (0xe5) codec and retention store.
#[cfg(feature = "pq-devnet")]
pub mod pq_sidecar;
/// Devnet-only announce-and-fetch gossip state for PQ votes and timeouts.
#[cfg(feature = "pq-devnet")]
pub mod pq_vote_fetch;
pub mod rlpx;
pub mod socks5;

use rlpx::DisconnectReason;

/// One error type for the transport and session layers. Pure codecs have their own.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("ecies: {0}")]
    Ecies(#[from] reth_ecies::ECIESError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("rlp: {0}")]
    Rlp(#[from] alloy_rlp::Error),
    #[error("snappy: {0}")]
    Snappy(#[from] snap::Error),
    #[error("wire: {0}")]
    Wire(#[from] eth::WireError),
    #[error("status: {0}")]
    Status(#[from] eth::status62::StatusError),
    #[error("peer disconnected: {0:?}")]
    Disconnect(DisconnectReason),
    #[error("connection closed")]
    Closed,
    #[error("timeout during {0}")]
    Timeout(&'static str),
    #[error("message code {code:#x}: {len} bytes exceeds the cap of {max}")]
    TooLarge { code: u64, len: usize, max: usize },
    #[error("invalid message code {0:#x}")]
    BadCode(u64),
    #[error("no shared eth version (remote offers {0:?})")]
    NoSharedEth(Vec<rlpx::Cap>),
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    #[error("peer is banned")]
    Banned,
    #[error("node is shutting down")]
    Shutdown,
    #[error("rejected: {0:?}")]
    Rejected(DisconnectReason),
    #[error("{0} is outside --netrestrict")]
    NetRestricted(std::net::IpAddr),
    #[error("unknown peer")]
    UnknownPeer,
    #[error("peer send queue is full")]
    Busy,
}
