//! A local-devnet eth version for EIP-8077 ("eth/XX - announce transactions with nonce", Draft,
//! ethereum/EIPs `EIPS/eip-8077.md` at commit `1db69122ac55228c6c88995b260fded00ea6b90b`).
//!
//! It is eth/72 with two more lists in `NewPooledTransactionHashes` (0x08): the source address and
//! the nonce of each announced transaction, after the hashes and before the eth/72 custody mask:
//! `[types, [size..], [hash..], [source..], [nonce..], mask]`. Every other message is as on eth/72.
//! The version is offered only with `--net.eth-tx-sender-announce`; [`super::PUBLIC_VERSIONS`]
//! does not carry it.

/// The eth version this node uses for EIP-8077 announcements.
///
/// EIP-8077 has no assigned version number yet (its title says "eth/XX"). This number is local and
/// for devnets only: it is not a public Ethereum version and must be replaced by the assigned one
/// once the EIP gets it. 73 is taken by EIP-8408 (`super::indexed::VERSION`), and the next public
/// numbers are likely to be assigned soon, so a number well clear of them and below the XDC
/// versions (100, 101) is used: every public-version range in this crate (68 up to 100) covers it.
pub const VERSION: u64 = 90;

/// Whether a session at `version` carries the EIP-8077 source and nonce lists.
pub fn carries_sources(version: u64) -> bool {
    version == VERSION
}
