//! XDC consensus data types with byte-exact RLP and hashing: the block header,
//! the seal hashes with signer recovery, and the XDPoS V2 message types.
//! Other crates call these; none re-encodes a header by hand.

#![forbid(unsafe_code)]

mod wide_balance;
pub use wide_balance::{WideBalance, WideBalanceError, MAX_WIDE_BITS};

/// the CPU count every compute pool uses (`--cpu-cores`).
pub mod cpus;
mod crypto;
mod crypto_hybrid;
mod header;
/// ADR-007 resource primitives, moved here from xone-node so that xone-net (rank 6) does not
/// depend on the node crate (rank 8).
#[allow(
    clippy::as_conversions,
    clippy::expect_used,
    reason = "moved unchanged from xone-node, which does not opt into the workspace lints; the typed-cast rewrite is tracked with exact validation"
)]
pub mod limits;
pub mod pq_tx;
mod seal;
mod v2;

pub use crypto::{
    AlgorithmId, CryptoError, Domain, PublicKey, Secp256k1Verifier, Signature, Signer, Verifier,
    API_VERSION,
};
pub use crypto_hybrid::{
    hybrid_signature_len, never_active, pq_sizes, verify_hybrid, HybridKey, HybridSignature,
    PqSizes, PqVerifier, CLASSICAL_SIG, HYBRID_FRAMING, HYBRID_VERSION,
};
pub use header::{BlockNonce, Header, HeaderLayout, SealedHeader};
pub use seal::{ecrecover, signer_cache, SealError, EXTRA_SEAL};
pub use v2::{
    BlockInfo, ExtraFieldsV2, ExtraV2Error, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote,
};
