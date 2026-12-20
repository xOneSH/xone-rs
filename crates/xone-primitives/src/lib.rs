//! XDC consensus data types with byte-exact RLP and hashing: the block header,
//! the seal hashes with signer recovery, and the XDPoS V2 message types.
//! Other crates call these; none re-encodes a header by hand.

#![forbid(unsafe_code)]

#[cfg(all(feature = "pq-devnet", feature = "pq-profiles-lab"))]
compile_error!("the `pq-devnet` and `pq-profiles-lab` features must not be on together");

mod wide_balance;
pub use wide_balance::{WideBalance, WideBalanceError, MAX_WIDE_BITS};

/// the CPU count every compute pool uses (`--cpu-cores`).
pub mod cpus;
mod crypto;
mod crypto_hybrid;
mod header;
/// ADR-007 resource primitives, moved here from xone-node so that xone-net (rank 6) does not
/// depend on the node crate (rank 8).
pub mod limits;
/// Multi-scheme PQ signature bundles bound by one commitment, checked against [`pq_scheme`].
pub mod pq_aggregate;
/// Certificate-sized net and sync limits, classical unless `pq-devnet` activates them.
pub mod pq_limits;
pub mod pq_registry;
/// The one table of reserved PQ signature schemes and the verifier trait.
pub mod pq_scheme;
pub mod pq_tx;
mod seal;
mod store;
mod v2;

pub use crypto::{
    AlgorithmId, CryptoError, Domain, PublicKey, Secp256k1Verifier, Signature, Signer, Verifier,
};
pub use crypto_hybrid::{
    hybrid_message, hybrid_signature_len, never_active, pq_sizes, verify_hybrid, HybridKey,
    HybridSignature, PqSizes, PqVerifier, CLASSICAL_SIG, HYBRID_LABEL,
};
pub use header::{BlockNonce, Header, HeaderLayout};
pub use seal::{
    ecrecover, is_low_s, signer_cache, SealError, EXTRA_SEAL, SECP256K1_HALF_N, SECP256K1_N,
};
pub use store::{Ack, Cause, Durability, Loaded, SafetyStore, StoreError};
pub use v2::{
    BlockInfo, ExtraFieldsV2, ExtraV2Error, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote,
};
