//! snap/1 for xOne (XB-17), and the snap/2 access-list catch-up ([`access`], #2081): the message codec ([`codec`]), range-proof verification over alloy-trie
//! ([`proof`], [`mpt`]), the server over a state snapshot with the ADR-007 Q15 bounds
//! ([`server`]), and the client state-sync driver with healing, resumable progress and the
//! pre-pivot completeness check ([`client`]), xpre/1 preimages ([`preimage`]), and xpre/2 witness hashes ([`witness`]). Specification: `spec/snap/`.
//!
//! No I/O, no clock, no global state: the transport and the peer set are behind
//! [`client::PeerSource`], the time is an argument of [`server::Server::handle`]. `testkit` (feature `testkit`)
//! has an in-memory peer and a state generator for tests.
#![forbid(unsafe_code)]

pub mod access;
pub mod client;
pub mod codec;
pub mod gauge;
pub mod les;
pub mod mpt;
pub mod preimage;
pub mod proof;
pub mod rate;
pub mod rpcproof;
pub mod server;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod witness;
