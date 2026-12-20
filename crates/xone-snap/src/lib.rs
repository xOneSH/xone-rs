//! snap/1 for xOne, and the snap/2 access-list catch-up ([`access`]): the message codec ([`codec`]), range-proof verification over alloy-trie
//! ([`proof`], [`mpt`]), the serving pieces the node shares with the test server: the ADR-007
//! Q15 bounds, the bytecode answer and the streamed state root ([`server`]), and the client state-sync driver with healing, resumable progress and the
//! pre-pivot completeness check ([`client`]) and xpre/1 preimages ([`preimage`]). Specification: `spec/snap/`.
//!
//! No I/O: the transport and the peer set are behind [`client::PeerSource`]. Except [`gauge`],
//! no clock and no global state: every clock reading is an argument. `gauge` keeps one
//! process-global progress gauge, reads the wall clock for `progress_at`, and every
//! [`client::sync`] in the process writes to it. Feature `testkit` adds an in-memory snap server
//! (`server::Server`), an in-memory peer and a state generator for tests.
#![forbid(unsafe_code)]

pub mod access;
pub mod client;
pub mod codec;
pub mod gauge;
pub mod mpt;
pub mod preimage;
pub mod proof;
pub mod rate;
pub mod rpcproof;
pub mod server;
#[cfg(feature = "testkit")]
pub mod testkit;
