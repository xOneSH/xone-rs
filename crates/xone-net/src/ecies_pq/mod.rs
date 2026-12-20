//! Vendored copy of `reth-ecies` (paradigmxyz/reth rev b9abbcc1, MIT OR Apache-2.0; the licence
//! files sit next to this one), changed in one way: the BEP-708 RLPx v5 hybrid handshake
//! (`kem.rs`). ADR-002 decision 5. Only built with the default-off `rlpx-pq` feature; the default
//! build keeps unmodified `reth-ecies`. With `--rlpx.pq off` this copy writes and reads exactly the
//! bytes `reth-ecies` does (`tests/rlpx_pq.rs`).
//!
//! `mac.rs` and the error types are reused from `reth-ecies`; `algorithm.rs`, `codec.rs`, `stream.rs`
//! and `util.rs` are the vendored files. Changes against upstream are marked "BEP-708" or are the
//! `pq*` fields, `PqOpts` parameters and `kem` calls.
// Vendored code keeps its upstream style; the workspace restriction lints do not apply to it.
#![allow(
    missing_docs,
    clippy::all,
    clippy::restriction,
    clippy::pedantic,
    clippy::nursery
)]

pub mod algorithm;
pub mod codec;
pub mod kem;
pub mod stream;
mod util;
