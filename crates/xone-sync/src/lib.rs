//! Sync: the chain manager and bootstrap.
//!
//! [`chain`] is block import, side branches, XDC fork choice, reorg, set-head and restart
//! recovery (specification: `spec/chain/`). Everything there is deterministic and runs over traits:
//! a [`store::Store`] (headers, bodies, receipts, canonical index, side index and the state of
//! `xone-state`, published by ADR-005 steps), a [`executor::BlockExecutor`] and a
//! [`chain::HeaderCheck`]. These rules do no I/O, read no clock and hold no global state (`now` is an
//! argument); block commit runs on a long-lived commit thread (`chain/pipeline.rs`).
//! `testkit` (feature `testkit`, tests only) holds the in-memory store with the ADR-005 kill points and the test executor.
//!
//! [`stages`] is the staged pipeline (headers, bodies, senders, execution, finish, one durable
//! checkpoint each, specification `spec/sync/stages.md`), [`import`] and [`export`] the geth block file
//! (`spec/sync/import-export.md`), and `xdc` (feature `testkit`, tests only) the XDC [`executor::BlockExecutor`] over
//! `xone-executor`; the node executes with its own `NodeExec`. Threads: the scoped workers of the senders stage, the
//! pipeline commit thread, the disk-state warm-up (`mdbx/diskflat.rs`), `mdbx/prebuild.rs` and the
//! snap state build (`mdbx/snapstate.rs`). The impure parts are the [`mdbx`] store (file I/O, process
//! statics, clock reads), [`timing`] and the snap serving windows, which hold process statics.
//!
//! [`bootstrap`] is what a node must hold, and be able to prove, before it follows the chain from
//! a snapshot: the anchor manifest, the derived retention window and the pivot plan
//! (specification: `spec/bootstrap-anchor.md`, `spec/retention.md`).
#![forbid(unsafe_code)]

pub mod archive;
pub mod beacon_light;
pub mod bootstrap;
pub mod chain;
mod e2store;
pub mod era;
pub mod era1;
pub mod erae;
pub mod executor;
pub mod export;
pub mod import;
pub mod light;
pub mod mdbx;
pub mod proofs;
pub mod seal;
pub mod stages;
pub mod store;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod timing;
#[cfg(any(test, feature = "testkit"))]
pub mod xdc;
