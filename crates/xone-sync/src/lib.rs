//! Sync: the chain manager (XB-13) and bootstrap (XA-09).
//!
//! [`chain`] is block import, side branches, XDC fork choice, reorg, set-head and restart
//! recovery (specification: `spec/chain/`). Everything there is deterministic and runs over traits:
//! a [`store::Store`] (headers, bodies, receipts, canonical index, side index and the state of
//! `xone-state`, published by ADR-005 steps), a [`executor::BlockExecutor`] and a
//! [`chain::HeaderCheck`]. There is no I/O, no clock and no global state; `now` is an argument.
//! [`testkit`] holds the in-memory store with the ADR-005 kill points and the test executor.
//!
//! [`stages`] is the staged pipeline (XB-14: headers, bodies, senders, execution, finish, one durable
//! checkpoint each, specification `spec/sync/stages.md`), [`follow`] the live follow at the tip over a
//! [`follow::PeerSource`] (`spec/sync/follow.md`), [`import`] and [`export`] the geth block file
//! (`spec/sync/import-export.md`), and [`xdc`] the real [`executor::BlockExecutor`] over
//! `xone-executor`. The only threads are the scoped workers of the senders stage.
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
pub mod follow;
pub mod import;
pub mod light;
pub mod mdbx;
pub mod proofs;
pub mod seal;
pub mod stages;
pub mod store;
pub mod testkit;
pub mod timing;
pub mod xdc;
