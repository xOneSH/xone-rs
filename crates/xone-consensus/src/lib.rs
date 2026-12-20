//! XDPoS consensus rules of xOne: the V1 rules, the V2 signer safety unit and the exact header
//! and body validation.
#![forbid(unsafe_code)]

#[cfg(all(feature = "pq-devnet", feature = "pq-profiles-lab"))]
compile_error!("the `pq-devnet` and `pq-profiles-lab` features must not be on together");

pub mod chain;
pub mod penalty;
pub mod reward;
/// The shared in-memory [`chain::BlockReader`] of the tests of every crate (feature `testkit`).
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod unit;
pub mod v1;
pub mod v2;
pub mod verify;
