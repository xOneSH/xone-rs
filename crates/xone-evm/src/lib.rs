//! revm with the XDC execution rules.
//!
//! Every switch is read from [`xone_chainspec::ChainSpec`] in [`spec`]; nothing in this crate
//! compares a chain id or a block number to a literal. The couplings are expressed as:
//!
//! * [`spec`]: block number and chain spec to a revm `SpecId` and an [`spec::XdcRules`];
//! * [`gas`]: revm `GasParams` and the intrinsic gas that geth-XDC charges;
//! * [`precompiles`]: the precompile set per fork row;
//! * [`handler`]: the revm `Handler` override and the instruction overrides;
//! * [`route`], [`special`], [`fees`], [`basefee`]: the XDC rules around the EVM: which handler
//!   a transaction goes to, the non-EVM sign and empty transactions and the `TIPSigning` block rule,
//!   the fee recipient and the fixed base-fee tiers;
//! * [`journal`]: the journal wrapper that gives revm geth-XDC wide-balance semantics;
//! * [`wide_guard`]: the engine-neutral check that lets a 256-bit engine commit only transactions
//!   that cannot reach 2^256 (wide-balance option D).
#![forbid(unsafe_code)]

/// Whether this crate was built with `pq-devnet`, the feature that adds the PQ verify precompiles.
/// Cargo unifies features per build, so a dependent crate may lack the feature while this one has it.
pub const PQ_DEVNET_BUILD: bool = cfg!(feature = "pq-devnet");

pub mod api;
pub mod backend;
pub mod basefee;
pub mod code;
pub mod eip7709;
pub mod engine;
#[cfg(feature = "evm2-backend")]
mod evm2_bogota;
#[cfg(feature = "evm2-backend")]
pub mod evm2_code;
#[cfg(feature = "evm2-backend")]
mod evm2_eip7709;
#[cfg(feature = "evm2-backend")]
mod evm2_engine;
#[cfg(feature = "evm2-backend")]
pub mod evm2_precompiles;
#[cfg(feature = "evm2-backend")]
mod evm2_self_delegate;
#[cfg(feature = "evm2-backend")]
mod evm2_xdc_ops;
#[cfg(feature = "evm2-backend")]
pub mod evm2_xdc_tx;
pub mod fees;
pub mod frame;
pub mod frame_claim;
pub mod frame_exec;
pub mod frame_ops;
pub mod frame_proof;
pub mod frame_sim;
pub mod frame_sphincs;
pub mod gas;
pub mod handler;
pub mod hooks;
pub mod journal;
pub mod kzg;
#[cfg(feature = "pq-devnet")]
mod pq_falcon;
#[cfg(feature = "pq-devnet")]
mod pq_leanxmss;
#[cfg(feature = "pq-devnet")]
mod pq_leanxmss_160;
pub mod precompiles;
pub mod route;
pub mod self_delegate;
pub mod spec;
pub mod special;
pub mod wide_guard;
