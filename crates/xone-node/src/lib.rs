//! The node: its config, datadir marker, bounded lifecycle and services. The ADR-007 limit
//! primitives (`BoundedQueue`, `TokenBucket`, ...) live in `xone_primitives::limits`.
#![forbid(unsafe_code)]

pub mod big_block;
pub mod bloat;
pub mod bootnodes;
pub mod build_bench;
pub mod builder;
pub use builder::NodeBuilder;
/// Whether this build has the devnet-only `pq-devnet` feature (`network init --pq` needs it).
pub const PQ_DEVNET_BUILD: bool = cfg!(feature = "pq-devnet");
pub mod autocompact;
pub mod checkpoint;
pub mod config;
pub mod config_values;
pub mod datadir;
pub mod dev;
pub mod devctl;
pub mod devctl_anvil;
pub mod devctl_compat;
pub mod devctl_state;
mod disk;
pub mod diskguard;
pub mod doctor;
pub mod endpoints;
pub mod enode;
pub mod era_history;
pub mod era_source;
pub mod eth_install;
pub mod evidence;
pub mod exex;
pub mod export_genesis;
pub mod fetch;
pub mod fixtures;
pub mod fork;
pub mod fsutil;
pub mod history_seed;
pub mod hooks;
pub mod impersonate;
pub mod invalid;
pub mod keyman;
pub mod keystore;
pub mod lifecycle;
pub mod netgen;
pub mod netws;
pub mod observe;
pub mod ots_index;
pub mod p2p;
pub mod peercheck;
pub mod permissions;
pub mod pidfile;
#[cfg(feature = "pq-devnet")]
pub mod pq_account;
pub mod progress;
pub mod publish;
pub mod re_execute;
pub mod reconstruct;
pub mod reward_backfill;
pub mod rpc_follow;
pub mod services;
pub mod setup;
pub mod shadow;
pub mod snapshot;
pub mod snapshot_schedule;
pub mod snapshot_serve;
pub mod snapshot_verify;
pub mod supply;
pub mod syncstop;
pub mod trace_store;
pub mod txfilter;
pub mod ui;
/// unclean-shutdown record in the datadir.
pub mod unclean;
pub mod verify_history;
pub mod warm_keys;

pub use config::{Config, ConfigError, Profile};
pub use disk::{Action, DiskWatermark};
pub use lifecycle::{Node, NodeError, Service, Shutdown};
