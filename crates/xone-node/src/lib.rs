//! Resource-isolation primitives of ADR-007 (operations limits), plus the node config,
//! datadir marker and bounded lifecycle of the CLI config and lifecycle work.
//!
//! The primitives are pure, single-owner values: no threads, no I/O, no clock reads,
//! no global state; callers pass time in milliseconds. `config`, `datadir`, `enode`
//! and `lifecycle` do I/O and own threads.
#![forbid(unsafe_code)]

pub mod big_block;
pub mod bloat;
pub mod bootnodes;
pub mod build_bench;
pub mod builder;
pub use builder::NodeBuilder;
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
pub mod explorer;
pub mod export_genesis;
pub mod fetch;
pub mod firehose;
pub mod fixtures;
pub mod fork;
pub mod history_seed;
pub mod hooks;
pub mod impersonate;
pub mod invalid;
pub mod kafka;
pub mod keyman;
pub mod keystore;
pub mod lifecycle;
pub mod mcp;
pub mod netgen;
pub mod netws;
pub mod observe;
pub mod ots_index;
pub mod p2p;
pub mod peercheck;
pub mod permissions;
pub mod pidfile;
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
pub mod torrent;
pub mod trace_store;
pub mod txfilter;
pub mod ui;
/// unclean-shutdown record in the datadir.
pub mod unclean;

pub use config::{Config, ConfigError, Profile};
pub use disk::{Action, DiskWatermark};
pub use lifecycle::{Node, NodeError, Service, Shutdown};
pub use xone_primitives::limits::{
    BoundedQueue, Disconnect, Offence, Overflow, PeerBudget, PeerLimits, Push, TokenBucket,
};

/// Scheduling class (ADR-007 section 3). Lower value runs first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// Round timer and vote path.
    P0Consensus,
    /// Block verification and durable commit.
    P1Verify,
    /// Sync.
    P2Sync,
    /// RPC traces and snapshot serving.
    P3Serve,
    /// Pruning.
    P4Prune,
}

#[cfg(test)]
mod tests {
    use super::Priority::*;

    #[test]
    fn consensus_orders_before_everything() {
        assert!(
            P0Consensus < P1Verify && P1Verify < P2Sync && P2Sync < P3Serve && P3Serve < P4Prune
        );
    }
}
