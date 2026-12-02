//! JSON-RPC for xOne. Specification: `spec/rpc/`.
//!
//! [`server`] is the JSON-RPC 2.0 core: request and batch parsing, the case-sensitive method
//! registry, ADR-007 quotas and the error shapes of geth `rpc/errors.go`. The handlers
//! ([`eth`], [`net`], [`web3`], [`txpool`], [`admin`], [`debug`], [`xdpos`], [`xdc_ext`]) run over the
//! traits of [`api`], so the node plugs the chain, state, pool, peers and consensus in later.
//! [`transport`] serves HTTP, WebSocket and IPC; [`subscriptions`] is the bounded fan-out.
//! There is no process-global state: everything lives in an [`server::Rpc`] value.
#![forbid(unsafe_code)]

pub mod admin;
pub mod admin_ops;
pub mod api;
pub mod arity;
pub mod bundle_compat;
pub mod call_args;
pub mod db_maint;
pub mod debug;
pub mod debug_compat;
pub mod engine;
pub mod engine_ext;
pub mod erigon;
pub mod eth;
pub mod eth_compat;
pub mod exec;
pub mod exec_witness;
pub mod fee_cache;
pub mod fill;
pub mod filters;
pub mod flashbots;
pub mod flat;
pub mod focil;
pub mod graphql;
pub mod health;
pub mod historical;
pub(crate) mod http_health;
#[cfg(feature = "js-tracer")]
pub mod js_tracer;
pub mod json;
pub mod memstats;
pub mod method_stats;
pub mod mev_sim;
pub mod net;
pub mod ops_compat;
pub mod ots;
pub mod outbox;
pub mod overlay;
pub mod overrides;
pub mod parity;
pub mod perm;
pub mod policy;
pub mod proof;
pub mod proof_call;
pub mod proof_ns;
pub mod receipt_cache;
pub mod record;
pub mod reexec;
pub mod reth;
pub mod server;
pub mod simulate;
pub mod stateless_input;
pub mod statesvc;
pub mod subscriptions;
pub mod testing;
pub mod tls;
pub mod trace;
pub mod trace_file;
pub mod transport;
pub mod txforward;
pub mod txpool;
pub mod types;
pub mod web3;
pub(crate) mod ws_deflate;
pub mod xdc;
pub mod xdc_ext;
pub mod xdc_v3;
pub mod xdpos;
pub mod xdpos_config;
