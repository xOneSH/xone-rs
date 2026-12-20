#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! P8 property (range family): every block-range method answers the same `--rpc.rangelimit`
//! verdict for any limit and any `fromBlock`/`toBlock`, and its block reads are bounded by the
//! span it was allowed to serve. A refused range reads no block at all.
//!
//! Methods: `eth_getLogs`, `debug_getModifiedAccountsByNumber`,
//! `debug_getModifiedAccountsByHash` and `trace_filter`. The rule (geth-XDC
//! `eth/filters/filter.go`): the span `to - from` may equal the limit; `0` is no limit.

mod common;
use common::{ask, header, req, Cons, Net, Pool, RangeChain};
use xone_state::testkit::MemState;

use alloy_primitives::{Address, Bytes, B256};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use xone_rpc::{
    api::{Backend, CallOutput, CallRequest, StateApi, TraceOut, Tracer},
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::StateRead;
use xone_sync::bootstrap::retention::Missing;

/// Proof requests that got past the key budget to the trie.
static PROOF_WALKS: AtomicUsize = AtomicUsize::new(0);

struct St;

impl StateApi for St {
    fn get_proof(
        &self,
        _: B256,
        _: Address,
        _: &[B256],
        _: &AtomicBool,
    ) -> Result<xone_state::trie::AccountProof, RpcError> {
        PROOF_WALKS.fetch_add(1, Ordering::Relaxed);
        Err(RpcError::server("reached the trie"))
    }
    fn get_multi_proof(
        &self,
        _: B256,
        _: &[(Address, Vec<B256>)],
        _: &AtomicBool,
    ) -> Result<Vec<(Address, xone_state::trie::AccountProof)>, RpcError> {
        PROOF_WALKS.fetch_add(1, Ordering::Relaxed);
        Err(RpcError::server("reached the trie"))
    }
    fn state(&self, _: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        f(&MemState::default());
        Ok(())
    }
    fn code(&self, _: B256) -> Option<Bytes> {
        None
    }
    fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
        Ok(CallOutput {
            output: Bytes::new(),
            gas_used: 0,
            error: None,
        })
    }
    fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
        Ok(21_000)
    }
    fn trace(
        &self,
        _: B256,
        _: Option<usize>,
        _: &Tracer,
        _: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        Ok(Vec::new())
    }
}

fn rpc_with(chain: Arc<RangeChain>, limits: Limits) -> Arc<Rpc> {
    let mut r = Rpc::new(
        Backend {
            chain,
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned(), "debug".to_owned(), "trace".to_owned()])
            .expect("known namespaces");
    r
}

const METHODS: [&str; 4] = [
    "eth_getLogs",
    "debug_getModifiedAccountsByNumber",
    "debug_getModifiedAccountsByHash",
    "trace_filter",
];

fn params(method: &str, from: u64, to: u64) -> Value {
    let (f, t) = (format!("{from:#x}"), format!("{to:#x}"));
    match method {
        "eth_getLogs" => json!([{"fromBlock": f, "toBlock": t}]),
        "trace_filter" => json!([{"fromBlock": f, "toBlock": t}]),
        "debug_getModifiedAccountsByHash" => json!([
            format!("{:#x}", header(from).hash()),
            format!("{:#x}", header(to).hash())
        ]),
        _ => json!([f, t]),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// For any limit and range on a 101-block chain: a span over a non-zero limit is `-32602`
    /// "exceed maximum block range {limit}" and reads nothing; an allowed span is answered and
    /// reads at most two rows per block of the span (a body or receipt list each); an inverted
    /// range is refused and reads nothing.
    #[test]
    fn range_methods_share_the_limit_and_read_only_the_allowed_span(
        limit in prop_oneof![Just(0u64), 1u64..=40, Just(100u64)],
        from in 0u64..=100,
        to in 0u64..=100,
        m in 0usize..METHODS.len(),
    ) {
        let method = METHODS[m];
        let chain = Arc::new(RangeChain::new(xone_chainspec::apothem()));
        let r = rpc_with(chain.clone(), Limits { logs_blocks: limit, ..Limits::default() });
        let o = ask(&r, req(1, method, params(method, from, to)));
        let work = chain.reads.load(Ordering::Relaxed) + chain.walked.load(Ordering::Relaxed);
        if from > to {
            prop_assert!(o.get("error").is_some(), "{method} {from}..{to}: {o}");
            prop_assert_eq!(chain.walked.load(Ordering::Relaxed), 0, "{} walked an inverted range", method);
        } else if limit != 0 && to - from > limit {
            prop_assert_eq!(&o["error"]["code"], &json!(-32602), "{} {}..{} limit {}: {}", method, from, to, limit, o);
            prop_assert_eq!(
                &o["error"]["message"],
                &json!(format!("exceed maximum block range {limit}")),
                "{} {}..{} limit {}", method, from, to, limit
            );
            prop_assert_eq!(work, 0, "{} read {} rows for a refused range {}..{} (limit {})", method, work, from, to, limit);
        } else {
            prop_assert!(o.get("error").is_none(), "{method} {from}..{to} limit {limit}: {o}");
            prop_assert!(o.get("result").is_some(), "{method} {from}..{to} limit {limit}: {o}");
            let span = usize::try_from(to - from + 1).expect("small");
            prop_assert!(work <= 2 * span, "{} read {} rows for a span of {} blocks", method, work, span);
        }
    }
}

fn keys(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{:#066x}", i + 1)).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Proof family: for any key and account counts around the budget, `eth_getProof`,
    /// `eth_getAccountWithProof` and `eth_getMultiProof` refuse a request over the budget with
    /// `-32602` before any trie walk, and walk the trie exactly once for one within it.
    #[test]
    fn proof_methods_refuse_over_budget_before_walking_the_trie(
        slots in prop_oneof![0usize..=8, 250usize..=260],
        accounts in prop_oneof![0usize..=3, 14usize..=18],
        m in 0usize..3,
    ) {
        let chain = Arc::new(RangeChain::new(xone_chainspec::apothem()));
        let r = rpc_with(chain, Limits::default());
        let a = format!("{:#042x}", 1);
        let (method, params, over) = match m {
            0 => ("eth_getProof", json!([a, keys(slots)]), slots > 256),
            1 => ("eth_getAccountWithProof", json!([a, keys(slots)]), slots > 256),
            _ => {
                // the slots split over the accounts; the budget is on the total
                let per = vec![a; accounts.max(1)];
                let each = slots / accounts.max(1);
                let targets: Vec<Value> = per.iter()
                    .map(|x| json!({"address": x, "storageKeys": keys(each)}))
                    .collect();
                ("eth_getMultiProof", json!([targets]), accounts > 16 || each * accounts.max(1) > 256)
            }
        };
        let before = PROOF_WALKS.load(Ordering::Relaxed);
        let o = ask(&r, req(1, method, params));
        let walks = PROOF_WALKS.load(Ordering::Relaxed) - before;
        if over {
            prop_assert_eq!(&o["error"]["code"], &json!(-32602), "{} slots {} accounts {}: {}", method, slots, accounts, o);
            prop_assert_eq!(walks, 0, "{} walked the trie for an over-budget request", method);
        } else {
            prop_assert_eq!(walks, 1, "{} slots {} accounts {}: {}", method, slots, accounts, o);
        }
    }
}

/// The counters see real work, so the bound above is not vacuous: an unlimited full-chain
/// request reads rows for every method.
#[test]
fn the_counters_see_the_work_of_an_allowed_range() {
    for method in METHODS {
        let chain = Arc::new(RangeChain::new(xone_chainspec::apothem()));
        let r = rpc_with(
            chain.clone(),
            Limits {
                logs_blocks: 0,
                ..Limits::default()
            },
        );
        let o = ask(&r, req(1, method, params(method, 0, 100)));
        assert!(o.get("result").is_some(), "{method}: {o}");
        let work = chain.reads.load(Ordering::Relaxed) + chain.walked.load(Ordering::Relaxed);
        assert!(work > 0, "{method} read nothing for 0..100: {o}");
    }
}
