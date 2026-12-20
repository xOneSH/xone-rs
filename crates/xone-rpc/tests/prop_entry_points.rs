#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! Request-runner properties over entry points of the RPC server.
//!
//! * GraphQL `sendRawTransaction` gives the same verdict as `eth_sendRawTransaction` for any
//!   transaction and any caller claim.
//! * A parallel batch never runs more members of a class at once than the class allows, for any
//!   limit, batch size and `batch_parallel`.
//! * A GraphQL document with N bare object fields (or database leaves) is refused exactly when its
//!   charged field count passes the configured cap.
//! * The live in-flight gauge returns to zero after any mix of single and batch requests, whether
//!   each answers or fails.
//! * A GraphQL document (a block range or aliased block fields, nested or not) ends at the cancel
//!   and at a full class before it loads a block, and otherwise stops loading blocks at the reply
//!   cap.

mod common;
use common::{ask, req, Cons, Net, Pool, St};

use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::Encodable;
use proptest::prelude::*;
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use xone_rpc::{
    api::{Backend, CallOutput, CallRequest, StateApi, TraceOut, Tracer},
    policy::Principal,
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::StateRead;
use xone_sync::bootstrap::retention::Missing;

fn legacy_raw(v: u64, gas_price: u64, gas: u64) -> String {
    let mut body = Vec::new();
    0u64.encode(&mut body);
    gas_price.encode(&mut body);
    gas.encode(&mut body);
    Address::repeat_byte(0x11).encode(&mut body);
    U256::ZERO.encode(&mut body);
    Bytes::new().encode(&mut body);
    v.encode(&mut body);
    U256::from(1u64).encode(&mut body);
    U256::from(1u64).encode(&mut body);
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    format!("0x{}", alloy_primitives::hex::encode(out))
}

fn rpc_with(state: Arc<dyn StateApi>, limits: Limits) -> Arc<Rpc> {
    Rpc::new(
        Backend {
            chain: Arc::new(common::Chain::new(xone_chainspec::apothem())),
            state,
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    )
}

fn gql_as(r: &Arc<Rpc>, who: Option<Principal>, query: &str) -> Value {
    let conn = r.new_conn(8);
    *conn.principal.lock().unwrap() = who;
    let body = serde_json::to_vec(&json!({ "query": query })).expect("body");
    let reply = xone_rpc::graphql::serve(r, &conn, body);
    serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// For any raw transaction (replay protection, fee, chain id) and any claim, the
    /// mutation is refused for the same reason `eth_sendRawTransaction` gives, or by the method
    /// ACL when the claim leaves out `eth_sendRawTransaction`.
    #[test]
    fn graphql_send_raw_transaction_has_the_json_rpc_verdict(
        v in prop_oneof![Just(27u64), Just(28), Just(51 * 2 + 35), Just(51 * 2 + 36), Just(2 + 35), 0u64..400],
        gas_price in prop_oneof![Just(1u64), Just(2_000_000_000_000), any::<u64>()],
        gas in prop_oneof![Just(21_000u64), Just(1_000_000), 0u64..50_000_000],
        claim in 0usize..4,
    ) {
        let r = rpc_with(Arc::new(St), Limits::default());
        let raw = legacy_raw(v, gas_price, gas);
        let who = match claim {
            0 => None,
            1 => Some(vec!["graphql".to_owned()]),
            2 => Some(vec!["graphql".to_owned(), "eth_sendRawTransaction".to_owned()]),
            _ => Some(vec!["eth_sendRawTransaction".to_owned()]),
        }
        .map(|methods| Principal { sub: Some("alice".into()), methods: Some(methods) });
        let acl_allows = claim != 1 && claim != 3;
        let g = gql_as(&r, who.clone(), &format!("mutation {{ sendRawTransaction(data: \"{raw}\") }}"));
        if claim == 3 {
            // no `graphql` claim at all: the whole request is refused
            prop_assert_eq!(g["errors"][0]["message"].as_str(), Some("method not allowed"), "{}", g);
            return Ok(());
        }
        if !acl_allows {
            prop_assert_eq!(g["errors"][0]["message"].as_str(), Some("method not allowed"), "{}", g);
            return Ok(());
        }
        let j = ask(&r, req(1, "eth_sendRawTransaction", json!([raw])));
        prop_assert_eq!(
            g["errors"][0]["message"].as_str(),
            j["error"]["message"].as_str(),
            "graphql {} vs json-rpc {}", g, j
        );
    }

    /// `n` aliased bare `parent` fields (each loads a block) or `code` leaves (each reads
    /// the database) are charged one field each, so the document is refused exactly when the
    /// charged count passes the cap.
    #[test]
    fn graphql_field_cap_charges_bare_object_fields_and_db_leaves(
        cap in 1usize..40,
        n in 1usize..40,
        code in any::<bool>(),
    ) {
        let r = rpc_with(Arc::new(St), Limits { batch_items: cap, ..Limits::default() });
        let aliased: String = (0..n)
            .map(|i| format!(" a{i}: {}", if code { "code" } else { "parent" }))
            .collect();
        // block (1) [+ account (1)] + n charged fields
        let charged = n + 1 + usize::from(code);
        let q = if code {
            format!("{{ block {{ account(address: \"0x01\") {{{aliased} }} }} }}")
        } else {
            format!("{{ block {{{aliased} }} }}")
        };
        let g = gql_as(&r, None, &q);
        let msg = g["errors"][0]["message"].as_str().unwrap_or("");
        prop_assert_eq!(msg.contains("resolver-backed fields"), charged > cap, "{}", g);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// For any reply cap and any `blocks` range, a GraphQL answer is either inside the cap
    /// or the "response too large" error, and the work stops with the cap: block reads grow
    /// with the cap, not with the range. A cancelled request ends with "request timed out" and
    /// reads no block, and a request that finds no class permit reads none.
    #[test]
    fn graphql_work_and_bytes_stay_inside_the_budget(
        cap in 100usize..4_000,
        to in 0u64..100,
        mode in 0usize..3,
    ) {
        let chain = Arc::new(common::Chain::new(xone_chainspec::apothem()));
        let limits = Limits {
            response_bytes: cap,
            class_concurrency: if mode == 2 { [0, 0, 0, 0] } else { Limits::default().class_concurrency },
            ..Limits::default()
        };
        let r = Rpc::new(
            Backend {
                chain: chain.clone(),
                state: Arc::new(St),
                pool: Arc::new(Pool),
                net: Arc::new(Net),
                consensus: Arc::new(Cons),
            },
            limits,
        );
        let q = format!("{{ blocks(from: 0, to: {to}) {{ number hash parent {{ hash }} }} }}");
        let body = serde_json::to_vec(&json!({ "query": q })).expect("body");
        let cancel = AtomicBool::new(mode == 1);
        let reply = xone_rpc::graphql::serve_cancel(&r, &r.new_conn(8), body, &cancel);
        let raw = reply.body.expect("body");
        let v: Value = serde_json::from_slice(&raw).expect("json");
        let msg = v["errors"][0]["message"].as_str();
        let reads = chain.bodies.load(Ordering::Relaxed);
        match mode {
            1 => {
                prop_assert_eq!(msg, Some("request timed out"), "{}", v);
                prop_assert_eq!(reads, 0);
            }
            2 => {
                prop_assert_eq!(msg, Some("limit exceeded"), "{}", v);
                prop_assert_eq!(reads, 0);
            }
            _ => {
                prop_assert!(raw.len() <= cap, "{} bytes over cap {}", raw.len(), cap);
                if msg == Some("response too large") {
                    // each block adds at least 40 bytes, so the walk stops near cap / 40
                    prop_assert!(reads <= cap / 40 + 3, "{} reads for cap {}", reads, cap);
                }
            }
        }
    }
}

/// Bytes the GraphQL run counts for one `hash` field of a block (`"hash":"0x..64.."`): alias 4,
/// overhead 4 and a 66-character string with its quotes.
const HASH_FIELD_BYTES: usize = 4 + 4 + 68;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// A generated GraphQL document (a `blocks` range or `n` aliased `block` fields, with
    /// or without a nested `parent`) against a generated reply cap. A cancelled request ends
    /// before it loads a block; with its class full it is refused before it loads a block; else
    /// the reply never passes `response_bytes`, and the block loads stop at the cap: every
    /// resolved block object but the last adds a `hash` field to the counted reply, and one
    /// object costs the loads it costs alone (measured with the cap off).
    #[test]
    fn a_graphql_document_stays_within_the_reply_cap_the_class_and_the_cancel(
        cap in 200usize..6_000,
        range in any::<bool>(),
        n in 1u64..=100,
        parent in any::<bool>(),
        cancel in any::<bool>(),
        class_full in any::<bool>(),
    ) {
        let defaults = Limits::default();
        let rpc_on = |chain: Arc<common::Chain>, limits: Limits| {
            Rpc::new(
                Backend {
                    chain,
                    state: Arc::new(St),
                    pool: Arc::new(Pool),
                    net: Arc::new(Net),
                    consensus: Arc::new(Cons),
                },
                limits,
            )
        };
        let sel = if parent { "number hash parent { hash }" } else { "number hash" };
        let doc = |n: u64| {
            if range {
                format!("{{ blocks(from: 1, to: {n}) {{ {sel} }} }}")
            } else {
                let aliased: String = (0..n).map(|i| format!(" b{i}: block(number: {}) {{ {sel} }}", i + 1)).collect();
                format!("{{{aliased} }}")
            }
        };
        // the loads of one block object, with the cap off
        let one = Arc::new(common::Chain::new(xone_chainspec::apothem()));
        let g = gql_as(&rpc_on(one.clone(), Limits { batch_items: 1_000, ..defaults.clone() }), None, &doc(1));
        prop_assert!(g.get("errors").is_none(), "{}", g);
        let per_object = one.bodies.load(Ordering::Relaxed);
        let chain = Arc::new(common::Chain::new(xone_chainspec::apothem()));
        let limits = Limits {
            response_bytes: cap,
            class_concurrency: if class_full {
                [defaults.class_concurrency[0], 0, 0, 0]
            } else {
                defaults.class_concurrency
            },
            bucket_burst: 1_000_000,
            bucket_per_sec: 1_000_000,
            batch_items: 1_000,
            ..defaults
        };
        let r = rpc_on(chain.clone(), limits);
        let conn = r.new_conn(8);
        let body = serde_json::to_vec(&json!({ "query": doc(n) })).expect("body");
        let stop = AtomicBool::new(cancel);
        let reply = xone_rpc::graphql::serve_cancel(&r, &conn, body, &stop);
        let raw = reply.body.expect("a reply");
        let g: Value = serde_json::from_slice(&raw).expect("json");
        let msg = g["errors"][0]["message"].as_str().unwrap_or("");
        let loads = chain.bodies.load(Ordering::Relaxed);
        if class_full {
            prop_assert_eq!(msg, "limit exceeded", "{}", g);
            prop_assert_eq!(loads, 0);
            return Ok(());
        }
        if cancel {
            prop_assert_eq!(msg, "request timed out", "{}", g);
            prop_assert_eq!(loads, 0);
            return Ok(());
        }
        prop_assert!(raw.len() <= cap, "{} bytes over the cap of {}", raw.len(), cap);
        prop_assert!(msg.is_empty() || msg == "response too large", "{}", g);
        prop_assert!(
            loads <= (cap / HASH_FIELD_BYTES + 2) * per_object,
            "{} block loads ({} per object) for a cap of {} bytes ({})", loads, per_object, cap, g
        );
    }
}

#[derive(Default)]
struct Shared {
    active: AtomicUsize,
    peak: AtomicUsize,
}

struct Slow(Arc<Shared>);

impl StateApi for Slow {
    fn state(&self, h: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        St.state(h, f)
    }
    fn code(&self, _: B256) -> Option<Bytes> {
        None
    }
    fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
        let n = self.0.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.peak.fetch_max(n, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(15));
        self.0.active.fetch_sub(1, Ordering::SeqCst);
        Ok(CallOutput {
            output: Bytes::from_static(&[1]),
            gas_used: 1,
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
        Ok(vec![])
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Members of a parallel batch share the class permits of the message, so the peak
    /// number of `eth_call`s running at once never passes the class limit.
    #[test]
    fn a_parallel_batch_never_passes_the_class_limit(
        class_limit in 1usize..4,
        members in 2usize..8,
        batch_parallel in 2usize..8,
    ) {
        let sh = Arc::new(Shared::default());
        let defaults = Limits::default();
        let r = rpc_with(
            Arc::new(Slow(sh.clone())),
            Limits {
                batch_parallel,
                class_concurrency: [
                    defaults.class_concurrency[0],
                    class_limit,
                    class_limit,
                    class_limit,
                ],
                bucket_burst: 1_000_000,
                bucket_per_sec: 1_000_000,
                ..defaults
            },
        );
        let body = serde_json::to_vec(&Value::Array(
            (1..=u64::try_from(members).unwrap())
                .map(|id| req(id, "eth_call", json!([{"to": "0x0000000000000000000000000000000000000001"}])))
                .collect(),
        ))
        .expect("json");
        let rt = tokio::runtime::Runtime::new().expect("rt");
        let rep = rt.block_on(async {
            let conn = r.new_conn(8);
            r.serve(&conn, body).await
        });
        let v: Value = serde_json::from_slice(&rep.body.expect("body")).expect("json");
        prop_assert_eq!(v.as_array().map(Vec::len), Some(members), "{}", v);
        prop_assert!(sh.peak.load(Ordering::SeqCst) <= class_limit, "peak {} over {}", sh.peak.load(Ordering::SeqCst), class_limit);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever mix of methods (answered, failing, unknown) a message holds, once the
    /// reply is out no class shows a request in flight.
    #[test]
    fn the_in_flight_gauge_returns_to_zero(
        methods in proptest::collection::vec(
            prop_oneof![Just("eth_call"), Just("eth_chainId"), Just("eth_getLogs"), Just("debug_dumpBlock"), Just("nope_nothing")],
            1..6,
        ),
        batch in any::<bool>(),
    ) {
        let r = rpc_with(Arc::new(St), Limits { bucket_burst: 1_000_000, bucket_per_sec: 1_000_000, ..Limits::default() });
        let one = |id: u64, m: &str| req(id, m, json!([{"to": "0x0000000000000000000000000000000000000001"}]));
        let msgs: Vec<Value> = if batch {
            vec![Value::Array(methods.iter().zip(1u64..).map(|(m, id)| one(id, m)).collect())]
        } else {
            methods.iter().zip(1u64..).map(|(m, id)| one(id, m)).collect()
        };
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async {
            let conn = r.new_conn(8);
            for m in msgs {
                let rep = r.serve(&conn, serde_json::to_vec(&m).expect("json")).await;
                assert!(rep.body.is_some());
            }
        });
        prop_assert_eq!(r.methods.in_flight(), [0; 4]);
    }
}
