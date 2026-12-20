#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `debug_traceCallMany` and `debug_traceSequence` refuse a list longer than 1,000
//! items before the executor runs, and stream results into a size-checked buffer
//! the same way `debug_traceBlockByNumber` does.

mod common;
use common::{ask, header, req, Chain, Cons, Pool};
use xone_state::testkit::MemState;

use alloy_primitives::{Bytes, B256};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use xone_rpc::{
    api::{
        Backend, CallFrame, CallOutput, CallRequest, NetApi, NodeInfo, StateApi, TraceOut, Tracer,
    },
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::StateRead;
use xone_sync::bootstrap::retention::Missing;

struct St {
    runs: AtomicUsize,
    /// Items the executor traced and handed to the sink.
    traced: AtomicUsize,
    output_len: usize,
}

impl StateApi for St {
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
    fn trace_sequence(
        &self,
        _: B256,
        items: Vec<xone_executor::simulate::SeqItem>,
        _: &Tracer,
        _: &AtomicBool,
        sink: &mut dyn FnMut(TraceOut) -> bool,
    ) -> Result<(), RpcError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        let frame = CallFrame {
            kind: "CALL".into(),
            output: (self.output_len > 0).then(|| Bytes::from(vec![0xab; self.output_len])),
            ..CallFrame::default()
        };
        for _ in &items {
            self.traced.fetch_add(1, Ordering::SeqCst);
            if !sink(TraceOut::Call(frame.clone())) {
                break;
            }
        }
        Ok(())
    }
}

struct Net;

impl NetApi for Net {
    fn client_version(&self) -> String {
        "xone/test".into()
    }
    fn network_id(&self) -> u64 {
        51
    }
    fn peer_count(&self) -> usize {
        0
    }
    fn listening(&self) -> bool {
        false
    }
    fn node_info(&self) -> NodeInfo {
        NodeInfo {
            id: String::new(),
            name: String::new(),
            enode: String::new(),
            enr: String::new(),
            ip: String::new(),
            listen_addr: String::new(),
            network: 51,
            genesis: B256::ZERO,
            head: header(1).hash(),
            listener_port: 0,
            discovery_port: 0,
            eth_version: 0,
        }
    }
    fn peers(&self) -> Vec<xone_rpc::api::PeerInfo> {
        Vec::new()
    }
    fn add_peer(&self, _: &str, _: bool) -> Result<bool, RpcError> {
        Ok(false)
    }
    fn remove_peer(&self, _: &str, _: bool) -> Result<bool, RpcError> {
        Ok(false)
    }
}

fn rpc_with(limits: Limits, output_len: usize) -> (Arc<Rpc>, Arc<St>) {
    let st = Arc::new(St {
        runs: AtomicUsize::new(0),
        traced: AtomicUsize::new(0),
        output_len,
    });
    let r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::with_blocks(xone_chainspec::apothem(), 1, Vec::new())),
            state: st.clone(),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    );
    (r, st)
}

fn items(n: usize) -> Value {
    Value::Array(vec![json!({}); n])
}

fn tracer() -> Value {
    json!({"tracer": "callTracer"})
}

/// 100,000 empty items with `callTracer` must return a typed "too many items"
/// error, and the executor must not run. A list of 1,000 items is served.
#[test]
fn a_sequence_of_too_many_items_is_refused_before_any_execution() {
    let (r, st) = rpc_with(Limits::default(), 0);
    for method in ["debug_traceCallMany", "debug_traceSequence"] {
        st.runs.store(0, Ordering::SeqCst);
        let e = ask(
            &r,
            req(1, method, json!([items(100_000), "latest", tracer()])),
        );
        let brief = if e.get("error").is_some() {
            format!("{} {}", e["error"]["code"], e["error"]["message"])
        } else {
            format!(
                "result len={}",
                e["result"].as_array().map(Vec::len).unwrap_or(0)
            )
        };
        assert_eq!(e["error"]["code"], -32602, "{method}: {brief}");
        let msg = e["error"]["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("too many items"),
            "{method}: expected a typed too-many-items error, got {brief}"
        );
        assert_eq!(
            st.runs.load(Ordering::SeqCst),
            0,
            "{method}: the executor must not run"
        );
    }

    st.runs.store(0, Ordering::SeqCst);
    let over = ask(
        &r,
        req(
            2,
            "debug_traceCallMany",
            json!([items(1_001), "latest", tracer()]),
        ),
    );
    assert_eq!(over["error"]["code"], -32602, "{over}");
    assert_eq!(
        st.runs.load(Ordering::SeqCst),
        0,
        "1,001 items must not run"
    );

    let ok = ask(
        &r,
        req(
            3,
            "debug_traceCallMany",
            json!([items(1_000), "latest", tracer()]),
        ),
    );
    assert!(ok["result"].is_array(), "1,000 items must be served: {ok}");
    assert_eq!(ok["result"].as_array().unwrap().len(), 1_000, "{ok}");
    assert_eq!(st.runs.load(Ordering::SeqCst), 1);
}

/// Results are written into a size-checked buffer as they are encoded. A
/// reply that would exceed `--rpc.batch-response-max-size` is `-32003`.
#[test]
fn a_sequence_result_larger_than_the_response_cap_is_refused() {
    let (r, st) = rpc_with(
        Limits {
            response_bytes: 256,
            ..Limits::default()
        },
        2_048,
    );
    let e = ask(
        &r,
        req(
            1,
            "debug_traceSequence",
            json!([items(2), "latest", tracer()]),
        ),
    );
    assert_eq!(e["error"]["code"], -32003, "{e}");
    assert_eq!(e["error"]["message"], "response too large", "{e}");
    assert!(
        st.runs.load(Ordering::SeqCst) >= 1,
        "a fitting parse must reach the executor"
    );

    let (ok_rpc, _) = rpc_with(Limits::default(), 0);
    let ok = ask(
        &ok_rpc,
        req(
            2,
            "debug_traceSequence",
            json!([items(2), "latest", tracer()]),
        ),
    );
    assert_eq!(ok["result"].as_array().map(Vec::len), Some(2), "{ok}");
}

/// Each item's trace is charged to the response budget as it is produced: once the combined
/// traces pass `response_bytes` the run stops, so the full result vector is never held.
#[test]
fn a_sequence_over_the_response_cap_stops_at_the_item_that_crosses_it() {
    let (r, st) = rpc_with(
        Limits {
            response_bytes: 4_096,
            ..Limits::default()
        },
        1_024,
    );
    for method in ["debug_traceCallMany", "debug_traceSequence"] {
        st.traced.store(0, Ordering::SeqCst);
        let e = ask(
            &r,
            req(1, method, json!([items(1_000), "latest", tracer()])),
        );
        assert_eq!(e["error"]["code"], -32003, "{method}: {e}");
        let traced = st.traced.load(Ordering::SeqCst);
        assert!(
            traced <= 2,
            "{method}: the run must stop at the item that crosses the cap, traced {traced} of 1000"
        );
    }
}

/// The item cap comes from `Limits::trace_items`: a lower value refuses a shorter list, a higher
/// value serves a longer one, and 0 lifts the cap.
#[test]
fn the_item_cap_follows_the_configured_limit() {
    let (low, st) = rpc_with(
        Limits {
            trace_items: 3,
            ..Limits::default()
        },
        0,
    );
    for method in ["debug_traceCallMany", "debug_traceSequence"] {
        st.runs.store(0, Ordering::SeqCst);
        let e = ask(&low, req(1, method, json!([items(4), "latest", tracer()])));
        assert_eq!(e["error"]["code"], -32602, "{method}: {e}");
        assert_eq!(e["error"]["message"], "too many items: 4 > 3", "{method}");
        assert_eq!(st.runs.load(Ordering::SeqCst), 0, "{method}: must not run");
        let ok = ask(&low, req(2, method, json!([items(3), "latest", tracer()])));
        assert_eq!(ok["result"].as_array().map(Vec::len), Some(3), "{ok}");
    }

    let (high, _) = rpc_with(
        Limits {
            trace_items: 1_500,
            ..Limits::default()
        },
        0,
    );
    let ok = ask(
        &high,
        req(
            3,
            "debug_traceCallMany",
            json!([items(1_500), "latest", tracer()]),
        ),
    );
    assert_eq!(ok["result"].as_array().map(Vec::len), Some(1_500), "{ok}");
    let over = ask(
        &high,
        req(
            4,
            "debug_traceCallMany",
            json!([items(1_501), "latest", tracer()]),
        ),
    );
    assert_eq!(over["error"]["code"], -32602, "{over}");

    let (none, _) = rpc_with(
        Limits {
            trace_items: 0,
            ..Limits::default()
        },
        0,
    );
    let ok = ask(
        &none,
        req(
            5,
            "debug_traceCallMany",
            json!([items(1_200), "latest", tracer()]),
        ),
    );
    assert_eq!(ok["result"].as_array().map(Vec::len), Some(1_200), "{ok}");
}

/// The default cap stays at 1,000 items.
#[test]
fn the_default_item_cap_is_one_thousand() {
    assert_eq!(Limits::default().trace_items, 1_000);
}

mod props {
    use super::*;
    use proptest::prelude::*;

    const METHODS: [&str; 2] = ["debug_traceCallMany", "debug_traceSequence"];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// For any configured item cap (0 is no cap) and any list length, a
        /// list longer than the cap is refused with `too many items` before the executor runs;
        /// any other list is traced item for item.
        #[test]
        fn a_generated_list_is_refused_exactly_above_the_item_cap(
            cap in 0usize..40,
            n in 1usize..60,
            m in 0usize..2,
        ) {
            let (r, st) = rpc_with(Limits { trace_items: cap, ..Limits::default() }, 0);
            let v = ask(&r, req(1, METHODS[m], json!([items(n), "latest", tracer()])));
            if cap != 0 && n > cap {
                prop_assert_eq!(&v["error"]["code"], -32602, "{}", v);
                prop_assert_eq!(&v["error"]["message"], &json!(format!("too many items: {n} > {cap}")));
                prop_assert_eq!(st.runs.load(Ordering::SeqCst), 0);
            } else {
                prop_assert_eq!(v["result"].as_array().map(Vec::len), Some(n), "{}", v);
            }
        }

        /// Each item's trace is charged to `response_bytes` as it arrives (its
        /// encoded length plus one separator). For any cap, trace size and list length, a list
        /// whose charge passes the cap is refused with -32003 and the run stops at the item
        /// that crosses it; any other list is traced in full.
        #[test]
        fn a_generated_sequence_stops_at_the_item_that_crosses_the_response_cap(
            cap in 64usize..40_000,
            output_len in 0usize..3_000,
            n in 1usize..120,
            m in 0usize..2,
        ) {
            let (free, _) = rpc_with(Limits::default(), output_len);
            let one = ask(&free, req(1, METHODS[m], json!([items(1), "latest", tracer()])));
            let item = serde_json::to_vec(&one["result"][0]).unwrap().len() + 1;
            let (r, st) = rpc_with(Limits { response_bytes: cap, ..Limits::default() }, output_len);
            let v = ask(&r, req(1, METHODS[m], json!([items(n), "latest", tracer()])));
            let traced = st.traced.load(Ordering::SeqCst);
            if n * item > cap {
                prop_assert_eq!(&v["error"]["code"], -32003, "{}", v);
                prop_assert_eq!(traced, (cap / item + 1).min(n), "item of {} bytes, cap {}", item, cap);
            } else {
                prop_assert_eq!(traced, n);
                if v.get("error").is_some() {
                    prop_assert_eq!(&v["error"]["code"], -32003, "{}", v);
                } else {
                    prop_assert_eq!(v["result"].as_array().map(Vec::len), Some(n), "{}", v);
                }
            }
        }
    }
}
