#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `debug_standardTraceBlockToFile` must refuse a block trace that would exceed
//! 16 times `limits.response_bytes`, and must not hand an oversize body to the
//! file writer. A trace that fits is still written and the path is returned.

mod common;
use common::{ask, header, req, Chain, Cons, Net, Pool};
use xone_state::testkit::MemState;

use alloy_primitives::{Bytes, B256};
use serde_json::json;
use std::sync::{atomic::AtomicBool, Arc, Mutex};
use xone_rpc::{
    api::{Backend, CallOutput, CallRequest, StateApi, TraceOut, Tracer},
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::StateRead;
use xone_sync::bootstrap::retention::Missing;

struct St {
    written: Mutex<Vec<(String, usize)>>,
    payload: usize,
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
        tracer: &Tracer,
        _: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        let _ = tracer;
        Ok(vec![TraceOut::Struct(xone_executor::trace::StructResult {
            gas: 21_000,
            failed: false,
            return_value: Bytes::from(vec![0xaa; self.payload]),
            logs: Vec::new(),
        })])
    }
    fn write_trace_file(&self, stem: &str, body: &str) -> Result<String, RpcError> {
        if stem.contains('/') || stem.contains('\\') || stem.contains("..") {
            return Err(RpcError::invalid_params("invalid trace file stem"));
        }
        self.written
            .lock()
            .unwrap()
            .push((stem.to_string(), body.len()));
        Ok(format!("/data/xone/traces/{stem}.json"))
    }
}

fn rpc(payload: usize, response_bytes: usize) -> (Arc<Rpc>, Arc<St>) {
    let st = Arc::new(St {
        written: Mutex::new(Vec::new()),
        payload,
    });
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::with_blocks(
                xone_chainspec::apothem(),
                100,
                vec![Bytes::from_static(&[0x01])],
            )),
            state: st.clone(),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits {
            response_bytes,
            ..Limits::default()
        },
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["debug".to_owned()]).expect("known namespace");
    (r, st)
}

fn latest_hash() -> String {
    format!("{:#x}", header(100).hash())
}

/// A 2 KiB return value encoded as hex already exceeds 16 * 64 bytes, so the method
/// must return -32003 and must not call the file writer with that body.
#[test]
fn standard_trace_to_file_refuses_a_trace_larger_than_the_file_cap() {
    let (r, st) = rpc(2048, 64);
    let got = ask(
        &r,
        req(
            1,
            "debug_standardTraceBlockToFile",
            json!([latest_hash(), {"enableReturnData": true}]),
        ),
    );
    assert_eq!(got["error"]["code"], -32003, "{got}");
    let msg = got["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("trace file too large"),
        "unexpected error: {got}"
    );
    let written = st.written.lock().unwrap();
    assert!(
        written.iter().all(|(_, n)| *n <= 64 * 16),
        "file writer saw an oversize body: {written:?}"
    );
    assert!(
        written.is_empty(),
        "file writer must not be invoked for a refused trace: {written:?}"
    );
}

/// A small trace still writes a file and returns its path.
#[test]
fn standard_trace_to_file_writes_a_fitting_trace() {
    let (r, st) = rpc(4, 1024);
    let got = ask(
        &r,
        req(1, "debug_standardTraceBlockToFile", json!([latest_hash()])),
    );
    let path = got["result"][0].as_str().unwrap_or("");
    assert!(path.contains("/traces/"), "{got}");
    assert!(path.ends_with(".json"), "{got}");
    let written = st.written.lock().unwrap();
    assert_eq!(written.len(), 1, "{written:?}");
    assert!(written[0].1 > 2, "expected a JSON array body: {written:?}");
    assert!(written[0].1 <= 1024 * 16, "{written:?}");
}
