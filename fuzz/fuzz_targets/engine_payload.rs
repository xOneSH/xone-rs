//! Engine API `newPayloadVn` payload JSON and `PayloadAttributesVn` (`xone-rpc` `engine.rs`),
//! for every version. The first byte picks the version; the rest is JSON. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_rpc::{
    engine::{parse_attrs, parse_payload},
    types::Params,
};

fuzz_target!(|data: &[u8]| {
    let Some((sel, body)) = data.split_first() else {
        return;
    };
    let version = 1 + sel % 6;
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return;
    };
    let _ = parse_attrs(&v, version);
    let items = match v {
        serde_json::Value::Array(a) => a,
        other => vec![other],
    };
    let p = Params {
        v: &items,
        head: 0,
        head_hash: Default::default(),
        finalized: None,
        safe: None,
        earliest: 0.into(),
    };
    let _ = parse_payload(&p, version);
});
