//! JSON-RPC positional parameters and the scalar parsers behind them (`xone-rpc` `types.rs`).
//! Input is JSON; every accessor runs on every position. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_rpc::types::{parse_address, parse_bytes, parse_hash, parse_quantity, parse_tag, Params};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_quantity(s);
        let _ = parse_address(s);
        let _ = parse_hash(s);
        let _ = parse_bytes(s);
        let _ = parse_tag(s, 100);
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let items = match v {
        serde_json::Value::Array(a) => a,
        other => vec![other],
    };
    let p = Params {
        v: &items,
        head: 100,
        head_hash: Default::default(),
        finalized: Some(90),
        safe: None,
        earliest: 0.into(),
    };
    for i in 0..items.len().min(8) {
        let _ = p.str(i);
        let _ = p.address(i);
        let _ = p.hash(i);
        let _ = p.bytes(i);
        let _ = p.bool_or(i, false);
        let _ = p.obj(i);
        let _ = p.number_or_latest(i);
        let _ = p.pinned_number(i);
        let _ = p.block_ref(i);
        let _ = p.block_ref_or_latest(i);
        let _ = p.is_head_tag(i);
        let _ = p.is_pinned_tag(i);
    }
});
