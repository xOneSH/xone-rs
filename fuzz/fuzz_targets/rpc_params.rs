//! JSON-RPC positional parameters and the scalar parsers behind them (`xone-rpc` `types.rs`).
//! Input is JSON; every accessor runs on every position. Accepted scalars print back to
//! the input, and the typed accessors agree with the scalar parsers. Nothing may panic.
#![no_main]
use alloy_primitives::hex;
use libfuzzer_sys::fuzz_target;
use xone_rpc::types::{parse_address, parse_bytes, parse_hash, parse_quantity, parse_tag, Params};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        // each accepted value prints back to the input (hex digits in any case for data)
        let tail = |n: usize| s.get(s.len().saturating_sub(n)..).unwrap_or_default();
        let q = parse_quantity(s);
        if let Ok(q) = q {
            assert!(format!("{q:#x}").eq_ignore_ascii_case(s));
        }
        if let Ok(a) = parse_address(s) {
            assert!(tail(40).eq_ignore_ascii_case(&hex::encode(a)));
        }
        if let Ok(h) = parse_hash(s) {
            assert!(s.len() == 66 && tail(64).eq_ignore_ascii_case(&hex::encode(h)));
        }
        if let Ok(b) = parse_bytes(s) {
            assert!(
                s.len() == 2 + 2 * b.len()
                    && tail(2 * b.len()).eq_ignore_ascii_case(&hex::encode(&b))
            );
        }
        match s {
            "latest" | "pending" | "safe" | "finalized" | "committed" => {
                assert_eq!(parse_tag(s, 100).ok(), Some(100))
            }
            "earliest" => assert_eq!(parse_tag(s, 100).ok(), Some(0)),
            _ => assert_eq!(parse_tag(s, 100).ok(), q.ok()),
        }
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
        // the typed accessors agree with the scalar parsers on the same string
        if let (Ok(s), Ok(a)) = (p.str(i), p.address(i)) {
            assert_eq!(parse_address(s).ok(), Some(a));
        }
        if let (Ok(s), Ok(h)) = (p.str(i), p.hash(i)) {
            assert_eq!(parse_hash(s).ok(), Some(h));
        }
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
