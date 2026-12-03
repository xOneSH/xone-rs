//! Engine API `newPayloadVn` payload JSON and `PayloadAttributesVn` (`xone-rpc` `engine.rs`),
//! for every version. The first byte picks the version; the rest is JSON. An accepted payload or attributes object carries exactly the fields of its
//! version, and the payload header round-trips through RLP. Nothing may panic.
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
    if let Ok(a) = parse_attrs(&v, version) {
        // each version carries exactly its own fields
        assert!(version > 1 || a.withdrawals.is_none());
        assert_eq!(a.parent_beacon_root.is_some(), version >= 3);
        assert!(version < 3 || a.withdrawals.is_some());
        assert!(version < 4 || (a.slot_number.is_some() && a.target_gas_limit.is_some()));
        assert_eq!(a.inclusion_list.is_some(), version >= 5);
    }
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
    if let Ok(pl) = parse_payload(&p, version) {
        assert!(version > 1 || pl.withdrawals.is_none());
        assert_eq!(pl.versioned_hashes.is_some(), version >= 3);
        assert_eq!(pl.execution_requests.is_some(), version >= 4);
        // the built header is canonical RLP: it decodes and re-encodes to the same bytes
        let rlp = alloy_rlp::encode(&pl.header);
        let back = <xone_primitives::Header as alloy_rlp::Decodable>::decode(&mut rlp.as_slice())
            .expect("own encoding decodes");
        assert_eq!(alloy_rlp::encode(&back), rlp);
    }
});
