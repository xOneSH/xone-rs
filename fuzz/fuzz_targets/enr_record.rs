//! ENR text records from an enrtree (`xone-net` `enrtree.rs`): base64, RLP and the endpoint and
//! fork-id extraction. `enr_endpoint` agrees with `enr_parts`, and an accepted record has a
//! 128-hex node id. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::enrtree;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let parts = enrtree::enr_parts(s);
    assert_eq!(
        enrtree::enr_endpoint(s).ok(),
        parts.as_ref().ok().map(|p| p.0.clone())
    );
    if let Ok(((id, _, _, _), _)) = &parts {
        // node id: the 64-byte uncompressed public key, lower hex
        assert!(
            id.len() == 128
                && id
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(s.starts_with("enr:"));
    }
    let _ = enrtree::enr_parts(&format!("enr:{s}"));
});
