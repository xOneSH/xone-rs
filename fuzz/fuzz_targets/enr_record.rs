//! ENR text records from an enrtree (`xone-net` `enrtree.rs`): base64, RLP and the endpoint and
//! fork-id extraction. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::enrtree;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let _ = enrtree::enr_parts(s);
    let _ = enrtree::enr_endpoint(s);
    let _ = enrtree::enr_parts(&format!("enr:{s}"));
});
