//! era1 / e2store files (`xone-sync` `era1.rs`): the entry framing, the index and the block
//! tuples. Whatever parses must also survive `verify` and `parts_of`. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_sync::era1;

fuzz_target!(|data: &[u8]| {
    if let Ok(e) = era1::read(data) {
        let _ = era1::verify(&e);
        let _ = era1::check_known(&e, "mainnet-00000-00000000.era1", None);
        for b in e.blocks.iter().take(4) {
            let _ = era1::parts_of(b);
        }
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = era1::name_prefix(s);
    }
});
