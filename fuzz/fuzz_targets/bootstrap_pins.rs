//! The bootstrap pins file (`xone-sync` `bootstrap/manifest.rs`): `<number> <0x hash>` per line.
//! Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_sync::bootstrap::manifest::parse_pins;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_pins(s);
    }
});
