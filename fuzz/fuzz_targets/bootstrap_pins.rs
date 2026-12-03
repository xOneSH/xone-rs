//! The bootstrap pins file (`xone-sync` `bootstrap/manifest.rs`): `<number> <0x hash>` per line.
//! At most one pin per line, and each pin round-trips through its printed form. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_sync::bootstrap::manifest::parse_pins;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(pins) = parse_pins(s) {
            assert!(pins.len() <= s.lines().count());
            // each pin prints back to a line that parses to the same pin
            for (n, h) in pins {
                assert_eq!(parse_pins(&format!("{n} {h:#x}")).ok(), Some(vec![(n, h)]));
            }
        }
    }
});
