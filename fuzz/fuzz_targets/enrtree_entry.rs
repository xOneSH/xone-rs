//! enrtree root, branch, link and URL records (`xone-net` `enrtree.rs`). The first byte picks the
//! parser; the rest is text. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::enrtree::{self, Walk};

fuzz_target!(|data: &[u8]| {
    let Some((sel, body)) = data.split_first() else { return };
    let Ok(s) = std::str::from_utf8(body) else { return };
    match sel % 4 {
        0 => {
            let _ = enrtree::verify_root(s, &[2u8; 33], None);
            let _ = enrtree::verify_root(s, &[3u8; 33], Some(5));
        }
        1 => {
            // a record fetched under its own hash passes the name check, so the entry parser runs
            let name = enrtree::entry_name(s);
            let _ = Walk::default().entry(&name, s);
        }
        2 => {
            let _ = Walk::default().entry(s, s);
        }
        _ => {
            let _ = enrtree::parse_url(s);
        }
    }
});
