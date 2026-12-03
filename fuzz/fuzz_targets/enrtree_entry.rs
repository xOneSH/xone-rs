//! enrtree root, branch, link and URL records (`xone-net` `enrtree.rs`). The first byte picks the
//! parser; the rest is text. Accepted entries stay within the length and child caps, a name is
//! accepted once, and a parsed URL round-trips through `tree_url`. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::enrtree::{self, Entry, Walk};

fuzz_target!(|data: &[u8]| {
    let Some((sel, body)) = data.split_first() else {
        return;
    };
    let Ok(s) = std::str::from_utf8(body) else {
        return;
    };
    match sel % 4 {
        0 => {
            let _ = enrtree::verify_root(s, &[2u8; 33], None);
            if let Ok(r) = enrtree::verify_root(s, &[3u8; 33], Some(5)) {
                assert!(r.seq >= 5);
            }
        }
        1 => {
            // a record fetched under its own hash passes the name check, so the entry parser runs
            let name = enrtree::entry_name(s);
            let mut w = Walk::default();
            if let Ok(e) = w.entry(&name, s) {
                assert!(s.len() <= enrtree::MAX_ENTRY_LEN);
                if let Entry::Branch(kids) = e {
                    assert!(kids.len() <= enrtree::MAX_CHILDREN);
                }
                // a name is walked once
                assert!(w.entry(&name, s).is_err());
            }
        }
        2 => {
            let _ = Walk::default().entry(s, s);
        }
        _ => {
            if let Ok((key, domain)) = enrtree::parse_url(s) {
                assert!(!domain.is_empty() && !domain.contains('/'));
                let url = enrtree::tree_url(&key, &domain);
                assert_eq!(enrtree::parse_url(&url).ok(), Some((key, domain)));
            }
        }
    }
});
