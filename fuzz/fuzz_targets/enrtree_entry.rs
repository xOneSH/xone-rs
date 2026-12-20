//! enrtree root, branch, link and URL records (`xone-net` `enrtree.rs`). The first byte picks the
//! parser; the rest is text. A root this target signs verifies against its own key, is refused
//! for a lower sequence or a wrong pin, accepted entries stay within the length and child caps,
//! a name is accepted once, and a parsed URL round-trips through `tree_url`. Nothing may panic.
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
            // still exercise the parser on the fuzzer's text (almost always refused: no valid sig)
            let _ = enrtree::verify_root(s, &[2u8; 33], None);

            // a root this target signs is reachable: it verifies, a last_seq equal to its
            // sequence is accepted, a higher last_seq is a rollback, and a wrong pin is refused
            let mut secret = [7u8; 32];
            if let Some(b) = body.get(..32) {
                secret[..b.len()].copy_from_slice(b);
            }
            let pk = match enrtree::public_key(&secret) {
                Ok(pk) => pk,
                Err(_) => {
                    secret = [7u8; 32];
                    match enrtree::public_key(&secret) {
                        Ok(pk) => pk,
                        Err(_) => return,
                    }
                }
            };
            let enr = enrtree::entry_name(s);
            let link = enrtree::entry_name(&format!("link:{s}"));
            let seq = {
                let mut n = [0u8; 8];
                let raw = body.get(..8).unwrap_or(&[]);
                n[..raw.len()].copy_from_slice(raw);
                u64::from_le_bytes(n)
            };
            let Ok(txt) = enrtree::sign_root(&secret, &enr, &link, seq) else {
                return;
            };
            let r = enrtree::verify_root(&txt, &pk, None).expect("self-signed root verifies");
            assert_eq!((r.enr_root, r.link_root, r.seq), (enr, link, seq));
            assert!(enrtree::verify_root(&txt, &pk, Some(seq)).is_ok());
            if let Some(higher) = seq.checked_add(1) {
                assert!(enrtree::verify_root(&txt, &pk, Some(higher)).is_err());
            }
            assert!(enrtree::verify_root(&txt, &[2u8; 33], None).is_err());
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
