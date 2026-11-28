//! snap/1 messages: the first byte picks one of the eight message codes. Nothing may panic or
//! allocate beyond the codec's item limits; whatever decodes must encode back to the same bytes
//! (strict, canonical RLP only). The same body runs on stable in
//! `crates/xone-snap/tests/decode_robust.rs`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_snap::codec::{Message, MESSAGE_COUNT};

fuzz_target!(|data: &[u8]| {
    let Some((sel, body)) = data.split_first() else { return };
    let code = u64::from(*sel) % (MESSAGE_COUNT + 1); // one past the last code is an unknown message
    if let Ok(m) = Message::decode(code, body) {
        assert_eq!(m.code(), code);
        assert_eq!(m.encode(), body);
    }
});
