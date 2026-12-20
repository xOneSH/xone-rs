//! snap/1 messages: the first byte picks one of the eight message codes. Nothing may panic or
//! allocate beyond the codec's item limits; whatever decodes must encode back to the same bytes
//! (strict, canonical RLP only). The same body runs on stable in
//! `crates/xone-snap/tests/decode_robust.rs`.
#![no_main]
use libfuzzer_sys::fuzz_target;
#[path = "../../crates/xone-primitives/tests/common/bounded_canonical.rs"]
mod bounded_canonical;
use bounded_canonical::assert_bounded_canonical;
use xone_snap::codec::{Message, MESSAGE_COUNT};

fuzz_target!(|data: &[u8]| {
    let Some((sel, body)) = data.split_first() else {
        return;
    };
    let code = u64::from(*sel) % (MESSAGE_COUNT + 1); // one past the last code is an unknown message
    if let Ok(m) = Message::decode(code, body) {
        assert_eq!(m.code(), code);
    }
    // no item count is exposed per message, so this checks the canonical half through the helper
    assert_bounded_canonical(
        |b| Message::decode(code, b),
        Message::encode,
        |_| 0,
        1,
        body,
    );
});
