//! Genesis JSON (`xone-chainspec` `genesis.rs`): key folding, `alloc`, the state root and the
//! header. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_chainspec::Genesis;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(g) = Genesis::from_json(s) {
        let _ = g.state_root();
        let _ = g.to_header(&xone_chainspec::apothem());
    }
});
