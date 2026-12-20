//! Lab only (`labs/pq`, not shipped): the EIP-8052 Falcon-512 precompile parsers and checks
//! (`labs/pq/src/precompile.rs`, included by path) on arbitrary bytes. No second Falcon
//! implementation is pinned, so this checks properties: nothing panics, `unpack14` and `pack14`
//! round-trip, `decompress` stays inside |s| <= 2047, and the precompile entry points reject
//! every wrong length.
#![no_main]
#![allow(dead_code)]
use libfuzzer_sys::fuzz_target;

#[path = "../../labs/pq/src/precompile.rs"]
mod precompile;
use precompile::{
    core_precompile, decompress, h2p_precompile, pack14, unpack14, Xof, C_LEN, PK_LEN, SIG_LEN,
};

fuzz_target!(|data: &[u8]| {
    if let Some(c) = unpack14(data) {
        assert_eq!(pack14(&c).as_slice(), data, "unpack14/pack14 round trip");
    }
    if let Some(s) = decompress(data) {
        assert!(s.iter().all(|v| (-2047..=2047).contains(v)));
    }
    for xof in [Xof::Shake256, Xof::KeccakPrng] {
        let r = h2p_precompile(xof, data);
        if data.len() != 32 + SIG_LEN {
            assert!(r.is_none(), "h2p accepted a wrong length");
        }
    }
    let r = core_precompile(data);
    if data.len() != SIG_LEN + PK_LEN + C_LEN {
        assert!(r.is_none(), "core accepted a wrong length");
    }
    // Same bytes, padded to the exact core length: must not panic whatever the content.
    let mut padded = data.to_vec();
    padded.resize(SIG_LEN + PK_LEN + C_LEN, 0);
    let _ = core_precompile(&padded);
    let mut h2p = data.to_vec();
    h2p.resize(32 + SIG_LEN, 0);
    let _ = h2p_precompile(Xof::Shake256, &h2p);
});
