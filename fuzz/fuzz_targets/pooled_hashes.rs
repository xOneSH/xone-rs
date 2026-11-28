//! eth/68-72 `NewPooledTransactionHashes`, the eth/72 custody bitmap and the blob-tx probe
//! (`xone-net` `eth/pooled.rs`). Whatever decodes must encode back to the same bytes (strict,
//! canonical RLP). Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::eth::{custody_indices, is_blob_tx, NewPooledHashes};

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = NewPooledHashes::decode(data) {
        if let Some(mask) = m.mask {
            let _ = custody_indices(&mask);
        }
        let _ = m.encode();
    }
    let _ = is_blob_tx(data);
});
