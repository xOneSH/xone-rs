//! eth/68-72 `NewPooledTransactionHashes`, the eth/72 custody bitmap and the blob-tx probe
//! (`xone-net` `eth/pooled.rs`). Whatever decodes must encode back to the same bytes (strict,
//! canonical RLP). Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::eth::{custody_indices, is_blob_tx, NewPooledHashes, MAX_POOLED_HASH_ITEMS};

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = NewPooledHashes::decode(data) {
        // bounded: parallel lists of one length, under the cap and under one 33-byte hash item each
        let n = m.hashes.len();
        assert!(m.types.len() == n && m.sizes.len() == n);
        assert!(n <= MAX_POOLED_HASH_ITEMS && n <= data.len() / 33);
        if let Some(mask) = m.mask {
            let idx = custody_indices(&mask);
            let ones: u32 = mask.iter().map(|b| b.count_ones()).sum();
            assert_eq!(idx.len(), ones as usize);
            assert!(idx.windows(2).all(|w| w[0] < w[1]) && idx.iter().all(|&i| i < 128));
        }
        // canonical
        assert_eq!(m.encode(), data);
    }
    let _ = is_blob_tx(data);
});
