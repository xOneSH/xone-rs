//! Shared P6 oracle: a decoder either errors, or returns at most `|b| / min_item_size`
//! items (so a peer- or server-chosen length cannot amplify memory) and re-encodes to `b`.
//! Included by path from other crates' tests and from fuzz/fuzz_targets (pooled_hashes, snap_messages,
//! net_chain, primitives_decode); rebuild fuzz/ (`cargo +nightly fuzz build`) after changing the signature.
#![allow(dead_code)]

pub fn assert_bounded_canonical<T, E>(
    decode: impl Fn(&[u8]) -> Result<T, E>,
    encode: impl Fn(&T) -> Vec<u8>,
    items: impl Fn(&T) -> usize,
    min_item_size: usize,
    bytes: &[u8],
) {
    let Ok(v) = decode(bytes) else { return };
    let (n, cap) = (items(&v), bytes.len() / min_item_size);
    assert!(
        n <= cap,
        "{n} items decoded from {} bytes (cap {cap})",
        bytes.len()
    );
    assert_eq!(encode(&v), bytes, "decode then encode changed the bytes");
}
