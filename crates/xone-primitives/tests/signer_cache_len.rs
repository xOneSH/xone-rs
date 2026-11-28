//! #2439: the signer cache counts what it holds (one test: the cache is process-wide).
#![allow(clippy::unwrap_used, clippy::expect_used)] // tests: failure is a panic

use alloy_primitives::B256;
use k256::ecdsa::SigningKey;
use xone_primitives::signer_cache;

#[test]
fn each_distinct_recovery_adds_one_entry() {
    let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
    assert_eq!(signer_cache::len(), 0);
    for i in 1..=3u8 {
        let hash = B256::repeat_byte(i);
        let (sig, rec) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let mut raw = sig.to_bytes().to_vec();
        raw.push(rec.to_byte());
        let a = signer_cache::recover(&hash, &raw).unwrap();
        assert_eq!(signer_cache::recover(&hash, &raw).unwrap(), a);
        assert_eq!(signer_cache::len(), usize::from(i));
    }
}
