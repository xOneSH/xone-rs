//! the sender workers recover a header seal into the signer cache ahead of import, so the
//! import thread's check is a lookup; a forged seal still does not give the real signer.
//! One test: the cache and its counters are process-wide.
#![allow(clippy::unwrap_used, clippy::expect_used)] // tests: failure is a panic

use alloy_primitives::{keccak256, Address, Bytes};
use k256::ecdsa::SigningKey;
use xone_node::services::senders::Senders;
use xone_primitives::{signer_cache, Header};

/// A V1 header of `number` sealed by `key`, and the key's address.
fn sealed(key: &SigningKey, number: u64) -> (Header, Address) {
    let mut h = Header {
        number,
        extra_data: Bytes::from(vec![0u8; 32 + 65]),
        ..Header::default()
    };
    let (sig, rec) = key
        .sign_prehash_recoverable(h.seal_hash().as_slice())
        .unwrap();
    let mut extra = vec![0u8; 32];
    extra.extend_from_slice(&sig.to_bytes());
    extra.push(rec.to_byte());
    h.extra_data = extra.into();
    let pk = key.verifying_key().to_encoded_point(false);
    let who = Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..]);
    (h, who)
}

#[test]
fn seal_warmed_on_workers_is_a_lookup_on_import() {
    let key = SigningKey::from_slice(&[9u8; 32]).unwrap();
    // no worker threads: the job runs on the call, so the counters are settled when it returns
    let pool = Senders::with_threads(51, 0);

    let (h, who) = sealed(&key, 7);
    let (rec0, hits0) = signer_cache::stats();
    pool.warm_seal(h.clone(), None);
    assert_eq!(
        signer_cache::stats(),
        (rec0 + 1, hits0),
        "warm recovers once"
    );
    assert_eq!(h.v1_signer().unwrap(), who);
    assert_eq!(
        signer_cache::stats(),
        (rec0 + 1, hits0 + 1),
        "import finds it warmed"
    );

    // V2: the seal in `validator` over the V2 digest
    let mut v2 = Header {
        number: 10,
        ..Header::default()
    };
    let (sig, rec) = key
        .sign_prehash_recoverable(v2.v2_sig_hash_with(false).as_slice())
        .unwrap();
    let mut raw = sig.to_bytes().to_vec();
    raw.push(rec.to_byte());
    v2.validator = raw.into();
    pool.warm_seal(v2.clone(), Some(false));
    assert_eq!(signer_cache::stats(), (rec0 + 2, hits0 + 1));
    assert_eq!(v2.v2_signer_with(false).unwrap(), who);
    assert_eq!(signer_cache::stats(), (rec0 + 2, hits0 + 2));

    // a forged seal (another block's signature on this header) never yields the real signer
    let (mut bad, _) = sealed(&key, 8);
    bad.number = 9;
    pool.warm_seal(bad.clone(), None);
    assert_ne!(bad.v1_signer().ok(), Some(who));
}
