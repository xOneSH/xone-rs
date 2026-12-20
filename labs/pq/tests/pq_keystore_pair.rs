//! The `xone-pq` keystore's pairwise check (`xone_signer::pq_keystore::PairCheck`) with the lab
//! crates: the public key is derived from the stored secret on open and compared with the file's
//! The shipping tree has no PQ crate, so the derivation lives here until activation.

use fips204::traits::{KeyGen as _, SerDes as _};
use fips205::traits::{KeyGen as _, SerDes as _};
use xone_signer::keystore_dir::Kdf;
use xone_signer::local_keystore::KeystoreError;
use xone_signer::pq_keystore::{decrypt_checked, encrypt, sizes, PairCheck};
use xone_signer::secret::Password;

struct Lab;

impl PairCheck for Lab {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        match id {
            0x0002 => {
                let xi: [u8; 32] = secret.try_into().ok()?;
                Some(
                    fips204::ml_dsa_65::KG::keygen_from_seed(&xi)
                        .0
                        .into_bytes()
                        .to_vec(),
                )
            }
            0x0003 => {
                let xi: [u8; 32] = secret.try_into().ok()?;
                Some(
                    fips204::ml_dsa_87::KG::keygen_from_seed(&xi)
                        .0
                        .into_bytes()
                        .to_vec(),
                )
            }
            0x0004 => {
                // FIPS 205 Algorithm 21: the root is recomputed from SK.seed, SK.prf and PK.seed
                // (the stored PK.root is not trusted: reading it back would pass a corrupted key)
                let sk: [u8; 64] = secret.try_into().ok()?;
                let part = |i: usize| <[u8; 16]>::try_from(&sk[16 * i..16 * i + 16]).ok();
                let (pk, _) = fips205::slh_dsa_sha2_128s::KG::keygen_from_seed(
                    &part(0)?,
                    &part(1)?,
                    &part(2)?,
                );
                let pk = pk.into_bytes().to_vec();
                // the key embeds its own PK.seed || PK.root; a different one signs signatures
                // that do not verify under the public key, so it is no key pair
                (sk[32..] == pk[..]).then_some(pk)
            }
            _ => None,
        }
    }
}

fn pw() -> Password {
    Password::new(b"pair check".to_vec())
}

/// A key pair for each id, in the stored form (fixed seeds).
fn pair(id: u16) -> (Vec<u8>, Vec<u8>) {
    let (sl, _) = sizes(id).unwrap();
    let secret: Vec<u8> = (0..sl).map(|i| (i * 7 + 3) as u8).collect();
    if id == 0x0004 {
        // SK.seed || SK.prf || PK.seed || PK.root: the root is derived from the seeds, so it is
        // filled in after one derivation (the pair check itself would refuse the placeholder)
        let (_, sk) = fips205::slh_dsa_sha2_128s::KG::keygen_from_seed(
            &<[u8; 16]>::try_from(&secret[..16]).unwrap(),
            &<[u8; 16]>::try_from(&secret[16..32]).unwrap(),
            &<[u8; 16]>::try_from(&secret[32..48]).unwrap(),
        );
        let secret = sk.into_bytes().to_vec();
        let pk = secret[32..].to_vec();
        return (secret, pk);
    }
    let pk = Lab.public_key(id, &secret).unwrap();
    (secret, pk)
}

/// The ids whose derivation is fast in a debug build; SLH-DSA-SHA2-128s recomputes a hypertree
/// root (tens of seconds unoptimised) and has its own ignored test.
const FAST: [u16; 2] = [0x0002, 0x0003];

#[test]
fn a_matching_pair_opens_for_each_ml_dsa_id() {
    for id in FAST {
        let (secret, pk) = pair(id);
        assert_eq!(sizes(id), Some((secret.len(), pk.len())), "{id:#06x}");
        let f = encrypt(id, &secret, &pk, &pw(), Kdf::Light).unwrap();
        let s = decrypt_checked(f.as_bytes(), &pw(), &Lab).unwrap();
        assert_eq!(
            (s.secret.as_slice(), s.public_key.as_slice()),
            (&*secret, &*pk)
        );
    }
}

/// A file with a valid MAC and a public key from another seed: the checked reader refuses it. Also a one-bit change in the public key.
#[test]
fn a_swapped_or_flipped_public_key_is_caught() {
    for id in FAST {
        let (secret, pk) = pair(id);
        let mut flipped = pk.clone();
        flipped[0] ^= 1;
        let mut s2 = secret.clone();
        s2[0] ^= 1;
        let other = Lab.public_key(id, &s2).unwrap();
        for bad in [flipped, other] {
            assert_ne!(bad, pk);
            // the writer does not check, so this is a file a buggy tool could make
            let f = encrypt(id, &secret, &bad, &pw(), Kdf::Light).unwrap();
            assert!(
                matches!(
                    decrypt_checked(f.as_bytes(), &pw(), &Lab),
                    Err(KeystoreError::Malformed("key pair mismatch"))
                ),
                "{id:#06x}"
            );
        }
    }
}

/// SLH-DSA-SHA2-128s (id 0x0004): a matching key opens; a swapped public key and a secret whose
/// embedded PK.root is wrong (the part a plain read-back of the key would accept) are refused.
/// Slow unoptimised: `cargo test -p pq-lab --test pq_keystore_pair -- --ignored`.
#[test]
#[ignore = "recomputes the SLH-DSA-SHA2-128s root four times, about a minute in a debug build"]
fn slh_dsa_pair_is_checked_by_recomputing_the_root() {
    let id = 0x0004;
    let (secret, pk) = pair(id);
    let f = encrypt(id, &secret, &pk, &pw(), Kdf::Light).unwrap();
    assert!(decrypt_checked(f.as_bytes(), &pw(), &Lab).is_ok());
    let mut flipped = pk.clone();
    flipped[31] ^= 1;
    let mut bad_root = secret.clone();
    bad_root[63] ^= 1;
    for (s, p) in [
        (&secret, &flipped),
        (&bad_root, &pk),
        (&bad_root, &bad_root[32..].to_vec()),
    ] {
        let f = encrypt(id, s, p, &pw(), Kdf::Light).unwrap();
        assert!(matches!(
            decrypt_checked(f.as_bytes(), &pw(), &Lab),
            Err(KeystoreError::Malformed("key pair mismatch"))
        ));
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
    /// Random ML-DSA seeds: the pair round-trips, and a public key with one bit changed is
    /// refused on open as a key pair mismatch (a file built by a writer that does not check).
    #[test]
    fn prop_a_random_seed_round_trips_and_a_flipped_public_key_is_refused(
        seed in proptest::array::uniform32(proptest::prelude::any::<u8>()),
        id in proptest::sample::select(FAST.to_vec()),
        byte in proptest::prelude::any::<proptest::sample::Index>(),
        bit in 0u8..8,
    ) {
        let pk = Lab.public_key(id, &seed).unwrap();
        let f = encrypt(id, &seed, &pk, &pw(), Kdf::Light).unwrap();
        let s = decrypt_checked(f.as_bytes(), &pw(), &Lab).unwrap();
        proptest::prop_assert_eq!((s.secret.as_slice(), &s.public_key), (&seed[..], &pk));
        let mut bad = pk.clone();
        bad[byte.index(pk.len())] ^= 1 << bit;
        let f = encrypt(id, &seed, &bad, &pw(), Kdf::Light).unwrap();
        proptest::prop_assert!(matches!(
            decrypt_checked(f.as_bytes(), &pw(), &Lab),
            Err(KeystoreError::Malformed("key pair mismatch"))
        ));
    }
}
