#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! Off-chain hybrid signatures: an EIP-191 `personal_sign` digest under
//! `Domain::PersonalMessage` and an EIP-712 digest under `Domain::TypedData`, each signed with real
//! ML-DSA-65 (`ml-dsa =0.1.2`, fixed seed) plus secp256k1 over `hybrid_message(domain, secp, 0x0002,
//! digest)`. Checked: accepted; a flipped PQ byte and another ECDSA key give `Mismatch`; a
//! signature for one domain is refused under the other; the message and signature hashes are pinned.

use alloy_primitives::{hex, keccak256, Address, Bytes, B256};
use k256::ecdsa::SigningKey;
use ml_dsa::{EncodedSignature, Keypair as _, MlDsa65, SigningKey as PqKey, VerifyingKey};
use xone_primitives::{
    hybrid_message, verify_hybrid, AlgorithmId, CryptoError, Domain, HybridKey, HybridSignature,
    PqVerifier, PublicKey, Secp256k1Verifier, Signature,
};

const ID: u16 = 0x0002;

/// Thin wrapper over `ml-dsa`: pure ML-DSA-65, the `ctx` the caller passes (empty under the framing).
struct Wrap;

impl PqVerifier for Wrap {
    fn algorithm(&self) -> u16 {
        ID
    }
    fn verify(&self, ctx: &[u8], msg: &[u8], key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let vk =
            VerifyingKey::<MlDsa65>::decode(key.try_into().map_err(|_| CryptoError::Mismatch)?);
        let sig = EncodedSignature::<MlDsa65>::try_from(sig).map_err(|_| CryptoError::Mismatch)?;
        ml_dsa::Signature::<MlDsa65>::decode(&sig)
            .is_some_and(|s| vk.verify_with_context(msg, ctx, &s))
            .then_some(())
            .ok_or(CryptoError::Mismatch)
    }
}

fn ec_key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn hybrid_key(ec: &SigningKey, pq: &PqKey<MlDsa65>) -> HybridKey {
    let p = ec.verifying_key().to_encoded_point(false);
    let addr = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    HybridKey {
        classical: PublicKey {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: Bytes::copy_from_slice(addr.as_slice()),
        },
        pq_algorithm: ID,
        pq: pq.verifying_key().encode().to_vec().into(),
    }
}

fn sign(ec: &SigningKey, pq: &PqKey<MlDsa65>, domain: Domain, digest: &B256) -> HybridSignature {
    let m = hybrid_message(
        domain,
        AlgorithmId::Secp256k1Keccak.id(),
        ID,
        digest.as_slice(),
    );
    let (sig, rec) = ec
        .sign_prehash_recoverable(keccak256(&m).as_slice())
        .unwrap();
    let mut classical = sig.to_bytes().to_vec();
    classical.push(rec.to_byte());
    HybridSignature {
        classical: Signature {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: classical.into(),
        },
        pq_algorithm: ID,
        pq: pq
            .expanded_key()
            .sign_deterministic(&m, &[])
            .unwrap()
            .encode()
            .to_vec()
            .into(),
    }
}

fn check(
    domain: Domain,
    digest: &B256,
    key: &HybridKey,
    sig: &HybridSignature,
) -> Result<(), CryptoError> {
    verify_hybrid(
        &Secp256k1Verifier,
        &Wrap,
        &|id| id == ID,
        domain,
        digest.as_slice(),
        key,
        sig,
    )
}

fn personal_digest() -> B256 {
    let msg = b"xone hybrid 1271 personal_sign";
    keccak256([b"\x19Ethereum Signed Message:\n".as_slice(), b"30", msg].concat())
}

fn typed_digest() -> B256 {
    let domain_separator = keccak256(b"xone-1271 domain separator");
    let struct_hash = keccak256(b"xone-1271 struct hash");
    keccak256(
        [
            &[0x19, 0x01][..],
            domain_separator.as_slice(),
            struct_hash.as_slice(),
        ]
        .concat(),
    )
}

fn run(domain: Domain, other: Domain, digest: B256, want_msg: &str, want_sig: &str) {
    let (ec, pq) = (
        ec_key(0x11),
        PqKey::<MlDsa65>::from_seed(&[0x22; 32].into()),
    );
    let key = hybrid_key(&ec, &pq);
    let sig = sign(&ec, &pq, domain, &digest);

    // (a) accepted
    assert_eq!(check(domain, &digest, &key, &sig), Ok(()));
    // (b) one flipped PQ byte
    let mut bad = sig.clone();
    let mut b = bad.pq.to_vec();
    b[100] ^= 1;
    bad.pq = b.into();
    assert_eq!(
        check(domain, &digest, &key, &bad),
        Err(CryptoError::Mismatch)
    );
    // (c) another ECDSA key signs; the registered address stays
    let other_sig = sign(&ec_key(0x33), &pq, domain, &digest);
    assert_eq!(
        check(domain, &digest, &key, &other_sig),
        Err(CryptoError::Mismatch)
    );
    // (d) the other domain refuses it
    assert_eq!(
        check(other, &digest, &key, &sig),
        Err(CryptoError::Mismatch)
    );
    // (e) pinned vector
    let m = hybrid_message(
        domain,
        AlgorithmId::Secp256k1Keccak.id(),
        ID,
        digest.as_slice(),
    );
    assert_eq!(hex::encode(keccak256(&m)), want_msg);
    assert_eq!(hex::encode(keccak256(sig.encode().unwrap())), want_sig);
}

#[test]
fn personal_message() {
    run(
        Domain::PersonalMessage,
        Domain::TypedData,
        personal_digest(),
        "f6c7d76aa2e17e1dfa95bbb9c3ed0456c61bcafc2e1f6662ee77239be6033cb2",
        "5b1149c99ac8aa7c56d359ab66dcd915b6136b9fa984d78650b795aa104e83dd",
    );
}

#[test]
fn typed_data() {
    run(
        Domain::TypedData,
        Domain::PersonalMessage,
        typed_digest(),
        "ff58bd77578a4dff7319bad37d77d41e946c069f7e89043dc1c6d505b261be8a",
        "ec837d36f05500a3620755fd26ee86d4ee97576c67aadc87c052a5bae51aef59",
    );
}
