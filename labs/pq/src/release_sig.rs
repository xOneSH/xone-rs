//! Lab: `SHA256SUMS.pq.sig`, the second detached signature over the release checksum file
//! (`docs/pq/proposals/bridges-release-signing.md` section 3.1).
//!
//! Scheme: SLH-DSA-SHA2-128s (reserved id 0x0004, FIPS 205) with a fixed context string.
//! The signature is raw bytes (7,856 B). The public key is 32 B. Lab keys only: no real release
//! key is made or used here. The GPG half is outside this crate: the caller passes its result.

use fips205::slh_dsa_sha2_128s as slh;
use fips205::traits::{SerDes as _, Signer as _, Verifier as _};

/// Context string bound into every release signature (domain separation from other uses).
pub const CONTEXT: &[u8] = b"xone-release-sums-v1";

pub fn keygen() -> ([u8; slh::PK_LEN], [u8; slh::SK_LEN]) {
    let (pk, sk) = slh::try_keygen().expect("keygen");
    (pk.into_bytes(), sk.into_bytes())
}

/// Hedged signing (fresh randomness), as BSI asks for SLH-DSA.
pub fn sign(sk: &[u8], sums: &[u8]) -> Result<Vec<u8>, &'static str> {
    let sk = slh::PrivateKey::try_from_bytes(sk.try_into().map_err(|_| "bad secret key length")?)?;
    Ok(sk.try_sign(sums, CONTEXT, true)?.to_vec())
}

pub fn verify(pk: &[u8], sums: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
        return false;
    };
    slh::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(sums, &sig, CONTEXT))
}

/// AND rule: both halves must be present and valid. `gpg` is the result of `gpg --verify`
/// (`None` = no `SHA256SUMS.sig`); `pq` is the PQ signature bytes (`None` = no `.pq.sig`).
#[allow(dead_code)] // used by tests/release_sig.rs; the bin verifies the PQ half only
pub fn verify_dual(pk: &[u8], sums: &[u8], gpg: Option<bool>, pq: Option<&[u8]>) -> bool {
    gpg == Some(true) && pq.is_some_and(|sig| verify(pk, sums, sig))
}
