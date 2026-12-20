#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! Step-2 dual-signature vectors (`docs/pq/proposals/bridges-release-signing.md` section 7):
//! a valid dual signature; each half missing; each half over a modified file. One lab key,
//! one signature: SLH-DSA-SHA2-128s is slow in a debug build, so run with `--release --ignored`.

#[allow(dead_code)]
#[path = "../src/release_sig.rs"]
mod release_sig;
use release_sig::*;

#[test]
#[ignore = "SLH-DSA-SHA2-128s key generation and signing: run with --release -- --ignored"]
fn dual_signature_vectors() {
    let (pk, sk) = keygen();
    let sums = b"abc123  xone-1.0.0-x86_64.tar.gz\n";
    let sig = sign(&sk, sums).unwrap();
    assert_eq!(sig.len(), 7_856);
    // the tool signs with the id-4 set (SHA2): a library verify of that set accepts it
    {
        use fips205::traits::{SerDes as _, Verifier as _};
        let pk4 = fips205::slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk).unwrap();
        assert!(pk4.verify(sums, sig.as_slice().try_into().unwrap(), CONTEXT));
    }

    // valid dual signature
    assert!(verify_dual(&pk, sums, Some(true), Some(&sig)));
    // each half missing
    assert!(
        !verify_dual(&pk, sums, None, Some(&sig)),
        "gpg half missing"
    );
    assert!(!verify_dual(&pk, sums, Some(true), None), "pq half missing");
    // each half over a modified file
    let modified = b"abc123  xone-1.0.0-x86_64.tar.gz.evil\n";
    assert!(
        !verify_dual(&pk, modified, Some(true), Some(&sig)),
        "pq half, modified file"
    );
    assert!(
        !verify_dual(&pk, modified, Some(false), Some(&sig)),
        "gpg half, modified file"
    );
    // another key, truncated signature
    let (other_pk, _) = keygen();
    assert!(!verify(&other_pk, sums, &sig), "unlisted key");
    assert!(!verify(&pk, sums, &sig[..sig.len() - 1]), "truncated");
}
