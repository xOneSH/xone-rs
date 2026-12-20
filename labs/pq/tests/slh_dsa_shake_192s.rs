#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! Lab, not reserved: SLH-DSA-SHAKE-192s (FIPS 205 category 3) has no algorithm id. This test
//! pins its sizes and prints raw timings for `docs/pq/lab-results-2026-12-07-slh-dsa-192s.md`.
//! Run: `cargo test --release -p pq-lab --test slh_dsa_shake_192s -- --ignored --nocapture`.

use fips205::slh_dsa_shake_192s as slh;
use fips205::traits::{SerDes, Signer, Verifier};
use std::time::Instant;

#[test]
#[ignore = "lab timing run; use --release"]
fn sizes_and_timing() {
    assert_eq!((slh::PK_LEN, slh::SK_LEN, slh::SIG_LEN), (48, 96, 16_224));
    let t = Instant::now();
    let (pk, sk) = slh::try_keygen().unwrap();
    eprintln!("keygen_ms {}", t.elapsed().as_millis());
    let msg = b"lab message";
    let mut sign_ms = vec![];
    let mut sig = [0u8; slh::SIG_LEN];
    for _ in 0..5 {
        let t = Instant::now();
        sig = sk.try_sign(msg, b"", true).unwrap();
        sign_ms.push(t.elapsed().as_millis());
    }
    let t = Instant::now();
    for _ in 0..100 {
        assert!(pk.verify(msg, &sig, b""));
    }
    eprintln!("sign_ms x5 {sign_ms:?}");
    eprintln!("verify_us_avg_x100 {}", t.elapsed().as_micros() / 100);
    let _ = (pk.into_bytes(), sk.into_bytes());
}
