//! 0x01 (ECRECOVER) runs on libsecp256k1 and 0x0b-0x11 (BLS12-381) on blst, through revm's
//! `secp256k1` and `blst` features. This test proves the switch changes no consensus result:
//!
//! - ECRECOVER: libsecp256k1 against revm's k256 path (both compiled in) on the same inputs.
//! - every backend-sensitive precompile: the digest of (status, gas, output) over a fixed corpus
//!   equals `tests/data/precompile_backends.txt`, recorded on the previous backends (k256 and
//!   arkworks) before the switch. `UPDATE_GOLDEN=1` rewrites it; only do that on a reviewed
//!   corpus change, never to make a backend change pass.
//!
//! A halt is compared by kind only (it burns all gas whatever its reason), so the digest takes
//! `Success`, `Revert` or `Halt`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, B256, B512};
use revm::precompile::PrecompileStatus;

#[path = "support/precompile_corpus.rs"]
mod precompile_corpus;
use precompile_corpus::{addr, corpus, g1_gen, g2_gen, prague_row, Rng};

/// The corpus on revm (`PrecompileRow::call`, unlimited gas).
fn revm_digest() -> String {
    let row = prague_row();
    corpus(&mut |n, input| {
        row.call(&addr(n), input, u64::MAX)
            .expect("precompile is active at Prague")
    })
    .by_precompile()
}

#[test]
fn ecrecover_libsecp256k1_equals_k256() {
    use revm::precompile::secp256k1::{bitcoin_secp256k1, k256};
    let mut r = Rng(7);
    let mut ok = 0;
    for _ in 0..2000 {
        let sig = B512::from_slice(&r.bytes(64));
        let msg = B256::from_slice(&r.bytes(32));
        for recid in 0..2u8 {
            let a = k256::ecrecover(&sig, recid, &msg).ok();
            let b = bitcoin_secp256k1::ecrecover(&sig, recid, &msg).ok();
            assert_eq!(a, b, "sig {sig} recid {recid} msg {msg}");
            ok += usize::from(a.is_some());
        }
    }
    assert!(ok > 1000, "too few recoverable inputs: {ok}");
}

#[test]
#[allow(clippy::disallowed_methods)] // UPDATE_GOLDEN, as UPDATE_DOCS elsewhere
fn precompile_outputs_equal_the_pre_switch_golden() {
    let got = revm_digest();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/precompile_backends.txt"
    );
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(path).unwrap();
    assert_eq!(got, want, "a precompile backend changed a consensus result");
}

/// Per-call time of 0x01, a one-point G1MSM and a two-pair pairing check.
/// `cargo test --release -p xone-evm --test precompile_backends -- --ignored --nocapture`.
#[test]
#[ignore = "timing, run by hand"]
fn backend_timing() {
    let row = prague_row();
    let mut r = Rng(11);
    let time = |n: u8, input: &[u8], iters: u32| {
        let t = std::time::Instant::now();
        for _ in 0..iters {
            std::hint::black_box(row.run(&addr(n), std::hint::black_box(input)));
        }
        t.elapsed().as_nanos() / u128::from(iters)
    };
    let mut ec = r.bytes(32);
    ec.extend([0u8; 31]);
    ec.push(27);
    ec.extend(
        hex::decode("e8f3cc2a7a1b8f55aa6b2c3d9c8e1f4b6a3d2c1b0a99887766554433221100ff").unwrap(),
    );
    ec.extend(r.bytes(32));
    let mut msm = g1_gen();
    msm.extend(r.bytes(32));
    let mut pair = Vec::new();
    for _ in 0..2 {
        pair.extend(g1_gen());
        pair.extend(g2_gen());
    }
    println!(
        "ecrecover {} ns, g1msm(1) {} ns, pairing(2) {} ns",
        time(0x01, &ec, 2000),
        time(0x0c, &msm, 500),
        time(0x0f, &pair, 50)
    );
}

/// The G1MSM/G2MSM wrappers reduce a lone non-zero scalar mod r (faster in blst); the output and
/// gas must equal revm's own on edge scalars, a lone pair, a lone pair beside a zero pair, and
/// two non-zero pairs.
#[test]
fn msm_scalar_reduction_equals_revm() {
    use revm::precompile::bls12_381::{g1_msm::g1_msm, g2_msm::g2_msm};
    let row = prague_row();
    let r =
        hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001").unwrap();
    let mut r1 = r.clone();
    r1[31] = 2;
    let mut rng = Rng(7);
    let scalars = [
        vec![0u8; 32],
        r.clone(),
        r1,
        vec![0xff; 32],
        rng.bytes(32),
        rng.bytes(32),
    ];
    for (n, gen) in [(0x0cu8, g1_gen()), (0x0e, g2_gen())] {
        for s in &scalars {
            let pair = |sc: &[u8]| [gen.clone(), sc.to_vec()].concat();
            let zero = pair(&[0u8; 32]);
            for input in [
                pair(s),
                [zero.clone(), pair(s)].concat(),
                [pair(s), zero.clone()].concat(),
                [pair(s), pair(&scalars[3])].concat(),
            ] {
                let want = if n == 0x0c {
                    g1_msm(&input, u64::MAX)
                } else {
                    g2_msm(&input, u64::MAX)
                }
                .expect("revm accepts the corpus");
                let got = row.run(&addr(n), &input).unwrap().unwrap();
                assert!(matches!(got.status, PrecompileStatus::Success));
                assert_eq!((got.gas_used, got.bytes), (want.gas_used, want.bytes));
            }
        }
    }
}
