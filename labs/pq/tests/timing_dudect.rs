//! Reduced dudect-style timing test (cost-lab row Q10): sign and decapsulate of the four lab
//! libraries. Lab only; no scheme is active.
//!
//! Method (after dudect, Reparaz et al.): time one operation per sample, the class of each sample
//! picked at random, then Welch's t-test between the two classes. Samples are also cropped at
//! several upper percentiles, because timing noise has a heavy right tail; the largest |t| of all
//! crops is the result. Sign: class 0 = one fixed key, class 1 = a key drawn from a pool of 32.
//! Decapsulate: class 0 = one fixed valid ciphertext, class 1 = random bytes (implicit rejection).
//!
//! Result wording: "no leak detected at n samples" or "leak detected". It is never "constant
//! time": a dudect run proves nothing about samples it did not take.
//!
//! Threshold |t| > 4.5. A leak needs a re-run at 10x n to count. Short runs (this file, default
//! test run) only check the harness. Full runs, on a quiet host:
//!   PQ_DUDECT_N=20000 cargo test -p pq-lab --release --test timing_dudect -- --ignored --nocapture
//! `PQ_DUDECT_ROW=R1` runs one row only.
//! ML-DSA caveat: signing retries until a rejection test passes, so the time legitimately varies
//! with the key and the message. This harness does not observe the attempt count. A "leak
//! detected" on an ML-DSA row stays unconfirmed (never "ineligible") until that count is checked.
//! The ml-dsa crate row signs with a fresh random `rnd` per call (see `sign_ml_dsa`): its default
//! `Signer::sign` is deterministic, which made the first full run of the fixed-key class
//! a constant attempt count against a pool average (|t| 199.53 at n=200,000).

use std::hint::black_box;
use std::time::Instant;

const THRESHOLD: f64 = 4.5;
const SHORT_N: usize = 30;
const FULL_N: usize = 20_000;
const CTX: &[u8] = b"xone-pq-lab";
const MSG: [u8; 32] = [0x42; 32];
const POOL: usize = 32;

/// Welch's t between two samples, `None` when a class has under two points or no variance.
fn welch(a: &[f64], b: &[f64]) -> Option<f64> {
    let stat = |x: &[f64]| {
        let n = x.len() as f64;
        let m = x.iter().sum::<f64>() / n;
        (
            m,
            x.iter().map(|v| (v - m).powi(2)).sum::<f64>() / (n - 1.0),
            n,
        )
    };
    if a.len() < 2 || b.len() < 2 {
        return None;
    }
    let ((ma, va, na), (mb, vb, nb)) = (stat(a), stat(b));
    let d = (va / na + vb / nb).sqrt();
    (d > 0.0).then(|| (ma - mb) / d)
}

/// Largest |t| over the uncropped data and crops at the 50th..99th percentile of all samples.
fn max_t(c0: &[f64], c1: &[f64]) -> f64 {
    let mut all: Vec<f64> = c0.iter().chain(c1).copied().collect();
    all.sort_by(f64::total_cmp);
    let mut best = 0f64;
    for q in [1.0, 0.99, 0.95, 0.9, 0.75, 0.5] {
        let cut = all[((all.len() - 1) as f64 * q) as usize];
        let f = |c: &[f64]| c.iter().copied().filter(|v| *v <= cut).collect::<Vec<_>>();
        if let Some(t) = welch(&f(c0), &f(c1)) {
            best = best.max(t.abs());
        }
    }
    best
}

/// `op(class, i)` runs one timed operation; setup stays outside the closure's timed part by
/// the caller returning the prepared closure per class.
fn measure(n: usize, mut op: impl FnMut(bool, usize)) -> f64 {
    let (mut c0, mut c1) = (Vec::with_capacity(n), Vec::with_capacity(n));
    let mut x = 0x9e37_79b9_7f4a_7c15u64; // xorshift64: class order only, not secret data
    for i in 0..n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let class = x & 1 == 1;
        let t = Instant::now();
        op(class, i);
        let ns = t.elapsed().as_nanos() as f64;
        if class { &mut c1 } else { &mut c0 }.push(ns);
    }
    max_t(&c0, &c1)
}

fn n_full() -> usize {
    std::env::var("PQ_DUDECT_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(FULL_N)
}

/// Run at `n`; on a leak re-run at 10x n. Prints the wording the register records.
fn verdict(name: &str, n: usize, run: &mut dyn FnMut(usize) -> f64) -> bool {
    let t = run(n);
    if t <= THRESHOLD {
        println!("{name}: no leak detected at n={n} (max |t|={t:.2}, threshold {THRESHOLD})");
        return true;
    }
    let t10 = run(n * 10);
    let leak = t10 > THRESHOLD;
    println!(
        "{name}: n={n} max |t|={t:.2}; re-run n={} max |t|={t10:.2}: {}",
        n * 10,
        if leak {
            "leak detected"
        } else {
            "no leak detected at the re-run"
        }
    );
    !leak
}

fn sign_ml_dsa(n: usize) -> f64 {
    use ml_dsa::{KeyInit, MlDsa65};
    let key = |i: usize| ml_dsa::SigningKey::<MlDsa65>::new_from_slice(&[i as u8 + 1; 32]).unwrap();
    let pool: Vec<_> = (0..POOL).map(|i| key(i + 100)).collect();
    let fixed = key(0);
    // `Signer::sign` of this crate is deterministic: the fixed key would always take the same
    // number of rejection attempts, and the t-test would compare that one count with the pool's
    // mean. A fresh `rnd` per call (hedged signing, as fips204 does) removes that confound.
    measure(n, |class, i| {
        let sk = if class { &pool[i % POOL] } else { &fixed };
        let mut rnd = ml_dsa::B32::default();
        getrandom::fill(rnd.as_mut()).unwrap();
        black_box(sk.expanded_key().sign_internal(&[black_box(&MSG)], &rnd));
    })
}

fn sign_fips204(n: usize) -> f64 {
    use fips204::ml_dsa_65 as p;
    use fips204::traits::{KeyGen, Signer};
    let pool: Vec<_> = (0..POOL)
        .map(|i| p::KG::keygen_from_seed(&[i as u8 + 100; 32]).1)
        .collect();
    let fixed = p::KG::keygen_from_seed(&[1; 32]).1;
    measure(n, |class, i| {
        let sk = if class { &pool[i % POOL] } else { &fixed };
        black_box(sk.try_sign(black_box(&MSG), CTX).unwrap());
    })
}

fn sign_fips205(n: usize) -> f64 {
    use fips205::slh_dsa_shake_128f as p;
    use fips205::traits::{KeyGen, Signer};
    let key = |i: u8| p::KG::keygen_from_seed(&[i; p::N], &[i + 1; p::N], &[i + 2; p::N]).1;
    let pool: Vec<_> = (0..POOL).map(|i| key(i as u8 * 3 + 10)).collect();
    let fixed = key(1);
    measure(n, |class, i| {
        let sk = if class { &pool[i % POOL] } else { &fixed };
        black_box(sk.try_sign(black_box(&MSG), CTX, true).unwrap());
    })
}

fn decaps_fips203(n: usize) -> f64 {
    use fips203::ml_kem_768 as p;
    use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
    let (ek, dk) = p::KG::keygen_from_seed([1; 32], [2; 32]);
    let good = ek.try_encaps().unwrap().1;
    let bad: Vec<_> = (0..POOL)
        .map(|i| {
            let mut b = [0u8; p::CT_LEN];
            let mut x = 0x2545_f491_4f6c_dd1du64 ^ (i as u64 + 1);
            for v in &mut b {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *v = x as u8;
            }
            p::CipherText::try_from_bytes(b).unwrap()
        })
        .collect();
    measure(n, |class, i| {
        let ct = if class { &bad[i % POOL] } else { &good };
        black_box(dk.try_decaps(black_box(ct)).unwrap());
    })
}

/// Harness control: an early-exit compare must be flagged, or the harness cannot see a leak.
#[test]
fn harness_flags_a_planted_leak() {
    let secret = [0u8; 4096];
    let (mut ok, mut early) = ([0u8; 4096], [0u8; 4096]);
    ok[..].copy_from_slice(&secret);
    early[0] = 1;
    let t = measure(4000, |class, _| {
        let g = if class { &early } else { &ok };
        black_box(black_box(g).iter().zip(&secret).all(|(a, b)| a == b));
    });
    assert!(
        t > THRESHOLD,
        "planted early-exit compare not flagged: |t|={t}"
    );
}

#[test]
fn welch_known_values() {
    // means 2 vs 4, variance 1 each, n=3: t = -2 / sqrt(2/3)
    let t = welch(&[1.0, 2.0, 3.0], &[3.0, 4.0, 5.0]).unwrap();
    assert!((t + 2.0 / (2.0f64 / 3.0).sqrt()).abs() < 1e-9);
    assert!(welch(&[1.0, 1.0], &[1.0, 1.0]).is_none());
}

/// Short run: proves each row's harness executes. Records nothing; short n says nothing about leaks.
#[test]
fn short_run_executes() {
    for (name, f) in rows() {
        let t = f(SHORT_N);
        println!("{name}: short run n={SHORT_N}, max |t|={t:.2} (harness check only)");
        assert!(t.is_finite());
    }
}

type Row = (&'static str, fn(usize) -> f64);
fn rows() -> [Row; 4] {
    [
        ("R1 ml-dsa 0.1.2 ML-DSA-65 sign", sign_ml_dsa),
        ("R4 fips204 0.5.0 ML-DSA-65 sign", sign_fips204),
        ("R6 fips205 0.5.0 SLH-DSA-SHAKE-128f sign", sign_fips205),
        ("R5 fips203 0.5.0 ML-KEM-768 decapsulate", decaps_fips203),
    ]
}

/// Full-n run for a quiet host. Fails on a leak that survives the 10x re-run; for ML-DSA rows
/// a failure means "unconfirmed" (see the file header), not "ineligible".
#[test]
#[ignore = "full n: run on a quiet host, see the file header"]
fn full_run() {
    let n = n_full();
    let mut failed = vec![];
    let only = std::env::var("PQ_DUDECT_ROW").unwrap_or_default(); // e.g. "R1": one row
    for (name, f) in rows().into_iter().filter(|(name, _)| name.contains(&only)) {
        if !verdict(name, n, &mut |n| f(n)) {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "leak detected: {failed:?}");
}
