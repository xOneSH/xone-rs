//! Timing of the two lab signature pairs on this host: key build, sign and verify, through the
//! keys and calls the node uses (`LeanKey::pruned`, `MlDsaKey::from_seed`, `sign_raw` via the
//! proof of possession, `verify_raw` via `verify_pop`). Not a gate: run by hand for the
//! comparison record (follow-up).
//!
//! `cargo test --release -p xone-pq-profile --test timing -- --ignored --nocapture`

use std::time::{Duration, Instant};
use xone_pq_profile::keys::{LeanKey, MlDsaKey, PqSigningKey};
use xone_pq_profile::pair::PqPair;
use xone_pq_profile::pop::{sign_pop, verify_pop};

const OWNER: [u8; 20] = [7; 20];

/// Median, 95th percentile and sample count.
struct Spread(Duration, Duration, usize);

impl std::fmt::Display for Spread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "median {:?} p95 {:?} n {}", self.0, self.1, self.2)
    }
}

/// `n` timed calls of `f`, after one untimed call.
fn time<T>(n: usize, mut f: impl FnMut() -> T) -> Spread {
    std::hint::black_box(f());
    let mut v: Vec<Duration> = (0..n)
        .map(|_| {
            let t = Instant::now();
            std::hint::black_box(f());
            t.elapsed()
        })
        .collect();
    v.sort();
    Spread(v[n / 2], v[(n * 95).div_ceil(100) - 1], n)
}

#[test]
#[ignore = "timing record, run by hand"]
fn sign_and_verify_timing() {
    // leanXMSS key build grows with the leaf range: the run used 1,025 leaves (0..=1024)
    for last in [64u32, 1024] {
        let build = time(11, || LeanKey::pruned(&[1; 32], 0, last).unwrap());
        println!("leanxmss key build, leaves 0..={last}: {build}");
    }
    let lean = LeanKey::pruned(&[1; 32], 0, 1024).unwrap();
    let ml = MlDsaKey::from_seed(&[1; 32]);
    let ml_build = time(101, || MlDsaKey::from_seed(&[2; 32]));
    println!("mldsa65 key build: {ml_build}");
    let keys: [(&str, PqPair, &dyn PqSigningKey); 2] = [
        ("leanxmss", PqPair::EcdsaLeanXmss, &lean),
        ("mldsa65", PqPair::EcdsaMlDsa65, &ml),
    ];
    for (name, pair, key) in keys {
        let pk = key.public_key();
        let sig = sign_pop(key, 1, 1, &OWNER).unwrap();
        assert!(verify_pop(pair, 1, 1, &OWNER, &pk, &sig));
        let s = time(101, || sign_pop(key, 1, 1, &OWNER).unwrap());
        let v = time(1001, || assert!(verify_pop(pair, 1, 1, &OWNER, &pk, &sig)));
        println!(
            "{name}: pk {} B, sig {} B, sign {s}, verify {v}",
            pk.len(),
            sig.len()
        );
    }
}

/// leanXMSS key lifetime: build time, cache size and cache load time as the leaf range grows.
/// At 3 leaves a round and 2 s rounds, 129,600 leaves is one day.
#[test]
#[ignore = "timing record, run by hand"]
fn leanxmss_key_range_and_cache() {
    for last in [1_024u32, 16_384, 131_072] {
        let t = Instant::now();
        let key = LeanKey::pruned(&[3; 32], 0, last).unwrap();
        let build = t.elapsed();
        let (pk, cache) = (key.public_key(), key.cache());
        let load = time(3, || LeanKey::from_cache(&[3; 32], &pk, &cache).unwrap());
        let back = LeanKey::from_cache(&[3; 32], &pk, &cache).unwrap();
        assert_eq!(back.public_key(), pk);
        assert_eq!(
            sign_pop(&back, 1, 1, &OWNER).unwrap(),
            sign_pop(&key, 1, 1, &OWNER).unwrap()
        );
        let sign_built = time(5, || sign_pop(&key, 1, 1, &OWNER).unwrap());
        let sign_cached = time(5, || sign_pop(&back, 1, 1, &OWNER).unwrap());
        println!(
            "leanxmss leaves 0..={last}: build {build:?}, cache {} B, load from cache {load}, \
             sign built {sign_built}, sign cached {sign_cached}",
            cache.len()
        );
    }
}
