//! leanXMSS (leanVM `lean_xmss` at the pq-devnet-0 pin) timing for the XDPoS QC option A2-agg (#2983).
//! Prints one JSON line per operation: key_gen (top tree + first bottom tree), prepare of a fresh
//! bottom tree, sign at a prepared leaf, verify. Leaf = round number in the proposal; the leaves here
//! are consecutive, as consecutive rounds would be.

use std::hint::black_box;
use std::time::Instant;

use lean_xmss::{LeanXmssSignature, PUB_KEY_SIZE, SIG_SIZE, key_gen, sign, verify};

fn stats(mut v: Vec<u64>) -> (u64, u64) {
    v.sort_unstable();
    (v[v.len() / 2], v[(v.len() * 99 / 100).min(v.len() - 1)])
}

fn line(op: &str, n: usize, (p50, p99): (u64, u64)) {
    println!(
        "{{\"op\":\"{op}\",\"n\":{n},\"p50_us\":{:.1},\"p99_us\":{:.1},\"pk_bytes\":{PUB_KEY_SIZE},\"sig_bytes\":{SIG_SIZE}}}",
        p50 as f64 / 1e3,
        p99 as f64 / 1e3
    );
}

fn main() {
    let n: usize = std::env::args().nth(1).map_or(200, |a| a.parse().unwrap());
    let mut kg = Vec::new();
    let mut keys = Vec::new();
    for i in 0..5u8 {
        let t = Instant::now();
        keys.push(key_gen(&[i; 32]));
        kg.push(t.elapsed().as_nanos() as u64);
    }
    line("key_gen", kg.len(), stats(kg));
    let (sk, pk) = &keys[0];
    // A bottom tree covers 2^16 leaves; preparing the next one is the periodic cost.
    let mut prep = Vec::new();
    for b in 1..4u32 {
        let t = Instant::now();
        sk.prepare(b << 16);
        prep.push(t.elapsed().as_nanos() as u64);
    }
    line("prepare_bottom_tree", prep.len(), stats(prep));
    let msg = [0x42u8; 32];
    let (mut s, mut v) = (Vec::new(), Vec::new());
    let mut sigs: Vec<LeanXmssSignature> = Vec::new();
    for leaf in 0..n as u32 {
        let t = Instant::now();
        let sig = sign(sk, &msg, leaf);
        s.push(t.elapsed().as_nanos() as u64);
        sigs.push(sig);
    }
    for sig in &sigs {
        let t = Instant::now();
        assert!(black_box(verify(pk, &msg, sig)));
        v.push(t.elapsed().as_nanos() as u64);
    }
    assert!(!verify(&keys[1].1, &msg, &sigs[0]));
    line("sign", n, stats(s));
    line("verify", n, stats(v));
}
