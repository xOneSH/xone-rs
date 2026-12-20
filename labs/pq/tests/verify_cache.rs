//! Lab verify-result cache (`src/verify_cache.rs`): cache on and cache off give the same output word
//! and gas on every input below. Lab only; no performance claim.

#[allow(dead_code)]
#[path = "../src/precompile.rs"]
mod precompile;
#[allow(dead_code)]
#[path = "../src/verify_cache.rs"]
mod verify_cache;

use verify_cache::{Row, VerifyCache, MAX_ENTRIES};

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s.trim()).expect("hex")
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

/// Bor rows are `pk || sig || msg`; BEP-736 is `pk(32) || msg(32) || sig(7856)`.
fn bor_to_bep736(input: &[u8]) -> Option<Vec<u8>> {
    let (pk, rest) = input.split_at_checked(32)?;
    let (sig, msg) = rest.split_at_checked(7856)?;
    (msg.len() == 32).then(|| [pk, msg, sig].concat())
}

fn tsv_inputs(text: &str, input_col: usize) -> Vec<(String, Vec<u8>)> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            (c[0].to_string(), hex(c[input_col]))
        })
        .collect()
}

fn mldsa_rows() -> Vec<(String, Vec<u8>)> {
    let mut v = tsv_inputs(include_str!("../testdata/bor-2516/mldsa65.tsv"), 2);
    // Wycheproof columns: set, tcId, pk, msg, sig, result. Input is pk || sig || msg.
    for l in include_str!("../testdata/mldsa_wycheproof.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let c: Vec<&str> = l.split('\t').collect();
        if c[0] != "65" {
            continue;
        }
        v.push((
            format!("wycheproof-65-{}", c[1]),
            [hex(c[2]), hex(c[4]), hex(c[3])].concat(),
        ));
    }
    v
}

fn slh_rows() -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    for (n, i) in tsv_inputs(include_str!("../testdata/bor-2516/slhdsa-sha2-128s.tsv"), 2) {
        if let Some(b) = bor_to_bep736(&i) {
            v.push((format!("{n}-bep736"), b));
        }
        v.push((n, i)); // wrong layout or length for the row: 0, still must match
    }
    v
}

/// One input through a cache and through the uncached path: same word and gas, and the first
/// call and a repeat agree with the direct result.
fn check(cache: &mut VerifyCache, row: Row, input: &[u8], what: &str) -> [u8; 32] {
    let direct = (row.gas(input.len()), row.run(input));
    assert_eq!(
        VerifyCache::disabled().call(row, input),
        direct,
        "{what}: off"
    );
    assert_eq!(cache.call(row, input), direct, "{what}: miss");
    assert_eq!(cache.call(row, input), direct, "{what}: hit");
    direct.1
}

#[test]
fn bor_and_wycheproof_rows_match_with_cache_on_and_off() {
    big_stack(|| {
        let mut cache = VerifyCache::new();
        let (m, s) = (mldsa_rows(), slh_rows());
        assert!(m.len() >= 30 && s.len() >= 9, "{} {}", m.len(), s.len());
        let mut valid = 0;
        for (n, i) in &m {
            valid += (check(&mut cache, Row::MlDsa65, i, n) == precompile::ONE) as usize;
        }
        for (n, i) in &s {
            valid += (check(&mut cache, Row::SlhDsaSha2_128s, i, n) == precompile::ONE) as usize;
        }
        assert!(
            valid >= 10,
            "{valid} valid rows: the vectors must exercise 1 as well as 0"
        );
        assert!(cache.hits() > 0);
    });
}

#[test]
fn repeated_input_hits_and_charges_full_gas() {
    big_stack(|| {
        let (_, input) = mldsa_rows()
            .into_iter()
            .find(|r| r.0 == "apple-se-hello_world")
            .unwrap();
        let mut cache = VerifyCache::new();
        let first = cache.call(Row::MlDsa65, &input);
        assert_eq!(cache.hits(), 0);
        let second = cache.call(Row::MlDsa65, &input);
        assert_eq!(cache.hits(), 1, "second call must be a hit");
        assert_eq!(first, second);
        assert_eq!(
            second.0, 9_006,
            "full gas on a hit: base + 6 per 32-byte message word"
        );
        assert_eq!(second.1, precompile::ONE);
        assert_eq!(cache.len(), 1);
    });
}

#[test]
fn same_input_at_the_other_address_is_a_separate_entry() {
    big_stack(|| {
        let slh = slh_rows()
            .into_iter()
            .find(|r| r.0 == "selfgen-circl-00032_0-bep736")
            .unwrap()
            .1;
        for order in [
            [Row::SlhDsaSha2_128s, Row::MlDsa65],
            [Row::MlDsa65, Row::SlhDsaSha2_128s],
        ] {
            let mut cache = VerifyCache::new();
            for row in order {
                assert_eq!(
                    cache.call(row, &slh),
                    (row.gas(slh.len()), row.run(&slh)),
                    "{row:?}"
                );
            }
            assert_eq!(cache.hits(), 0, "other address must not hit");
            assert_eq!(cache.len(), 2);
        }
        // The word differs between the rows, so a shared key would show.
        assert_eq!(Row::SlhDsaSha2_128s.run(&slh), precompile::ONE);
        assert_eq!(Row::MlDsa65.run(&slh), [0; 32]);
        assert_ne!(
            verify_cache::cache_key(Row::MlDsa65, &slh),
            verify_cache::cache_key(Row::SlhDsaSha2_128s, &slh)
        );
    });
}

#[test]
fn cut_and_padded_lengths_match() {
    big_stack(|| {
        let mut cache = VerifyCache::new();
        let ml = mldsa_rows()
            .into_iter()
            .find(|r| r.0 == "apple-se-hello_world")
            .unwrap()
            .1;
        let sl = slh_rows()
            .into_iter()
            .find(|r| r.0 == "selfgen-circl-00032_0-bep736")
            .unwrap()
            .1;
        for (row, base) in [(Row::MlDsa65, ml), (Row::SlhDsaSha2_128s, sl)] {
            for len in [0, 1, 31, 32, 33, base.len() - 33, base.len() - 1] {
                check(
                    &mut cache,
                    row,
                    &base[..len],
                    &format!("{row:?} cut to {len}"),
                );
            }
            for pad in [1usize, 31, 32, 33, 64] {
                let mut p = base.clone();
                p.resize(base.len() + pad, 0);
                check(&mut cache, row, &p, &format!("{row:?} padded by {pad}"));
            }
        }
        // A wrong-length SLH-DSA input is rejected by length and never hashed or stored.
        let before = cache.len();
        cache.call(Row::SlhDsaSha2_128s, &[7u8; 100]);
        assert_eq!(cache.len(), before);
        // ML-DSA-65 gas follows the message length: 9,000 + 6 * ceil(len / 32).
        let (g, _) = cache.call(Row::MlDsa65, &[0u8; 1952 + 3309 + 33]);
        assert_eq!(g, 9_000 + 6 * 2);
    });
}

#[test]
fn full_cache_inserts_nothing_and_results_do_not_depend_on_it() {
    big_stack(|| {
        let mut cache = VerifyCache::new();
        for i in 0..=MAX_ENTRIES as u32 {
            let input = i.to_be_bytes();
            let direct = (Row::MlDsa65.gas(4), Row::MlDsa65.run(&input));
            assert_eq!(cache.call(Row::MlDsa65, &input), direct, "input {i}");
            assert!(cache.len() <= MAX_ENTRIES);
        }
        assert_eq!(
            cache.len(),
            MAX_ENTRIES,
            "8,193 distinct inputs: the last one is not stored"
        );
        assert_eq!(cache.hits(), 0);
        // Full: a valid vector is computed directly, repeated, and never inserted.
        let (_, valid) = mldsa_rows()
            .into_iter()
            .find(|r| r.0 == "apple-se-hello_world")
            .unwrap();
        for _ in 0..2 {
            assert_eq!(cache.call(Row::MlDsa65, &valid), (9_006, precompile::ONE));
        }
        assert_eq!(cache.len(), MAX_ENTRIES);
        assert_eq!(cache.hits(), 0, "nothing was inserted, so nothing hits");
        // The first entries are still served from the cache.
        assert_eq!(
            cache.call(Row::MlDsa65, &0u32.to_be_bytes()),
            (9_000, [0; 32])
        );
        assert_eq!(cache.hits(), 1);
    });
}

#[test]
fn input_after_a_block_reset_matches_and_is_recomputed() {
    big_stack(|| {
        let (_, input) = mldsa_rows()
            .into_iter()
            .find(|r| r.0 == "apple-se-hello_world")
            .unwrap();
        let mut cache = VerifyCache::new();
        let before = cache.call(Row::MlDsa65, &input);
        cache.call(Row::MlDsa65, &input);
        assert_eq!(cache.hits(), 1);
        cache.new_block();
        assert_eq!(cache.len(), 0, "cleared at the block boundary");
        let after = cache.call(Row::MlDsa65, &input);
        assert_eq!(cache.hits(), 1, "first call after the reset is a miss");
        assert_eq!(before, after);
        assert_eq!(cache.len(), 1);
    });
}
