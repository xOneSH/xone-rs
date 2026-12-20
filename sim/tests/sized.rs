//! The V2 BFT simulation with message sizes: the hybrid-size signature stand-in, a byte budget per link
//! and tick, byte caps per message, and 21, 73 and 108 validators (`sim/README.md`, "Sized runs").
//!
//!     cargo test -p xone-sim --release --test sized -- --nocapture
//!
//! `SIM_SIZED_SEEDS` (seeds per size, default 3 in a release build, 1 in a debug build), `SIM_SIZES`
//! (comma-separated validator counts, default `4,21,73,108`), `SIM_LINK_BYTES` (bytes per link and
//! tick, default 131,072) and `SIM_HORIZON` (ticks after GST, default 200) change the summary run.
//! Every number it prints is lab, not a performance claim: the links, caps and timing are parameters
//! of a simulation, not a measured network.

use xone_sim::net::{
    run_with, scenario, Caps, HybridStand, NetModel, Report, Scenario, Setup, Sig, Wire,
    HYBRID_44_BYTES, HYBRID_65_BYTES,
};

const SIZES: [usize; 4] = [4, 21, 73, 108];
const LINK_BYTES: u64 = 128 * 1024;
const HORIZON: u64 = 200;

fn env<T: std::str::FromStr>(k: &str) -> Option<T> {
    // ponytail: the test reads its own knob; the rule crates never read the environment
    std::env::var(k).ok().and_then(|s| s.parse().ok())
}

/// The fixed setup of the checks; only the summary reads the environment.
fn setup(n: usize, sig: Sig, caps: Caps) -> Setup {
    setup_with(n, sig, caps, LINK_BYTES, HORIZON)
}

fn setup_with(n: usize, sig: Sig, caps: Caps, link: u64, horizon: u64) -> Setup {
    Setup {
        n: Some(n),
        sig,
        net: Some(NetModel {
            link_bytes_per_tick: link,
            caps,
        }),
        horizon: Some(horizon),
    }
}

fn go(seed: u64, s: &Setup) -> Report {
    run_with(seed, s).unwrap_or_else(|e| panic!("{s:?}: {e}"))
}

#[test]
fn the_stand_in_sizes_are_the_hybrid_sizes() {
    assert_eq!(HybridStand::ML_DSA_65.bytes(), HYBRID_65_BYTES);
    assert_eq!(HybridStand::ML_DSA_44.bytes(), HYBRID_44_BYTES);
    assert!(run_with(0, &setup(3, Sig::Classical, Caps::Current)).is_err());
    assert_eq!(Sig::Hybrid65.bytes(), HYBRID_65_BYTES);
    assert_eq!(Sig::Hybrid44.bytes(), HYBRID_44_BYTES);
    assert_eq!((HYBRID_65_BYTES, HYBRID_44_BYTES), (3_374, 2_485));
}

/// Under the vote cap of today (1,024 B) no hybrid vote leaves its sender, so with no Byzantine validator
/// (who knows every signature and may put a QC in a block) no QC forms; the classical run of the same seed
/// forms QCs and drops nothing honest, and the parametric caps admit the hybrid votes.
#[test]
fn hybrid_votes_over_the_current_vote_cap_are_dropped_and_counted() {
    let seeds: Vec<u64> = (0..100)
        .filter(|s| Scenario::sized(*s, Some(4)).byz.is_empty())
        .take(3)
        .collect();
    assert_eq!(seeds.len(), 3);
    for seed in seeds {
        for sig in [Sig::Hybrid65, Sig::Hybrid44] {
            let r = go(seed, &setup(4, sig, Caps::Current));
            let m = &r.metrics;
            assert!(
                m.honest_dropped_by_cap[Wire::Vote as usize] > 0,
                "{sig:?}: {m:?}"
            );
            assert!(
                m.honest_dropped_by_cap[Wire::Timeout as usize] > 0,
                "{sig:?}: {m:?}"
            );
            assert_eq!(m.qc_rounds, 0, "{sig:?}: a QC formed from dropped votes");
            assert_eq!(m.committed, 0);

            let p = go(seed, &setup(4, sig, Caps::Parametric));
            assert_eq!(p.metrics.dropped_by_cap[Wire::Vote as usize], 0);
            assert!(p.metrics.qc_rounds > 0, "{sig:?}: {:?}", p.metrics);
        }
        let c = go(seed, &setup(4, Sig::Classical, Caps::Current));
        assert_eq!(c.metrics.honest_dropped_by_cap, [0; 4]);
        assert!(c.metrics.qc_rounds > 0 && c.metrics.committed > 0);
    }
}

/// 21, 73 and 108 validators run with every safety check of `bft_seeds`, classical and hybrid.
#[test]
fn runs_complete_at_21_73_and_108_validators() {
    for n in [21, 73, 108] {
        let s = scenario(0);
        assert!(
            (4..=14).contains(&s.n),
            "the seeds of bft_seeds keep 4 to 14"
        );
        for sig in Sig::ALL {
            let r = go(0, &setup(n, sig, Caps::Parametric));
            assert_eq!(r.n, n);
            assert!(r.byz <= (n - 1) / 3);
            assert!(
                r.metrics.rounds > 0 && r.stats.votes > 0,
                "{n} {sig:?}: {r:?}"
            );
            if sig == Sig::Classical {
                assert!(r.metrics.committed > 0, "{n}: nothing committed");
            }
        }
    }
}

fn pct(v: &mut [u64], p: usize) -> String {
    if v.is_empty() {
        return "-".into();
    }
    v.sort_unstable();
    v[(v.len() * p).div_ceil(100).max(1) - 1].to_string()
}

/// Classical, hybrid-65 and hybrid-44 on the same seeds, under both cap profiles. Prints the summary
/// table: lab, not a performance claim.
#[test]
fn classical_and_hybrid_on_the_same_seeds_summary() {
    let seeds: u64 = env("SIM_SIZED_SEEDS").unwrap_or(if cfg!(debug_assertions) { 1 } else { 3 });
    let sizes: Vec<usize> = std::env::var("SIM_SIZES")
        .ok()
        .map(|s| {
            s.split(',')
                .filter_map(|x| x.trim().parse().ok())
                .filter(|n| *n >= 4)
                .collect()
        })
        .unwrap_or_else(|| SIZES.to_vec());
    let link = env("SIM_LINK_BYTES").unwrap_or(LINK_BYTES);
    let horizon = env("SIM_HORIZON").unwrap_or(HORIZON);
    let mut out = format!(
        "lab, not a performance claim: seeds 0..{seeds}, {link} B per link and tick, {horizon} ticks after GST\n\
         {:>4} {:<10} {:<10} {:>13} {:>8} {:>16} {:>24} {:>24} {:>9}\n",
        "n", "scheme", "caps", "commits/epoch", "tc_rate", "qc_ticks_p50/p99", "dropped_by_cap v/t/s/b",
        "of which honest", "recovered"
    );
    for &n in &sizes {
        for caps in [Caps::Current, Caps::Parametric] {
            for sig in Sig::ALL {
                let (mut committed, mut rounds, mut tcs, mut rec) = (0u64, 0u64, 0u64, 0u64);
                let (mut drops, mut honest) = ([0u64; 4], [0u64; 4]);
                let mut qc = vec![];
                for seed in 0..seeds {
                    let r = go(seed, &setup_with(n, sig, caps, link, horizon));
                    let m = r.metrics;
                    committed += m.committed;
                    rounds += m.rounds;
                    tcs += m.tc_rounds;
                    rec += u64::from(r.recovery.is_some());
                    for k in 0..4 {
                        drops[k] += m.dropped_by_cap[k];
                        honest[k] += m.honest_dropped_by_cap[k];
                    }
                    qc.extend(m.qc_ticks);
                    if sig == Sig::Classical {
                        assert_eq!(
                            m.honest_dropped_by_cap, [0; 4],
                            "classical over a cap at {n}"
                        );
                    }
                }
                // blocks committed per 900 rounds (one epoch), and TCs per round, over all seeds
                let per_epoch = if rounds == 0 {
                    0.0
                } else {
                    committed as f64 * 900.0 / rounds as f64
                };
                let tc_rate = if rounds == 0 {
                    0.0
                } else {
                    tcs as f64 / rounds as f64
                };
                let q = format!("{}/{}", pct(&mut qc, 50), pct(&mut qc, 99));
                let f = |d: [u64; 4]| format!("{}/{}/{}/{}", d[0], d[1], d[2], d[3]);
                let (d, h) = (f(drops), f(honest));
                out += &format!(
                    "{n:>4} {:<10} {:<10} {per_epoch:>13.1} {tc_rate:>8.3} {q:>16} {d:>24} {h:>24} {:>9}\n",
                    sig.name(),
                    caps.name(),
                    format!("{rec}/{seeds}")
                );
            }
        }
    }
    eprintln!("{out}");
}
