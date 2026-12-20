//! Lab: a consensus-message round simulator. One process, no network, no gossip, no block
//! execution, no transactions. Each round builds a quorum of `vote_v2` signatures, checks the QC
//! with `qc_verdict`, and every injected timeout round also builds a `timeout_v2` quorum and checks
//! it with `tc_verdict`. Research only: nothing here ships (`tests/no_ship.rs`) and no fork row
//! selects it. Byte figures are arithmetic over what the signer produced; timings are lab timings,
//! not a performance claim.

use std::time::Instant;

use alloy_primitives::keccak256;
use xone_primitives::{HybridKey, HybridSignature};

use crate::qc::{
    node, qc_verdict, tc_verdict, threshold, timeout_payload, timeout_v2, vote_payload, vote_v2,
    Chain, Node, Verdict,
};

/// The only PQ id the lab marks active (ML-DSA-65, as `qc.rs`).
pub const LAB_ID: u16 = 0x0002;
/// Gap number put into the signed payloads (a lab constant, not a chain value).
const GAP: u64 = 450;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub n: usize,
    pub rounds: u64,
    pub epoch: u64,
    /// A timeout is injected on every `k`-th round of an epoch, from offset `seed % k`; 0 = none.
    pub k: u64,
    pub seed: u64,
}

#[derive(Debug)]
pub struct Report {
    pub n: usize,
    pub quorum: usize,
    pub rounds: u64,
    pub epochs: u64,
    /// Bytes of the signature items of one QC (sum of the encoded items): arithmetic.
    pub qc_bytes: usize,
    /// Bytes of one vote signature item.
    pub vote_bytes: usize,
    /// ML-DSA-65 half and ECDSA half of one item.
    pub pq_half: usize,
    pub ecdsa_half: usize,
    /// Nanoseconds of one `qc_verdict`, sorted ascending (lab timing).
    pub qc_verify_ns: Vec<u64>,
    pub tc_verify_ns: Vec<u64>,
    pub timeouts_per_epoch: Vec<u64>,
    pub tc_bytes: usize,
}

/// Nearest-rank percentile of a sorted, non-empty slice.
pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    let rank = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

pub fn chain() -> Chain {
    Chain {
        id: 0x5051,
        genesis: keccak256(b"roundsim lab genesis"),
    }
}

pub fn is_timeout_round(c: &Config, round: u64) -> bool {
    c.k > 0 && (round % c.epoch) % c.k == c.seed % c.k
}

fn sig_bytes(votes: &[(usize, HybridSignature)]) -> usize {
    votes.iter().map(|(_, s)| s.encode().unwrap().len()).sum()
}

fn lab_active(id: u16) -> bool {
    id == LAB_ID
}

/// The signer indices of one quorum: `quorum` consecutive masternodes from a rotating start.
fn signers(n: usize, quorum: usize, round: u64) -> impl Iterator<Item = usize> {
    let start = (round % n as u64) as usize;
    (0..quorum).map(move |j| (start + j) % n)
}

pub fn run(c: &Config) -> Report {
    let nodes: Vec<Node> = (0..c.n).map(|i| node(u8::try_from(i).unwrap())).collect();
    let set: Vec<HybridKey> = nodes.iter().map(|x| x.key().clone()).collect();
    let quorum = threshold(c.n);
    let ch = chain();
    let cap = crate::limits::limits(crate::limits::HYBRID_MLDSA65, c.n, crate::limits::OVERHEADS)
        .cert_bytes;
    let epochs = c.rounds.div_ceil(c.epoch);
    let mut r = Report {
        n: c.n,
        quorum,
        rounds: c.rounds,
        epochs,
        qc_bytes: 0,
        vote_bytes: 0,
        pq_half: 0,
        ecdsa_half: 0,
        qc_verify_ns: Vec::new(),
        tc_verify_ns: Vec::new(),
        timeouts_per_epoch: vec![0; epochs as usize],
        tc_bytes: 0,
    };
    for round in 0..c.rounds {
        let block = keccak256([c.seed.to_be_bytes(), round.to_be_bytes()].concat());
        if is_timeout_round(c, round) {
            let p = timeout_payload(round, GAP);
            let ts: Vec<_> = signers(c.n, quorum, round)
                .map(|i| (i, timeout_v2(&nodes[i], &ch, &p)))
                .collect();
            let t = Instant::now();
            let v = tc_verdict(&set, &ts, &ch, &p, &lab_active, cap);
            r.tc_verify_ns
                .push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
            assert_eq!(v, Verdict::Accept { counted: quorum }, "TC round {round}");
            r.tc_bytes = sig_bytes(&ts);
            r.timeouts_per_epoch[(round / c.epoch) as usize] += 1;
        }
        let p = vote_payload(&block, round, round, GAP);
        let votes: Vec<_> = signers(c.n, quorum, round)
            .map(|i| (i, vote_v2(&nodes[i], &ch, &p)))
            .collect();
        let t = Instant::now();
        let v = qc_verdict(&set, &votes, &ch, &p, &lab_active, cap);
        r.qc_verify_ns
            .push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
        assert_eq!(v, Verdict::Accept { counted: quorum }, "QC round {round}");
        r.qc_bytes = sig_bytes(&votes);
        let first = &votes[0].1;
        r.vote_bytes = first.encode().unwrap().len();
        r.pq_half = first.pq.len();
        r.ecdsa_half = first.classical.bytes.len();
    }
    r.qc_verify_ns.sort_unstable();
    r.tc_verify_ns.sort_unstable();
    r
}

impl Report {
    pub fn json(&self) -> String {
        let ms = |v: &[u64], p: f64| {
            if v.is_empty() {
                "null".to_string()
            } else {
                format!("{:.3}", percentile(v, p) as f64 / 1e6)
            }
        };
        format!(
            "{{\"n\":{},\"quorum\":{},\"rounds\":{},\"epochs\":{},\"qc_sig_bytes_per_header\":{},\"vote_bytes\":{},\"bytes_kind\":\"arithmetic\",\"qc_verify_ms_p50\":{},\"qc_verify_ms_p99\":{},\"tc_verify_ms_p50\":{},\"tc_bytes\":{},\"timeouts_per_epoch\":{:?},\"timing_kind\":\"lab, not a devnet and not a performance claim\"}}",
            self.n,
            self.quorum,
            self.rounds,
            self.epochs,
            self.qc_bytes,
            self.vote_bytes,
            ms(&self.qc_verify_ns, 0.50),
            ms(&self.qc_verify_ns, 0.99),
            ms(&self.tc_verify_ns, 0.50),
            self.tc_bytes,
            self.timeouts_per_epoch,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::limits::{limits, rlp_string, HYBRID_MLDSA65, OVERHEADS};
    use alloy_primitives::B256;

    /// ML-DSA-65 signature (FIPS 204 Table 2) and the ECDSA half: the figures of
    /// bandwidth-model.md Table 4 and hybrid.md.
    const MLDSA65_SIG: usize = 3309;
    const ECDSA_SIG: usize = 65;
    const HYBRID_ITEM: usize = 3_374;

    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    fn small() -> Config {
        Config {
            n: 4,
            rounds: 8,
            epoch: 4,
            k: 2,
            seed: 1,
        }
    }

    #[test]
    fn bytes_agree_with_limits_and_table_4() {
        on_big_stack(|| {
            for n in [4, 7] {
                let r = run(&Config { n, ..small() });
                let q = threshold(n);
                assert_eq!(r.quorum, q);
                assert_eq!(r.pq_half, MLDSA65_SIG);
                assert_eq!(r.ecdsa_half, ECDSA_SIG);
                assert_eq!(r.vote_bytes, HYBRID_ITEM);
                assert_eq!(r.qc_bytes, q * HYBRID_ITEM, "QC bytes = quorum x 3,374");
                assert_eq!(r.tc_bytes, q * HYBRID_ITEM);
                let l = limits(HYBRID_MLDSA65, n, OVERHEADS);
                assert_eq!(r.vote_bytes, HYBRID_MLDSA65.sig_len);
                assert_eq!(rlp_string(r.vote_bytes), l.sig_item);
                assert_eq!(l.cert_bytes, n * l.sig_item + OVERHEADS.cert);
                assert!(r.qc_bytes <= l.cert_bytes);
            }
        });
    }

    /// Table 4 counts the ML-DSA-65 half only: 73 signatures (the quorum of 108) is 241.56 kB.
    #[test]
    fn table_4_row_73_matches_the_pq_half() {
        let doc = include_str!("../../../docs/pq/bandwidth-model.md");
        let row = doc
            .lines()
            .find(|l| l.starts_with("| 73 sigs per header"))
            .unwrap();
        let q = threshold(108);
        assert_eq!(q, 73);
        let kb = |b: usize| format!("{:.2} kB", b as f64 / 1000.0);
        assert!(row.contains(&kb(q * MLDSA65_SIG)), "{row}");
        let row108 = doc
            .lines()
            .find(|l| l.starts_with("| 108 sigs per header"))
            .unwrap();
        assert!(row108.contains(&kb(108 * MLDSA65_SIG)), "{row108}");
        assert_eq!(q * (MLDSA65_SIG + ECDSA_SIG), q * HYBRID_ITEM);
    }

    #[test]
    fn timeouts_are_injected_per_epoch() {
        on_big_stack(|| {
            let r = run(&small());
            // epoch 4, k 2, offset 1: rounds 1 and 3 of each of the 2 epochs
            assert_eq!(r.timeouts_per_epoch, vec![2, 2]);
            assert_eq!(r.tc_verify_ns.len(), 4);
            assert_eq!(r.qc_verify_ns.len(), 8);
            let none = run(&Config { k: 0, ..small() });
            assert_eq!(none.timeouts_per_epoch, vec![0, 0]);
        });
    }

    /// A signature one byte short changes the byte count and fails the verdict; a flipped bit fails it.
    #[test]
    fn mutated_or_tampered_vote_fails() {
        on_big_stack(|| {
            let nodes: Vec<Node> = (0..4).map(node).collect();
            let set: Vec<HybridKey> = nodes.iter().map(|x| x.key().clone()).collect();
            let ch = chain();
            let p = vote_payload(&B256::ZERO, 1, 1, GAP);
            let good: Vec<_> = (0..3).map(|i| (i, vote_v2(&nodes[i], &ch, &p))).collect();
            let cap = usize::MAX;
            assert_eq!(
                qc_verdict(&set, &good, &ch, &p, &lab_active, cap),
                Verdict::Accept { counted: 3 }
            );
            assert_eq!(sig_bytes(&good), 3 * HYBRID_ITEM);

            let mut short = good.clone();
            let mut b = short[2].1.pq.to_vec();
            b.pop();
            short[2].1.pq = b.into();
            // the wire encoder refuses an item of the wrong length, and the raw count moves
            assert!(short[2].1.encode().is_err());
            let raw: usize = short
                .iter()
                .map(|(_, s)| s.classical.bytes.len() + s.pq.len())
                .sum();
            assert_ne!(raw, 3 * HYBRID_ITEM);
            assert_eq!(
                qc_verdict(&set, &short, &ch, &p, &lab_active, cap),
                Verdict::Below {
                    counted: 2,
                    need: 3
                }
            );

            let mut bad = good.clone();
            let mut b = bad[0].1.pq.to_vec();
            b[100] ^= 1;
            bad[0].1.pq = b.into();
            assert_eq!(
                qc_verdict(&set, &bad, &ch, &p, &lab_active, cap),
                Verdict::Below {
                    counted: 2,
                    need: 3
                }
            );

            let tp = timeout_payload(1, GAP);
            let mut ts: Vec<_> = (0..3)
                .map(|i| (i, timeout_v2(&nodes[i], &ch, &tp)))
                .collect();
            assert_eq!(
                tc_verdict(&set, &ts, &ch, &tp, &lab_active, cap),
                Verdict::Accept { counted: 3 }
            );
            let mut b = ts[1].1.pq.to_vec();
            b[7] ^= 1;
            ts[1].1.pq = b.into();
            assert_eq!(
                tc_verdict(&set, &ts, &ch, &tp, &lab_active, cap),
                Verdict::Below {
                    counted: 2,
                    need: 3
                }
            );
            // a vote is not a timeout: the domains are separate
            assert_eq!(
                tc_verdict(&set, &good, &ch, &p, &lab_active, cap),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
        });
    }

    #[test]
    fn percentile_nearest_rank() {
        let v: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&v, 0.50), 50);
        assert_eq!(percentile(&v, 0.99), 99);
        assert_eq!(percentile(&[5], 0.99), 5);
    }
}
