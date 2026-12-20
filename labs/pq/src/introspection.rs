//! Lab model of the introspection signature (Espresso Systems, "Practical Quantum Safe Bitcoin",
//! Dec 2026, section 3.2 Construction 1). Research only: nothing here ships (`tests/no_ship.rs`).
//!
//! k slots, each with its own one-time key. The base scheme is the h-of-N "signer chooses the
//! subset" commitment opening of section 2.1/2.2. To sign M the signer draws a nonce, then for each
//! slot keeps drawing selections until the puzzle `P((M, nonce), sigma_i)` passes. A slot that hits
//! the cap `m` restarts the round with a fresh nonce. The verifier checks the k openings against the
//! commitments and the k puzzles; the message reaches it only through the puzzle.
//!
//! The puzzle is the section 3.1 idealisation: the first `bits` bits of SHA-256 are zero, so p = 2^-bits.
//! Signing costs about k/p puzzle evaluations; a forger that holds the released signature can only
//! change the message (or nonce) and passes all k puzzles with probability p^k per try (Remark 1).

use sha2::{Digest, Sha256};

const DOM_COMMIT: &[u8] = b"xone-pqsb-lab/commit";
const DOM_PUZZLE: &[u8] = b"xone-pqsb-lab/puzzle";
const DOM_SELECT: &[u8] = b"xone-pqsb-lab/select";

/// Parameters of Construction 1 with an h-of-N base scheme.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Slots.
    pub k: usize,
    /// Committed secrets per slot.
    pub n: usize,
    /// Secrets opened per selection.
    pub h: usize,
    /// log2(1/p).
    pub bits: u32,
    /// Attempt cap per slot.
    pub m: u64,
}

impl Params {
    /// Puzzle term exponent: p^k = 2^-(k * bits) (section 3, "Parameters").
    pub fn puzzle_bits(&self) -> u32 {
        self.k as u32 * self.bits
    }
    /// Expected base signatures plus puzzle evaluations per round, k/p (section 3.2, "Cost").
    pub fn expected_trials(&self) -> f64 {
        self.k as f64 * 2f64.powi(self.bits as i32)
    }
    /// Signature bytes: nonce, then per slot h one-byte indices and h 32-byte openings.
    pub fn sig_len(&self) -> usize {
        32 + self.k * self.h * (1 + 32)
    }
    /// Public key bytes when every commitment is listed (no Merkle root).
    pub fn pk_len(&self) -> usize {
        self.k * self.n * 32
    }
}

pub struct SecretKey {
    seed: [u8; 32],
    secrets: Vec<Vec<[u8; 32]>>,
}

pub struct PublicKey {
    pub commits: Vec<Vec<[u8; 32]>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotSig {
    pub sel: Vec<u8>,
    pub open: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub nonce: [u8; 32],
    pub slots: Vec<SlotSig>,
}

impl Signature {
    pub fn encoded_len(&self) -> usize {
        32 + self
            .slots
            .iter()
            .map(|s| s.sel.len() + 32 * s.open.len())
            .sum::<usize>()
    }
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn commit(s: &[u8; 32]) -> [u8; 32] {
    sha(&[DOM_COMMIT, s])
}

pub fn keygen(p: &Params, seed: [u8; 32]) -> (SecretKey, PublicKey) {
    assert!(p.n <= 256 && p.h <= p.n && p.bits < 64);
    let secrets: Vec<Vec<[u8; 32]>> = (0..p.k)
        .map(|i| {
            (0..p.n)
                .map(|j| {
                    sha(&[
                        b"sk",
                        &seed,
                        &(i as u32).to_be_bytes(),
                        &(j as u32).to_be_bytes(),
                    ])
                })
                .collect()
        })
        .collect();
    let commits = secrets
        .iter()
        .map(|slot| slot.iter().map(commit).collect())
        .collect();
    (SecretKey { seed, secrets }, PublicKey { commits })
}

/// Section 3.1 puzzle: pass iff the first `bits` bits of SHA-256 over (M, nonce, sigma) are zero.
/// The slot index is not an input (section 3.2).
pub fn puzzle(bits: u32, msg: &[u8], nonce: &[u8; 32], s: &SlotSig) -> bool {
    let mut h = Sha256::new();
    h.update(DOM_PUZZLE);
    h.update((msg.len() as u64).to_be_bytes());
    h.update(msg);
    h.update(nonce);
    h.update(&s.sel);
    for o in &s.open {
        h.update(o);
    }
    let d: [u8; 32] = h.finalize().into();
    bits == 0 || u64::from_be_bytes(d[..8].try_into().unwrap()) >> (64 - bits) == 0
}

/// A uniform h-subset of [0, n), sorted, drawn from a hash stream (partial Fisher-Yates).
fn select(p: &Params, seed: &[u8; 32], tag: &[u8]) -> Vec<u8> {
    let mut idx: Vec<u8> = (0..p.n).map(|j| j as u8).collect();
    let mut ctr = 0u32;
    let mut buf = [0u8; 32];
    let mut used = 32;
    for t in 0..p.h {
        let span = (p.n - t) as u32;
        let r = loop {
            if used + 2 > 32 {
                buf = sha(&[DOM_SELECT, seed, tag, &ctr.to_be_bytes()]);
                ctr += 1;
                used = 0;
            }
            let v = u16::from_be_bytes([buf[used], buf[used + 1]]) as u32;
            used += 2;
            let lim = 65536 - 65536 % span;
            if v < lim {
                break v % span;
            }
        };
        idx.swap(t, t + r as usize);
    }
    let mut sel = idx[..p.h].to_vec();
    sel.sort_unstable();
    sel
}

/// Signing statistics of one call to `sign`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SignStats {
    /// Base signatures computed (= puzzle evaluations).
    pub trials: u64,
    /// Rounds (nonces) used.
    pub rounds: u64,
}

/// Construction 1 Sign'. `rng` gives fresh nonces; the per-attempt selections are derived from the
/// secret seed, the nonce, the slot and the attempt number. Discarded pairs are never returned.
pub fn sign(
    p: &Params,
    sk: &SecretKey,
    msg: &[u8],
    mut rng: impl FnMut() -> [u8; 32],
) -> (Signature, SignStats) {
    let mut st = SignStats::default();
    'round: loop {
        st.rounds += 1;
        let nonce = rng();
        let mut slots = Vec::with_capacity(p.k);
        for i in 0..p.k {
            let mut found = None;
            for a in 0..p.m {
                st.trials += 1;
                let mut tag = [0u8; 44];
                tag[..32].copy_from_slice(&nonce);
                tag[32..36].copy_from_slice(&(i as u32).to_be_bytes());
                tag[36..].copy_from_slice(&a.to_be_bytes());
                let sel = select(p, &sk.seed, &tag);
                let open = sel.iter().map(|&j| sk.secrets[i][j as usize]).collect();
                let s = SlotSig { sel, open };
                if puzzle(p.bits, msg, &nonce, &s) {
                    found = Some(s);
                    break;
                }
            }
            match found {
                Some(s) => slots.push(s),
                None => continue 'round,
            }
        }
        return (Signature { nonce, slots }, st);
    }
}

/// Construction 1 Verify': k base verifications and k puzzle checks.
pub fn verify(p: &Params, pk: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
    sig.slots.len() == p.k
        && sig.slots.iter().zip(&pk.commits).all(|(s, c)| {
            s.sel.len() == p.h
                && s.open.len() == p.h
                && s.sel.windows(2).all(|w| w[0] < w[1])
                && s.sel
                    .iter()
                    .zip(&s.open)
                    .all(|(&j, o)| (j as usize) < p.n && commit(o) == c[j as usize])
                && puzzle(p.bits, msg, &sig.nonce, s)
        })
}
