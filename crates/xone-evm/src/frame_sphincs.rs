//! The leanSPHINCS verifier of EIP-8141 (the protocol verifier a frame profile names, at
//! [`crate::frame_claim::LEANSPHINCS_VERIFIER`] on the devnet-0 address table), for two parameter
//! sets. Verification only: it reads public inputs, so nothing here is secret-dependent.
//! Re-implemented from the sources below; nothing is vendored.
//!
//! - [`LEAN_SPHINCS_144`]: ethereum/EIPs `2a8d5a46622e` as hegota-devnet-0 runs it. The scheme is
//!   `formal/Scheme/Spec.lean` of ethereum/lean-sphincs at `e03316df`, as leanVM `crates/lean_sphincs` at
//!   `bindings-v0.23.0-beta.3` (the library EELS `58942c65` calls) implements it: 5,646-byte signature,
//!   36-byte public key, 36-byte message (`msg` and four zero bytes).
//! - [`LEAN_SPHINCS_160`]: ethereum/lean-sphincs at `b8baf1bf` (ethereum/lean-sphincs#90, 14 Dec 2026), `evm/sphincs.py` and
//!   `evm/gas.json`: 20-byte hashes, FORS 17 x 10, hypertree 5 + 5 + 20, WOTS+C v = 40, T = 375,
//!   context `leanSPHINCS:160-v1`; 6,772-byte signature, 40-byte public key, 40-byte message.
//!   EIP-8141 does not pin it yet (its text still has the 144-bit sizes), so how a 32-byte claim
//!   message becomes the 40-byte scheme message is OPEN: this tree appends eight zero bytes, as the
//!   144-bit set appends four. Not on any network unless a genesis selects it.
//!
//! `Th(P, A, x) = Keccak-256(P | A | x)[..n]` with `P` = `PK.seed` and `A` the 22-byte compressed
//! address `layer(1) | tree(8) | type(1) | keypair(4) | word2(4) | word3(4)`. The signature is the
//! randomizer `R`, the FORS tree openings (secret, then the path), then per layer (bottom first) a
//! counter (4, big endian), the WOTS+C chain values and the Merkle path.

use alloy_primitives::keccak256;

/// The largest hash length of a set here.
const MAX_N: usize = 20;
/// WOTS+C chains have 16 positions (4-bit digits) in every set here.
const W: usize = 16;

/// A leanSPHINCS parameter set and the protocol gas of its verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// A short name for logs and docs.
    pub name: &'static str,
    /// Bytes of a hash value.
    n: usize,
    /// Tree heights, bottom layer first.
    heights: [usize; 3],
    /// FORS: this many trees.
    fors_trees: usize,
    /// FORS: of this height.
    fors_height: usize,
    /// WOTS+C chains per one-time key.
    v: usize,
    /// WOTS+C: the digit sum every codeword has.
    target_sum: usize,
    /// The parameter-set context of `H_msg`'s FIPS 205 framing.
    context: &'static [u8],
    /// `PK.seed | PK.root`.
    pub public_key_len: usize,
    /// The scheme message: the 32-byte claim message and `message_len - 32` zero bytes.
    pub message_len: usize,
    /// `R`, the FORS openings, the three layers.
    pub signature_len: usize,
    /// The protocol gas a proof frame's budget must cover (see [`crate::frame_claim::gas`]).
    pub gas: u64,
}

const fn sig_len(
    n: usize,
    heights: [usize; 3],
    fors_trees: usize,
    fors_height: usize,
    v: usize,
) -> usize {
    n + fors_trees * (n + fors_height * n)
        + (4 + v * n + heights[0] * n)
        + (4 + v * n + heights[1] * n)
        + (4 + v * n + heights[2] * n)
}

/// The 144-bit set of hegota-devnet-0: n 18, heights 5.5.18, FORS 16 x 10, v 36, T 340.
pub const LEAN_SPHINCS_144: Params = Params {
    name: "leanSPHINCS-144",
    n: 18,
    heights: [5, 5, 18],
    fors_trees: 16,
    fors_height: 10,
    v: 36,
    target_sum: 340,
    context: b"leanSPHINCS:n18:h5.5.18:k16a10w16v36T340",
    public_key_len: 36,
    message_len: 36,
    signature_len: sig_len(18, [5, 5, 18], 16, 10, 36),
    gas: crate::frame_claim::gas::LEANSPHINCS_VERIFIER,
};

/// The 160-bit set of lean-sphincs `b8baf1bf`: n 20, heights 5.5.20, FORS 17 x 10, v 40, T 375.
pub const LEAN_SPHINCS_160: Params = Params {
    name: "leanSPHINCS-160",
    n: 20,
    heights: [5, 5, 20],
    fors_trees: 17,
    fors_height: 10,
    v: 40,
    target_sum: 375,
    context: b"leanSPHINCS:160-v1",
    public_key_len: 40,
    message_len: 40,
    signature_len: sig_len(20, [5, 5, 20], 17, 10, 40),
    gas: crate::frame_claim::gas::LEANSPHINCS_160_VERIFIER,
};

const _: () =
    assert!(LEAN_SPHINCS_144.signature_len == 5646 && LEAN_SPHINCS_160.signature_len == 6772);
const _: () = assert!(LEAN_SPHINCS_144.n <= MAX_N && LEAN_SPHINCS_160.n <= MAX_N);

/// `PK.seed | PK.root` of the devnet-0 set.
pub const PUBLIC_KEY_LEN: usize = LEAN_SPHINCS_144.public_key_len;
/// The signed message of the devnet-0 set: `msg` and four zero bytes.
pub const MESSAGE_LEN: usize = LEAN_SPHINCS_144.message_len;
/// A signature of the devnet-0 set.
pub const SIGNATURE_LEN: usize = LEAN_SPHINCS_144.signature_len;

const ADRS_CHAIN: u8 = 0;
const ADRS_WOTS_PK: u8 = 1;
const ADRS_TREE: u8 = 2;
const ADRS_FORS_TREE: u8 = 3;
const ADRS_FORS_ROOTS: u8 = 4;
const ADRS_ENCODING: u8 = 7;

/// A hash value: the first `n` bytes are used, the rest stay zero.
type D = [u8; MAX_N];

fn w(x: usize) -> u32 {
    u32::try_from(x).unwrap_or(u32::MAX)
}

impl Params {
    fn h(&self) -> usize {
        self.heights[0] + self.heights[1] + self.heights[2]
    }

    /// (tree, leaf) of the hypertree index at `layer`.
    fn position(&self, layer: usize, idx: u64) -> (u64, u32) {
        let e = idx >> self.heights[..layer].iter().sum::<usize>();
        let h = self.heights[layer];
        (e >> h, w(usize::try_from(e & ((1 << h) - 1)).unwrap_or(0)))
    }

    fn th(&self, seed: &[u8], a: &[u8; 22], parts: &[&[u8]]) -> D {
        let mut b = Vec::with_capacity(self.n + 22 + parts.iter().map(|p| p.len()).sum::<usize>());
        b.extend_from_slice(seed);
        b.extend_from_slice(a);
        for p in parts {
            b.extend_from_slice(p);
        }
        let mut out = [0u8; MAX_N];
        out[..self.n].copy_from_slice(&keccak256(&b)[..self.n]);
        out
    }

    /// The root a leaf at index `e` and its path reach; `node(z, i, left, right)` hashes node `i`
    /// at height `z`.
    fn path_fold(
        &self,
        leaf: D,
        e: usize,
        path: &[D],
        node: impl Fn(usize, usize, &[u8], &[u8]) -> D,
    ) -> D {
        let n = self.n;
        path.iter().enumerate().fold(leaf, |cur, (z, sib)| {
            let (l, r) = if (e >> z) & 1 == 0 {
                (&cur, sib)
            } else {
                (sib, &cur)
            };
            node(z + 1, (e >> z) >> 1, &l[..n], &r[..n])
        })
    }

    fn take(&self, b: &[u8], at: &mut usize) -> D {
        let mut out = [0u8; MAX_N];
        out[..self.n].copy_from_slice(&b[*at..*at + self.n]);
        *at += self.n;
        out
    }

    /// Whether `sig` is a valid signature of `msg` under `pk` in this set. Wrong lengths are invalid.
    pub fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let n = self.n;
        if pk.len() != self.public_key_len
            || msg.len() != self.message_len
            || sig.len() != self.signature_len
        {
            return false;
        }
        let (seed, root) = (&pk[..n], &pk[n..]);
        let mut at = 0;
        let r = self.take(sig, &mut at);

        // H_msg: Keccak-256(R | P | root | FRAME | M), FRAME = 0 | len | context
        let mut x = Vec::with_capacity(3 * n + 2 + self.context.len() + self.message_len);
        x.extend_from_slice(&r[..n]);
        x.extend_from_slice(seed);
        x.extend_from_slice(root);
        x.extend_from_slice(&[0, u8::try_from(self.context.len()).unwrap_or(0)]);
        x.extend_from_slice(self.context);
        x.extend_from_slice(msg);
        let digest = keccak256(&x);
        let (k, a, h0) = (self.fors_trees, self.fors_height, self.heights[0]);
        let md = (k * a).div_ceil(8);
        let bit = |p: usize| usize::from(digest[p / 8] >> (7 - p % 8) & 1);
        // the tree above the bottom layer: H - h0 bits, big endian, from the bytes after the FORS
        // indices; then the bottom leaf from the next byte
        let tree_bits = self.h() - h0;
        let tree_bytes = tree_bits.div_ceil(8);
        let mut tb = [0u8; 8];
        tb[8 - tree_bytes..].copy_from_slice(&digest[md..md + tree_bytes]);
        let tree = u64::from_be_bytes(tb) & ((1 << tree_bits) - 1);
        let leaf = u64::from(digest[md + tree_bytes]) & ((1 << h0) - 1);
        let idx = tree << h0 | leaf;

        // FORS: the public key the openings reach
        let (tree0, leaf0) = self.position(0, idx);
        let mut roots = Vec::with_capacity(k * n);
        let mut path = vec![[0u8; MAX_N]; a];
        for c in 0..k {
            let s = (0..a).fold(0, |v, j| v << 1 | bit(a * c + j));
            let secret = self.take(sig, &mut at);
            for p in path.iter_mut() {
                *p = self.take(sig, &mut at);
            }
            let fa = |z: usize, i: usize| {
                adrs(0, tree0, ADRS_FORS_TREE, leaf0, w(z), w((c << (a - z)) | i))
            };
            let l = self.th(seed, &fa(0, s), &[&secret[..n]]);
            let rt = self.path_fold(l, s, &path, |z, i, x, y| self.th(seed, &fa(z, i), &[x, y]));
            roots.extend_from_slice(&rt[..n]);
        }
        let mut signed = self.th(
            seed,
            &adrs(0, tree0, ADRS_FORS_ROOTS, leaf0, 0, 0),
            &[&roots],
        );

        // the hypertree: each layer signs what the one below reached
        let mut ends = Vec::with_capacity(self.v * n);
        for (layer, h) in self.heights.iter().enumerate() {
            let (tree, kp) = self.position(layer, idx);
            let counter: [u8; 4] = sig[at..at + 4].try_into().unwrap_or([0; 4]);
            at += 4;
            // WOTS+C: the encoding must be a codeword of digit sum T
            let enc = keccak256(
                [
                    seed,
                    &adrs(layer, tree, ADRS_ENCODING, kp, 0, 0)[..],
                    &signed[..n],
                    &counter[..],
                ]
                .concat(),
            );
            let digit = |i: usize| usize::from(enc[i / 2] >> (4 - 4 * (i % 2)) & 15);
            if (0..self.v).map(digit).sum::<usize>() != self.target_sum {
                return false;
            }
            ends.clear();
            for i in 0..self.v {
                let start = self.take(sig, &mut at);
                let end = (digit(i)..W - 1).fold(start, |cur, j| {
                    self.th(
                        seed,
                        &adrs(layer, tree, ADRS_CHAIN, kp, w(i), w(j)),
                        &[&cur[..n]],
                    )
                });
                ends.extend_from_slice(&end[..n]);
            }
            let wleaf = self.th(seed, &adrs(layer, tree, ADRS_WOTS_PK, kp, 0, 0), &[&ends]);
            let lpath: Vec<D> = (0..*h).map(|_| self.take(sig, &mut at)).collect();
            signed = self.path_fold(
                wleaf,
                usize::try_from(kp).unwrap_or(0),
                &lpath,
                |z, i, x, y| self.th(seed, &adrs(layer, tree, ADRS_TREE, 0, w(z), w(i)), &[x, y]),
            );
        }
        &signed[..n] == root
    }
}

fn adrs(layer: usize, tree: u64, typ: u8, keypair: u32, w2: u32, w3: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = u8::try_from(layer).unwrap_or(0);
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = typ;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&w2.to_be_bytes());
    a[18..22].copy_from_slice(&w3.to_be_bytes());
    a
}

/// Whether `sig` is a valid devnet-0 ([`LEAN_SPHINCS_144`]) signature of `msg` under `pk`.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    LEAN_SPHINCS_144.verify(pk, msg, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The upstream known answer (`crates/lean_sphincs/tests/lean_sphincs/known_answer.hex`): the
    /// public key of seed `S[i] = 37 i + 11` and its signature of `m[i] = 7 i + 3`.
    fn known() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut l = include_str!("../testdata/lean_sphincs_known_answer.hex")
            .lines()
            .map(unhex);
        let m = (0..MESSAGE_LEN)
            .map(|i| u8::try_from(7 * i + 3).unwrap_or(0))
            .collect();
        (l.next().unwrap(), m, l.next().unwrap())
    }

    #[test]
    fn the_known_answer_verifies_and_a_flipped_bit_does_not() {
        let (pk, m, sig) = known();
        assert!(verify(&pk, &m, &sig));
        for at in [0, 17, 18, 100, 3_000, 5_000, SIGNATURE_LEN - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(!verify(&pk, &m, &bad), "byte {at}");
        }
        let mut m2 = m.clone();
        m2[35] ^= 1;
        assert!(!verify(&pk, &m2, &sig));
        let mut pk2 = pk.clone();
        pk2[20] ^= 1;
        assert!(!verify(&pk2, &m, &sig));
        assert!(!verify(&pk, &m, &sig[1..]));
        assert!(!verify(&pk, &m[1..], &sig));
        // the 160-bit set refuses a 144-bit signature by its lengths
        assert!(!LEAN_SPHINCS_160.verify(&pk, &m, &sig));
    }

    /// The 37 vectors of ethereum/lean-sphincs `b8baf1bf` `evm/test/LeanSphincs.t.sol` (made by
    /// its `evm/sphincs.py`): name, accepted (1) or refused (0), public key (`P[..20] | root[..20]`),
    /// message (`m0 | m1[..8]`), signature. The 27 refused ones have a WOTS+C digit sum one below or
    /// above the target on a layer, or were made for a root one bit away.
    #[test]
    fn the_upstream_160_bit_vectors_verify_as_upstream_says() {
        let rows: Vec<Vec<&str>> = include_str!("../testdata/lean_sphincs_160_vectors.tsv")
            .lines()
            .map(|l| l.split('\t').collect())
            .collect();
        assert_eq!(rows.len(), 37);
        assert_eq!(rows.iter().filter(|r| r[1] == "1").count(), 10);
        for r in &rows {
            let (pk, m, sig) = (unhex(r[2]), unhex(r[3]), unhex(r[4]));
            assert_eq!((pk.len(), m.len(), sig.len()), (40, 40, 6772), "{}", r[0]);
            assert_eq!(
                LEAN_SPHINCS_160.verify(&pk, &m, &sig),
                r[1] == "1",
                "{}",
                r[0]
            );
            // never under the 144-bit set
            assert!(!LEAN_SPHINCS_144.verify(&pk, &m, &sig), "{}", r[0]);
        }
        let r = &rows[0];
        let (pk, m, sig) = (unhex(r[2]), unhex(r[3]), unhex(r[4]));
        for at in [0, 19, 20, 400, 3_000, 6_000, 6_771] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(!LEAN_SPHINCS_160.verify(&pk, &m, &bad), "byte {at}");
        }
        let mut m2 = m.clone();
        m2[39] ^= 1;
        assert!(!LEAN_SPHINCS_160.verify(&pk, &m2, &sig));
        assert!(!LEAN_SPHINCS_160.verify(&pk, &m[..36], &sig));
        assert!(!LEAN_SPHINCS_160.verify(&pk[..36], &m, &sig));
    }

    #[test]
    fn the_sets_have_the_upstream_sizes() {
        assert_eq!(
            (
                LEAN_SPHINCS_144.public_key_len,
                LEAN_SPHINCS_144.message_len,
                LEAN_SPHINCS_144.signature_len
            ),
            (36, 36, 5_646)
        );
        assert_eq!(
            (
                LEAN_SPHINCS_160.public_key_len,
                LEAN_SPHINCS_160.message_len,
                LEAN_SPHINCS_160.signature_len
            ),
            (40, 40, 6_772)
        );
        assert_eq!(LEAN_SPHINCS_160.context.len(), 18);
        assert_eq!(LEAN_SPHINCS_160.h(), 30);
    }
}
