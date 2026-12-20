//! leanSPHINCS verifier, lab only. Re-implemented from the public description of the
//! scheme at EthLib `c4474ed422d83b6b735ef802ee43960abe1b788f` (the module EIP-8504 pins), read
//! against leanVM `crates/lean_sphincs` at `92a97c919b2f2d6fe09853090b6b23f781ecec07`. Nothing is
//! vendored. The parameter set is provisional upstream: re-pin when it is final. Verification only:
//! it uses public inputs, so no signing or key generation (and no secret-dependent timing) is here.
//! Layout: pk = PK.seed(16) | PK.root(16); sig = R(16) | 24 x (FORS secret(16) | path 10 x 16)
//! | per layer (bottom first) counter(4, big endian) | 64 x 16 chain values | path (8, 8, 10) x 16.
//! Hash: Keccak-256 of `PK.seed | ADRS(32) | M`, truncated to 16 bytes.

use sha3::{Digest as _, Keccak256};

const N: usize = 16;
const V: usize = 64;
const TARGET_SUM: usize = 128;
const LAYER_HEIGHTS: [usize; 3] = [8, 8, 10];
const FORS_TREES: usize = 24;
const FORS_HEIGHT: usize = 10;
pub const PK_LEN: usize = 2 * N;
pub const MSG_LEN: usize = 32;
pub const SIG_LEN: usize = N + FORS_TREES * (N + FORS_HEIGHT * N) + 3 * (4 + V * N) + 26 * N;

type D = [u8; N];

// FIPS 205 address types, and WOTS+C's encoding type.
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_ENC: u32 = 7;

/// Address: layer (0..4), tree (8..16), type (16..20), key pair (20..24), chain or height
/// (24..28), hash or tree index (28..32), all big endian.
fn adrs(layer: u32, tree: u64, ty: u32, kp: u32, w6: u32, w7: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[..4].copy_from_slice(&layer.to_be_bytes());
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&ty.to_be_bytes());
    a[20..24].copy_from_slice(&kp.to_be_bytes());
    a[24..28].copy_from_slice(&w6.to_be_bytes());
    a[28..].copy_from_slice(&w7.to_be_bytes());
    a
}

fn th(seed: &D, a: &[u8; 32], parts: &[&[u8]]) -> D {
    let mut h = Keccak256::new().chain_update(seed).chain_update(a);
    for p in parts {
        h.update(p);
    }
    h.finalize()[..N].try_into().unwrap()
}

/// The `(layer, tree, leaf)` of bottom leaf `idx`'s one-time key on `layer`.
fn key_of(layer: usize, idx: u64) -> (u32, u64, u32) {
    let e = idx >> LAYER_HEIGHTS[..layer].iter().sum::<usize>();
    let h = LAYER_HEIGHTS[layer];
    (layer as u32, e >> h, (e & ((1 << h) - 1)) as u32)
}

/// Root reached by `leaf` at index `e` and `path`; `node(z, j, children)` hashes node `j` at height `z`.
fn fold(leaf: D, e: usize, path: &[&[u8]], node: impl Fn(usize, usize, &D, &D) -> D) -> D {
    path.iter().enumerate().fold(leaf, |cur, (z, sib)| {
        let sib: D = (*sib).try_into().unwrap();
        let (l, r) = if (e >> z) & 1 == 0 {
            (cur, sib)
        } else {
            (sib, cur)
        };
        node(z + 1, e >> (z + 1), &l, &r)
    })
}

/// `false` for any input that is not exactly 32 + 32 + 7,740 bytes, as EIP-8504 asks.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PK_LEN || msg.len() != MSG_LEN || sig.len() != SIG_LEN {
        return false;
    }
    let (seed, root): (D, D) = (pk[..N].try_into().unwrap(), pk[N..].try_into().unwrap());
    let r = &sig[..N];
    // H_msg: two calls on R | PK.seed | PK.root | M | BE32(i).
    let z = Keccak256::new()
        .chain_update(r)
        .chain_update(pk)
        .chain_update(msg);
    let mut dg = [0u8; 64];
    for i in 0..2u32 {
        dg[32 * i as usize..32 * i as usize + 32]
            .copy_from_slice(&z.clone().chain_update(i.to_be_bytes()).finalize());
    }
    let bit = |p: usize| usize::from(dg[p / 8] >> (7 - p % 8) & 1);
    let int = |b: &[u8], bits: usize| {
        b.iter().fold(0u64, |v, &x| v << 8 | u64::from(x)) & ((1 << bits) - 1)
    };
    let idx = int(&dg[30..33], 18) << 8 | int(&dg[33..34], 8);
    // FORS: one opening per tree, then T_k over the roots.
    let (_, ftree, fleaf) = key_of(0, idx);
    let fa = |ty, z, j| adrs(0, ftree, ty, fleaf, z, j);
    let mut roots = Vec::with_capacity(FORS_TREES * N);
    for c in 0..FORS_TREES {
        let s = (0..FORS_HEIGHT).fold(0, |v, j| v << 1 | bit(FORS_HEIGHT * c + j));
        let o = &sig[N + c * (N + FORS_HEIGHT * N)..][..N + FORS_HEIGHT * N];
        let leaf = th(
            &seed,
            &fa(FORS_TREE, 0, ((c << FORS_HEIGHT) + s) as u32),
            &[&o[..N]],
        );
        let path: Vec<&[u8]> = o[N..].chunks(N).collect();
        let node = |z: usize, j: usize, l: &D, rr: &D| {
            th(
                &seed,
                &fa(FORS_TREE, z as u32, ((c << (FORS_HEIGHT - z)) + j) as u32),
                &[l, rr],
            )
        };
        roots.extend_from_slice(&fold(leaf, s, &path, node));
    }
    let mut signed = th(&seed, &fa(FORS_ROOTS, 0, 0), &[&roots]);
    // Hypertree: each layer's WOTS+C signature recovers a leaf, its path reaches the next root.
    let mut at = N + FORS_TREES * (N + FORS_HEIGHT * N);
    for (layer, &h) in LAYER_HEIGHTS.iter().enumerate() {
        let (ly, tr, kp) = key_of(layer, idx);
        let counter = &sig[at..at + 4];
        let chains = &sig[at + 4..at + 4 + V * N];
        let path: Vec<&[u8]> = sig[at + 4 + V * N..][..h * N].chunks(N).collect();
        at += 4 + V * N + h * N;
        let enc = th(
            &seed,
            &adrs(ly, tr, WOTS_ENC, kp, 0, 0),
            &[&signed, counter],
        );
        let d = u128::from_be_bytes(enc);
        let x: Vec<usize> = (0..V)
            .map(|i| (d >> (2 * (V - 1 - i)) & 3) as usize)
            .collect();
        if x.iter().sum::<usize>() != TARGET_SUM {
            return false;
        }
        let mut ends = Vec::with_capacity(V * N);
        for (i, &xi) in x.iter().enumerate() {
            let mut cur: D = chains[i * N..][..N].try_into().unwrap();
            for from in xi..3 {
                cur = th(
                    &seed,
                    &adrs(ly, tr, WOTS_HASH, kp, i as u32, from as u32),
                    &[&cur],
                );
            }
            ends.extend_from_slice(&cur);
        }
        let leaf = th(&seed, &adrs(ly, tr, WOTS_PK, kp, 0, 0), &[&ends]);
        signed = fold(leaf, kp as usize, &path, |z, j, l, rr| {
            th(&seed, &adrs(ly, tr, TREE, 0, z as u32, j as u32), &[l, rr])
        });
    }
    signed == root
}

/// `--lean-sphincs N`: p50 and p99 of `verify` over `n` calls on the first valid known answer.
pub fn bench(n: usize) {
    let row = include_str!("../testdata/lean-sphincs/ethlib-c4474ed4.tsv")
        .lines()
        .find(|l| l.starts_with("verify_valid_known_answer\t"))
        .expect("valid row");
    let f: Vec<&str> = row.split('\t').collect();
    let h = |s: &str| alloy_primitives::hex::decode(s).unwrap();
    let (pk, msg, sig) = (h(f[2]), h(f[3]), h(f[4]));
    for _ in 0..20 {
        assert!(verify(&pk, &msg, &sig));
    }
    let mut t: Vec<u64> = (0..n)
        .map(|_| {
            let s = std::time::Instant::now();
            assert!(std::hint::black_box(verify(&pk, &msg, &sig)));
            s.elapsed().as_nanos() as u64
        })
        .collect();
    t.sort_unstable();
    let at = |q: usize| t[((q * t.len()).div_ceil(100)).clamp(1, t.len()) - 1];
    println!(
        "{{\"scheme\":\"leanSPHINCS c4474ed4 (lab re-implementation)\",\"op\":\"verify_valid\",\"n\":{n},\"min_ns\":{},\"p50_ns\":{},\"p99_ns\":{},\"max_ns\":{},\"pk_bytes\":{PK_LEN},\"sig_bytes\":{SIG_LEN}}}",
        t[0],
        at(50),
        at(99),
        t[t.len() - 1]
    );
}

/// Test-only signer, the mirror of [`verify`] above, so a test can sign a fresh 32-byte message (a
/// transaction's signature hash). Seeded from a test value, not constant time, no key hygiene: it is
/// not a wallet and must not guard anything. Its signatures are checked by `verify` and by the
/// independent EVM verifier (`tests/frame_account.rs`). It builds the two lower layer trees
/// and the FORS trees on every call; the top tree and the root are built once per key.
#[cfg(test)]
#[allow(dead_code)] // the bin's own test build does not use it; tests/frame_account.rs and tests/lean_sphincs.rs do
pub mod sign {
    use super::*;

    pub struct Key {
        sk: [u8; 32],
        seed: D,
        pub root: D,
        top: Vec<Vec<D>>,
    }

    fn adrs_bytes(a: &[u8; 32]) -> &[u8] {
        a
    }

    impl Key {
        pub fn new(sk: [u8; 32], seed: D) -> Self {
            let mut k = Self {
                sk,
                seed,
                root: [0; N],
                top: vec![],
            };
            k.top = k.wots_tree(2, 0);
            k.root = k.top[LAYER_HEIGHTS[2]][0];
            k
        }

        pub fn public(&self) -> [u8; PK_LEN] {
            let mut p = [0u8; PK_LEN];
            p[..N].copy_from_slice(&self.seed);
            p[N..].copy_from_slice(&self.root);
            p
        }

        /// Secret value of `a`, `tag` separating the uses.
        fn prf(&self, tag: u8, a: &[u8; 32]) -> D {
            Keccak256::new()
                .chain_update(self.sk)
                .chain_update([tag])
                .chain_update(adrs_bytes(a))
                .finalize()[..N]
                .try_into()
                .unwrap()
        }

        /// Chain `i` of one-time key `(layer, tree, kp)`: its four elements.
        fn chain(&self, ly: u32, tr: u64, kp: u32, i: usize) -> [D; 4] {
            let mut e = [[0u8; N]; 4];
            e[0] = self.prf(1, &adrs(ly, tr, WOTS_HASH, kp, i as u32, 0));
            for j in 0..3 {
                e[j + 1] = th(
                    &self.seed,
                    &adrs(ly, tr, WOTS_HASH, kp, i as u32, j as u32),
                    &[&e[j]],
                );
            }
            e
        }

        fn wots_leaf(&self, ly: u32, tr: u64, kp: u32) -> D {
            let ends: Vec<u8> = (0..V).flat_map(|i| self.chain(ly, tr, kp, i)[3]).collect();
            th(&self.seed, &adrs(ly, tr, WOTS_PK, kp, 0, 0), &[&ends])
        }

        /// Every level of a layer tree, leaves first, root last (`levels[h][0]`).
        fn wots_tree(&self, layer: usize, tr: u64) -> Vec<Vec<D>> {
            let h = LAYER_HEIGHTS[layer];
            let leaves = (0..1u32 << h)
                .map(|kp| self.wots_leaf(layer as u32, tr, kp))
                .collect();
            self.levels(leaves, |z, j, l, r| {
                th(
                    &self.seed,
                    &adrs(layer as u32, tr, TREE, 0, z as u32, j as u32),
                    &[l, r],
                )
            })
        }

        fn levels(&self, leaves: Vec<D>, node: impl Fn(usize, usize, &D, &D) -> D) -> Vec<Vec<D>> {
            let mut out = vec![leaves];
            while out.last().unwrap().len() > 1 {
                let prev = out.last().unwrap();
                let next = (0..prev.len() / 2)
                    .map(|j| node(out.len(), j, &prev[2 * j], &prev[2 * j + 1]))
                    .collect();
                out.push(next);
            }
            out
        }

        /// Signs a 32-byte `msg`; the signature is `SIG_LEN` bytes.
        pub fn sign(&self, msg: &[u8; MSG_LEN]) -> Vec<u8> {
            let pk = self.public();
            let r: D = Keccak256::new()
                .chain_update(self.sk)
                .chain_update(b"R")
                .chain_update(msg)
                .finalize()[..N]
                .try_into()
                .unwrap();
            // H_msg, as in `verify`.
            let z = Keccak256::new()
                .chain_update(r)
                .chain_update(pk)
                .chain_update(msg);
            let mut dg = [0u8; 64];
            for i in 0..2u32 {
                dg[32 * i as usize..32 * i as usize + 32]
                    .copy_from_slice(&z.clone().chain_update(i.to_be_bytes()).finalize());
            }
            let bit = |p: usize| usize::from(dg[p / 8] >> (7 - p % 8) & 1);
            let int = |b: &[u8], bits: usize| {
                b.iter().fold(0u64, |v, &x| v << 8 | u64::from(x)) & ((1 << bits) - 1)
            };
            let idx = int(&dg[30..33], 18) << 8 | int(&dg[33..34], 8);
            let mut sig = r.to_vec();
            let (_, ftree, fleaf) = key_of(0, idx);
            let fa = |ty, z, j| adrs(0, ftree, ty, fleaf, z, j);
            let mut roots = Vec::new();
            for c in 0..FORS_TREES {
                let s = (0..FORS_HEIGHT).fold(0, |v, j| v << 1 | bit(FORS_HEIGHT * c + j));
                let secret =
                    |l: usize| self.prf(2, &fa(FORS_TREE, 0, ((c << FORS_HEIGHT) + l) as u32));
                let leaves = (0..1usize << FORS_HEIGHT)
                    .map(|l| {
                        th(
                            &self.seed,
                            &fa(FORS_TREE, 0, ((c << FORS_HEIGHT) + l) as u32),
                            &[&secret(l)],
                        )
                    })
                    .collect();
                let lv = self.levels(leaves, |z, j, l, rr| {
                    th(
                        &self.seed,
                        &fa(FORS_TREE, z as u32, ((c << (FORS_HEIGHT - z)) + j) as u32),
                        &[l, rr],
                    )
                });
                sig.extend_from_slice(&secret(s));
                for (z, level) in lv[..FORS_HEIGHT].iter().enumerate() {
                    sig.extend_from_slice(&level[(s >> z) ^ 1]);
                }
                roots.extend_from_slice(&lv[FORS_HEIGHT][0]);
            }
            let mut signed = th(&self.seed, &fa(FORS_ROOTS, 0, 0), &[&roots]);
            for (layer, &h) in LAYER_HEIGHTS.iter().enumerate() {
                let (ly, tr, kp) = key_of(layer, idx);
                // WOTS+C: grind the counter until the 64 two-bit digits sum to the target.
                let (counter, x) = (0u32..)
                    .find_map(|c| {
                        let enc = th(
                            &self.seed,
                            &adrs(ly, tr, WOTS_ENC, kp, 0, 0),
                            &[&signed, &c.to_be_bytes()],
                        );
                        let d = u128::from_be_bytes(enc);
                        let x: Vec<usize> = (0..V)
                            .map(|i| (d >> (2 * (V - 1 - i)) & 3) as usize)
                            .collect();
                        (x.iter().sum::<usize>() == TARGET_SUM).then_some((c, x))
                    })
                    .unwrap();
                sig.extend_from_slice(&counter.to_be_bytes());
                for (i, &xi) in x.iter().enumerate() {
                    sig.extend_from_slice(&self.chain(ly, tr, kp, i)[xi]);
                }
                let lv = if layer == 2 {
                    self.top.clone()
                } else {
                    self.wots_tree(layer, tr)
                };
                for (z, level) in lv[..h].iter().enumerate() {
                    sig.extend_from_slice(&level[(kp as usize >> z) ^ 1]);
                }
                signed = lv[h][0];
            }
            assert_eq!(signed, self.root);
            assert_eq!(sig.len(), SIG_LEN);
            sig
        }
    }
}
