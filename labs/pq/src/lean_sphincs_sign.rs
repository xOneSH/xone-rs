//! leanSPHINCS key generation and signing, lab only, for the scheme that the EIP-8141
//! `LEANSPHINCS_VERIFIER` (`0x81a3`) checks: `formal/Scheme/Spec.lean` of ethereum/lean-sphincs at
//! `e03316df`, re-implemented from its `evm/sphincs.py` (nothing is vendored). The verifier is
//! `xone_evm::frame_sphincs`; this file only makes test signatures for it. The signer keeps the
//! first 2^10 leaves of the top tree (the STANDARD profile). Secret-dependent and not constant
//! time: test keys only, never a real key.

use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest as _, Keccak256, Shake256,
};

const N: usize = 18;
const LAYERS: [usize; 3] = [5, 5, 18];
const K: usize = 16;
const A: usize = 10;
const V: usize = 36;
const W: usize = 16;
const T: usize = 340;
/// The signed message: the 32-byte `msg` and four zero bytes.
pub const MSG_LEN: usize = 36;
/// `PK.seed | PK.root`.
pub const PK_LEN: usize = 2 * N;
pub const SIG_LEN: usize =
    N + K * (A + 1) * N + (4 + V * N + 5 * N) + (4 + V * N + 5 * N) + (4 + V * N + 18 * N);
/// Leaves of the top tree the STANDARD signer keeps (2^10).
const KEPT: usize = 10;
const TAG: &[u8] = b"leanSPHINCS";
const CONTEXT: &[u8; 40] = b"leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";

const CHAIN: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const WOTS_PRF: u8 = 5;
const FORS_PRF: u8 = 6;
const ENCODING: u8 = 7;
const SURROGATE: u8 = 8;
const KEYS: u8 = 9;

type D = [u8; N];

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        sha3::Digest::update(&mut h, p);
    }
    h.finalize().into()
}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

/// FIPS 205's compressed address: layer, tree (8), type, key pair, word 2, word 3 (4 each).
fn adrs(layer: usize, tree: u64, typ: u8, keypair: u32, w2: u32, w3: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = layer as u8;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = typ;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&w2.to_be_bytes());
    a[18..22].copy_from_slice(&w3.to_be_bytes());
    a
}

fn th(p: &D, a: &[u8; 22], x: &[u8]) -> D {
    keccak(&[p, a, x])[..N].try_into().unwrap()
}

fn secrets(p: &D, s: &[u8; 32], count: usize, a: &[u8; 22]) -> Vec<D> {
    let mut out = vec![0u8; count * N];
    shake(&[p, a, s], &mut out);
    out.chunks(N).map(|c| c.try_into().unwrap()).collect()
}

/// The levels of a tree, leaves first; `node(z, i, x)` hashes the children `x` of node `i` at height `z`.
fn merkle(leaves: Vec<D>, node: impl Fn(usize, usize, &[u8]) -> D) -> Vec<Vec<D>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let low = levels.last().unwrap();
        let z = levels.len();
        let up = (0..low.len() / 2)
            .map(|i| node(z, i, &[low[2 * i], low[2 * i + 1]].concat()))
            .collect();
        levels.push(up);
    }
    levels
}

#[allow(clippy::too_many_arguments)]
fn chain(
    p: &D,
    layer: usize,
    tree: u64,
    leaf: u32,
    i: usize,
    mut v: D,
    start: usize,
    end: usize,
) -> D {
    for j in start..end {
        v = th(p, &adrs(layer, tree, CHAIN, leaf, i as u32, j as u32), &v);
    }
    v
}

fn digits(p: &D, layer: usize, tree: u64, leaf: u32, m: &D, counter: [u8; 4]) -> [usize; V] {
    let h = keccak(&[p, &adrs(layer, tree, ENCODING, leaf, 0, 0), m, &counter]);
    std::array::from_fn(|i| {
        usize::from(if i % 2 == 0 {
            h[i / 2] >> 4
        } else {
            h[i / 2] & 15
        })
    })
}

fn wots_secrets(p: &D, s: &[u8; 32], layer: usize, tree: u64, leaf: u32) -> Vec<D> {
    secrets(p, s, V, &adrs(layer, tree, WOTS_PRF, leaf, 0, 0))
}

fn wots_pk(p: &D, s: &[u8; 32], layer: usize, tree: u64, leaf: u32) -> D {
    let ends: Vec<u8> = wots_secrets(p, s, layer, tree, leaf)
        .into_iter()
        .enumerate()
        .flat_map(|(i, x)| chain(p, layer, tree, leaf, i, x, 0, W - 1))
        .collect();
    th(p, &adrs(layer, tree, WOTS_PK, leaf, 0, 0), &ends)
}

fn wots_sign(p: &D, s: &[u8; 32], layer: usize, tree: u64, leaf: u32, m: &D) -> Vec<u8> {
    let mut c = 0u32;
    let x = loop {
        let x = digits(p, layer, tree, leaf, m, c.to_be_bytes());
        if x.iter().sum::<usize>() == T {
            break x;
        }
        c += 1;
    };
    let starts = wots_secrets(p, s, layer, tree, leaf);
    let mut sig = c.to_be_bytes().to_vec();
    for i in 0..V {
        sig.extend_from_slice(&chain(p, layer, tree, leaf, i, starts[i], 0, x[i]));
    }
    sig
}

fn tree_node(p: D, layer: usize, tree: u64) -> impl Fn(usize, usize, &[u8]) -> D {
    move |z, i, x| th(&p, &adrs(layer, tree, TREE, 0, z as u32, i as u32), x)
}

fn fors_sign(p: &D, s: &[u8; 32], tree: u64, leaf: u32, indices: &[usize; K]) -> (D, Vec<u8>) {
    let (mut roots, mut sig) = (Vec::new(), Vec::new());
    for (c, &at) in indices.iter().enumerate() {
        let node = |z: usize, i: usize, x: &[u8]| {
            th(
                p,
                &adrs(
                    0,
                    tree,
                    FORS_TREE,
                    leaf,
                    z as u32,
                    ((c << (A - z)) + i) as u32,
                ),
                x,
            )
        };
        let sk = secrets(
            p,
            s,
            1 << A,
            &adrs(0, tree, FORS_PRF, leaf, 0, (c << A) as u32),
        );
        let leaves = sk.iter().enumerate().map(|(j, x)| node(0, j, x)).collect();
        let levels = merkle(leaves, node);
        roots.extend_from_slice(&levels[A][0]);
        sig.extend_from_slice(&sk[at]);
        for (z, level) in levels.iter().enumerate().take(A) {
            sig.extend_from_slice(&level[(at >> z) ^ 1]);
        }
    }
    (th(p, &adrs(0, tree, FORS_ROOTS, leaf, 0, 0), &roots), sig)
}

/// FIPS 205's H_msg: the hypertree leaf (28 bits, bottom layer lowest) and the K FORS indices.
fn digest(r: &D, p: &D, root: &D, m: &[u8; MSG_LEN]) -> (u64, [usize; K]) {
    let d = keccak(&[r, p, root, &[0, 0x28], CONTEXT, m]);
    let bit = |b: usize| usize::from((d[b / 8] >> (7 - b % 8)) & 1);
    let indices = std::array::from_fn(|c| (0..A).fold(0, |acc, j| acc << 1 | bit(A * c + j)));
    let hi = u64::from_be_bytes([0, 0, 0, 0, 0, d[20], d[21], d[22]]) % (1 << 23);
    (hi << 5 | u64::from(d[23] % 32), indices)
}

/// (tree, leaf) of the index at a layer.
fn position(index: u64, layer: usize) -> (u64, u32) {
    let e = index >> LAYERS[..layer].iter().sum::<usize>();
    (e >> LAYERS[layer], (e % (1 << LAYERS[layer])) as u32)
}

/// A STANDARD-profile key: the seed, `PK.seed`, the randomizer key, the root, the kept levels
/// of the top tree and the surrogates above them.
pub struct Key {
    s: [u8; 32],
    p: D,
    prf: [u8; 32],
    root: D,
    kept: Vec<Vec<D>>,
    surrogates: Vec<D>,
}

impl Key {
    /// The key of seed `s`.
    pub fn new(s: [u8; 32]) -> Self {
        let mut o = [0u8; N + 32];
        let mut tag = TAG.to_vec();
        tag.extend_from_slice(&[0; 6]);
        tag.push(KEPT as u8);
        shake(&[&tag, &adrs(0, 0, KEYS, 0, 0, 0), &s], &mut o);
        let p: D = o[..N].try_into().unwrap();
        let prf = o[N..].try_into().unwrap();
        let node = tree_node(p, 2, 0);
        let leaves = (0..1u32 << KEPT)
            .map(|j| wots_pk(&p, &s, 2, 0, j))
            .collect();
        let kept = merkle(leaves, &node);
        let surrogates = secrets(&p, &s, LAYERS[2] - KEPT, &adrs(2, 0, SURROGATE, 0, 0, 0));
        let mut root = kept[KEPT][0];
        for (z, sur) in surrogates.iter().enumerate() {
            root = node(KEPT + 1 + z, 0, &[root, *sur].concat());
        }
        Self {
            s,
            p,
            prf,
            root,
            kept,
            surrogates,
        }
    }

    /// `PK.seed | PK.root`.
    pub fn public(&self) -> [u8; PK_LEN] {
        let mut pk = [0u8; PK_LEN];
        pk[..N].copy_from_slice(&self.p);
        pk[N..].copy_from_slice(&self.root);
        pk
    }

    /// Signs a 36-byte message; the signature is `SIG_LEN` bytes.
    pub fn sign(&self, m: &[u8; MSG_LEN]) -> Vec<u8> {
        let (p, s) = (&self.p, &self.s);
        let o = keccak(&[&self.prf, p, &[0, 0x28], CONTEXT, m]);
        let mut r: D = o[..N].try_into().unwrap();
        let (index, indices) = loop {
            let (index, indices) = digest(&r, p, &self.root, m);
            if position(index, 2).1 < 1 << KEPT {
                break (index, indices);
            }
            // R0 + 1 modulo 2^144, big endian
            for b in r.iter_mut().rev() {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
        };
        let (tree, leaf) = position(index, 0);
        let (mut msg, fors) = fors_sign(p, s, tree, leaf, &indices);
        let mut sig = r.to_vec();
        sig.extend_from_slice(&fors);
        for (layer, &height) in LAYERS.iter().enumerate() {
            let (tree, leaf) = position(index, layer);
            sig.extend_from_slice(&wots_sign(p, s, layer, tree, leaf, &msg));
            if layer < 2 {
                let leaves = (0..1u32 << height)
                    .map(|j| wots_pk(p, s, layer, tree, j))
                    .collect();
                let levels = merkle(leaves, tree_node(*p, layer, tree));
                for (z, level) in levels.iter().enumerate().take(height) {
                    sig.extend_from_slice(&level[(leaf as usize >> z) ^ 1]);
                }
                msg = levels[height][0];
            } else {
                for (z, level) in self.kept.iter().enumerate().take(KEPT) {
                    sig.extend_from_slice(&level[(leaf as usize >> z) ^ 1]);
                }
                for x in &self.surrogates {
                    sig.extend_from_slice(x);
                }
            }
        }
        debug_assert_eq!(sig.len(), SIG_LEN);
        sig
    }
}
