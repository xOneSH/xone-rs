//! Packed TrieNodes path keys: variable length, in an order that matches
//! nibble-path traversal order (a path sorts before every path below it, then its siblings by
//! nibble), and prefix-free, so a path is found at the start of an MDBX duplicate without a
//! length field.
//!
//! Layout after the owner prefix: the version byte [`PACK_VER`], then 2-byte big-endian chunks.
//! A chunk holds 3 nibbles (a full chunk) or 0 to 2 nibbles (the last chunk); every path ends with
//! exactly one chunk that is not full. A chunk of nibbles `c` has the value `V3(c)`, with
//! `V_d([]) = 0` and `V_d(a ++ r) = 1 + a * S(d-1) + V_{d-1}(r)`, `S(d) = (16^(d+1) - 1) / 15`
//! (the number of nibble strings of length 0 to d). So `V3` is below 4369 and orders chunks as
//! the paths they hold. A path of `n` nibbles takes `1 + 2 * (n / 3 + 1)` bytes: 5 bytes at depth
//! 3, 45 at depth 64, against the fixed 34 bytes of the first packed layout (`0x80`, 32 bytes of
//! nibbles, the length), which a datadir of schema 4 or older has and this build refuses
//! (`xone_sync::mdbx::OpenError::TrieLayout`).
//!
//! The version byte is never a nibble, so a packed key is never a legacy one-byte-per-nibble key.
use alloy_primitives::B256;
use alloy_trie::Nibbles;

/// Marks a packed path of this layout (never a nibble, so never a legacy key; not `0x80`, the
/// fixed-width layout of schema 4).
pub const PACK_VER: u8 = 0x81;
/// The version byte of the fixed-width layout of schema 4 and older (32 bytes and a length).
pub const PACK_VER_FIXED: u8 = 0x80;
/// Nibbles in a full chunk.
const CHUNK: usize = 3;
/// `S(d)`: nibble strings of length 0 to `d`, for `d` in `0..=3`.
const S: [u16; 4] = [1, 17, 273, 4369];
/// The longest path (a leaf at the bottom of a 32-byte key).
const MAX_NIBS: usize = 64;

/// `prefix` (account: `[0]`, storage: `[1] ++ keccak(address)`) plus the packed path of `pos`.
pub fn pack_key(prefix: &[u8], pos: &Nibbles) -> Vec<u8> {
    pack_key_nibs(prefix, &pos.to_vec())
}

/// The value of a chunk of 0 to 3 nibbles (each taken modulo 16).
fn chunk_value(c: &[u8]) -> u16 {
    let mut v = 0u16;
    for (i, &a) in c.iter().enumerate() {
        v += 1 + u16::from(a & 0x0f) * S[CHUNK - 1 - i];
    }
    v
}

/// The nibbles of a chunk value, or `None` above the largest value.
fn chunk_nibs(mut v: u16, out: &mut Vec<u8>) -> Option<usize> {
    if v >= S[CHUNK] {
        return None;
    }
    let mut n = 0;
    while v > 0 {
        v -= 1;
        let s = S[CHUNK - 1 - n];
        out.push(u8::try_from(v / s).ok()?);
        v %= s;
        n += 1;
    }
    Some(n)
}

/// The packed path of `nibs` (at most 64 nibbles are kept), without the owner prefix.
pub fn pack_path(nibs: &[u8]) -> Vec<u8> {
    let nibs = &nibs[..nibs.len().min(MAX_NIBS)];
    let mut k = Vec::with_capacity(packed_len(nibs.len()));
    k.push(PACK_VER);
    let (chunks, rest) = nibs.as_chunks::<CHUNK>();
    for c in chunks {
        k.extend_from_slice(&chunk_value(c).to_be_bytes());
    }
    k.extend_from_slice(&chunk_value(rest).to_be_bytes());
    k
}

/// Bytes of the packed path of `n` nibbles, version byte included.
pub fn packed_len(n: usize) -> usize {
    1 + 2 * (n.min(MAX_NIBS) / CHUNK + 1)
}

pub fn pack_key_nibs(prefix: &[u8], nibs: &[u8]) -> Vec<u8> {
    let path = pack_path(nibs);
    let mut k = Vec::with_capacity(prefix.len() + path.len());
    k.extend_from_slice(prefix);
    k.extend_from_slice(&path);
    k
}

/// The nibbles of the packed path at the start of `b` and its length in bytes, or `None` when `b`
/// does not start with a whole packed path of this layout.
pub fn decode_path(b: &[u8]) -> Option<(Vec<u8>, usize)> {
    if b.first() != Some(&PACK_VER) {
        return None;
    }
    let mut nibs = Vec::new();
    let mut at = 1;
    loop {
        let c = b.get(at..at + 2)?;
        at += 2;
        let n = chunk_nibs(u16::from_be_bytes([c[0], c[1]]), &mut nibs)?;
        if nibs.len() > MAX_NIBS {
            return None;
        }
        if n < CHUNK {
            return Some((nibs, at));
        }
    }
}

/// The byte length of the packed path at the start of `b` (see [`decode_path`]).
pub fn path_len(b: &[u8]) -> Option<usize> {
    if b.first() != Some(&PACK_VER) {
        return None;
    }
    let mut at = 1;
    let mut nibs = 0;
    loop {
        let c = b.get(at..at + 2)?;
        at += 2;
        let v = u16::from_be_bytes([c[0], c[1]]);
        if v >= S[CHUNK] {
            return None;
        }
        // the nibbles of the chunk, counted as chunk_nibs does without building them
        let n = chunk_len(v);
        nibs += n;
        if nibs > MAX_NIBS {
            return None;
        }
        if n < CHUNK {
            return Some(at);
        }
    }
}

/// Nibbles in the chunk of value `v` (below `S(3)`).
fn chunk_len(mut v: u16) -> usize {
    let mut n = 0;
    while v > 0 && n < CHUNK {
        v -= 1;
        v %= S[CHUNK - 1 - n];
        n += 1;
    }
    n
}

/// Every packed row key along the path of `hash` under `prefix`, root to leaf.
pub fn packed_path_keys(prefix: &[u8], hash: B256) -> Vec<Vec<u8>> {
    let nibs = Nibbles::unpack(hash).to_vec();
    let mut out = Vec::with_capacity(nibs.len() + 1);
    out.push(pack_key_nibs(prefix, &[]));
    for i in 1..=nibs.len() {
        out.push(pack_key_nibs(prefix, &nibs[..i]));
    }
    out
}

/// Owner prefix length for a TrieNodes key, if it is well-formed.
pub fn prefix_len(key: &[u8]) -> Option<usize> {
    match key.first().copied()? {
        0 => Some(1),
        1 if key.len() >= 33 => Some(33),
        _ => None,
    }
}

pub fn is_packed(key: &[u8]) -> bool {
    unpack_packed(key).is_some()
}

/// Whether `key` is a packed key of the fixed-width layout of schema 4 and older.
pub fn is_packed_fixed(key: &[u8]) -> bool {
    prefix_len(key).is_some_and(|p| key.len() == p + 34 && key[p] == PACK_VER_FIXED)
}

/// Unpack a packed key to `(prefix, nibbles)`; `None` unless the whole key is the owner prefix and
/// one packed path.
pub fn unpack_packed(key: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let p = prefix_len(key)?;
    let (nibs, n) = decode_path(key.get(p..)?)?;
    (p + n == key.len()).then(|| (key[..p].to_vec(), nibs))
}

/// Legacy one-byte-per-nibble key of the same position as [`pack_key_nibs`].
pub fn legacy_key(prefix: &[u8], nibs: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + nibs.len());
    k.extend_from_slice(prefix);
    k.extend_from_slice(nibs);
    k
}

/// Unpack a legacy one-byte-per-nibble key.
pub fn unpack_legacy(key: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let p = prefix_len(key)?;
    if matches!(key.get(p), Some(&PACK_VER | &PACK_VER_FIXED)) {
        return None;
    }
    let nibs = key.get(p..)?.to_vec();
    if nibs.iter().any(|&b| b > 15) {
        return None;
    }
    Some((key[..p].to_vec(), nibs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn packed_keys_start_with_the_version() {
        for n in 0..=MAX_NIBS {
            let nibs = vec![0x0f; n];
            for prefix in [&[0u8][..], &[1u8; 33][..]] {
                let k = pack_key_nibs(prefix, &nibs);
                assert_eq!(k[prefix.len()], PACK_VER);
                assert_ne!(k, legacy_key(prefix, &nibs));
            }
        }
    }

    /// Deterministic nibble paths: every path of up to 3 nibbles, then pseudo-random ones of every
    /// length to 64.
    fn paths() -> Vec<Vec<u8>> {
        let mut out = vec![vec![]];
        for a in 0..16u8 {
            out.push(vec![a]);
            for b in 0..16u8 {
                out.push(vec![a, b]);
                for c in 0..16u8 {
                    out.push(vec![a, b, c]);
                }
            }
        }
        let mut x: u64 = 0x2851_9e37_79b9_7f4a;
        for n in 0..=64usize {
            for _ in 0..40 {
                let mut p = Vec::with_capacity(n);
                for _ in 0..n {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    p.push(u8::try_from(x & 0x0f).unwrap());
                }
                out.push(p);
            }
        }
        out.sort();
        out.dedup();
        out
    }

    #[test]
    fn round_trip_every_length() {
        for p in paths() {
            let k = pack_key_nibs(&[0], &p);
            assert_eq!(k.len(), 1 + packed_len(p.len()), "{p:?}");
            assert_eq!(unpack_packed(&k), Some((vec![0], p.clone())), "{p:?}");
            let mut sk = vec![1];
            sk.extend_from_slice(&[0xab; 32]);
            let prefix = sk.clone();
            sk = pack_key_nibs(&prefix, &p);
            assert_eq!(unpack_packed(&sk), Some((prefix, p.clone())));
            let path = pack_path(&p);
            assert_eq!(path_len(&path), Some(path.len()));
            // a node after the path does not change what is decoded
            let mut dup = path.clone();
            dup.extend_from_slice(&[0xf8, 0x51, 0x80, 0xff]);
            assert_eq!(decode_path(&dup), Some((p.clone(), path.len())));
            assert_eq!(path_len(&dup), Some(path.len()));
            assert!(is_packed(&k) && !is_packed_fixed(&k));
            assert_eq!(unpack_legacy(&k), None);
        }
    }

    #[test]
    fn shorter_than_the_fixed_layout_up_to_depth_44() {
        assert_eq!(packed_len(0), 3);
        assert_eq!(packed_len(3), 5);
        assert_eq!(packed_len(6), 7);
        assert_eq!(packed_len(64), 45);
        assert!((0..=44).all(|n| packed_len(n) < 34));
        assert_eq!(Nibbles::unpack(B256::ZERO).len(), 64);
        assert_eq!(pack_key(&[0], &Nibbles::unpack(B256::ZERO)).len(), 46);
    }

    #[test]
    fn byte_order_is_traversal_order() {
        let ps = paths();
        let mut ks: Vec<(Vec<u8>, &Vec<u8>)> = ps.iter().map(|p| (pack_path(p), p)).collect();
        ks.sort();
        // nibble vectors sort lexicographically with a prefix first: the traversal order
        let by_key: Vec<&Vec<u8>> = ks.iter().map(|(_, p)| *p).collect();
        let by_nibs: Vec<&Vec<u8>> = ps.iter().collect();
        assert_eq!(by_key, by_nibs);
        // and no packed path is a prefix of another (prefix-free)
        for w in ks.windows(2) {
            assert!(!w[1].0.starts_with(&w[0].0), "{:?} {:?}", w[0].1, w[1].1);
        }
    }

    #[test]
    fn prefix_iteration_by_owner_and_by_subtree() {
        let ps = paths();
        let owners: Vec<Vec<u8>> = vec![
            vec![0],
            [vec![1], vec![0x11; 32]].concat(),
            [vec![1], vec![0x12; 32]].concat(),
        ];
        let mut t = BTreeMap::new();
        for o in &owners {
            for p in &ps {
                t.insert(pack_key_nibs(o, p), (o.clone(), p.clone()));
            }
        }
        for o in &owners {
            let mut end = o.clone();
            *end.last_mut().unwrap() += 1;
            let got: Vec<&Vec<u8>> = t.range(o.clone()..end).map(|(_, (_, p))| p).collect();
            assert_eq!(got, ps.iter().collect::<Vec<_>>(), "owner {o:?}");
        }
        // the nodes below a path lie in one run that starts at the path
        let o = &owners[1];
        for sub in [
            vec![],
            vec![3],
            vec![3, 0xf],
            vec![0xf, 0xf, 0xf],
            vec![7, 1, 2, 9],
        ] {
            let keys: Vec<&(Vec<u8>, Vec<u8>)> = t.values().filter(|(ow, _)| ow == o).collect();
            let inside: Vec<bool> = keys.iter().map(|(_, p)| p.starts_with(&sub)).collect();
            let first = inside.iter().position(|&b| b);
            let runs = inside.windows(2).filter(|w| w[0] != w[1]).count();
            if let Some(f) = first {
                assert_eq!(keys[f].1, sub, "the run starts at the path itself");
                assert!(runs <= 2, "{sub:?}: {runs} edges");
            }
        }
    }

    #[test]
    fn malformed_paths_are_refused() {
        assert_eq!(decode_path(&[]), None);
        assert_eq!(decode_path(&[PACK_VER]), None);
        assert_eq!(decode_path(&[PACK_VER, 0]), None);
        // a full chunk with nothing after it is not a whole path
        let full = chunk_value(&[1, 2, 3]).to_be_bytes();
        assert_eq!(decode_path(&[PACK_VER, full[0], full[1]]), None);
        // a value above every chunk
        assert_eq!(decode_path(&[PACK_VER, 0x11, 0x11]), None);
        assert_eq!(path_len(&[PACK_VER, 0x11, 0x11]), None);
        // more than 64 nibbles
        let mut long = vec![PACK_VER];
        for _ in 0..22 {
            long.extend_from_slice(&full);
        }
        long.extend_from_slice(&[0, 0]);
        assert_eq!(decode_path(&long), None);
        assert_eq!(path_len(&long), None);
        // the fixed-width layout of schema 4 is not read as this one
        let mut fixed = vec![0, PACK_VER_FIXED];
        fixed.extend_from_slice(&[0x12; 32]);
        fixed.push(4);
        assert!(is_packed_fixed(&fixed) && !is_packed(&fixed));
        assert_eq!(unpack_legacy(&fixed), None);
        // a key with bytes after its path is not a packed key
        let mut k = pack_key_nibs(&[0], &[1, 2]);
        k.push(0);
        assert_eq!(unpack_packed(&k), None);
    }
}

/// Kani harnesses, invariants 22 and 23 (`ci/kani.sh`). Bound: paths of 0 to 4 nibbles (two
/// chunks, one full and one partial), every nibble value; account prefix and storage prefix.
#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 4;

    fn nibs() -> ([u8; N], usize) {
        nibs_upto(N)
    }

    fn nibs_upto(max: usize) -> ([u8; N], usize) {
        let mut a: [u8; N] = kani::any();
        for x in &mut a {
            *x &= 0x0f;
        }
        (a, kani::any_where(|n: &usize| *n <= max))
    }

    /// Invariant 22, chunk level: a chunk of 0 to 3 nibbles decodes to its nibbles and its length, below `S(3)`.
    /// Bound: none beyond the 3 nibbles of a chunk (unwind 6); the path proofs below compose it.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn chunk_round_trip() {
        let (a, n) = nibs();
        let n = n.min(CHUNK);
        let v = chunk_value(&a[..n]);
        assert!(v < S[CHUNK]);
        let mut out = Vec::new();
        assert_eq!(chunk_nibs(v, &mut out), Some(n));
        assert_eq!(out[..], a[..n]);
        assert_eq!(chunk_len(v), n);
    }

    /// Invariant 22, decode side: a one-chunk path decodes to the nibbles of its chunk and ends after the chunk.
    /// Bound: every chunk value below `S(3)`. The pack side is `pack_path`'s `chunk_value` per chunk, proved by
    /// `chunk_round_trip`; `pack_path` itself (a 0 to 1 nibble round trip, Vec and `chunks_exact`) did not finish in 10 min.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn one_chunk_path_decodes() {
        let v: u16 = kani::any_where(|v: &u16| *v < S[CHUNK] && chunk_len(*v) < CHUNK);
        let b = v.to_be_bytes();
        let k = [PACK_VER, b[0], b[1]];
        let Some((d, len)) = decode_path(&k) else {
            panic!("a last chunk decodes");
        };
        assert_eq!(len, k.len());
        assert_eq!(d.len(), chunk_len(v));
    }

    /// Invariant 22, length: `path_len` of a packed path is its byte length (same bound as the round trip).
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn packed_path_len_is_key_len() {
        let (a, n) = nibs_upto(3);
        let k = pack_path(&a[..n]);
        assert_eq!(path_len(&k), Some(k.len()));
    }

    /// Invariant 22, prefix-free and ordered: one packed path never starts another, and packed keys sort as
    /// their nibble paths.
    #[kani::proof]
    #[kani::unwind(6)]
    fn packed_path_prefix_free_and_ordered() {
        let (a, n) = nibs();
        let (b, m) = nibs();
        let (x, y) = (&a[..n], &b[..m]);
        let (ka, kb) = (pack_path(x), pack_path(y));
        assert_eq!(ka.cmp(&kb), x.cmp(y));
        if x != y {
            assert!(!kb.starts_with(&ka));
        }
    }

    /// Invariant 23, decode side: a key whose path starts with the version byte is never a legacy key, under the
    /// account and a storage prefix (`prefix_len` reads only the first byte and the length). Bound: any 2 bytes after
    /// the version byte; the first byte of a packed key is `PACK_VER` by construction (`packed_keys_start_with_the_version`).
    #[kani::proof]
    #[kani::unwind(36)]
    fn packed_key_is_never_legacy() {
        let tail: [u8; 2] = kani::any();
        let mut account = [0, PACK_VER, 0, 0];
        account[2..].copy_from_slice(&tail);
        assert!(unpack_legacy(&account).is_none());
        let mut storage = [1; 36];
        storage[33] = PACK_VER;
        storage[34..].copy_from_slice(&tail);
        assert!(unpack_legacy(&storage).is_none());
    }
}
