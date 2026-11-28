//! The persisted rows of a trie built in one pass over its sorted leaves (GAP-1220).
//!
//! [`crate::mpt::Trie`] builds a trie by inserting leaf by leaf and then collects every node of 32
//! bytes or more as a row keyed by its position (`pathpack::pack_key`). A trie whose leaves are all
//! known and sorted (a snap download, a rebuild from the flat tables) needs none of that: each node
//! is encoded once, from its subtree, bottom up. The rows and the reference are the same bytes (the
//! same `alloy_trie` encoders, the same rule: a node of 32 bytes or more has a row), with no inserts,
//! no walk bookkeeping and no deletes of rows that are not there.
//!
//! [`subtrie_rows`] builds the node at any position from the leaves under it, so a large trie can be
//! built in parts on several threads, a part per position, and joined with [`branch_rows`].

use alloy_primitives::{keccak256, B256};
use alloy_trie::{
    nodes::{BranchNodeRef, ExtensionNodeRef, LeafNodeRef, RlpNode},
    Nibbles, TrieMask, EMPTY_ROOT_HASH,
};

use crate::pathpack;

/// A row: the packed key of a position and the node's RLP.
pub type Row = (Vec<u8>, Vec<u8>);

/// The node at `at` of the trie of `leaves` (full keys, ascending, distinct, every one starting
/// with `at`), and the rows of it and of every node under it, appended to `out` (key order within
/// what this call adds). `None` for no leaf. The caller vouches that `at` is a position of the whole
/// trie: its parent is a branch (or `at` is the root).
pub fn subtrie_rows(
    prefix: &[u8],
    at: &Nibbles,
    leaves: &[(Nibbles, Vec<u8>)],
    out: &mut Vec<Row>,
) -> Option<RlpNode> {
    if leaves.is_empty() {
        return None;
    }
    let from = out.len();
    let r = node(prefix, at.len(), leaves, out);
    // nodes are encoded bottom up; their rows go in position order (preorder)
    out[from..].sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Some(r)
}

/// The node at depth `d` over `leaves` (which share their first `d` nibbles).
fn node(prefix: &[u8], d: usize, leaves: &[(Nibbles, Vec<u8>)], out: &mut Vec<Row>) -> RlpNode {
    let (first, v) = &leaves[0];
    let mut buf = Vec::new();
    if leaves.len() == 1 {
        LeafNodeRef::new(&first.slice(d..), v).rlp(&mut buf);
        return emit(prefix, &first.slice(..d), buf, out);
    }
    let last = &leaves[leaves.len() - 1].0;
    let cp = first.common_prefix_length(last);
    if cp > d {
        let child = node(prefix, cp, leaves, out);
        ExtensionNodeRef::new(&first.slice(d..cp), child.as_slice()).rlp(&mut buf);
        return emit(prefix, &first.slice(..d), buf, out);
    }
    let (mut stack, mut mask) = (Vec::new(), TrieMask::default());
    let mut rest = leaves;
    while let Some((k, _)) = rest.first() {
        let nib = k.get_unchecked(d);
        let n = rest.partition_point(|(x, _)| x.get_unchecked(d) == nib);
        stack.push(node(prefix, d + 1, &rest[..n], out));
        mask.set_bit(nib);
        rest = &rest[n..];
    }
    BranchNodeRef::new(&stack, mask).rlp(&mut buf);
    emit(prefix, &first.slice(..d), buf, out)
}

/// The reference of the encoded node `rlp` at `pos`, and its row when it has one.
fn emit(prefix: &[u8], pos: &Nibbles, rlp: Vec<u8>, out: &mut Vec<Row>) -> RlpNode {
    let r = RlpNode::from_rlp(&rlp);
    if r.is_hash() {
        out.push((pathpack::pack_key(prefix, pos), rlp));
    }
    r
}

/// The branch at `at` over its children `refs` (by nibble), with its row pushed to `out`: the join of
/// parts built apart. `None` when fewer than two children are there: the node at `at` is then not a
/// branch, and the parts do not join (the caller builds that trie whole).
pub fn branch_rows(
    prefix: &[u8],
    at: &Nibbles,
    refs: &[Option<RlpNode>; 16],
    out: &mut Vec<Row>,
) -> Option<RlpNode> {
    let (mut stack, mut mask) = (Vec::new(), TrieMask::default());
    for (i, r) in refs.iter().enumerate() {
        if let Some(r) = r {
            stack.push(r.clone());
            mask.set_bit(u8::try_from(i).unwrap_or(0));
        }
    }
    if stack.len() < 2 {
        return None;
    }
    let mut buf = Vec::new();
    BranchNodeRef::new(&stack, mask).rlp(&mut buf);
    Some(emit(prefix, at, buf, out))
}

/// The root and the rows (in key order) of the trie of `leaves` (full keys, ascending, distinct),
/// built in 16 parts by first nibble on scoped threads and joined; a trie whose root is not a branch
/// is built whole. The rows are those of [`subtrie_rows`] at the root.
pub fn trie_rows_parallel(prefix: &[u8], leaves: &[(Nibbles, Vec<u8>)]) -> (B256, Vec<Row>) {
    let mut parts: Vec<&[(Nibbles, Vec<u8>)]> = Vec::with_capacity(16);
    let mut rest = leaves;
    for nib in 0..16u8 {
        let n = rest.partition_point(|(k, _)| k.get_unchecked(0) == nib);
        parts.push(&rest[..n]);
        rest = &rest[n..];
    }
    let built: Vec<(Option<RlpNode>, Vec<Row>)> = std::thread::scope(|s| {
        let hs: Vec<_> = parts
            .iter()
            .enumerate()
            .map(|(nib, part)| {
                s.spawn(move || {
                    let mut rows = Vec::new();
                    let at = Nibbles::from_nibbles([u8::try_from(nib).unwrap_or(0)]);
                    let r = subtrie_rows(prefix, &at, part, &mut rows);
                    (r, rows)
                })
            })
            .collect();
        hs.into_iter()
            .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    });
    let refs: [Option<RlpNode>; 16] = std::array::from_fn(|i| built[i].0.clone());
    let mut rows = Vec::new();
    match branch_rows(prefix, &Nibbles::default(), &refs, &mut rows) {
        Some(root) => {
            rows.extend(built.into_iter().flat_map(|(_, r)| r));
            (root_of(Some(&root)), rows)
        }
        None => {
            let r = subtrie_rows(prefix, &Nibbles::default(), leaves, &mut rows);
            (root_of(r.as_ref()), rows)
        }
    }
}

/// The root hash of a trie whose root node has reference `r` (`None`: the empty trie).
pub fn root_of(r: Option<&RlpNode>) -> B256 {
    match r {
        None => EMPTY_ROOT_HASH,
        Some(r) => r.as_hash().unwrap_or_else(|| keccak256(r.as_slice())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Flush, NodeRows, Trie};
    use std::sync::Arc;

    struct NoRows;
    impl NodeRows for NoRows {
        fn node(&self, _key: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }

    /// The rows and root of the insert-and-collect trie.
    fn reference(prefix: &[u8], leaves: &[(B256, Vec<u8>)]) -> (B256, Vec<Row>) {
        let mut t = Trie::persisted(Arc::new(NoRows), prefix.to_vec(), EMPTY_ROOT_HASH);
        for (k, v) in leaves {
            t.set(*k, Some(v.clone()));
        }
        let root = t.root();
        let mut f = Flush::default();
        t.collect(&mut f);
        f.put.sort();
        (root, f.put)
    }

    fn leaves(n: usize, seed: u64, shape: u8) -> Vec<(B256, Vec<u8>)> {
        let mut v: Vec<(B256, Vec<u8>)> = (0..n)
            .map(|i| {
                let i64 = u64::try_from(i).unwrap_or(0);
                let mut k = keccak256([seed.to_be_bytes(), i64.to_be_bytes()].concat());
                if shape == 1 {
                    // long shared prefixes: extensions deep in the trie
                    k.0[..20].fill(0xab);
                }
                if shape == 2 {
                    // two first nibbles only: the root is a branch over two children
                    k.0[0] = if i % 2 == 0 { 0x1f } else { 0xe1 };
                }
                let b = u8::try_from(i % 251).unwrap_or(0);
                // short values (inline leaves) and 32-byte ones
                let val = if i % 3 == 0 {
                    vec![0x81, b | 0x80]
                } else {
                    alloy_rlp::encode(B256::repeat_byte(b))
                };
                (k, val)
            })
            .collect();
        v.sort();
        v.dedup_by(|a, b| a.0 == b.0);
        v
    }

    fn nibbled(l: &[(B256, Vec<u8>)]) -> Vec<(Nibbles, Vec<u8>)> {
        l.iter()
            .map(|(k, v)| (Nibbles::unpack(k), v.clone()))
            .collect()
    }

    #[test]
    fn rows_and_root_are_those_of_the_inserted_trie() {
        let prefix = [&[1u8][..], &[0x42; 32]].concat();
        for shape in 0..3u8 {
            for n in [0usize, 1, 2, 3, 17, 300, 5_000] {
                let l = leaves(
                    n,
                    u64::from(shape) * 1000 + u64::try_from(n).unwrap_or(0),
                    shape,
                );
                let (want_root, want) = reference(&prefix, &l);
                let mut got = Vec::new();
                let r = subtrie_rows(&prefix, &Nibbles::default(), &nibbled(&l), &mut got);
                assert_eq!(root_of(r.as_ref()), want_root, "shape {shape} n {n}");
                assert_eq!(got, want, "shape {shape} n {n}: rows differ");
            }
        }
    }

    /// A trie built in 16 parts (one per first nibble) and joined is the same rows and root, and
    /// the join refuses a trie whose root is not a branch.
    #[test]
    fn parts_by_first_nibble_join_to_the_whole() {
        let prefix = [0u8];
        for (shape, n) in [(0u8, 4_000usize), (2, 50)] {
            let l = leaves(n, 99, shape);
            let (want_root, want) = reference(&prefix, &l);
            let all = nibbled(&l);
            let mut got = Vec::new();
            let mut refs: [Option<RlpNode>; 16] = Default::default();
            for (nib, r) in refs.iter_mut().enumerate() {
                let at = Nibbles::from_nibbles([u8::try_from(nib).unwrap_or(0)]);
                let part: Vec<_> = all
                    .iter()
                    .filter(|(k, _)| k.starts_with(&at))
                    .cloned()
                    .collect();
                *r = subtrie_rows(&prefix, &at, &part, &mut got);
            }
            let root = branch_rows(&prefix, &Nibbles::default(), &refs, &mut got);
            assert_eq!(root_of(root.as_ref()), want_root, "shape {shape}");
            got.sort();
            assert_eq!(got, want, "shape {shape}");
        }
        for (shape, n) in [(0u8, 3_000usize), (2, 40), (0, 1), (0, 0)] {
            let l = leaves(n, 7, shape);
            let (want_root, want) = reference(&prefix, &l);
            let (root, rows) = trie_rows_parallel(&prefix, &nibbled(&l));
            assert_eq!(
                (root, rows),
                (want_root, want),
                "parallel shape {shape} n {n}"
            );
        }
        let one: [Option<RlpNode>; 16] =
            std::array::from_fn(|i| (i == 3).then(|| RlpNode::from_rlp(&[0x80])));
        assert!(branch_rows(&prefix, &Nibbles::default(), &one, &mut Vec::new()).is_none());
    }
}
