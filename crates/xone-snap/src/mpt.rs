//! Merkle-Patricia helpers over alloy-trie: a trie that keeps every node by path (for proofs and
//! `GetTrieNodes`), the hex-prefix path of `GetTrieNodes`, and a walk that finds the nodes a trie
//! still lacks. All keys are 32-byte hashes (64 nibbles), as in the account and storage tries.
//!
//! ponytail: [`Trie::build`] hashes the whole leaf set and keeps every node in memory. That is the
//! server's whole-table model, the same as `xone_state::trie::flat_root`. An incremental trie over
//! the MDBX flat tables replaces it together with the one in `xone-state`.

use alloy_primitives::{Bytes, B256};
use alloy_rlp::Decodable;
use alloy_trie::{
    nodes::{RlpNode, TrieNode},
    proof::ProofRetainer,
    HashBuilder, Nibbles, EMPTY_ROOT_HASH,
};
use std::{cmp::Ordering, collections::BTreeMap, collections::HashMap};

pub const KEY_NIBBLES: usize = 64;

/// A trie with every node kept at its path.
#[derive(Debug, Clone, Default)]
pub struct Trie {
    pub root: B256,
    nodes: BTreeMap<Nibbles, Bytes>,
}

impl Trie {
    /// The trie of `leaves` (hashed key to leaf value).
    pub fn build(leaves: &BTreeMap<B256, Vec<u8>>) -> Self {
        if leaves.is_empty() {
            return Self {
                root: EMPTY_ROOT_HASH,
                nodes: BTreeMap::new(),
            };
        }
        // every node is on the path of some leaf, so every node is retained
        let retainer = ProofRetainer::new(leaves.keys().map(Nibbles::unpack).collect());
        let mut hb = HashBuilder::default().with_proof_retainer(retainer);
        for (k, v) in leaves {
            hb.add_leaf(Nibbles::unpack(k), v);
        }
        let root = hb.root();
        Self {
            root,
            nodes: hb.take_proof_nodes().into_inner().into_iter().collect(),
        }
    }

    /// The nodes on the path of `key`, root first, down to the node where the path ends or
    /// diverges (geth `Trie.Prove`, `trie/proof.go:37`). Works for an absent key too.
    pub fn prove(&self, key: B256) -> Vec<Bytes> {
        let full = Nibbles::unpack(key);
        (0..=KEY_NIBBLES)
            .filter_map(|n| self.nodes.get(&full.slice(..n)).cloned())
            .collect()
    }

    /// The node at `path` (geth `Trie.GetNode`, `trie/trie.go:286`).
    pub fn node(&self, path: &Nibbles) -> Option<&Bytes> {
        self.nodes.get(path)
    }

    /// Every node, by hash. Inline nodes (shorter than 32 bytes) are skipped: they are inside
    /// their parent.
    pub fn nodes_by_hash(&self) -> impl Iterator<Item = (B256, &Bytes)> {
        self.nodes
            .values()
            .filter(|n| n.len() >= 32)
            .map(|n| (alloy_primitives::keccak256(n), n))
    }
}

/// Lexicographic order of two nibble paths (a prefix sorts first).
pub fn cmp(a: &Nibbles, b: &Nibbles) -> Ordering {
    let n = a.len().min(b.len());
    for i in 0..n {
        let o = a.get_unchecked(i).cmp(&b.get_unchecked(i));
        if o != Ordering::Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

/// `a` against the first `a.len()` nibbles of `bound`.
pub fn cmp_prefix(a: &Nibbles, bound: &Nibbles) -> Ordering {
    cmp(a, &bound.slice(..a.len().min(bound.len())))
}

/// Hex-prefix ("compact") form of a node path, without the terminator flag
/// (geth `hexToCompact`, `trie/encoding.go:37`).
pub fn compact(path: &Nibbles) -> Bytes {
    let n = path.len();
    let mut out = Vec::with_capacity(n / 2 + 1);
    let mut i = 0;
    if n % 2 == 1 {
        out.push(0x10 | path.get_unchecked(0));
        i = 1;
    } else {
        out.push(0x00);
    }
    while i < n {
        out.push(path.get_unchecked(i) << 4 | path.get_unchecked(i + 1));
        i += 2;
    }
    out.into()
}

/// Inverse of [`compact`] (geth `compactToHex`, `trie/encoding.go:82`). `None` for a path that
/// carries the terminator flag, an odd-flag byte with a non-zero filler or more than 64 nibbles.
/// An empty input is the root, as in geth.
pub fn from_compact(c: &[u8]) -> Option<Nibbles> {
    let Some((&flag, rest)) = c.split_first() else {
        return Some(Nibbles::default());
    };
    if flag > 0x1f || (flag & 0x10 == 0 && flag != 0) || flag & 0x20 != 0 {
        return None;
    }
    let mut nibs = Vec::with_capacity(rest.len() * 2 + 1);
    if flag & 0x10 != 0 {
        nibs.push(flag & 0x0f);
    }
    for b in rest {
        nibs.push(b >> 4);
        nibs.push(b & 0x0f);
    }
    (nibs.len() <= KEY_NIBBLES).then(|| Nibbles::from_nibbles(nibs))
}

/// What a walk found: the nodes it could not resolve and the leaves it reached.
#[derive(Debug, Default)]
pub struct Walk {
    /// Node hash and the path of the node that is missing from `known`.
    pub missing: Vec<(Nibbles, B256)>,
    /// Leaves (full 32-byte key, value) under resolved nodes.
    pub leaves: Vec<(B256, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeError {
    #[error("node does not decode: {0}")]
    Rlp(#[from] alloy_rlp::Error),
    #[error("node at a depth or with a key that cannot occur in a trie of 32-byte keys")]
    Shape,
}

/// Walks the trie of `root` through `known` (hash to node RLP), depth first.
pub fn walk(root: B256, known: &HashMap<B256, Bytes>) -> Result<Walk, NodeError> {
    let mut w = Walk::default();
    if root != EMPTY_ROOT_HASH {
        visit(&RlpNode::word_rlp(&root), Nibbles::default(), known, &mut w)?;
    }
    Ok(w)
}

/// Advances a missing-node frontier: each hash now in `known` is expanded to its children;
/// hashes still absent stay on the frontier. Already-resolved subtrees are not walked again.
pub fn expand(
    missing: &[(Nibbles, B256)],
    known: &HashMap<B256, Bytes>,
) -> Result<Vec<(Nibbles, B256)>, NodeError> {
    let mut w = Walk::default();
    for (path, h) in missing {
        if *h == EMPTY_ROOT_HASH {
            continue;
        }
        visit(&RlpNode::word_rlp(h), *path, known, &mut w)?;
    }
    Ok(w.missing)
}

fn visit(
    r: &RlpNode,
    path: Nibbles,
    known: &HashMap<B256, Bytes>,
    w: &mut Walk,
) -> Result<(), NodeError> {
    let bytes: &[u8] = match r.as_hash() {
        Some(h) => match known.get(&h) {
            Some(b) => b,
            None => {
                w.missing.push((path, h));
                return Ok(());
            }
        },
        None => r.as_slice(), // inline node
    };
    match TrieNode::decode(&mut &bytes[..])? {
        TrieNode::EmptyRoot => {}
        TrieNode::Branch(b) => {
            if path.len() >= KEY_NIBBLES {
                return Err(NodeError::Shape);
            }
            let mut children = b.stack.iter();
            for i in 0..16u8 {
                if b.state_mask.is_bit_set(i) {
                    let Some(c) = children.next() else {
                        return Err(NodeError::Shape);
                    };
                    let mut p = path;
                    p.push(i);
                    visit(c, p, known, w)?;
                }
            }
        }
        TrieNode::Extension(e) => {
            let p = path.join(&e.key);
            if p.len() >= KEY_NIBBLES {
                return Err(NodeError::Shape);
            }
            visit(&e.child, p, known, w)?;
        }
        TrieNode::Leaf(l) => {
            let full = path.join(&l.key);
            if full.len() != KEY_NIBBLES {
                return Err(NodeError::Shape);
            }
            let mut key = [0u8; 32];
            full.pack_to(&mut key);
            w.leaves.push((B256::from(key), l.value));
        }
    }
    Ok(())
}

/// The lowest and the highest 32-byte key under the nibble path `under`.
pub fn key_range(under: &Nibbles) -> (B256, B256) {
    let (mut lo, mut hi) = ([0u8; KEY_NIBBLES], [0x0fu8; KEY_NIBBLES]);
    for i in 0..under.len().min(KEY_NIBBLES) {
        lo[i] = under.get_unchecked(i);
        hi[i] = lo[i];
    }
    let pack = |n: &[u8; KEY_NIBBLES]| {
        let mut k = [0u8; 32];
        Nibbles::from_nibbles(n).pack_to(&mut k);
        B256::from(k)
    };
    (pack(&lo), pack(&hi))
}

/// The root of the trie of `leaves` (sorted, every key under one path of `depth` nibbles) with the
/// keys cut to the nibbles after that path: the hash of the node at the path.
#[cfg(any(test, feature = "testkit"))]
pub fn suffix_root(depth: usize, leaves: impl Iterator<Item = (B256, Vec<u8>)>) -> B256 {
    let mut hb = HashBuilder::default();
    for (k, v) in leaves {
        hb.add_leaf(Nibbles::unpack(k).slice(depth..), &v);
    }
    hb.root()
}

/// [`suffix_root`], and the hashes of the nodes under it down to `levels` nibbles:
/// (path after `depth`, hash of the node at that path) for each hashed branch node and each hashed
/// leaf node at most `levels` nibbles below. A heal check of such a path takes its hash from here
/// instead of hashing its leaves again. An extension node and an inline node are not listed.
#[cfg(any(test, feature = "testkit"))]
pub fn suffix_root_below(
    depth: usize,
    levels: usize,
    leaves: impl Iterator<Item = (B256, Vec<u8>)>,
) -> (B256, Vec<(Nibbles, B256)>) {
    let k = suffix_root_kept(depth, levels, leaves);
    (k.root, k.below)
}

/// What [`suffix_root_kept`] computed for one path.
#[derive(Debug, Clone, Default)]
pub struct Kept {
    /// The hash of the node at the path ([`EMPTY_ROOT_HASH`] for no leaf).
    pub root: B256,
    /// The reference of the node at the path as its parent holds it (`None` for no leaf): the
    /// hash, or the node itself when its RLP is shorter than 32 bytes.
    pub node: Option<RlpNode>,
    /// See [`suffix_root_below`].
    pub below: Vec<(Nibbles, B256)>,
    /// The leaves hashed.
    pub rows: u64,
}

/// [`suffix_root_below`] with the reference of the node at the path and the count of leaves.
///
/// The position of a leaf node is one nibble below the longest common prefix of its key and its
/// neighbours' keys (the leaves are sorted): the branch there holds it. Its hash is kept when that
/// position is at most `levels` nibbles below the path and its RLP is 32 bytes or more.
pub fn suffix_root_kept(
    depth: usize,
    levels: usize,
    leaves: impl Iterator<Item = (B256, Vec<u8>)>,
) -> Kept {
    use alloy_trie::nodes::LeafNodeRef;
    let mut hb = HashBuilder::default().with_updates(true);
    let mut below = Vec::new();
    let mut it = leaves
        .map(|(k, v)| (Nibbles::unpack(k).slice(depth..), v))
        .peekable();
    let (mut prev, mut rows, mut buf) = (None::<Nibbles>, 0u64, Vec::new());
    while let Some((k, v)) = it.next() {
        rows += 1;
        let back = prev.as_ref().map(|p| p.common_prefix_length(&k));
        let ahead = it.peek().map(|(n, _)| n.common_prefix_length(&k));
        // a lone leaf is the node at the path itself, not one below it
        if back.is_some() || ahead.is_some() {
            let at = back.unwrap_or(0).max(ahead.unwrap_or(0)) + 1;
            if at <= levels && at <= k.len() {
                buf.clear();
                let r = LeafNodeRef::new(&k.slice(at..), &v).rlp(&mut buf);
                if let Some(h) = r.as_hash() {
                    below.push((k.slice(..at), h));
                }
            }
        }
        hb.add_leaf(k, &v);
        prev = Some(k);
    }
    let root = hb.root();
    let node = hb.stack.last().cloned();
    let (_, updates) = hb.split();
    for (path, node) in updates {
        if path.len() >= levels {
            continue;
        }
        let mut hashes = node.hashes.iter();
        for i in 0..16u8 {
            if node.hash_mask.is_bit_set(i) {
                let Some(h) = hashes.next() else { break };
                let mut p = path;
                p.push(i);
                below.push((p, *h));
            }
        }
    }
    Kept {
        root,
        node,
        below,
        rows,
    }
}

/// Incremental path-proof builder: add hashed leaves in key order, then take the proofs of `keys`.
pub struct LeafProver {
    hb: HashBuilder,
    empty: bool,
}

impl LeafProver {
    pub fn new(keys: &[B256]) -> Self {
        let retainer = ProofRetainer::new(keys.iter().map(Nibbles::unpack).collect());
        Self {
            hb: HashBuilder::default().with_proof_retainer(retainer),
            empty: true,
        }
    }

    pub fn from_paths(paths: Vec<Nibbles>) -> Self {
        Self {
            hb: HashBuilder::default().with_proof_retainer(ProofRetainer::new(paths)),
            empty: true,
        }
    }

    pub fn add(&mut self, key: B256, value: &[u8]) {
        self.empty = false;
        self.hb.add_leaf(Nibbles::unpack(key), value);
    }

    pub fn finish(mut self, keys: &[B256]) -> Vec<Bytes> {
        if self.empty {
            return Vec::new();
        }
        // Flush the root node into the retainer. Without this, Hive cannot
        // verify the range (`proof node (hash <state-root>) missing`).
        let _root = self.hb.root();
        let nodes: std::collections::BTreeMap<Nibbles, Bytes> = self
            .hb
            .take_proof_nodes()
            .into_inner()
            .into_iter()
            .collect();
        let mut out = Vec::new();
        for key in keys {
            let full = Nibbles::unpack(key);
            for n in 0..=KEY_NIBBLES {
                if let Some(p) = nodes.get(&full.slice(..n)) {
                    out.push(p.clone());
                }
            }
        }
        // unique, first-seen order
        let mut seen = std::collections::HashSet::new();
        out.into_iter().filter(|n| seen.insert(n.clone())).collect()
    }

    /// Nodes retained at exact `paths` (for GetTrieNodes).
    pub fn finish_paths(
        mut self,
        _paths: &[Nibbles],
    ) -> std::collections::BTreeMap<Nibbles, Bytes> {
        if self.empty {
            return std::collections::BTreeMap::new();
        }
        let _root = self.hb.root();
        self.hb
            .take_proof_nodes()
            .into_inner()
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The node at every path of a trie hashes to the suffix root of the leaves under that path.
    #[test]
    fn suffix_root_is_the_node_at_the_path() {
        let leaves: BTreeMap<B256, Vec<u8>> = (0..2_000u32)
            .map(|i| (alloy_primitives::keccak256(i.to_be_bytes()), vec![1; 40]))
            .collect();
        let t = Trie::build(&leaves);
        assert_eq!(suffix_root(0, leaves.clone().into_iter()), t.root);
        let mut checked = 0;
        for (path, node) in &t.nodes {
            let (lo, hi) = key_range(path);
            let under = leaves.range(lo..=hi).map(|(k, v)| (*k, v.clone()));
            assert_eq!(
                suffix_root(path.len(), under),
                alloy_primitives::keccak256(node),
                "{path:?}"
            );
            checked += 1;
        }
        assert!(checked > 2_000);
    }

    /// the branch hashes kept below a hashed path are the nodes at those paths, from the
    /// root and from a path inside the trie.
    #[test]
    fn branch_hashes_below_are_the_nodes_at_their_paths() {
        let leaves: BTreeMap<B256, Vec<u8>> = (0..5_000u32)
            .map(|i| (alloy_primitives::keccak256(i.to_be_bytes()), vec![2; 40]))
            .collect();
        let t = Trie::build(&leaves);
        let (root, below) = suffix_root_below(0, 4, leaves.clone().into_iter());
        assert_eq!(root, t.root);
        // 16 + 256 + 4096 branches of 5,000 leaves; the fourth level is mostly leaves
        assert!(below.len() > 16 + 256 + 1_000, "{}", below.len());
        for (path, h) in &below {
            assert!(path.len() <= 4);
            let node = t.nodes.get(path).expect("a node at the path");
            assert_eq!(alloy_primitives::keccak256(node), *h, "{path:?}");
        }
        let at = Nibbles::from_nibbles([0x0a, 0x03]);
        let (lo, hi) = key_range(&at);
        let under = || leaves.range(lo..=hi).map(|(k, v)| (*k, v.clone()));
        let (root, below) = suffix_root_below(2, 2, under());
        assert_eq!(root, suffix_root(2, under()));
        assert!(!below.is_empty());
        for (p, h) in &below {
            let full = at.join(p);
            let (lo, hi) = key_range(&full);
            let sub = leaves.range(lo..=hi).map(|(k, v)| (*k, v.clone()));
            assert_eq!(suffix_root(full.len(), sub), *h, "{full:?}");
        }
    }

    /// the leaf nodes kept below a path are the nodes at their paths, every leaf node at most
    /// `levels` below is kept, and the node reference is what a parent branch holds.
    #[test]
    fn leaf_hashes_below_are_the_nodes_at_their_paths() {
        // 300 leaves: at depth 3 (4,096 positions) most are alone, so most are leaf nodes there
        let leaves: BTreeMap<B256, Vec<u8>> = (0..300u32)
            .map(|i| (alloy_primitives::keccak256(i.to_be_bytes()), vec![3; 40]))
            .collect();
        let t = Trie::build(&leaves);
        let k = suffix_root_kept(0, 3, leaves.clone().into_iter());
        assert_eq!(k.root, t.root);
        assert_eq!(k.rows, 300);
        let kept: BTreeMap<Nibbles, B256> = k.below.iter().copied().collect();
        let mut leaf_nodes = 0;
        for (path, node) in &t.nodes {
            if path.is_empty() || path.len() > 3 || node.len() < 32 {
                continue;
            }
            // every hashed leaf node within 3 nibbles is kept (branches: the test above)
            if !matches!(TrieNode::decode(&mut &node[..]), Ok(TrieNode::Leaf(_))) {
                continue;
            }
            leaf_nodes += 1;
            assert_eq!(
                kept.get(path),
                Some(&alloy_primitives::keccak256(node)),
                "{path:?}"
            );
        }
        assert!(leaf_nodes > 100, "{leaf_nodes}");
        for (path, h) in &kept {
            let node = t.nodes.get(path).expect("a node at the path");
            assert_eq!(alloy_primitives::keccak256(node), *h, "{path:?}");
        }
        // one leaf: the node at the path is that leaf, none below it
        let one: Vec<_> = leaves.clone().into_iter().take(1).collect();
        let k1 = suffix_root_kept(0, 4, one.clone().into_iter());
        assert!(k1.below.is_empty());
        assert_eq!(k1.root, suffix_root(0, one.into_iter()));
        assert!(k1.node.is_some_and(|n| n.is_hash()));
        assert!(suffix_root_kept(0, 4, std::iter::empty()).node.is_none());
    }
}
