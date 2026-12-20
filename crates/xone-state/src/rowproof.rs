//! `eth_getProof` from the path-keyed trie node rows of `--state.disk` ([`crate::mpt`]): the
//! nodes on the path of one key are read by position, without loading the state. The memory
//! state proves from the whole table instead ([`crate::trie::account_and_storage_proofs`]),
//! which a node on disk state cannot do (it holds no rows in memory).
//!
//! The proof is the one [`crate::trie::prove_hashed`] gives: every node on the path, root first,
//! including a node below 32 bytes that lives inside its parent.

use alloy_primitives::{keccak256, Bytes, B256};
use alloy_rlp::Header;
use alloy_trie::EMPTY_ROOT_HASH;

/// A row is missing or does not hash to its parent's reference.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RowProofError {
    #[error("trie row at depth {0} is missing")]
    Missing(usize),
    #[error("trie row at depth {0} does not hash to its parent's reference")]
    Hash(usize),
    #[error("trie node at depth {0} does not decode")]
    Decode(usize),
}

/// The proof of `key` in the trie of `root` whose rows `row(nibbles)` answers, and the leaf
/// value when the key is in the trie (`None`: the proof is an exclusion proof).
pub fn prove_from_rows(
    root: B256,
    key: B256,
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<(Vec<Bytes>, Option<Vec<u8>>), RowProofError> {
    if root == EMPTY_ROOT_HASH {
        return Ok((Vec::new(), None));
    }
    let nibs: Vec<u8> = key.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect();
    let mut proof = Vec::new();
    let mut pos = 0usize;
    let mut node = row(&[]).ok_or(RowProofError::Missing(0))?;
    if keccak256(&node) != root {
        return Err(RowProofError::Hash(0));
    }
    loop {
        proof.push(Bytes::from(node.clone()));
        let items = list_items(&node).ok_or(RowProofError::Decode(pos))?;
        let child = match items.len() {
            17 => {
                let Some(&n) = nibs.get(pos) else {
                    return Ok((proof, None));
                };
                pos += 1;
                items.get(usize::from(n)).copied()
            }
            2 => {
                let (path, leaf) = compact(string(items[0]).ok_or(RowProofError::Decode(pos))?)
                    .ok_or(RowProofError::Decode(pos))?;
                let end = pos + path.len();
                if nibs.get(pos..end) != Some(path.as_slice()) {
                    return Ok((proof, None));
                }
                if leaf {
                    let value = string(items[1]).ok_or(RowProofError::Decode(pos))?;
                    return Ok((proof, (end == nibs.len()).then(|| value.to_vec())));
                }
                pos = end;
                Some(items[1])
            }
            _ => return Err(RowProofError::Decode(pos)),
        };
        let Some(child) = child else {
            return Ok((proof, None));
        };
        node = match child.first() {
            // an empty child: the key is not in the trie
            Some(0x80) | None => return Ok((proof, None)),
            // a node below 32 bytes, inside its parent
            Some(b) if *b >= 0xc0 => child.to_vec(),
            _ => {
                let h = string(child)
                    .filter(|h| h.len() == 32)
                    .ok_or(RowProofError::Decode(pos))?;
                let n = row(&nibs[..pos]).ok_or(RowProofError::Missing(pos))?;
                if keccak256(&n).as_slice() != h {
                    return Err(RowProofError::Hash(pos));
                }
                n
            }
        };
    }
}

/// [`crate::trie::neighbours`] over rows: the keys of the leaves nearest to `key` below and above
/// it that `skip` does not name, in the trie of `root` whose rows `row(nibbles)` answers. The walk
/// leaves out each subtree whose keys are all on the wrong side, so it reads the rows along
/// `key`'s path and one path down each side, plus the subtrees of skipped leaves.
pub fn neighbours_from_rows(
    root: B256,
    key: B256,
    skip: &dyn Fn(&B256) -> bool,
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<B256>, RowProofError> {
    if root == EMPTY_ROOT_HASH {
        return Ok(Vec::new());
    }
    let node = row(&[]).ok_or(RowProofError::Missing(0))?;
    if keccak256(&node) != root {
        return Err(RowProofError::Hash(0));
    }
    let nibs: Vec<u8> = key.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect();
    let mut out = Vec::new();
    for up in [false, true] {
        let w = Walk {
            key: &nibs,
            up,
            skip,
            row,
        };
        out.extend(w.nearest(&node, &mut Vec::new())?);
    }
    Ok(out)
}

struct Walk<'a> {
    key: &'a [u8],
    up: bool,
    skip: &'a dyn Fn(&B256) -> bool,
    row: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>,
}

impl Walk<'_> {
    /// Every key under `path` is on the side away from the one searched (or equal to `key`).
    fn wrong_side(&self, path: &[u8]) -> bool {
        let Some(pre) = self.key.get(..path.len()) else {
            return true;
        };
        match path.cmp(pre) {
            std::cmp::Ordering::Less => self.up,
            std::cmp::Ordering::Greater => !self.up,
            std::cmp::Ordering::Equal => path.len() == self.key.len(),
        }
    }

    /// The body of the child reference `child` at `path`; `None` for an empty child.
    fn child(&self, child: &[u8], path: &[u8]) -> Result<Option<Vec<u8>>, RowProofError> {
        match child.first() {
            Some(0x80) | None => Ok(None),
            Some(b) if *b >= 0xc0 => Ok(Some(child.to_vec())),
            _ => {
                let d = path.len();
                let h = string(child)
                    .filter(|h| h.len() == 32)
                    .ok_or(RowProofError::Decode(d))?;
                let n = (self.row)(path).ok_or(RowProofError::Missing(d))?;
                if keccak256(&n).as_slice() != h {
                    return Err(RowProofError::Hash(d));
                }
                Ok(Some(n))
            }
        }
    }

    /// The first leaf under `node` at `path`, in the search direction, beyond `key` and not skipped.
    fn nearest(&self, node: &[u8], path: &mut Vec<u8>) -> Result<Option<B256>, RowProofError> {
        let d = path.len();
        let items = list_items(node).ok_or(RowProofError::Decode(d))?;
        match items.len() {
            17 => {
                for i in 0..16u8 {
                    let n = if self.up { i } else { 15 - i };
                    path.push(n);
                    let found = if self.wrong_side(path) {
                        None
                    } else if let Some(c) = self.child(items[usize::from(n)], path)? {
                        self.nearest(&c, path)?
                    } else {
                        None
                    };
                    path.pop();
                    if found.is_some() {
                        return Ok(found);
                    }
                }
                Ok(None)
            }
            2 => {
                let (p, leaf) = compact(string(items[0]).ok_or(RowProofError::Decode(d))?)
                    .ok_or(RowProofError::Decode(d))?;
                path.extend_from_slice(&p);
                let found = if path.len() > 64 || (leaf && path.len() != 64) {
                    Err(RowProofError::Decode(d))
                } else if self.wrong_side(path) {
                    Ok(None)
                } else if leaf {
                    let k = B256::from_slice(
                        &path
                            .chunks(2)
                            .map(|c| c[0] << 4 | c[1])
                            .collect::<Vec<u8>>(),
                    );
                    Ok((!(self.skip)(&k)).then_some(k))
                } else {
                    match self.child(items[1], path)? {
                        Some(c) => self.nearest(&c, path),
                        None => Ok(None),
                    }
                };
                path.truncate(d);
                found
            }
            _ => Err(RowProofError::Decode(d)),
        }
    }
}

/// The raw items (each with its own RLP header) of the list `rlp`.
fn list_items(rlp: &[u8]) -> Option<Vec<&[u8]>> {
    let mut b = rlp;
    let h = Header::decode(&mut b).ok()?;
    if !h.list || h.payload_length != b.len() {
        return None;
    }
    let mut out = Vec::with_capacity(17);
    while !b.is_empty() {
        let mut probe = b;
        let ih = Header::decode(&mut probe).ok()?;
        let len = (b.len() - probe.len()).checked_add(ih.payload_length)?;
        let (item, rest) = b.split_at_checked(len)?;
        out.push(item);
        b = rest;
    }
    Some(out)
}

/// The payload of the RLP string `item`.
fn string(item: &[u8]) -> Option<&[u8]> {
    let mut b = item;
    let h = Header::decode(&mut b).ok()?;
    (!h.list && h.payload_length == b.len()).then_some(b)
}

/// Hex-prefix (compact) path: its nibbles and whether it is a leaf.
fn compact(path: &[u8]) -> Option<(Vec<u8>, bool)> {
    let (&first, rest) = path.split_first()?;
    let flag = first >> 4;
    let leaf = flag & 2 != 0;
    let mut out = Vec::with_capacity(rest.len() * 2 + 1);
    if flag & 1 != 0 {
        out.push(first & 0x0f);
    }
    out.extend(rest.iter().flat_map(|b| [b >> 4, b & 0x0f]));
    Some((out, leaf))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_trie::{proof::ProofRetainer, HashBuilder, Nibbles};
    use std::collections::{BTreeMap, HashMap};

    /// Rows as `--state.disk` keeps them: every node of 32 bytes or more by position, and the
    /// root. Built from a retainer of every key, which keeps every node of the trie.
    fn rows_of(leaves: &BTreeMap<B256, Vec<u8>>) -> (B256, HashMap<Vec<u8>, Vec<u8>>) {
        let keys: Vec<Nibbles> = leaves.keys().map(Nibbles::unpack).collect();
        let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::new(keys));
        for (k, v) in leaves {
            hb.add_leaf(Nibbles::unpack(k), v);
        }
        let root = hb.root();
        let rows = hb
            .take_proof_nodes()
            .into_inner()
            .into_iter()
            .filter(|(p, n)| n.len() >= 32 || p.is_empty())
            .map(|(p, n)| (p.to_vec(), n.to_vec()))
            .collect();
        (root, rows)
    }

    #[test]
    fn row_proofs_equal_the_table_proofs_for_present_and_absent_keys() {
        let mut leaves = BTreeMap::new();
        for i in 0u64..300 {
            // short values give nodes below 32 bytes inside their parents
            let v = if i % 3 == 0 { vec![1u8] } else { vec![7u8; 40] };
            leaves.insert(keccak256(i.to_be_bytes()), alloy_rlp::encode(v.as_slice()));
        }
        let (root, rows) = rows_of(&leaves);
        let row = |p: &[u8]| rows.get(p).cloned();
        for i in 0u64..320 {
            let k = keccak256(i.to_be_bytes());
            let (want_root, want) = crate::trie::prove_hashed(&leaves, k);
            assert_eq!(want_root, root);
            let (got, value) = prove_from_rows(root, k, &row).unwrap();
            assert_eq!(got, want, "key {i}");
            assert_eq!(value.as_ref(), leaves.get(&k), "key {i}");
        }
    }

    #[test]
    fn a_missing_or_wrong_row_is_an_error_and_the_empty_trie_proves_nothing() {
        let leaves: BTreeMap<B256, Vec<u8>> = (0u64..50)
            .map(|i| (keccak256(i.to_be_bytes()), vec![0x82, 1, 2]))
            .collect();
        let (root, mut rows) = rows_of(&leaves);
        let k = keccak256(7u64.to_be_bytes());
        let deep = rows
            .keys()
            .filter(|p| !p.is_empty())
            .max_by_key(|p| p.len())
            .cloned();
        assert_eq!(
            prove_from_rows(B256::repeat_byte(1), k, &|p| rows.get(p).cloned()),
            Err(RowProofError::Hash(0))
        );
        if let Some(d) = deep {
            rows.remove(&d);
            let all: Vec<_> = (0u64..50)
                .map(|i| {
                    prove_from_rows(root, keccak256(i.to_be_bytes()), &|p| rows.get(p).cloned())
                })
                .collect();
            assert!(all
                .iter()
                .any(|r| matches!(r, Err(RowProofError::Missing(_)))));
        }
        assert_eq!(
            prove_from_rows(EMPTY_ROOT_HASH, k, &|_| None),
            Ok((Vec::new(), None))
        );
    }

    /// The walk over rows finds the keys [`crate::trie::neighbours`] finds over the sorted leaves,
    /// with skipped keys passed over (a run of 40 adjacent keys skipped as one deletion).
    #[test]
    fn neighbours_from_rows_match_the_sorted_leaves() {
        let leaves: BTreeMap<B256, Vec<u8>> = (0u64..300)
            .map(|i| {
                let v = if i % 3 == 0 { vec![1u8] } else { vec![7u8; 40] };
                (keccak256(i.to_be_bytes()), alloy_rlp::encode(v.as_slice()))
            })
            .collect();
        let (root, rows) = rows_of(&leaves);
        let row = |p: &[u8]| rows.get(p).cloned();
        let keys: Vec<B256> = leaves.keys().copied().collect();
        let mut sets: Vec<std::collections::BTreeSet<B256>> = (0u64..320)
            .map(|i| [keccak256(i.to_be_bytes())].into())
            .collect();
        sets.push(keys[100..140].iter().copied().collect());
        sets.push(keys[..5].iter().chain(&keys[295..]).copied().collect());
        for gone in sets {
            let want = crate::trie::neighbours(&leaves, &gone);
            let mut got = std::collections::BTreeSet::new();
            for k in &gone {
                got.extend(neighbours_from_rows(root, *k, &|x| gone.contains(x), &row).unwrap());
            }
            assert_eq!(got.into_iter().collect::<Vec<_>>(), want);
        }
    }

    proptest::proptest! {
        /// For a generated trie and a generated set of written keys (deleted leaves and
        /// keys the trie does not hold), the walk over rows finds the nearest kept leaf below and
        /// above each written key, as [`crate::trie::neighbours`] does over the sorted leaves.
        #[test]
        fn generated_neighbours_from_rows_match_the_sorted_leaves(
            seed in proptest::prelude::any::<u64>(),
            long in proptest::collection::vec(proptest::prelude::any::<bool>(), 1..120),
            gone_ix in proptest::collection::vec(proptest::prelude::any::<proptest::sample::Index>(), 1..12),
            absent in proptest::collection::vec(proptest::prelude::any::<u64>(), 0..4),
        ) {
            let key = |i: u64| keccak256([seed.to_be_bytes(), i.to_be_bytes()].concat());
            let leaves: BTreeMap<B256, Vec<u8>> = long
                .iter()
                .zip(0u64..)
                .map(|(l, i)| {
                    let v = if *l { vec![7u8; 40] } else { vec![1u8] };
                    (key(i), alloy_rlp::encode(v.as_slice()))
                })
                .collect();
            let (root, rows) = rows_of(&leaves);
            let row = |p: &[u8]| rows.get(p).cloned();
            let keys: Vec<B256> = leaves.keys().copied().collect();
            let gone: std::collections::BTreeSet<B256> = gone_ix
                .iter()
                .map(|ix| keys[ix.index(keys.len())])
                .chain(absent.iter().map(|a| keccak256(a.to_be_bytes())))
                .collect();
            let want = crate::trie::neighbours(&leaves, &gone);
            let mut got = std::collections::BTreeSet::new();
            for k in &gone {
                got.extend(neighbours_from_rows(root, *k, &|x| gone.contains(x), &row).unwrap());
            }
            proptest::prop_assert_eq!(got.into_iter().collect::<Vec<_>>(), want);
        }
    }
}
