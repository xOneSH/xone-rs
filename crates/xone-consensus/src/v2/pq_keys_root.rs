//! Per-epoch active-key Merkle root (`PQKeysRoot`) for the standalone Option A1 `PQRegistry`
//! (`spec/consensus/pq-v05-params.md` Section 4, U5; XDPoS PQ Consensus v0.5).
//!
//! Domain-separated Keccak-256 tree of fixed depth 7 (128 leaves):
//! * leaf: `keccak256(0x00 || address(candidate) || uint16(schemeId) || keccak256(activePk))`;
//! * internal node: `keccak256(0x01 || left || right)`;
//! * padding leaf: `keccak256(0x00 || bytes32(0))`.
//!
//! Candidates are sorted strictly ascending by address and deduplicated; at most 128 entries.
//! [`epoch_commit_writes`] returns the deterministic slot-7 / slot-8 writes of a Stage-3 epoch
//! switch. Nothing here activates on any live network without a fork-block decision by the owner.
//!
//! Side-channel note: every input (candidate addresses, scheme ids, public keys, proofs, roots) is
//! public on-chain data; no secret key material is handled, so no constant-time requirement applies
//! to this module. Off-chain signers of the committed keys must still use constant-time ML-DSA /
//! XMSS implementations.

use alloy_primitives::{keccak256, Address, B256, U256};

use crate::v2::pq_registry_a1::{
    mapping_u64_slot, read_latest_committed_epoch, read_pq_keys_root, SLOT_LATEST_COMMITTED_EPOCH,
    SLOT_PQ_KEYS_ROOT,
};

/// Fixed tree depth: 2^7 = 128 leaves.
pub const PQ_KEYS_ROOT_DEPTH: usize = 7;
/// Fixed leaf capacity (covers the 108-masternode cap).
pub const PQ_KEYS_ROOT_LEAVES: usize = 1 << PQ_KEYS_ROOT_DEPTH;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// One active masternode PQ key committed in the epoch tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveKeyLeaf {
    pub candidate: Address,
    pub scheme_id: u16,
    pub active_pk: Vec<u8>,
}

/// Merkle inclusion proof: sibling hashes from the leaf level up to (not including) the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof {
    pub index: usize,
    pub siblings: [B256; PQ_KEYS_ROOT_DEPTH],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PqKeysRootError {
    #[error("more than 128 active keys")]
    TooManyLeaves,
    #[error("duplicate candidate address")]
    DuplicateCandidate,
    #[error("candidate has no scheme or empty public key")]
    EmptyKey,
    #[error("candidate not in the active key set")]
    NotFound,
    #[error("epoch is not after the latest committed epoch")]
    NonMonotonicEpoch,
    #[error("zero root cannot be committed")]
    ZeroRoot,
}

/// Domain-separated leaf hash of one active key.
pub fn leaf_hash(leaf: &ActiveKeyLeaf) -> B256 {
    let pk_hash = keccak256(&leaf.active_pk);
    let mut buf = [0u8; 1 + 20 + 2 + 32];
    buf[0] = LEAF_PREFIX;
    buf[1..21].copy_from_slice(leaf.candidate.as_slice());
    buf[21..23].copy_from_slice(&leaf.scheme_id.to_be_bytes());
    buf[23..].copy_from_slice(pk_hash.as_slice());
    keccak256(buf)
}

/// Padding leaf `keccak256(0x00 || bytes32(0))`.
pub fn empty_leaf() -> B256 {
    let mut buf = [0u8; 33];
    buf[0] = LEAF_PREFIX;
    keccak256(buf)
}

/// Domain-separated internal node `keccak256(0x01 || left || right)`.
pub fn node_hash(left: B256, right: B256) -> B256 {
    let mut buf = [0u8; 65];
    buf[0] = NODE_PREFIX;
    buf[1..33].copy_from_slice(left.as_slice());
    buf[33..].copy_from_slice(right.as_slice());
    keccak256(buf)
}

/// Canonical leaf vector: validated, sorted strictly ascending by candidate, padded to 128.
/// Input order does not matter; duplicates and invalid entries fail closed.
pub fn canonical_leaves(entries: &[ActiveKeyLeaf]) -> Result<Vec<B256>, PqKeysRootError> {
    if entries.len() > PQ_KEYS_ROOT_LEAVES {
        return Err(PqKeysRootError::TooManyLeaves);
    }
    let mut sorted: Vec<&ActiveKeyLeaf> = entries.iter().collect();
    sorted.sort_by_key(|e| e.candidate);
    if sorted.windows(2).any(|w| w[0].candidate == w[1].candidate) {
        return Err(PqKeysRootError::DuplicateCandidate);
    }
    if sorted
        .iter()
        .any(|e| e.scheme_id == 0 || e.active_pk.is_empty())
    {
        return Err(PqKeysRootError::EmptyKey);
    }
    let mut leaves: Vec<B256> = sorted.iter().map(|e| leaf_hash(e)).collect();
    leaves.resize(PQ_KEYS_ROOT_LEAVES, empty_leaf());
    Ok(leaves)
}

fn levels(mut level: Vec<B256>) -> Vec<Vec<B256>> {
    let mut all = Vec::with_capacity(PQ_KEYS_ROOT_DEPTH + 1);
    all.push(level.clone());
    for _ in 0..PQ_KEYS_ROOT_DEPTH {
        level = level
            .chunks(2)
            .map(|p| node_hash(p[0], p.get(1).copied().unwrap_or(p[0])))
            .collect();
        all.push(level.clone());
    }
    all
}

fn root_of(all: &[Vec<B256>]) -> B256 {
    all.last()
        .and_then(|top| top.first().copied())
        .unwrap_or_else(empty_leaf)
}

/// Deterministic `PQKeysRoot` of the active key set (empty set gives the all-padding root).
pub fn pq_keys_root(entries: &[ActiveKeyLeaf]) -> Result<B256, PqKeysRootError> {
    Ok(root_of(&levels(canonical_leaves(entries)?)))
}

/// Root and inclusion proof for `candidate`.
pub fn prove_inclusion(
    entries: &[ActiveKeyLeaf],
    candidate: Address,
) -> Result<(B256, InclusionProof), PqKeysRootError> {
    let leaves = canonical_leaves(entries)?;
    let mut sorted: Vec<Address> = entries.iter().map(|e| e.candidate).collect();
    sorted.sort_unstable();
    let index = sorted
        .iter()
        .position(|&c| c == candidate)
        .ok_or(PqKeysRootError::NotFound)?;
    let all = levels(leaves);
    let mut siblings = [B256::ZERO; PQ_KEYS_ROOT_DEPTH];
    let mut i = index;
    for (d, sib) in siblings.iter_mut().enumerate() {
        *sib = all[d][i ^ 1];
        i >>= 1;
    }
    Ok((root_of(&all), InclusionProof { index, siblings }))
}

/// Recompute the root from `leaf` and `proof` and compare with `root`.
pub fn verify_inclusion(root: B256, leaf: &ActiveKeyLeaf, proof: &InclusionProof) -> bool {
    if proof.index >= PQ_KEYS_ROOT_LEAVES || leaf.scheme_id == 0 || leaf.active_pk.is_empty() {
        return false;
    }
    let mut h = leaf_hash(leaf);
    let mut i = proof.index;
    for sib in &proof.siblings {
        h = if i & 1 == 0 {
            node_hash(h, *sib)
        } else {
            node_hash(*sib, h)
        };
        i >>= 1;
    }
    h == root
}

/// One deterministic storage write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageWrite {
    pub slot: B256,
    pub value: U256,
}

/// Deterministic epoch-switch writes: slot 7 `pqKeysRoot[epoch] = root` and slot 8
/// `latestCommittedEpoch = epoch`. Rejects a non-increasing epoch (slot 8 is monotonic) and a
/// zero root (the reader treats zero as "not committed").
pub fn epoch_commit_writes(
    epoch: u64,
    root: B256,
    latest_committed_epoch: u64,
) -> Result<[StorageWrite; 2], PqKeysRootError> {
    if root.is_zero() {
        return Err(PqKeysRootError::ZeroRoot);
    }
    if epoch <= latest_committed_epoch {
        return Err(PqKeysRootError::NonMonotonicEpoch);
    }
    Ok([
        StorageWrite {
            slot: mapping_u64_slot(epoch, SLOT_PQ_KEYS_ROOT),
            value: U256::from_be_bytes(root.0),
        },
        StorageWrite {
            slot: B256::from(U256::from(SLOT_LATEST_COMMITTED_EPOCH)),
            value: U256::from(epoch),
        },
    ])
}

/// Plan the epoch-switch commit by reading slot 8 through `sload`.
pub fn plan_epoch_commit(
    epoch: u64,
    entries: &[ActiveKeyLeaf],
    sload: impl Fn(B256) -> U256,
) -> Result<[StorageWrite; 2], PqKeysRootError> {
    let root = pq_keys_root(entries)?;
    epoch_commit_writes(epoch, root, read_latest_committed_epoch(sload))
}

/// True when slot 7 holds exactly `root` for `epoch` and slot 8 is at least `epoch`.
pub fn committed_root_matches(epoch: u64, root: B256, sload: impl Fn(B256) -> U256) -> bool {
    read_pq_keys_root(epoch, &sload) == Some(root) && read_latest_committed_epoch(&sload) >= epoch
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn entry(b: u8, scheme: u16) -> ActiveKeyLeaf {
        ActiveKeyLeaf {
            candidate: Address::repeat_byte(b),
            scheme_id: scheme,
            active_pk: vec![b; 40],
        }
    }

    fn set(n: usize) -> Vec<ActiveKeyLeaf> {
        (0..n)
            .map(|i| entry(u8::try_from(i + 1).unwrap(), 0x0006))
            .collect()
    }

    #[test]
    fn domain_prefixes_and_empty_root_are_pinned() {
        let e = empty_leaf();
        let mut buf = vec![0x00u8];
        buf.extend_from_slice(&[0u8; 32]);
        assert_eq!(e, keccak256(buf));
        let l = entry(1, 0x0002);
        let mut lb = vec![0x00u8];
        lb.extend_from_slice(l.candidate.as_slice());
        lb.extend_from_slice(&0x0002u16.to_be_bytes());
        lb.extend_from_slice(keccak256(&l.active_pk).as_slice());
        assert_eq!(leaf_hash(&l), keccak256(lb));
        assert_ne!(leaf_hash(&l), e);
        let empty_root = pq_keys_root(&[]).unwrap();
        let mut h = e;
        for _ in 0..PQ_KEYS_ROOT_DEPTH {
            h = node_hash(h, h);
        }
        assert_eq!(empty_root, h);
    }

    #[test]
    fn roots_are_deterministic_and_order_independent() {
        for n in [1usize, 2, 3, 108, 128] {
            let s = set(n);
            let mut rev = s.clone();
            rev.reverse();
            let mut rot = s.clone();
            rot.rotate_left(n / 2 + 1);
            let r = pq_keys_root(&s).unwrap();
            assert_eq!(r, pq_keys_root(&rev).unwrap(), "n={n}");
            assert_eq!(r, pq_keys_root(&rot).unwrap(), "n={n}");
            assert_ne!(r, pq_keys_root(&[]).unwrap());
        }
        assert_ne!(
            pq_keys_root(&set(108)).unwrap(),
            pq_keys_root(&set(107)).unwrap()
        );
    }

    #[test]
    fn invalid_sets_fail_closed() {
        assert_eq!(pq_keys_root(&set(129)), Err(PqKeysRootError::TooManyLeaves));
        let mut dup = set(3);
        dup.push(dup[1].clone());
        assert_eq!(pq_keys_root(&dup), Err(PqKeysRootError::DuplicateCandidate));
        let mut bad = set(2);
        bad[0].scheme_id = 0;
        assert_eq!(pq_keys_root(&bad), Err(PqKeysRootError::EmptyKey));
        let mut empty_pk = set(2);
        empty_pk[1].active_pk.clear();
        assert_eq!(pq_keys_root(&empty_pk), Err(PqKeysRootError::EmptyKey));
    }

    #[test]
    fn inclusion_proofs_verify_for_every_member() {
        for n in [1usize, 108, 128] {
            let s = set(n);
            for e in &s {
                let (root, proof) = prove_inclusion(&s, e.candidate).unwrap();
                assert_eq!(root, pq_keys_root(&s).unwrap());
                assert!(verify_inclusion(root, e, &proof), "n={n}");
            }
        }
        assert_eq!(
            prove_inclusion(&set(3), Address::repeat_byte(0xee)),
            Err(PqKeysRootError::NotFound)
        );
    }

    #[test]
    fn tampered_proofs_are_rejected() {
        let s = set(108);
        let e = &s[50];
        let (root, proof) = prove_inclusion(&s, e.candidate).unwrap();
        let mut other = e.clone();
        other.active_pk[0] ^= 1;
        assert!(!verify_inclusion(root, &other, &proof));
        let mut other = e.clone();
        other.scheme_id = 0x0002;
        assert!(!verify_inclusion(root, &other, &proof));
        let mut other = e.clone();
        other.candidate = Address::repeat_byte(0xab);
        assert!(!verify_inclusion(root, &other, &proof));
        let mut p = proof.clone();
        p.siblings[3] = B256::repeat_byte(0x77);
        assert!(!verify_inclusion(root, e, &p));
        let mut p = proof.clone();
        p.index ^= 1;
        assert!(!verify_inclusion(root, e, &p));
        let mut p = proof.clone();
        p.index = 128;
        assert!(!verify_inclusion(root, e, &p));
        let mut p = proof.clone();
        p.siblings.swap(0, 1);
        assert!(!verify_inclusion(root, e, &p));
        assert!(!verify_inclusion(
            pq_keys_root(&set(107)).unwrap(),
            e,
            &proof
        ));
        let mut rotated = s.clone();
        rotated.remove(50);
        let new_root = pq_keys_root(&rotated).unwrap();
        assert!(!verify_inclusion(new_root, e, &proof));
    }

    #[test]
    fn epoch_commit_round_trips_slots_7_and_8() {
        let mut store: HashMap<B256, U256> = HashMap::new();
        let get = |st: &HashMap<B256, U256>| {
            let m = st.clone();
            move |s: B256| m.get(&s).copied().unwrap_or(U256::ZERO)
        };
        for (epoch, n) in [(1u64, 108usize), (2, 107), (9, 3)] {
            let s = set(n);
            let writes = plan_epoch_commit(epoch, &s, get(&store)).unwrap();
            for w in writes {
                store.insert(w.slot, w.value);
            }
            let root = pq_keys_root(&s).unwrap();
            assert_eq!(read_pq_keys_root(epoch, get(&store)), Some(root));
            assert_eq!(read_latest_committed_epoch(get(&store)), epoch);
            assert!(committed_root_matches(epoch, root, get(&store)));
            let (r, proof) = prove_inclusion(&s, s[0].candidate).unwrap();
            assert_eq!(read_pq_keys_root(epoch, get(&store)), Some(r));
            assert!(verify_inclusion(r, &s[0], &proof));
        }
        assert_eq!(
            read_pq_keys_root(1, get(&store)),
            Some(pq_keys_root(&set(108)).unwrap())
        );
        assert_eq!(
            plan_epoch_commit(9, &set(3), get(&store)),
            Err(PqKeysRootError::NonMonotonicEpoch)
        );
        assert_eq!(
            plan_epoch_commit(4, &set(3), get(&store)),
            Err(PqKeysRootError::NonMonotonicEpoch)
        );
        assert_eq!(
            epoch_commit_writes(10, B256::ZERO, 9),
            Err(PqKeysRootError::ZeroRoot)
        );
    }
}
