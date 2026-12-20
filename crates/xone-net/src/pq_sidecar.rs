//! Consensus sidecar (eth code 0xe5) wire format, bounded store, and 10-epoch retention
//! (`spec/consensus/pq-sidecar-e5.md`; XDPoS PQ Consensus v0.5 sections 5.3, 5.4 and 5.7).
//!
//! Devnet-only library behind the `pq-devnet` feature. No protocol version decodes or sends
//! 0xe5 yet (the PQ eth version is still open), so every existing version keeps refusing 0xe5 as
//! unknown. Nothing here activates on any live network without a fork-block decision by the owner.
//!
//! Side-channel note: frames and the store hold public signatures and public block identifiers
//! only; no secret key material is handled.

use std::collections::BTreeMap;

use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Decodable, Encodable, Header};

use crate::eth::codes::SIDECAR_RESERVED;

/// Eth message code of the consensus sidecar.
pub const SIDECAR_CODE: u64 = SIDECAR_RESERVED;
/// Only supported frame version.
pub const SIDECAR_VERSION: u8 = 1;
/// Maximum payload bytes per chunk (128 KiB).
pub const MAX_SIDECAR_CHUNK_BYTES: usize = 128 * 1024;
/// Maximum chunks per sidecar.
pub const MAX_SIDECAR_CHUNKS: u16 = 8;
/// Maximum encoded frame size: chunk payload plus RLP framing headroom.
pub const MAX_SIDECAR_FRAME_BYTES: usize = MAX_SIDECAR_CHUNK_BYTES + 128;
/// Maximum stored sidecars.
pub const MAX_SIDECAR_ENTRIES: usize = 16 * 1024;
/// Maximum total payload bytes held in the sidecar store (32 MiB).
pub const MAX_SIDECAR_STORE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum payload bytes attributed to any single peer (4 MiB).
pub const MAX_SIDECAR_PEER_BYTES: usize = 4 * 1024 * 1024;
/// Default retention window in epochs (about 5 hours at 900-block 2 s epochs).
pub const DEFAULT_SIDECAR_RETENTION_EPOCHS: u64 = 10;

/// One decoded 0xe5 sidecar chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarChunk {
    pub epoch: u64,
    pub block_hash: B256,
    pub scheme_id: u16,
    pub chunk_index: u16,
    pub chunk_count: u16,
    pub payload: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SidecarError {
    #[error("sidecar frame exceeds the size cap")]
    TooLarge,
    #[error("malformed sidecar RLP")]
    Malformed,
    #[error("trailing bytes after sidecar frame")]
    Trailing,
    #[error("unsupported sidecar version")]
    BadVersion,
    #[error("sidecar scheme id is zero")]
    BadScheme,
    #[error("invalid sidecar chunk index or count")]
    BadChunk,
    #[error("empty sidecar chunk payload")]
    EmptyPayload,
    #[error("duplicate sidecar chunk")]
    DuplicateChunk,
    #[error("sidecar chunk conflicts with the stored entry")]
    Conflict,
    #[error("sidecar store is full")]
    StoreFull,
    #[error("sidecar byte budget exceeded")]
    BudgetExceeded,
}

fn check_rules(
    version: u8,
    scheme_id: u16,
    chunk_index: u16,
    chunk_count: u16,
    payload_len: usize,
) -> Result<(), SidecarError> {
    if version != SIDECAR_VERSION {
        return Err(SidecarError::BadVersion);
    }
    if scheme_id == 0 {
        return Err(SidecarError::BadScheme);
    }
    if chunk_count == 0 || chunk_count > MAX_SIDECAR_CHUNKS || chunk_index >= chunk_count {
        return Err(SidecarError::BadChunk);
    }
    if payload_len == 0 {
        return Err(SidecarError::EmptyPayload);
    }
    if payload_len > MAX_SIDECAR_CHUNK_BYTES {
        return Err(SidecarError::TooLarge);
    }
    Ok(())
}

impl SidecarChunk {
    /// Encode as the canonical RLP list of the spec.
    pub fn encode(&self) -> Result<Vec<u8>, SidecarError> {
        check_rules(
            SIDECAR_VERSION,
            self.scheme_id,
            self.chunk_index,
            self.chunk_count,
            self.payload.len(),
        )?;
        let mut inner = Vec::new();
        SIDECAR_VERSION.encode(&mut inner);
        self.epoch.encode(&mut inner);
        self.block_hash.encode(&mut inner);
        self.scheme_id.encode(&mut inner);
        self.chunk_index.encode(&mut inner);
        self.chunk_count.encode(&mut inner);
        self.payload.as_ref().encode(&mut inner);
        let mut out = Vec::with_capacity(inner.len() + 4);
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        if out.len() > MAX_SIDECAR_FRAME_BYTES {
            return Err(SidecarError::TooLarge);
        }
        Ok(out)
    }

    /// Strictly decode one 0xe5 message body; any deviation fails closed.
    pub fn decode(body: &[u8]) -> Result<Self, SidecarError> {
        if body.len() > MAX_SIDECAR_FRAME_BYTES {
            return Err(SidecarError::TooLarge);
        }
        let mut buf = body;
        let head = Header::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        if !head.list || head.payload_length != buf.len() {
            return Err(SidecarError::Malformed);
        }
        let version = u8::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let epoch = u64::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let block_hash = B256::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let scheme_id = u16::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let chunk_index = u16::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let chunk_count = u16::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let payload = Bytes::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        if !buf.is_empty() {
            return Err(SidecarError::Trailing);
        }
        check_rules(version, scheme_id, chunk_index, chunk_count, payload.len())?;
        let chunk = Self {
            epoch,
            block_hash,
            scheme_id,
            chunk_index,
            chunk_count,
            payload,
        };
        // Reject non-canonical encodings by re-encoding and comparing.
        if chunk.encode()? != body {
            return Err(SidecarError::Malformed);
        }
        Ok(chunk)
    }
}

/// Result of inserting a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Stored; the sidecar still misses chunks.
    Partial,
    /// Stored; every chunk of the sidecar is now present.
    Complete,
}

#[derive(Clone, Debug)]
struct StoredChunk {
    peer: Option<u64>,
    payload: Bytes,
}

/// One unverified view of a sidecar: chunks that agree on `scheme_id` and `chunk_count`.
#[derive(Clone, Debug)]
struct Variant {
    scheme_id: u16,
    chunk_count: u16,
    chunks: BTreeMap<u16, StoredChunk>,
    /// Peer that opened this variant (`None` for a local insert).
    opener: Option<u64>,
}

/// Competing views of one `(epoch, block_hash)`. No sidecar verifier exists yet, so the first
/// writer must not lock the key: later chunks that disagree are kept as another variant
/// until a verifier can pick the real one. Bounded per key, and one peer may open at most one
/// variant per key, so a single peer cannot fill the variants of a key.
#[derive(Clone, Debug, Default)]
struct Entry {
    variants: Vec<Variant>,
}

/// Most competing variants kept for one `(epoch, block_hash)`.
pub const MAX_SIDECAR_VARIANTS: usize = 4;

impl Variant {
    fn complete(&self) -> bool {
        self.chunks.len() == usize::from(self.chunk_count)
    }

    fn joined(&self) -> Bytes {
        let mut out = Vec::new();
        for c in self.chunks.values() {
            out.extend_from_slice(&c.payload);
        }
        Bytes::from(out)
    }

    /// True when this variant has the chunk's scheme and count and does not hold a different
    /// payload at the chunk's index.
    fn accepts(&self, chunk: &SidecarChunk) -> bool {
        self.scheme_id == chunk.scheme_id
            && self.chunk_count == chunk.chunk_count
            && self
                .chunks
                .get(&chunk.chunk_index)
                .is_none_or(|c| c.payload == chunk.payload)
    }
}

impl Entry {
    fn chunks(&self) -> impl Iterator<Item = &StoredChunk> {
        self.variants.iter().flat_map(|v| v.chunks.values())
    }

    /// Index of the complete variant when exactly one variant is complete; `None` while no
    /// variant is complete or two or more are (disputed).
    fn settled(&self) -> Option<usize> {
        let mut done = self
            .variants
            .iter()
            .enumerate()
            .filter(|(_, v)| v.complete());
        let (i, _) = done.next()?;
        if done.next().is_some() {
            return None;
        }
        Some(i)
    }
}

/// Bounded in-memory sidecar store keyed by `(epoch, block_hash)`.
#[derive(Clone, Debug)]
pub struct SidecarStore {
    entries: BTreeMap<(u64, B256), Entry>,
    retention_epochs: u64,
    max_entries: usize,
    max_total_bytes: usize,
    max_peer_bytes: usize,
    total_bytes: usize,
    peer_bytes: BTreeMap<u64, usize>,
}

impl Default for SidecarStore {
    fn default() -> Self {
        Self::new(DEFAULT_SIDECAR_RETENTION_EPOCHS, MAX_SIDECAR_ENTRIES)
    }
}

impl SidecarStore {
    pub fn new(retention_epochs: u64, max_entries: usize) -> Self {
        Self::with_byte_budgets(
            retention_epochs,
            max_entries,
            MAX_SIDECAR_STORE_BYTES,
            MAX_SIDECAR_PEER_BYTES,
        )
    }

    pub fn with_byte_budgets(
        retention_epochs: u64,
        max_entries: usize,
        max_total_bytes: usize,
        max_peer_bytes: usize,
    ) -> Self {
        Self {
            entries: BTreeMap::new(),
            retention_epochs,
            max_entries: max_entries.min(MAX_SIDECAR_ENTRIES),
            max_total_bytes: max_total_bytes.min(MAX_SIDECAR_STORE_BYTES),
            max_peer_bytes: max_peer_bytes.min(MAX_SIDECAR_PEER_BYTES),
            total_bytes: 0,
            peer_bytes: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn retention_epochs(&self) -> u64 {
        self.retention_epochs
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn peer_bytes(&self, peer: u64) -> usize {
        self.peer_bytes.get(&peer).copied().unwrap_or(0)
    }

    /// Insert one locally originated decoded chunk (enforces the total byte budget).
    pub fn insert(&mut self, chunk: SidecarChunk) -> Result<InsertOutcome, SidecarError> {
        self.insert_from(None, chunk)
    }

    /// Insert one decoded chunk attributed to `peer` (enforces total and per-peer byte budgets).
    pub fn insert_from(
        &mut self,
        peer: Option<u64>,
        chunk: SidecarChunk,
    ) -> Result<InsertOutcome, SidecarError> {
        check_rules(
            SIDECAR_VERSION,
            chunk.scheme_id,
            chunk.chunk_index,
            chunk.chunk_count,
            chunk.payload.len(),
        )?;
        let key = (chunk.epoch, chunk.block_hash);
        // Where the chunk goes: every existing variant that accepts it and lacks this index,
        // or a new competing variant when none accepts it.
        let mut targets: Vec<usize> = Vec::new();
        if let Some(existing) = self.entries.get(&key) {
            let mut any_accepts = false;
            for (i, v) in existing.variants.iter().enumerate() {
                if v.accepts(&chunk) {
                    any_accepts = true;
                    if !v.chunks.contains_key(&chunk.chunk_index) {
                        targets.push(i);
                    }
                }
            }
            if any_accepts && targets.is_empty() {
                return Err(SidecarError::DuplicateChunk);
            }
            if !any_accepts {
                // Competing chunk: keep it beside the stored one instead of letting the first
                // unverified writer lock the key.
                let opened_by_peer =
                    peer.is_some() && existing.variants.iter().any(|v| v.opener == peer);
                if existing.variants.len() >= MAX_SIDECAR_VARIANTS || opened_by_peer {
                    return Err(SidecarError::Conflict);
                }
            }
        } else if self.entries.len() >= self.max_entries {
            return Err(SidecarError::StoreFull);
        }
        let copies = targets.len().max(1);
        let added_bytes = chunk.payload.len().saturating_mul(copies);
        if self.total_bytes.saturating_add(added_bytes) > self.max_total_bytes {
            return Err(SidecarError::BudgetExceeded);
        }
        if let Some(p) = peer {
            let used = self.peer_bytes.get(&p).copied().unwrap_or(0);
            if used.saturating_add(added_bytes) > self.max_peer_bytes {
                return Err(SidecarError::BudgetExceeded);
            }
        }
        let entry = self.entries.entry(key).or_default();
        if targets.is_empty() {
            entry.variants.push(Variant {
                scheme_id: chunk.scheme_id,
                chunk_count: chunk.chunk_count,
                chunks: BTreeMap::new(),
                opener: peer,
            });
            targets.push(entry.variants.len() - 1);
        }
        let mut complete = false;
        for idx in targets {
            let variant = &mut entry.variants[idx];
            variant.chunks.insert(
                chunk.chunk_index,
                StoredChunk {
                    peer,
                    payload: chunk.payload.clone(),
                },
            );
            if variant.complete() {
                complete = true;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(added_bytes);
        if let Some(p) = peer {
            *self.peer_bytes.entry(p).or_insert(0) += added_bytes;
        }
        Ok(if complete {
            InsertOutcome::Complete
        } else {
            InsertOutcome::Partial
        })
    }

    /// True when every chunk of the sidecar is stored and no competing variant is held.
    pub fn is_complete(&self, epoch: u64, block_hash: B256) -> bool {
        self.entries
            .get(&(epoch, block_hash))
            .is_some_and(|e| e.settled().is_some())
    }

    /// Reassembled sidecar payload, only when complete and undisputed. A key that holds
    /// competing variants returns `None` until a verifier settles it.
    pub fn get(&self, epoch: u64, block_hash: B256) -> Option<Bytes> {
        let e = self.entries.get(&(epoch, block_hash))?;
        let v = &e.variants[e.settled()?];
        Some(v.joined())
    }

    /// Number of competing variants held for `(epoch, block_hash)`.
    pub fn variants_of(&self, epoch: u64, block_hash: B256) -> usize {
        self.entries
            .get(&(epoch, block_hash))
            .map_or(0, |e| e.variants.len())
    }

    /// Epochs that hold `block_hash` (usually one).
    pub fn epochs_of(&self, block_hash: B256) -> Vec<u64> {
        self.entries
            .keys()
            .filter(|(_, h)| *h == block_hash)
            .map(|(e, _)| *e)
            .collect()
    }

    /// Drop sidecars outside `[current_epoch - retention_epochs, current_epoch + 1]` and release
    /// their byte budgets; returns the number of entries removed.
    pub fn prune(&mut self, current_epoch: u64) -> usize {
        let floor = current_epoch.saturating_sub(self.retention_epochs);
        let ceiling = current_epoch.saturating_add(1);
        let mut removed = 0usize;
        let total = &mut self.total_bytes;
        let peer_bytes = &mut self.peer_bytes;
        self.entries.retain(|(epoch, _), entry| {
            let keep = *epoch >= floor && *epoch <= ceiling;
            if !keep {
                removed += 1;
                for c in entry.chunks() {
                    let len = c.payload.len();
                    *total = total.saturating_sub(len);
                    if let Some(p) = c.peer {
                        if let Some(used) = peer_bytes.get_mut(&p) {
                            *used = used.saturating_sub(len);
                            if *used == 0 {
                                peer_bytes.remove(&p);
                            }
                        }
                    }
                }
            }
            keep
        });
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(epoch: u64, h: u8, idx: u16, count: u16) -> SidecarChunk {
        SidecarChunk {
            epoch,
            block_hash: B256::repeat_byte(h),
            scheme_id: 0x0006,
            chunk_index: idx,
            chunk_count: count,
            payload: Bytes::from(vec![h ^ u8::try_from(idx).unwrap_or(0); 300]),
        }
    }

    #[test]
    fn round_trip_encode_decode() {
        for (i, n) in [(0u16, 1u16), (1, 3), (7, 8)] {
            let c = chunk(42, 0x11, i, n);
            let enc = c.encode().unwrap();
            assert_eq!(SidecarChunk::decode(&enc).unwrap(), c);
        }
        let mut big = chunk(1, 2, 0, 1);
        big.payload = Bytes::from(vec![7u8; MAX_SIDECAR_CHUNK_BYTES]);
        let enc = big.encode().unwrap();
        assert!(enc.len() <= MAX_SIDECAR_FRAME_BYTES);
        assert_eq!(SidecarChunk::decode(&enc).unwrap(), big);
    }

    fn raw_list(items: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for i in items {
            inner.extend_from_slice(i);
        }
        let mut out = Vec::new();
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        out
    }

    fn enc_of<T: Encodable>(v: T) -> Vec<u8> {
        let mut b = Vec::new();
        v.encode(&mut b);
        b
    }

    #[test]
    fn malformed_and_oversize_frames_fail_closed() {
        let good = chunk(5, 9, 0, 2).encode().unwrap();
        // truncated
        assert!(SidecarChunk::decode(&good[..good.len() - 1]).is_err());
        // trailing bytes
        let mut t = good.clone();
        t.push(0);
        assert!(matches!(
            SidecarChunk::decode(&t),
            Err(SidecarError::Malformed | SidecarError::Trailing)
        ));
        // oversize body rejected before decode
        assert_eq!(
            SidecarChunk::decode(&vec![0u8; MAX_SIDECAR_FRAME_BYTES + 1]),
            Err(SidecarError::TooLarge)
        );
        let base = |v: u8, scheme: u16, idx: u16, count: u16, payload: Vec<u8>| {
            raw_list(&[
                enc_of(v),
                enc_of(5u64),
                enc_of(B256::repeat_byte(9)),
                enc_of(scheme),
                enc_of(idx),
                enc_of(count),
                enc_of(Bytes::from(payload)),
            ])
        };
        assert_eq!(
            SidecarChunk::decode(&base(2, 6, 0, 2, vec![1])),
            Err(SidecarError::BadVersion)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 0, 0, 2, vec![1])),
            Err(SidecarError::BadScheme)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 2, 2, vec![1])),
            Err(SidecarError::BadChunk)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 0, 0, vec![1])),
            Err(SidecarError::BadChunk)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 0, 9, vec![1])),
            Err(SidecarError::BadChunk)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 0, 2, vec![])),
            Err(SidecarError::EmptyPayload)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 0, 2, vec![1; MAX_SIDECAR_CHUNK_BYTES + 1])),
            Err(SidecarError::TooLarge)
        );
        // extra list item
        let extra = vec![
            enc_of(1u8),
            enc_of(5u64),
            enc_of(B256::repeat_byte(9)),
            enc_of(6u16),
            enc_of(0u16),
            enc_of(2u16),
            enc_of(Bytes::from(vec![1u8])),
            enc_of(0u8),
        ];
        let extra_frame = raw_list(&extra);
        assert_eq!(
            SidecarChunk::decode(&extra_frame),
            Err(SidecarError::Trailing)
        );
        // non-canonical integer (epoch 5 encoded with a leading zero)
        let noncanon = raw_list(&[
            enc_of(1u8),
            vec![0x82, 0x00, 0x05],
            enc_of(B256::repeat_byte(9)),
            enc_of(6u16),
            enc_of(0u16),
            enc_of(2u16),
            enc_of(Bytes::from(vec![1u8])),
        ]);
        assert!(SidecarChunk::decode(&noncanon).is_err());
    }

    #[test]
    fn store_reassembles_and_rejects_duplicates_and_conflicts() {
        let mut s = SidecarStore::default();
        assert_eq!(s.insert(chunk(3, 1, 1, 2)), Ok(InsertOutcome::Partial));
        assert_eq!(s.get(3, B256::repeat_byte(1)), None);
        assert_eq!(
            s.insert(chunk(3, 1, 1, 2)),
            Err(SidecarError::DuplicateChunk)
        );
        // chunks that disagree on chunk_count or scheme_id are kept as competing variants
        // instead of being refused; the key stays one entry
        let mut conflict = chunk(3, 1, 0, 3);
        conflict.chunk_count = 3;
        assert_eq!(s.insert(conflict), Ok(InsertOutcome::Partial));
        let mut scheme = chunk(3, 1, 0, 2);
        scheme.scheme_id = 2;
        assert_eq!(s.insert(scheme), Ok(InsertOutcome::Partial));
        assert_eq!(s.variants_of(3, B256::repeat_byte(1)), 3);
        assert_eq!(s.insert(chunk(3, 1, 0, 2)), Ok(InsertOutcome::Complete));
        // one complete variant and two incomplete competitors: settled
        assert!(s.is_complete(3, B256::repeat_byte(1)));
        let mut expect = chunk(3, 1, 0, 2).payload.to_vec();
        expect.extend_from_slice(&chunk(3, 1, 1, 2).payload);
        assert_eq!(s.get(3, B256::repeat_byte(1)), Some(Bytes::from(expect)));
        assert_eq!(s.epochs_of(B256::repeat_byte(1)), vec![3]);
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn store_entry_cap_is_enforced() {
        let mut s = SidecarStore::new(10, 2);
        assert!(s.insert(chunk(1, 1, 0, 1)).is_ok());
        assert!(s.insert(chunk(1, 2, 0, 1)).is_ok());
        assert_eq!(s.insert(chunk(1, 3, 0, 1)), Err(SidecarError::StoreFull));
        // existing entries still accept nothing new but are not evicted
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn ten_epoch_retention_boundary_and_idempotent_prune() {
        let mut s = SidecarStore::default();
        for e in 0..=25u64 {
            s.insert(chunk(e, u8::try_from(e).unwrap_or(0), 0, 1))
                .unwrap();
        }
        // current 20: floor 10, ceiling 21; epoch 10 (e-10) and 21 (e+1) kept,
        // epoch 9 (e-11) and epoch 22 (e+2) pruned
        assert_eq!(s.prune(20), 14);
        assert!(s.get(10, B256::repeat_byte(10)).is_some());
        assert!(s.get(9, B256::repeat_byte(9)).is_none());
        assert!(s.get(21, B256::repeat_byte(21)).is_some());
        assert!(s.get(22, B256::repeat_byte(22)).is_none());
        assert_eq!(s.prune(20), 0);
        assert_eq!(s.len(), 12);
        // what is left (epochs 10..=21) is above the ceiling of current 5 and is pruned;
        // a fresh store keeps epochs 0..=6 at current 5 (saturating floor)
        assert_eq!(s.prune(5), 12);
        assert_eq!(s.len(), 0);
        let mut early = SidecarStore::default();
        for e in 0..=8u64 {
            early
                .insert(chunk(e, u8::try_from(e).unwrap_or(0), 0, 1))
                .unwrap();
        }
        assert_eq!(early.prune(5), 2);
        assert!(early.get(6, B256::repeat_byte(6)).is_some());
        assert!(early.get(7, B256::repeat_byte(7)).is_none());
    }

    #[test]
    fn byte_budgets_bound_total_and_per_peer_memory_and_prune_frees_them() {
        let mut s = SidecarStore::with_byte_budgets(10, 1024, 1000, 600);
        let mk = |epoch: u64, h: u8| SidecarChunk {
            epoch,
            block_hash: B256::repeat_byte(h),
            scheme_id: 6,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from(vec![h; 300]),
        };
        assert_eq!(
            s.insert_from(Some(1), mk(1, 1)),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(
            s.insert_from(Some(1), mk(1, 2)),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(s.peer_bytes(1), 600);
        assert_eq!(s.total_bytes(), 600);
        // Peer 1 hits its 600 B per-peer cap
        assert_eq!(
            s.insert_from(Some(1), mk(1, 3)),
            Err(SidecarError::BudgetExceeded)
        );
        // Peer 2 can still store 300 B (total 900 <= 1000)
        assert_eq!(
            s.insert_from(Some(2), mk(1, 3)),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(s.total_bytes(), 900);
        // Peer 2 cannot exceed total 1000 B cap
        assert_eq!(
            s.insert_from(Some(2), mk(1, 4)),
            Err(SidecarError::BudgetExceeded)
        );
        // Pruning releases both total and per-peer byte budgets
        assert_eq!(s.prune(20), 3);
        assert_eq!(s.total_bytes(), 0);
        assert_eq!(s.peer_bytes(1), 0);
        assert_eq!(s.peer_bytes(2), 0);
    }

    #[test]
    fn hunt_6299_prune_drops_far_future_entries_and_frees_their_bytes() {
        let mut s = SidecarStore::default();
        s.insert(chunk(5, 1, 0, 1)).unwrap();
        s.insert(chunk(6, 2, 0, 1)).unwrap();
        let before = s.total_bytes();
        s.insert(chunk(u64::MAX, 3, 0, 1)).unwrap();
        s.insert(chunk(u64::MAX - 1, 4, 0, 1)).unwrap();
        assert!(s.total_bytes() > before);
        assert_eq!(s.len(), 4);
        assert_eq!(s.prune(5), 2);
        assert_eq!(s.len(), 2);
        assert_eq!(s.total_bytes(), before);
        assert!(s.get(6, B256::repeat_byte(2)).is_some());
    }

    #[test]
    fn hunt_6299_first_writer_does_not_lock_a_key_and_one_peer_opens_one_variant() {
        let mut s = SidecarStore::default();
        let h = B256::repeat_byte(1);
        // peer 1 writes a one-chunk sidecar with a junk payload first
        let mut junk = chunk(3, 1, 0, 1);
        junk.payload = Bytes::from(vec![0xAB; 10]);
        assert_eq!(
            s.insert_from(Some(1), junk.clone()),
            Ok(InsertOutcome::Complete)
        );
        assert!(s.get(3, h).is_some());
        // the real chunk from peer 2 has the same index but other bytes: kept beside it
        let real = chunk(3, 1, 0, 1);
        assert_eq!(
            s.insert_from(Some(2), real.clone()),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(s.variants_of(3, h), 2);
        // disputed: two complete variants, so nothing is served as the sidecar
        assert_eq!(s.get(3, h), None);
        assert!(!s.is_complete(3, h));
        // exact repeats are still duplicates
        assert_eq!(
            s.insert_from(Some(3), real),
            Err(SidecarError::DuplicateChunk)
        );
        assert_eq!(
            s.insert_from(Some(3), junk),
            Err(SidecarError::DuplicateChunk)
        );
        // peer 1 cannot open more variants of the same key
        let mut junk2 = chunk(3, 1, 0, 1);
        junk2.payload = Bytes::from(vec![0xCD; 10]);
        assert_eq!(
            s.insert_from(Some(1), junk2.clone()),
            Err(SidecarError::Conflict)
        );
        // other peers can, up to MAX_SIDECAR_VARIANTS
        junk2.payload = Bytes::from(vec![0xCE; 10]);
        assert_eq!(
            s.insert_from(Some(4), junk2.clone()),
            Ok(InsertOutcome::Complete)
        );
        junk2.payload = Bytes::from(vec![0xCF; 10]);
        assert_eq!(
            s.insert_from(Some(5), junk2.clone()),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(s.variants_of(3, h), MAX_SIDECAR_VARIANTS);
        junk2.payload = Bytes::from(vec![0xD0; 10]);
        assert_eq!(s.insert_from(Some(6), junk2), Err(SidecarError::Conflict));
        assert_eq!(s.len(), 1);
        // pruning the key releases every variant's bytes
        assert!(s.total_bytes() > 0);
        assert_eq!(s.prune(30), 1);
        assert_eq!(s.total_bytes(), 0);
        assert_eq!(s.peer_bytes(1), 0);
    }

    #[test]
    fn hunt_h75_variant_routing_does_not_serve_forged_variant_as_settled() {
        let mut s = SidecarStore::default();
        let h = B256::repeat_byte(1);
        let honest0 = chunk(3, 1, 0, 2);
        let honest1 = chunk(3, 1, 1, 2);
        let mut junk0 = chunk(3, 1, 0, 2);
        junk0.payload = Bytes::from(vec![0xEE; 10]);

        // Attacker (peer 1) sends one forged chunk; honest peer 2 sends the real sidecar.
        s.insert_from(Some(1), junk0.clone()).unwrap();
        let r0 = s.insert_from(Some(2), honest0.clone());
        assert_eq!(r0, Ok(InsertOutcome::Partial));
        let r1 = s.insert_from(Some(2), honest1.clone());
        assert_eq!(r1, Ok(InsertOutcome::Complete));
        // A second honest relayer (peer 3) re-sending chunk 1 is a duplicate because every
        // accepting variant (including the honest one) already received chunk 1.
        assert_eq!(
            s.insert_from(Some(3), honest1.clone()),
            Err(SidecarError::DuplicateChunk)
        );
        assert_eq!(s.variants_of(3, h), 2);
        // Key is disputed: never serve junk0 || honest1 as the settled sidecar.
        assert!(!s.is_complete(3, h));
        assert_eq!(s.get(3, h), None);
        // Both variants received honest1 and byte accounting stays consistent through prune.
        assert_eq!(
            s.total_bytes(),
            junk0.payload.len() + honest0.payload.len() + 2 * honest1.payload.len()
        );
        assert_eq!(s.prune(30), 1);
        assert_eq!(s.total_bytes(), 0);
        assert_eq!(s.peer_bytes(1), 0);
        assert_eq!(s.peer_bytes(2), 0);
    }
}
