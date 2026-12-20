//! Epoch proof messages 0xe6..=0xe8 and their relay rules (XDPoS PQ Consensus design paper v0.5,
//! section 5.8). Devnet-only library behind the `pq-devnet` feature; carried only on the PQ devnet
//! eth version ([`crate::eth::codes::PQ_WIRE_VERSION`]).
//!
//! Wire bodies (all RLP lists, strict and canonical):
//! - 0xe6 `NewEpochProofMsg`: `[epoch, proofHash, size]`
//! - 0xe7 `GetEpochProofMsg`: `[requestId, epoch]`
//! - 0xe8 `EpochProofMsg`: `[requestId, proof]`, where `proof` is
//!   `[epoch, circuitVersion, lastBlockHash, headersRoot, pqKeysRoot, proof]` or the empty string
//!   when the peer has no proof for the epoch.
//!
//! The paper names the fields but not their encoding; the layouts above are this implementation's
//! choice and must be confirmed against the specification before any non-devnet use.
//!
//! Side-channel note: proofs, announcements and roots are public data; no secret key material is
//! handled.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Decodable, Encodable, Header};

use crate::eth::codes::{EPOCH_PROOF_RESERVED, MAX_EPOCH_PROOF_MESSAGE};

/// 0xe6: announce an epoch proof.
pub const NEW_EPOCH_PROOF: u64 = 0xe6;
/// 0xe7: request an epoch proof.
pub const GET_EPOCH_PROOF: u64 = 0xe7;
/// 0xe8: deliver an epoch proof.
pub const EPOCH_PROOF: u64 = 0xe8;
/// Maximum proof bytes (`MaxEpochProofSize`, 512 KiB).
pub const MAX_EPOCH_PROOF_SIZE: usize = MAX_EPOCH_PROOF_MESSAGE;
/// Verified proofs kept in the pool, one per epoch, for at most this many epochs.
pub const MAX_POOL_EPOCHS: usize = 64;
/// Alternate announcers remembered per epoch.
pub const MAX_ANNOUNCERS_PER_EPOCH: usize = 8;
/// Fetch attempts per epoch before giving up until a new announcement.
pub const MAX_PROOF_FETCH_ATTEMPTS: u8 = 3;
/// Logical ticks before a proof fetch times out.
pub const PROOF_FETCH_TIMEOUT_TICKS: u64 = 8;
/// Epochs remembered per peer as known to it; the smallest epoch is evicted when full.
pub const MAX_KNOWN_EPOCHS_PER_PEER: usize = 128;
/// In-flight proof fetches across all peers; new fetches are not started while full.
pub const MAX_INFLIGHT_FETCHES: usize = 64;

/// 0xe6 body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewEpochProof {
    pub epoch: u64,
    pub proof_hash: B256,
    pub size: u64,
}

/// 0xe7 body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetEpochProof {
    pub request_id: u64,
    pub epoch: u64,
}

/// The `EpochProof` struct of the paper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochProof {
    pub epoch: u64,
    pub circuit_version: u16,
    pub last_block_hash: B256,
    pub headers_root: B256,
    pub pq_keys_root: B256,
    pub proof: Bytes,
}

/// 0xe8 body. `proof` is `None` for the empty answer (no proof for the epoch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochProofMsg {
    pub request_id: u64,
    pub proof: Option<EpochProof>,
}

/// One decoded epoch-proof message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochProofMessage {
    New(NewEpochProof),
    Get(GetEpochProof),
    Proof(EpochProofMsg),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EpochProofWireError {
    #[error("epoch proof message exceeds the 512 KiB cap")]
    TooLarge,
    #[error("malformed epoch proof message RLP")]
    Malformed,
    #[error("not an epoch proof message code")]
    BadCode,
    #[error("epoch proof is empty or exceeds 512 KiB")]
    BadProofSize,
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let len: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(len + 4);
    Header {
        list: true,
        payload_length: len,
    }
    .encode(&mut out);
    for i in items {
        out.extend_from_slice(i);
    }
    out
}

fn enc<T: Encodable>(v: &T) -> Vec<u8> {
    let mut b = Vec::new();
    v.encode(&mut b);
    b
}

/// Open a canonical list; returns its payload.
fn open_list(body: &[u8]) -> Result<&[u8], EpochProofWireError> {
    let mut b = body;
    let h = Header::decode(&mut b).map_err(|_| EpochProofWireError::Malformed)?;
    if !h.list || h.payload_length != b.len() {
        return Err(EpochProofWireError::Malformed);
    }
    Ok(b)
}

fn field<T: Decodable>(b: &mut &[u8]) -> Result<T, EpochProofWireError> {
    T::decode(b).map_err(|_| EpochProofWireError::Malformed)
}

fn finish(b: &[u8]) -> Result<(), EpochProofWireError> {
    if b.is_empty() {
        Ok(())
    } else {
        Err(EpochProofWireError::Malformed)
    }
}

impl EpochProof {
    fn items(&self) -> Vec<Vec<u8>> {
        vec![
            enc(&self.epoch),
            enc(&self.circuit_version),
            enc(&self.last_block_hash),
            enc(&self.headers_root),
            enc(&self.pq_keys_root),
            enc(&self.proof),
        ]
    }

    fn decode_item(item: &[u8]) -> Result<Self, EpochProofWireError> {
        let mut b = open_list(item)?;
        let epoch = field(&mut b)?;
        let circuit_version = field(&mut b)?;
        let last_block_hash = field(&mut b)?;
        let headers_root = field(&mut b)?;
        let pq_keys_root = field(&mut b)?;
        let proof: Bytes = field(&mut b)?;
        finish(b)?;
        if proof.is_empty() || proof.len() > MAX_EPOCH_PROOF_SIZE {
            return Err(EpochProofWireError::BadProofSize);
        }
        Ok(Self {
            epoch,
            circuit_version,
            last_block_hash,
            headers_root,
            pq_keys_root,
            proof,
        })
    }

    /// Hash that identifies this proof in announcements.
    pub fn proof_hash(&self) -> B256 {
        alloy_primitives::keccak256(&self.proof)
    }
}

impl EpochProofMessage {
    pub fn code(&self) -> u64 {
        match self {
            Self::New(_) => NEW_EPOCH_PROOF,
            Self::Get(_) => GET_EPOCH_PROOF,
            Self::Proof(_) => EPOCH_PROOF,
        }
    }

    /// Canonical encoding of the body.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::New(n) => list(&[enc(&n.epoch), enc(&n.proof_hash), enc(&n.size)]),
            Self::Get(g) => list(&[enc(&g.request_id), enc(&g.epoch)]),
            Self::Proof(m) => {
                let inner = match &m.proof {
                    Some(p) => list(&p.items()),
                    None => vec![alloy_rlp::EMPTY_STRING_CODE],
                };
                list(&[enc(&m.request_id), inner])
            }
        }
    }

    /// Strictly decode a body of `code`; any deviation fails closed.
    pub fn decode(code: u64, body: &[u8]) -> Result<Self, EpochProofWireError> {
        if !EPOCH_PROOF_RESERVED.contains(&code) {
            return Err(EpochProofWireError::BadCode);
        }
        if body.len() > MAX_EPOCH_PROOF_MESSAGE {
            return Err(EpochProofWireError::TooLarge);
        }
        let mut b = open_list(body)?;
        let msg = match code {
            NEW_EPOCH_PROOF => Self::New(NewEpochProof {
                epoch: field(&mut b)?,
                proof_hash: field(&mut b)?,
                size: field(&mut b)?,
            }),
            GET_EPOCH_PROOF => Self::Get(GetEpochProof {
                request_id: field(&mut b)?,
                epoch: field(&mut b)?,
            }),
            _ => {
                let request_id = field(&mut b)?;
                let proof = if b.first() == Some(&alloy_rlp::EMPTY_STRING_CODE) {
                    b = &b[1..];
                    None
                } else {
                    let mut probe = b;
                    let h =
                        Header::decode(&mut probe).map_err(|_| EpochProofWireError::Malformed)?;
                    let total = (b.len() - probe.len())
                        .checked_add(h.payload_length)
                        .ok_or(EpochProofWireError::Malformed)?;
                    let (item, rest) = b
                        .split_at_checked(total)
                        .ok_or(EpochProofWireError::Malformed)?;
                    b = rest;
                    Some(EpochProof::decode_item(item)?)
                };
                Self::Proof(EpochProofMsg { request_id, proof })
            }
        };
        finish(b)?;
        if msg.encode() != body {
            return Err(EpochProofWireError::Malformed);
        }
        Ok(msg)
    }
}

/// What the relay checks need from the local chain.
pub trait EpochChainView {
    /// Circuit version this node accepts.
    fn active_circuit_version(&self) -> u16;
    /// Epoch `epoch` is committed locally.
    fn epoch_committed(&self, epoch: u64) -> bool;
    /// A proof for `epoch` is already included on chain.
    fn proof_on_chain(&self, epoch: u64) -> bool;
    /// `(lastBlockHash, headersRoot, pqKeysRoot)` the node computes for `epoch`.
    fn epoch_roots(&self, epoch: u64) -> Option<(B256, B256, B256)>;
    /// True when `block_hash` is a known block header; fail-closed default refuses unknown blocks.
    fn knows_block(&self, _block_hash: B256) -> bool {
        false
    }
}

/// Verification of an epoch proof (step 4).
pub trait EpochProofCheck {
    fn verify(&self, proof: &EpochProof) -> bool;
}

/// Which of the five ordered relay checks failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayCheck {
    /// 1. Size at most 512 KiB and the active circuit version.
    SizeOrCircuit,
    /// 2. Epoch committed, no proof on chain, none verified in the pool.
    NotNeeded,
    /// 3. LastBlockHash, HeadersRoot and PQKeysRoot match the local chain.
    RootsMismatch,
    /// 4. The proof does not verify.
    InvalidProof,
}

/// A message to send to one peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound {
    pub peer: u64,
    pub code: u64,
    pub body: Vec<u8>,
}

/// Result of handling one inbound epoch-proof message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProofOutcome {
    /// Messages to send.
    pub send: Vec<Outbound>,
    /// Peers to disconnect (served a proof failing step 3 or 4).
    pub disconnect: Vec<u64>,
    /// Epoch of a proof that passed all checks and was stored.
    pub accepted: Option<u64>,
    /// The failed relay check, if the message was dropped by one.
    pub rejected: Option<RelayCheck>,
    /// The body was malformed.
    pub malformed: bool,
}

#[derive(Clone, Debug)]
struct Fetch {
    peer: u64,
    request_id: u64,
    since: u64,
    attempts: u8,
    alternates: VecDeque<u64>,
}

/// Pool and fetch state of epoch proofs.
#[derive(Clone, Debug, Default)]
pub struct EpochProofRelay {
    pool: BTreeMap<u64, EpochProof>,
    fetches: BTreeMap<u64, Fetch>,
    /// Epochs a peer announced or was announced to.
    known_by: BTreeMap<u64, BTreeSet<u64>>,
    next_request_id: u64,
}

fn get_body(request_id: u64, epoch: u64) -> Vec<u8> {
    EpochProofMessage::Get(GetEpochProof { request_id, epoch }).encode()
}

/// Announcement of `proof`.
pub fn announce_body(proof: &EpochProof) -> Vec<u8> {
    EpochProofMessage::New(NewEpochProof {
        epoch: proof.epoch,
        proof_hash: proof.proof_hash(),
        size: u64::try_from(proof.proof.len()).unwrap_or(u64::MAX),
    })
    .encode()
}

impl EpochProofRelay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pooled(&self, epoch: u64) -> Option<&EpochProof> {
        self.pool.get(&epoch)
    }

    pub fn pool_len(&self) -> usize {
        self.pool.len()
    }

    pub fn inflight_len(&self) -> usize {
        self.fetches.len()
    }

    /// Request id of the outstanding fetch of `epoch`.
    pub fn request_id(&self, epoch: u64) -> Option<u64> {
        self.fetches.get(&epoch).map(|f| f.request_id)
    }

    /// Record that `peer` knows `epoch`, keeping its set within the per-peer cap.
    fn note_known(&mut self, peer: u64, epoch: u64) {
        let set = self.known_by.entry(peer).or_default();
        set.insert(epoch);
        while set.len() > MAX_KNOWN_EPOCHS_PER_PEER {
            let Some(smallest) = set.iter().next().copied() else {
                break;
            };
            set.remove(&smallest);
        }
    }

    /// Number of epochs remembered as known to `peer`.
    #[cfg(test)]
    fn known_len(&self, peer: u64) -> usize {
        self.known_by.get(&peer).map_or(0, BTreeSet::len)
    }

    fn store(&mut self, proof: EpochProof) {
        self.pool.insert(proof.epoch, proof);
        while self.pool.len() > MAX_POOL_EPOCHS {
            let Some(oldest) = self.pool.keys().next().copied() else {
                break;
            };
            self.pool.remove(&oldest);
        }
    }

    fn announce_targets(&mut self, epoch: u64, peers: &[u64], except: Option<u64>) -> Vec<u64> {
        let mut out = Vec::new();
        for &p in peers {
            if Some(p) == except {
                continue;
            }
            if !self.known_by.get(&p).is_some_and(|s| s.contains(&epoch)) {
                self.note_known(p, epoch);
                out.push(p);
            }
        }
        out
    }

    fn announcements(
        &mut self,
        proof: &EpochProof,
        peers: &[u64],
        except: Option<u64>,
    ) -> Vec<Outbound> {
        let body = announce_body(proof);
        self.announce_targets(proof.epoch, peers, except)
            .into_iter()
            .map(|peer| Outbound {
                peer,
                code: NEW_EPOCH_PROOF,
                body: body.clone(),
            })
            .collect()
    }

    /// Store a proof this node produced and verified itself; returns its announcements.
    pub fn insert_local(&mut self, proof: EpochProof, peers: &[u64]) -> Vec<Outbound> {
        if self.pool.contains_key(&proof.epoch) {
            return Vec::new();
        }
        self.fetches.remove(&proof.epoch);
        self.store(proof.clone());
        self.announcements(&proof, peers, None)
    }

    /// A proof for `epoch` was committed on chain: drop it from the pool.
    pub fn on_chain(&mut self, epoch: u64) {
        self.pool.remove(&epoch);
        self.fetches.remove(&epoch);
    }

    pub fn remove_peer(&mut self, peer: u64, tick: u64) -> Vec<Outbound> {
        self.known_by.remove(&peer);
        let epoch = self
            .fetches
            .iter()
            .find(|(_, f)| f.peer == peer)
            .map(|(e, _)| *e);
        match epoch.and_then(|e| self.retry(e, tick).map(|p| (p, e))) {
            Some((p, e)) => vec![self.fetch_out(p, e)],
            None => Vec::new(),
        }
    }

    fn needed<C: EpochChainView>(&self, chain: &C, epoch: u64) -> bool {
        chain.epoch_committed(epoch)
            && !chain.proof_on_chain(epoch)
            && !self.pool.contains_key(&epoch)
    }

    /// The five ordered relay checks of section 5.8 on a delivered proof, stopping at the first
    /// failure. Step 5 (store and announce) is done by the caller on `Ok`.
    pub fn relay_checks<C: EpochChainView, V: EpochProofCheck>(
        &self,
        chain: &C,
        verifier: &V,
        body_len: usize,
        proof: &EpochProof,
    ) -> Result<(), RelayCheck> {
        // 1. size and circuit version
        if body_len > MAX_EPOCH_PROOF_MESSAGE
            || proof.proof.len() > MAX_EPOCH_PROOF_SIZE
            || proof.circuit_version != chain.active_circuit_version()
        {
            return Err(RelayCheck::SizeOrCircuit);
        }
        // 2. committed, not on chain, not pooled
        if !self.needed(chain, proof.epoch) {
            return Err(RelayCheck::NotNeeded);
        }
        // 3. roots match the local chain
        match chain.epoch_roots(proof.epoch) {
            Some((last, headers, keys))
                if last == proof.last_block_hash
                    && headers == proof.headers_root
                    && keys == proof.pq_keys_root => {}
            _ => return Err(RelayCheck::RootsMismatch),
        }
        // 4. the proof verifies
        if !verifier.verify(proof) {
            return Err(RelayCheck::InvalidProof);
        }
        Ok(())
    }

    fn start(&mut self, epoch: u64, peer: u64, tick: u64, attempts: u8, alternates: VecDeque<u64>) {
        self.next_request_id = self.next_request_id.wrapping_add(1);
        self.fetches.insert(
            epoch,
            Fetch {
                peer,
                request_id: self.next_request_id,
                since: tick,
                attempts,
                alternates,
            },
        );
    }

    fn fetch_out(&self, peer: u64, epoch: u64) -> Outbound {
        Outbound {
            peer,
            code: GET_EPOCH_PROOF,
            body: get_body(self.request_id(epoch).unwrap_or(0), epoch),
        }
    }

    /// Fail the fetch of `epoch` and move to the next announcer, if any.
    fn retry(&mut self, epoch: u64, tick: u64) -> Option<u64> {
        let mut f = self.fetches.remove(&epoch)?;
        if f.attempts >= MAX_PROOF_FETCH_ATTEMPTS {
            return None;
        }
        while let Some(next) = f.alternates.pop_front() {
            if next == f.peer {
                continue;
            }
            let attempts = f.attempts.saturating_add(1);
            self.start(epoch, next, tick, attempts, f.alternates);
            return Some(next);
        }
        None
    }

    fn retried(&mut self, epoch: u64, tick: u64, out: &mut ProofOutcome) {
        if let Some(p) = self.retry(epoch, tick) {
            out.send.push(self.fetch_out(p, epoch));
        }
    }

    /// Handle a body of `code` from `peer`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_message<C: EpochChainView, V: EpochProofCheck>(
        &mut self,
        peer: u64,
        code: u64,
        body: &[u8],
        tick: u64,
        chain: &C,
        verifier: &V,
        peers: &[u64],
    ) -> ProofOutcome {
        let mut out = ProofOutcome::default();
        let msg = match EpochProofMessage::decode(code, body) {
            Ok(m) => m,
            Err(_) => {
                out.malformed = true;
                return out;
            }
        };
        match msg {
            EpochProofMessage::New(n) => {
                // step 1 on the announcement: the announced size
                if n.size == 0 || n.size > u64::try_from(MAX_EPOCH_PROOF_SIZE).unwrap_or(u64::MAX) {
                    out.rejected = Some(RelayCheck::SizeOrCircuit);
                    return out;
                }
                // step 2: otherwise ignore the announcement and do not fetch
                if !self.needed(chain, n.epoch) {
                    // only a proof we hold ourselves shows the peer knows this epoch
                    if self.pool.contains_key(&n.epoch) {
                        self.note_known(peer, n.epoch);
                    }
                    out.rejected = Some(RelayCheck::NotNeeded);
                    return out;
                }
                // checks 1 and 2 passed: the peer knows this epoch
                self.note_known(peer, n.epoch);
                if let Some(f) = self.fetches.get_mut(&n.epoch) {
                    if f.peer != peer
                        && !f.alternates.contains(&peer)
                        && f.alternates.len() < MAX_ANNOUNCERS_PER_EPOCH
                    {
                        f.alternates.push_back(peer);
                    }
                    return out;
                }
                if self.fetches.len() >= MAX_INFLIGHT_FETCHES {
                    // too many fetches in flight: ignore this announcement
                    return out;
                }
                self.start(n.epoch, peer, tick, 1, VecDeque::new());
                out.send.push(self.fetch_out(peer, n.epoch));
            }
            EpochProofMessage::Get(g) => {
                // a request only shows knowledge of an epoch we can serve from the pool
                if self.pool.contains_key(&g.epoch) {
                    self.note_known(peer, g.epoch);
                }
                out.send.push(Outbound {
                    peer,
                    code: EPOCH_PROOF,
                    body: EpochProofMessage::Proof(EpochProofMsg {
                        request_id: g.request_id,
                        proof: self.pool.get(&g.epoch).cloned(),
                    })
                    .encode(),
                });
            }
            EpochProofMessage::Proof(m) => {
                let Some(epoch) = self
                    .fetches
                    .iter()
                    .find(|(_, f)| f.peer == peer && f.request_id == m.request_id)
                    .map(|(e, _)| *e)
                else {
                    // not asked of this peer: ignored
                    return out;
                };
                let Some(proof) = m.proof.as_ref().filter(|p| p.epoch == epoch) else {
                    self.retried(epoch, tick, &mut out);
                    return out;
                };
                match self.relay_checks(chain, verifier, body.len(), proof) {
                    Ok(()) => {
                        // 5. store and announce to peers that do not yet know it
                        self.fetches.remove(&epoch);
                        self.store(proof.clone());
                        out.send = self.announcements(proof, peers, Some(peer));
                        out.accepted = Some(epoch);
                    }
                    Err(check @ (RelayCheck::NotNeeded | RelayCheck::SizeOrCircuit)) => {
                        out.rejected = Some(check);
                        if check == RelayCheck::NotNeeded {
                            self.fetches.remove(&epoch);
                        } else {
                            self.retried(epoch, tick, &mut out);
                        }
                    }
                    Err(check) => {
                        out.rejected = Some(check);
                        out.disconnect.push(peer);
                        self.retried(epoch, tick, &mut out);
                    }
                }
            }
        }
        out
    }

    /// Time out stale fetches and move to alternates. Returns the new requests to send.
    pub fn on_tick(&mut self, tick: u64) -> Vec<Outbound> {
        let expired: Vec<u64> = self
            .fetches
            .iter()
            .filter(|(_, f)| tick.saturating_sub(f.since) >= PROOF_FETCH_TIMEOUT_TICKS)
            .map(|(e, _)| *e)
            .collect();
        let mut out = Vec::new();
        for e in expired {
            if let Some(p) = self.retry(e, tick) {
                out.push(self.fetch_out(p, e));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[derive(Clone, Copy)]
    struct Chain {
        committed: bool,
        on_chain: bool,
        roots: Option<(B256, B256, B256)>,
    }

    impl EpochChainView for Chain {
        fn active_circuit_version(&self) -> u16 {
            1
        }
        fn epoch_committed(&self, _e: u64) -> bool {
            self.committed
        }
        fn proof_on_chain(&self, _e: u64) -> bool {
            self.on_chain
        }
        fn epoch_roots(&self, _e: u64) -> Option<(B256, B256, B256)> {
            self.roots
        }
    }

    struct Verifier(bool);
    impl EpochProofCheck for Verifier {
        fn verify(&self, _p: &EpochProof) -> bool {
            self.0
        }
    }

    fn roots() -> (B256, B256, B256) {
        (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        )
    }

    fn good_chain() -> Chain {
        Chain {
            committed: true,
            on_chain: false,
            roots: Some(roots()),
        }
    }

    fn proof(epoch: u64) -> EpochProof {
        EpochProof {
            epoch,
            circuit_version: 1,
            last_block_hash: roots().0,
            headers_root: roots().1,
            pq_keys_root: roots().2,
            proof: Bytes::from(vec![7; 300]),
        }
    }

    fn announce(epoch: u64, size: u64) -> Vec<u8> {
        EpochProofMessage::New(NewEpochProof {
            epoch,
            proof_hash: B256::repeat_byte(4),
            size,
        })
        .encode()
    }

    #[test]
    fn epoch_proof_messages_round_trip_and_reject_bad_bodies() {
        let msgs = [
            EpochProofMessage::New(NewEpochProof {
                epoch: 5,
                proof_hash: B256::repeat_byte(1),
                size: 300_000,
            }),
            EpochProofMessage::Get(GetEpochProof {
                request_id: 9,
                epoch: 5,
            }),
            EpochProofMessage::Proof(EpochProofMsg {
                request_id: 9,
                proof: Some(proof(5)),
            }),
            EpochProofMessage::Proof(EpochProofMsg {
                request_id: 9,
                proof: None,
            }),
        ];
        for m in msgs {
            let b = m.encode();
            assert_eq!(EpochProofMessage::decode(m.code(), &b).unwrap(), m);
            let mut trailing = b.clone();
            trailing.push(0);
            assert!(EpochProofMessage::decode(m.code(), &trailing).is_err());
        }
        assert_eq!(
            EpochProofMessage::decode(0xe5, &[0xc0]),
            Err(EpochProofWireError::BadCode)
        );
        let big = vec![0u8; MAX_EPOCH_PROOF_MESSAGE + 1];
        assert_eq!(
            EpochProofMessage::decode(EPOCH_PROOF, &big),
            Err(EpochProofWireError::TooLarge)
        );
        // an empty proof is refused
        let mut p = proof(1);
        p.proof = Bytes::new();
        let b = EpochProofMessage::Proof(EpochProofMsg {
            request_id: 1,
            proof: Some(p),
        })
        .encode();
        assert!(EpochProofMessage::decode(EPOCH_PROOF, &b).is_err());
    }

    #[test]
    fn relay_checks_run_in_order_and_stop_at_the_first_failure() {
        let r = EpochProofRelay::new();
        let v = Verifier(false);
        // fails 1 and everything after: 1 is reported
        let mut p = proof(3);
        p.circuit_version = 2;
        let bad = Chain {
            committed: false,
            on_chain: true,
            roots: None,
        };
        assert_eq!(
            r.relay_checks(&bad, &v, 100, &p),
            Err(RelayCheck::SizeOrCircuit)
        );
        assert_eq!(
            r.relay_checks(&good_chain(), &v, MAX_EPOCH_PROOF_MESSAGE + 1, &proof(3)),
            Err(RelayCheck::SizeOrCircuit)
        );
        // fails 2 and later: 2 is reported
        assert_eq!(
            r.relay_checks(&bad_committed(), &v, 100, &proof(3)),
            Err(RelayCheck::NotNeeded)
        );
        let on_chain = Chain {
            on_chain: true,
            ..good_chain()
        };
        assert_eq!(
            r.relay_checks(&on_chain, &v, 100, &proof(3)),
            Err(RelayCheck::NotNeeded)
        );
        // fails 3 and 4: 3 is reported
        let wrong = Chain {
            roots: Some((B256::repeat_byte(9), roots().1, roots().2)),
            ..good_chain()
        };
        assert_eq!(
            r.relay_checks(&wrong, &v, 100, &proof(3)),
            Err(RelayCheck::RootsMismatch)
        );
        // fails only 4
        assert_eq!(
            r.relay_checks(&good_chain(), &v, 100, &proof(3)),
            Err(RelayCheck::InvalidProof)
        );
        assert_eq!(
            r.relay_checks(&good_chain(), &Verifier(true), 100, &proof(3)),
            Ok(())
        );
    }

    fn bad_committed() -> Chain {
        Chain {
            committed: false,
            ..good_chain()
        }
    }

    #[test]
    fn pooled_epoch_fails_check_two_and_first_verified_proof_is_kept() {
        let mut r = EpochProofRelay::new();
        let peers = [1, 2, 3];
        let a = announce(4, 300);
        let o = r.on_message(
            1,
            NEW_EPOCH_PROOF,
            &a,
            0,
            &good_chain(),
            &Verifier(true),
            &peers,
        );
        assert_eq!(o.send.len(), 1);
        assert_eq!((o.send[0].peer, o.send[0].code), (1, GET_EPOCH_PROOF));
        // second announcer is an alternate, no second fetch
        let o = r.on_message(
            2,
            NEW_EPOCH_PROOF,
            &a,
            0,
            &good_chain(),
            &Verifier(true),
            &peers,
        );
        assert!(o.send.is_empty());
        let id = r.request_id(4).unwrap();
        let body = EpochProofMessage::Proof(EpochProofMsg {
            request_id: id,
            proof: Some(proof(4)),
        })
        .encode();
        // from a peer that was not asked: ignored
        let o = r.on_message(
            2,
            EPOCH_PROOF,
            &body,
            0,
            &good_chain(),
            &Verifier(true),
            &peers,
        );
        assert!(o.accepted.is_none() && r.pool_len() == 0);
        let o = r.on_message(
            1,
            EPOCH_PROOF,
            &body,
            0,
            &good_chain(),
            &Verifier(true),
            &peers,
        );
        assert_eq!(o.accepted, Some(4));
        // peer 2 announced it, so only peer 3 gets the announcement
        assert_eq!(
            o.send.iter().map(|s| (s.peer, s.code)).collect::<Vec<_>>(),
            vec![(3, NEW_EPOCH_PROOF)]
        );
        assert_eq!(r.pooled(4), Some(&proof(4)));
        // now check 2 fails for the pooled epoch
        assert_eq!(
            r.relay_checks(&good_chain(), &Verifier(true), 100, &proof(4)),
            Err(RelayCheck::NotNeeded)
        );
        let o = r.on_message(
            2,
            NEW_EPOCH_PROOF,
            &a,
            0,
            &good_chain(),
            &Verifier(true),
            &peers,
        );
        assert_eq!(o.rejected, Some(RelayCheck::NotNeeded));
        // a request is served from the pool
        let g = EpochProofMessage::Get(GetEpochProof {
            request_id: 77,
            epoch: 4,
        })
        .encode();
        let o = r.on_message(
            3,
            GET_EPOCH_PROOF,
            &g,
            0,
            &good_chain(),
            &Verifier(true),
            &peers,
        );
        assert_eq!(
            EpochProofMessage::decode(EPOCH_PROOF, &o.send[0].body).unwrap(),
            EpochProofMessage::Proof(EpochProofMsg {
                request_id: 77,
                proof: Some(proof(4)),
            })
        );
        r.on_chain(4);
        assert_eq!(r.pool_len(), 0);
    }

    #[test]
    fn a_proof_failing_step_three_or_four_disconnects_the_server_and_retries_an_alternate() {
        for (chain, verifier, check) in [
            (
                Chain {
                    roots: None,
                    ..good_chain()
                },
                true,
                RelayCheck::RootsMismatch,
            ),
            (good_chain(), false, RelayCheck::InvalidProof),
        ] {
            let mut r = EpochProofRelay::new();
            let peers = [1, 2];
            let a = announce(6, 300);
            r.on_message(
                1,
                NEW_EPOCH_PROOF,
                &a,
                0,
                &good_chain(),
                &Verifier(true),
                &peers,
            );
            r.on_message(
                2,
                NEW_EPOCH_PROOF,
                &a,
                0,
                &good_chain(),
                &Verifier(true),
                &peers,
            );
            let id = r.request_id(6).unwrap();
            let body = EpochProofMessage::Proof(EpochProofMsg {
                request_id: id,
                proof: Some(proof(6)),
            })
            .encode();
            let o = r.on_message(
                1,
                EPOCH_PROOF,
                &body,
                0,
                &chain,
                &Verifier(verifier),
                &peers,
            );
            assert_eq!(o.disconnect, vec![1]);
            assert_eq!(o.rejected, Some(check));
            assert_eq!(o.send.len(), 1);
            assert_eq!((o.send[0].peer, o.send[0].code), (2, GET_EPOCH_PROOF));
            assert_eq!(r.pool_len(), 0);
        }
    }

    #[test]
    fn oversized_announcements_and_uncommitted_epochs_are_not_fetched() {
        let mut r = EpochProofRelay::new();
        let o = r.on_message(
            1,
            NEW_EPOCH_PROOF,
            &announce(
                1,
                u64::try_from(MAX_EPOCH_PROOF_SIZE).unwrap_or(u64::MAX) + 1,
            ),
            0,
            &good_chain(),
            &Verifier(true),
            &[1],
        );
        assert_eq!(o.rejected, Some(RelayCheck::SizeOrCircuit));
        let o = r.on_message(
            1,
            NEW_EPOCH_PROOF,
            &announce(1, 10),
            0,
            &bad_committed(),
            &Verifier(true),
            &[1],
        );
        assert_eq!(o.rejected, Some(RelayCheck::NotNeeded));
        assert_eq!(r.inflight_len(), 0);
    }

    #[test]
    fn fetch_timeout_moves_to_the_next_announcer_and_pool_holds_64_epochs() {
        let mut r = EpochProofRelay::new();
        let a = announce(8, 300);
        r.on_message(
            1,
            NEW_EPOCH_PROOF,
            &a,
            0,
            &good_chain(),
            &Verifier(true),
            &[1, 2],
        );
        r.on_message(
            2,
            NEW_EPOCH_PROOF,
            &a,
            0,
            &good_chain(),
            &Verifier(true),
            &[1, 2],
        );
        assert!(r.on_tick(PROOF_FETCH_TIMEOUT_TICKS - 1).is_empty());
        let out = r.on_tick(PROOF_FETCH_TIMEOUT_TICKS);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].peer, 2);
        for e in 0..70 {
            r.insert_local(proof(e), &[]);
        }
        assert_eq!(r.pool_len(), MAX_POOL_EPOCHS);
        assert!(r.pooled(0).is_none() && r.pooled(69).is_some());
    }

    #[test]
    fn unsolicited_announcements_and_requests_keep_peer_knowledge_and_fetches_bounded() {
        let mut r = EpochProofRelay::new();
        let get = |epoch: u64| {
            EpochProofMessage::Get(GetEpochProof {
                request_id: epoch,
                epoch,
            })
            .encode()
        };
        let max_size = u64::try_from(MAX_EPOCH_PROOF_SIZE).unwrap_or(u64::MAX);
        // failing check 1 (oversized) and check 2 (not committed): nothing is remembered
        for e in 0..1000 {
            r.on_message(
                7,
                NEW_EPOCH_PROOF,
                &announce(e, max_size + 1),
                0,
                &good_chain(),
                &Verifier(true),
                &[7],
            );
            r.on_message(
                7,
                NEW_EPOCH_PROOF,
                &announce(e, 300),
                0,
                &bad_committed(),
                &Verifier(true),
                &[7],
            );
            r.on_message(
                7,
                GET_EPOCH_PROOF,
                &get(e),
                0,
                &good_chain(),
                &Verifier(true),
                &[7],
            );
        }
        assert_eq!(r.known_len(7), 0);
        assert_eq!(r.inflight_len(), 0);

        // passing checks 1 and 2 for many distinct epochs: both maps stay bounded
        for e in 0..1000 {
            r.on_message(
                7,
                NEW_EPOCH_PROOF,
                &announce(e, 300),
                0,
                &good_chain(),
                &Verifier(true),
                &[7],
            );
            assert!(r.known_len(7) <= MAX_KNOWN_EPOCHS_PER_PEER);
            assert!(r.inflight_len() <= MAX_INFLIGHT_FETCHES);
        }
        assert_eq!(r.inflight_len(), MAX_INFLIGHT_FETCHES);
        assert_eq!(r.known_len(7), MAX_KNOWN_EPOCHS_PER_PEER);

        // requests and announcements for pooled epochs are remembered, still within the cap
        for e in 0..64 {
            r.insert_local(proof(e), &[]);
        }
        for e in 0..1000 {
            r.on_message(
                7,
                GET_EPOCH_PROOF,
                &get(e),
                0,
                &good_chain(),
                &Verifier(true),
                &[7],
            );
            r.on_message(
                7,
                NEW_EPOCH_PROOF,
                &announce(e, 300),
                0,
                &good_chain(),
                &Verifier(true),
                &[7],
            );
            assert!(r.known_len(7) <= MAX_KNOWN_EPOCHS_PER_PEER);
        }
        for e in 1000..3000 {
            r.on_message(
                7,
                GET_EPOCH_PROOF,
                &get(e),
                0,
                &good_chain(),
                &Verifier(true),
                &[7],
            );
        }
        assert!(r.known_len(7) <= MAX_KNOWN_EPOCHS_PER_PEER);
        assert!(r.inflight_len() <= MAX_INFLIGHT_FETCHES);
    }
}
