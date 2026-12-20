//! Node side of the PQ consensus p2p messages (XDPoS PQ Consensus design paper v0.5, sections 5.7
//! and 5.8): routes 0xe5 sidecars and 0xe6..=0xe8 epoch proofs from peer sessions into
//! [`xone_net::pq_gossip::PqGossip`], sends its answers, and disconnects a peer that served a proof
//! failing relay step 3 or 4.
//!
//! Built only with the `pq-devnet` feature and used only on a `pq_devnet` chain spec. The messages
//! are accepted only on sessions that negotiated the PQ devnet eth version, and only once the head
//! reaches the chain's `pqConsensusBlock`.
//!
//! Epoch proofs (`0xe6..=0xe8`) use [`NodeEpochView`] (committed per-epoch `last_block_hash`,
//! `headers_root`, `pq_keys_root`, and `min_quorum`) and [`OptionBWireProofVerifier`], which
//! delegates cryptographic verification to
//! [`xone_consensus::v2::pq_epoch_prover::OptionBEpochProofVerifier::verify_wire_proof`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{Bytes, B256};
use xone_consensus::v2::pq_epoch_prover::{EpochProofEnvelope, OptionBEpochProofVerifier};
use xone_net::pq_epoch_proof::{EpochChainView, EpochProof, EpochProofCheck};
use xone_net::pq_gossip::PqGossip;
use xone_net::rlpx::PeerId;

/// Maximum committed epochs kept in [`NodeEpochView`].
pub const MAX_TRACKED_COMMITTED_EPOCHS: usize = 128;

/// Process-wide counters for `0xe6..=0xe8` epoch proof verification outcomes.
static EPOCH_PROOFS_VERIFIED: AtomicU64 = AtomicU64::new(0);
static EPOCH_PROOFS_REJECTED: AtomicU64 = AtomicU64::new(0);

/// Snapshot of epoch-proof relay verification counters `(verified, rejected)`.
pub fn epoch_proof_relay_counts() -> (u64, u64) {
    (
        EPOCH_PROOFS_VERIFIED.load(Ordering::Relaxed),
        EPOCH_PROOFS_REJECTED.load(Ordering::Relaxed),
    )
}

/// Committed local chain roots and minimum quorum threshold for one completed epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochRoots {
    pub last_block_hash: B256,
    pub headers_root: B256,
    pub pq_keys_root: B256,
    pub min_quorum: u16,
}

/// Node-side committed-epoch view backing v0.5 section 5.8 relay checks 1..=3.
#[derive(Clone, Debug)]
pub struct NodeEpochView {
    pub circuit_version: u16,
    committed: BTreeMap<u64, EpochRoots>,
    on_chain: BTreeSet<u64>,
}

impl Default for NodeEpochView {
    fn default() -> Self {
        Self::new(1)
    }
}

impl NodeEpochView {
    pub fn new(circuit_version: u16) -> Self {
        Self {
            circuit_version,
            committed: BTreeMap::new(),
            on_chain: BTreeSet::new(),
        }
    }

    /// Record committed roots for a finished epoch. Ignores zero roots or zero quorum.
    pub fn record_committed_epoch(&mut self, epoch: u64, roots: EpochRoots) -> bool {
        if roots.last_block_hash.is_zero()
            || roots.headers_root.is_zero()
            || roots.pq_keys_root.is_zero()
            || roots.min_quorum == 0
        {
            return false;
        }
        self.committed.insert(epoch, roots);
        while self.committed.len() > MAX_TRACKED_COMMITTED_EPOCHS {
            let Some(oldest) = self.committed.keys().next().copied() else {
                break;
            };
            self.committed.remove(&oldest);
            self.on_chain.remove(&oldest);
        }
        true
    }

    /// Mark an epoch as already having a committed proof on chain.
    pub fn mark_proof_on_chain(&mut self, epoch: u64) {
        self.on_chain.insert(epoch);
    }

    /// Read the committed roots of `epoch`, if tracked.
    pub fn get(&self, epoch: u64) -> Option<EpochRoots> {
        self.committed.get(&epoch).copied()
    }
}

struct BlockLookupView<'a, F> {
    view: &'a NodeEpochView,
    knows_block: F,
}

impl<F: Fn(B256) -> bool> EpochChainView for BlockLookupView<'_, F> {
    fn active_circuit_version(&self) -> u16 {
        self.view.circuit_version
    }

    fn epoch_committed(&self, epoch: u64) -> bool {
        self.view.committed.contains_key(&epoch)
    }

    fn proof_on_chain(&self, epoch: u64) -> bool {
        self.view.on_chain.contains(&epoch)
    }

    fn epoch_roots(&self, epoch: u64) -> Option<(B256, B256, B256)> {
        self.view
            .committed
            .get(&epoch)
            .map(|r| (r.last_block_hash, r.headers_root, r.pq_keys_root))
    }

    fn knows_block(&self, block_hash: B256) -> bool {
        (self.knows_block)(block_hash)
    }
}

/// Cryptographic verifier for `0xe8` wire epoch proofs backed by [`OptionBEpochProofVerifier`].
pub struct OptionBWireProofVerifier<'a> {
    view: &'a NodeEpochView,
}

impl<'a> OptionBWireProofVerifier<'a> {
    pub fn new(view: &'a NodeEpochView) -> Self {
        Self { view }
    }
}

impl EpochProofCheck for OptionBWireProofVerifier<'_> {
    fn verify(&self, proof: &EpochProof) -> bool {
        let Some(roots) = self.view.get(proof.epoch) else {
            EPOCH_PROOFS_REJECTED.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let ok = OptionBEpochProofVerifier.verify_wire_proof(
            proof.epoch,
            proof.last_block_hash,
            proof.headers_root,
            proof.pq_keys_root,
            roots.min_quorum,
            proof.proof.as_ref(),
        );
        if ok {
            EPOCH_PROOFS_VERIFIED.fetch_add(1, Ordering::Relaxed);
        } else {
            EPOCH_PROOFS_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }
}

/// Convert a locally produced [`EpochProofEnvelope`] into the v0.5 section 5.8 wire [`EpochProof`].
pub fn envelope_to_wire_proof(
    envelope: &EpochProofEnvelope,
    last_block_hash: B256,
    headers_root: B256,
    circuit_version: u16,
) -> EpochProof {
    EpochProof {
        epoch: envelope.epoch,
        circuit_version,
        last_block_hash,
        headers_root,
        pq_keys_root: envelope.pq_keys_root,
        proof: Bytes::copy_from_slice(&envelope.proof_bytes),
    }
}

/// What the follower must do after one PQ message.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PqActions {
    pub send: Vec<(PeerId, u64, Vec<u8>)>,
    pub disconnect: Vec<PeerId>,
    /// Epoch of a peer proof accepted into the pool (caller cancels any local proving job for it).
    pub accepted_proof_epoch: Option<u64>,
}

/// PQ gossip of the follower.
#[derive(Debug)]
pub struct NodePqGossip {
    gossip: PqGossip,
    /// First block of the PQ consensus fork; `u64::MAX` when the chain has none.
    fork_block: u64,
    epoch_len: u64,
    epoch: u64,
    view: NodeEpochView,
}

impl NodePqGossip {
    pub fn new(fork_block: u64, epoch_len: u64) -> Self {
        Self {
            gossip: PqGossip::new(),
            fork_block,
            epoch_len: epoch_len.max(1),
            epoch: 0,
            view: NodeEpochView::new(1),
        }
    }

    pub fn gossip(&self) -> &PqGossip {
        &self.gossip
    }

    pub fn gossip_mut(&mut self) -> &mut PqGossip {
        &mut self.gossip
    }

    pub fn epoch_view(&self) -> &NodeEpochView {
        &self.view
    }

    pub fn epoch_len(&self) -> u64 {
        self.epoch_len
    }

    pub fn fork_block(&self) -> u64 {
        self.fork_block
    }

    /// Record committed local chain roots for a finished epoch so `0xe6..=0xe8` relay checks can
    /// accept announcements and verify proofs for it.
    pub fn record_committed_epoch(&mut self, epoch: u64, roots: EpochRoots) -> bool {
        self.view.record_committed_epoch(epoch, roots)
    }

    /// Mark an epoch as already having a proof on chain and evict it from the local pool.
    pub fn mark_proof_on_chain(&mut self, epoch: u64) {
        self.view.mark_proof_on_chain(epoch);
        self.gossip.proofs_mut().on_chain(epoch);
    }

    /// Store a locally produced and verified proof into the pool and return `0xe6` announcements.
    pub fn publish_local_proof(&mut self, proof: EpochProof) -> PqActions {
        PqActions {
            send: self.gossip.insert_local_proof(proof),
            disconnect: Vec::new(),
            accepted_proof_epoch: None,
        }
    }

    /// Originate a local `0xe5` consensus sidecar chunk and return outbound frames for PQ peers.
    pub fn originate_sidecar(
        &mut self,
        chunk: &xone_net::pq_sidecar::SidecarChunk,
    ) -> Result<PqActions, xone_net::pq_sidecar::SidecarError> {
        Ok(PqActions {
            send: self.gossip.originate_sidecar(chunk)?,
            disconnect: Vec::new(),
            accepted_proof_epoch: None,
        })
    }

    /// Look up a verified epoch proof currently held in the local relay pool.
    pub fn pooled_proof(&self, epoch: u64) -> Option<EpochProof> {
        self.gossip.proofs().pooled(epoch).cloned()
    }

    /// Follow the head: activate at the fork block and prune sidecars at each epoch switch.
    /// Returns `Some(completed_epoch)` when the head advances into a new epoch.
    pub fn on_head(&mut self, head: u64) -> Option<u64> {
        self.gossip
            .set_active(self.fork_block != u64::MAX && head >= self.fork_block);
        let epoch = head / self.epoch_len;
        if epoch > self.epoch {
            self.epoch = epoch;
            self.gossip.on_epoch_switch(epoch);
            return Some(epoch - 1);
        }
        None
    }

    pub fn on_connected(&mut self, peer: PeerId, version: u64) {
        self.gossip.on_connected(peer, version);
    }

    pub fn on_disconnected(&mut self, peer: &PeerId) -> PqActions {
        PqActions {
            send: self.gossip.on_disconnected(peer),
            disconnect: Vec::new(),
            accepted_proof_epoch: None,
        }
    }

    /// One inbound message, checking `knows_block` before storing or relaying a sidecar and
    /// cryptographically verifying `0xe8` epoch proofs against [`NodeEpochView`].
    /// `None` when `code` is not a PQ message code.
    pub fn on_message_with(
        &mut self,
        peer: &PeerId,
        code: u64,
        body: &[u8],
        knows_block: impl Fn(B256) -> bool,
    ) -> Option<PqActions> {
        if !PqGossip::is_pq_code(code) {
            return None;
        }
        let view = BlockLookupView {
            view: &self.view,
            knows_block,
        };
        let verifier = OptionBWireProofVerifier::new(&self.view);
        let (out, send) = self.gossip.on_message(peer, code, body, &view, &verifier);
        Some(PqActions {
            send,
            disconnect: out.disconnect,
            accepted_proof_epoch: out.proof_accepted,
        })
    }

    /// One inbound message with a fail-closed block lookup (unknown blocks are rejected).
    /// `None` when `code` is not a PQ message code.
    pub fn on_message(&mut self, peer: &PeerId, code: u64, body: &[u8]) -> Option<PqActions> {
        self.on_message_with(peer, code, body, |_| false)
    }

    /// A full vote or timeout body arrived on the existing path.
    pub fn on_full_vote(&mut self, body: &[u8]) {
        self.gossip.on_full_vote(body);
    }

    pub fn on_tick(&mut self) -> PqActions {
        PqActions {
            send: self.gossip.on_tick(),
            disconnect: Vec::new(),
            accepted_proof_epoch: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_primitives::{Address, Bytes};
    use xone_consensus::v2::hybrid::ML_DSA_65;
    use xone_consensus::v2::pq_epoch_prover::{
        compute_headers_root, epoch_attestation_digest, supermajority_quorum, EpochProofInput,
        EpochProverBackend, EpochQuorumAttestation, OptionBEpochProver,
    };
    use xone_consensus::v2::pq_keys_root::{pq_keys_root, prove_inclusion, ActiveKeyLeaf};
    use xone_net::eth::codes::PQ_WIRE_VERSION;
    use xone_net::pq_epoch_proof::{
        EpochProofMessage, EpochProofMsg, GetEpochProof, NewEpochProof, EPOCH_PROOF,
        GET_EPOCH_PROOF, NEW_EPOCH_PROOF,
    };
    use xone_net::pq_sidecar::{SidecarChunk, SIDECAR_CODE};

    fn chunk(epoch: u64, h: u8) -> SidecarChunk {
        SidecarChunk {
            epoch,
            block_hash: B256::repeat_byte(h),
            scheme_id: 6,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from(vec![h; 64]),
        }
    }

    fn real_wire_epoch_proof(epoch: u64) -> (EpochRoots, EpochProof) {
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen, SerDes, Signer};

        let mut pairs = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = i + 1;
            seed[31] = 0x77;
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            let mut addr = [0u8; 20];
            addr[19] = i + 1;
            pairs.push((
                ActiveKeyLeaf {
                    candidate: Address::from(addr),
                    scheme_id: ML_DSA_65,
                    active_pk: pk.into_bytes().to_vec(),
                },
                sk,
            ));
        }
        let leaves: Vec<ActiveKeyLeaf> = pairs.iter().map(|(l, _)| l.clone()).collect();
        let root = pq_keys_root(&leaves).unwrap();
        let last_block_hash = B256::repeat_byte(0x51);
        let headers_root = compute_headers_root(&[B256::repeat_byte(0x50), last_block_hash]);
        let prev_epoch_proof_hash = B256::ZERO;
        let sidecar_commitment = B256::repeat_byte(0xc1);
        let quorum_cert_count = 900;
        let min_quorum = supermajority_quorum(4);
        let digest = epoch_attestation_digest(
            epoch,
            last_block_hash,
            headers_root,
            root,
            prev_epoch_proof_hash,
            sidecar_commitment,
            quorum_cert_count,
        );
        let mut attestations = Vec::new();
        for (leaf, sk) in pairs.iter().take(usize::from(min_quorum)) {
            let (_, key_proof) = prove_inclusion(&leaves, leaf.candidate).unwrap();
            let sig = sk
                .try_sign_with_seed(&[0u8; 32], digest.as_slice(), &[])
                .unwrap()
                .to_vec();
            attestations.push(EpochQuorumAttestation {
                leaf: leaf.clone(),
                key_proof,
                signature: sig,
            });
        }
        let input = EpochProofInput {
            epoch,
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            prev_epoch_proof_hash,
            sidecar_commitment,
            quorum_cert_count,
            quorum_threshold: min_quorum,
            attestations,
        };
        let env = OptionBEpochProver.prove(&input).unwrap();
        let wire = envelope_to_wire_proof(&env, last_block_hash, headers_root, 1);
        let roots = EpochRoots {
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            min_quorum,
        };
        (roots, wire)
    }

    #[test]
    fn sidecars_relay_only_after_the_fork_and_only_on_pq_sessions() {
        let mut g = NodePqGossip::new(100, 900);
        let (a, b, eth) = (
            PeerId::repeat_byte(1),
            PeerId::repeat_byte(2),
            PeerId::repeat_byte(3),
        );
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);
        g.on_connected(eth, 101);
        let body = chunk(1, 7).encode().unwrap();
        g.on_head(99);
        let r = g.on_message(&a, SIDECAR_CODE, &body).unwrap();
        assert!(r.send.is_empty());
        g.on_head(100);
        let r = g
            .on_message_with(&a, SIDECAR_CODE, &body, |_| true)
            .unwrap();
        assert_eq!(r.send.len(), 1);
        assert_eq!(r.send[0].0, b);
        assert_eq!(r.send[0].1, SIDECAR_CODE);
        let r = g.on_message(&eth, SIDECAR_CODE, &body).unwrap();
        assert!(r.send.is_empty());
        assert!(g.on_message(&a, 0x02, &[]).is_none());
    }

    #[test]
    fn epoch_switch_prunes_old_sidecars() {
        let mut g = NodePqGossip::new(0, 10);
        let a = PeerId::repeat_byte(1);
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_head(0);
        let body = chunk(0, 1).encode().unwrap();
        g.on_message_with(&a, SIDECAR_CODE, &body, |_| true);
        assert!(g.gossip().sidecars().get(0, B256::repeat_byte(1)).is_some());
        g.on_head(110);
        assert!(g.gossip().sidecars().get(0, B256::repeat_byte(1)).is_none());
    }

    #[test]
    fn e6_e7_e8_real_epoch_proof_relay_accepts_valid_and_disconnects_tampered() {
        let mut g = NodePqGossip::new(0, 900);
        let (a, b) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);
        g.on_head(900);

        let (roots, proof) = real_wire_epoch_proof(1);
        assert!(g.record_committed_epoch(1, roots));

        // 1. Peer A announces 0xe6 -> node requests 0xe7 from A
        let ann = EpochProofMessage::New(NewEpochProof {
            epoch: 1,
            proof_hash: proof.proof_hash(),
            size: u64::try_from(proof.proof.len()).unwrap(),
        })
        .encode();
        let r = g.on_message(&a, NEW_EPOCH_PROOF, &ann).unwrap();
        assert_eq!(r.send.len(), 1);
        assert_eq!(r.send[0].0, a);
        assert_eq!(r.send[0].1, GET_EPOCH_PROOF);
        let req = match EpochProofMessage::decode(GET_EPOCH_PROOF, &r.send[0].2).unwrap() {
            EpochProofMessage::Get(GetEpochProof { request_id, epoch }) => {
                assert_eq!(epoch, 1);
                request_id
            }
            _ => panic!("expected GetEpochProof"),
        };

        // 2. Peer A sends a tampered 0xe8 proof -> rejected & Peer A disconnected
        let mut bad_proof = proof.clone();
        let mut bytes = bad_proof.proof.to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        bad_proof.proof = Bytes::from(bytes);
        let bad_msg = EpochProofMessage::Proof(EpochProofMsg {
            request_id: req,
            proof: Some(bad_proof),
        })
        .encode();
        let r = g.on_message(&a, EPOCH_PROOF, &bad_msg).unwrap();
        assert_eq!(r.disconnect, vec![a]);
        assert_eq!(r.accepted_proof_epoch, None);
        assert!(g.gossip().proofs().pooled(1).is_none());

        // 3. Peer B announces 0xe6 and delivers the real valid 0xe8 proof -> accepted, pooled & announced
        let r = g.on_message(&b, NEW_EPOCH_PROOF, &ann).unwrap();
        let req_b = match EpochProofMessage::decode(GET_EPOCH_PROOF, &r.send[0].2).unwrap() {
            EpochProofMessage::Get(g) => g.request_id,
            _ => panic!("expected GetEpochProof"),
        };
        let ok_msg = EpochProofMessage::Proof(EpochProofMsg {
            request_id: req_b,
            proof: Some(proof.clone()),
        })
        .encode();
        let r = g.on_message(&b, EPOCH_PROOF, &ok_msg).unwrap();
        assert!(r.disconnect.is_empty());
        assert_eq!(r.accepted_proof_epoch, Some(1));
        assert!(g.gossip().proofs().pooled(1).is_some());
        // Pool serves 0xe7 requests with 0xe8
        let get_body = EpochProofMessage::Get(GetEpochProof {
            request_id: 99,
            epoch: 1,
        })
        .encode();
        let served = g.on_message(&a, GET_EPOCH_PROOF, &get_body).unwrap();
        assert_eq!(served.send.len(), 1);
        assert_eq!(served.send[0].1, EPOCH_PROOF);
    }

    #[test]
    fn publish_local_proof_stores_in_pool_and_announces_e6() {
        let mut g = NodePqGossip::new(0, 900);
        let (a, b) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);
        g.on_head(900);

        let (roots, proof) = real_wire_epoch_proof(2);
        assert!(g.record_committed_epoch(2, roots));
        let acts = g.publish_local_proof(proof);
        assert_eq!(acts.send.len(), 2);
        assert!(acts
            .send
            .iter()
            .all(|(_, code, _)| *code == NEW_EPOCH_PROOF));
        assert!(g.gossip().proofs().pooled(2).is_some());
    }

    #[test]
    fn no_fork_stays_inactive() {
        let mut g = NodePqGossip::new(u64::MAX, 900);
        g.on_head(1_000_000);
        assert!(!g.gossip().is_active());
    }
}
